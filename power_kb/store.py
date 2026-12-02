"""慢库/快库存储、策略状态机与查询接口。

关键安全语义（严格遵守 AGENTS.MD）：
  - 慢库保存全量记录（含来源）；快库只存 approved 策略，不含完整日志/敏感证据。
  - strategy_record 是历史导入事实，不等于可执行；默认不可进快库。
  - strategy_candidate 状态机 candidate -> validated -> approved 需证据与审批，
    未批准/停用/撤销/过期一律不可进快库、不可作为可执行候选。
  - execution_history 的 result_status 严格区分 7 种状态，self_reported 不冒充 confirmed_success。
  - 查询无匹配/故障时返回"不可执行"并回退，不自动执行未知策略。
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from .schemas import SCHEMA_VERSION

# 状态机允许的转换
ALLOWED_TRANSITIONS = {
    "candidate": {"validated", "suspended", "rejected"},
    "validated": {"approved", "suspended", "rejected"},
    "approved": {"suspended", "retired"},
    "suspended": {"validated", "approved", "retired"},
    "retired": set(),
    "rejected": set(),
}

VALID_STATUSES = set(ALLOWED_TRANSITIONS.keys())
EXECUTABLE_STATUSES = {"approved"}
RESULT_STATUSES = {"confirmed_success", "confirmed_failure", "self_reported",
                   "not_executed", "timeout", "interrupted", "unknown"}


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class KnowledgeStore:
    """慢库：全量记录 + 策略状态机。"""

    def __init__(self) -> None:
        self.records: List[dict] = []
        self._candidates: Dict[str, dict] = {}      # strategy_id -> candidate
        self._executions: Dict[str, dict] = {}      # run_id -> execution_history
        self._releases: List[dict] = []
        # 来源完整性登记：source_name -> 导入时记录的 sha256
        self._source_hashes: Dict[str, str] = {}

    # ---------- 载入来源记录 ----------
    def load_records(self, records: List[dict]) -> None:
        """幂等载入：按 (record_type, 主键) 去重，重复导入不产生重复主键。"""
        self.records = []
        seen = set()
        for r in records:
            key = self._dedup_key(r)
            if key in seen:
                continue
            seen.add(key)
            self.records.append(r)
        # 登记来源哈希（用于来源完整性校验，F01）
        self._register_source_hashes()

    def _register_source_hashes(self) -> None:
        """从每条记录的 source_refs 提取 (source_name -> sha256) 登记表。"""
        self._source_hashes = {}
        for r in self.records:
            for ref in r.get("source_refs", []):
                name = ref.get("source_name")
                sha = ref.get("sha256")
                if name and sha:
                    # 同名来源哈希必须一致，否则标记冲突
                    if name in self._source_hashes and self._source_hashes[name] != sha:
                        self._source_hashes[name] = "__CONFLICT__"
                    else:
                        self._source_hashes[name] = sha

    def verify_sources(self, current_hashes: Optional[Dict[str, str]] = None) -> List[str]:
        """校验来源完整性：返回哈希不一致或缺失的来源名列表。

        current_hashes: {source_name: sha256}，由调用方在查询时实时计算。
        未提供（None）时表示"未启用来源完整性校验"，返回空列表（不误伤离线查询）；
        调用方显式注入哈希后，任何不一致/缺失/冲突来源均返回，用于拒绝可执行依据（F01）。
        """
        if current_hashes is None:
            return []
        invalid = []
        for name, expected in self._source_hashes.items():
            actual = current_hashes.get(name)
            if actual is None or expected == "__CONFLICT__" or actual != expected:
                invalid.append(name)
        return sorted(invalid)

    @staticmethod
    def _dedup_key(r: dict) -> tuple:
        rt = r["record_type"]
        if rt == "data_requirement":
            return (rt, r["sample_id"])
        if rt == "algorithm_profile":
            return (rt, r["algorithm_key"])
        if rt == "error_combination":
            return (rt, r["detector_algorithm_number"], r["recovery_algorithm_number"])
        if rt == "route_profile":
            return (rt, r["route_algorithm_number"], r["data_type"])
        if rt == "sensitivity_rule":
            return (rt, r["rule_id"])
        if rt == "strategy_record":
            return (rt, r["sample_id"], r["data_type"])
        # 其余类型用整条记录内容做键（幂等保护）
        return (rt, repr(sorted(r.items())))

    def records_of(self, record_type: str) -> List[dict]:
        return [r for r in self.records if r["record_type"] == record_type]

    @staticmethod
    def _record_source_kind(record: dict) -> str:
        """判定记录来源口径：synthetic 单列，其余计入来源存量。

        synthetic 标记可取记录顶层 ``source_kind``，或任一 ``source_refs`` 条目；
        真实 Excel / 截图 / 派生 / 运行时 / 审批来源均不算 synthetic。
        """
        if record.get("source_kind") == "synthetic":
            return "synthetic"
        for ref in record.get("source_refs", []) or []:
            if isinstance(ref, dict) and ref.get("source_kind") == "synthetic":
                return "synthetic"
        return "source"

    def inventory_summary(self) -> Dict[str, Any]:
        """库存口径：synthetic 单列 ``demo_records``，不计入 ``source_records``。

        返回::

            {"source_records": int, "demo_records": int, "total": int,
             "by_type": {record_type: count}}
        """
        source = demo = 0
        by_type: Dict[str, int] = {}
        for r in self.records:
            rt = r.get("record_type", "unknown")
            by_type[rt] = by_type.get(rt, 0) + 1
            if self._record_source_kind(r) == "synthetic":
                demo += 1
            else:
                source += 1
        return {"source_records": source, "demo_records": demo,
                "total": source + demo, "by_type": by_type}

    # ---------- 候选策略与状态机 ----------
    def register_candidate(self, strategy_id: str, algorithm_selection: dict,
                           data_types: List[int], bands: List[str],
                           evidence_ids: Optional[List[str]] = None,
                           scenario_ids: Optional[List[str]] = None,
                           constraint_policy_ref: str = "constraint-policy-v1",
                           fallback: Optional[str] = None) -> dict:
        cand = {
            "record_type": "strategy_candidate",
            "schema_version": SCHEMA_VERSION,
            "source_refs": [{"source_kind": "derived",
                             "source_name": "offline-candidate-registry"}],
            "strategy_id": strategy_id,
            "strategy_version": "1",
            "algorithm_selection": algorithm_selection,
            "applicable_data_types": list(data_types),
            "applicable_sensitivity_bands": list(bands),
            "applicable_scenario_ids": list(scenario_ids or []),
            "review_status": "candidate",
            "constraint_policy_ref": constraint_policy_ref,
            "evidence_ids": list(evidence_ids or []),
            "fallback_strategy_id": fallback,
        }
        self._candidates[strategy_id] = cand
        return cand

    def transition(self, strategy_id: str, to_status: str,
                   evidence_ids: Optional[List[str]] = None,
                   approval_ref: Optional[str] = None) -> dict:
        """状态转换：candidate->validated->approved 需证据/审批；非法转换拒绝。"""
        cand = self._candidates.get(strategy_id)
        if cand is None:
            raise KeyError(f"候选策略不存在: {strategy_id}")
        from_status = cand["review_status"]
        if to_status not in VALID_STATUSES:
            raise ValueError(f"非法状态: {to_status}")
        if to_status not in ALLOWED_TRANSITIONS.get(from_status, set()):
            raise ValueError(f"非法状态转换: {from_status} -> {to_status}")
        # 晋级 validated 需要验证证据
        if to_status == "validated" and not (evidence_ids or cand.get("evidence_ids")):
            raise ValueError("晋级 validated 需要验证证据")
        # 晋级 approved 需要审批凭据
        if to_status == "approved" and not approval_ref:
            raise ValueError("晋级 approved 需要审批凭据")
        cand["review_status"] = to_status
        if evidence_ids:
            cand["evidence_ids"] = list(dict.fromkeys(cand.get("evidence_ids", []) + evidence_ids))
        if approval_ref:
            cand["approval_ref"] = approval_ref
        return cand

    def get_candidate(self, strategy_id: str) -> Optional[dict]:
        return self._candidates.get(strategy_id)

    def approved_candidates(self) -> List[dict]:
        return [c for c in self._candidates.values()
                if c["review_status"] == "approved"]

    # ---------- 执行历史 ----------
    def record_execution(self, strategy_id: str, scenario_id: str,
                         event_type: str, result_status: str,
                         measured_metrics: Optional[dict] = None,
                         strategy_version: str = "1",
                         sample_id: Optional[int] = None,
                         evidence_ids: Optional[List[str]] = None,
                         notes: Optional[str] = None) -> dict:
        if result_status not in RESULT_STATUSES:
            raise ValueError(f"非法 result_status: {result_status}")
        run_id = uuid.uuid4().hex
        rec = {
            "record_type": "execution_history",
            "schema_version": SCHEMA_VERSION,
            "source_refs": [{"source_kind": "runtime", "source_name": "router-runtime"}],
            "run_id": run_id,
            "strategy_id": strategy_id,
            "scenario_id": scenario_id,
            "sample_id": sample_id,
            "observed_at": _now_iso(),
            "event_type": event_type,
            "result_status": result_status,
            "measured_metrics": measured_metrics or {},
            "evidence_ids": list(evidence_ids or []),
            "strategy_version": strategy_version,
            "notes": notes,
        }
        self._executions[run_id] = rec
        return rec

    def execution(self, run_id: str) -> Optional[dict]:
        return self._executions.get(run_id)

    # ---------- 发布 ----------
    def release(self, strategy_ids: List[str], zones: List[str],
                device_types: List[str], approval_ref: str,
                rollback_release_id: Optional[str] = None) -> dict:
        """发布包：只允许已 approved 的策略进入。"""
        for sid in strategy_ids:
            cand = self._candidates.get(sid)
            if cand is None or cand["review_status"] != "approved":
                raise ValueError(f"策略 {sid} 未批准，不能发布")
        rel = {
            "record_type": "strategy_release",
            "schema_version": SCHEMA_VERSION,
            "source_refs": [{"source_kind": "approval", "source_name": approval_ref}],
            "release_id": uuid.uuid4().hex,
            "release_version": str(len(self._releases) + 1),
            "strategy_ids": list(strategy_ids),
            "target_security_zones": list(zones),
            "target_device_types": list(device_types),
            "approval_ref": approval_ref,
            "approved_at": _now_iso(),
            "package_sha256": uuid.uuid4().hex + uuid.uuid4().hex,  # 占位，正式需签名
            "signature_ref": "signature-ref-placeholder",
            "rollback_release_id": rollback_release_id,
            "release_status": "released",
        }
        self._releases.append(rel)
        return rel


class FastStore:
    """快库：只存 approved 策略的精简视图，不含完整日志/证据。"""

    def __init__(self, slow: KnowledgeStore) -> None:
        self.slow = slow
        self.entries: Dict[str, dict] = {}

    def sync(self) -> None:
        """从慢库同步已批准策略到快库（只带执行所需字段）。"""
        self.entries = {}
        for c in self.slow.approved_candidates():
            self.entries[c["strategy_id"]] = {
                "strategy_id": c["strategy_id"],
                "strategy_version": c["strategy_version"],
                "algorithm_selection": c["algorithm_selection"],
                "applicable_data_types": c["applicable_data_types"],
                "applicable_sensitivity_bands": c["applicable_sensitivity_bands"],
                "applicable_scenario_ids": c["applicable_scenario_ids"],
                "fallback_strategy_id": c.get("fallback_strategy_id"),
            }

    def get(self, strategy_id: str) -> Optional[dict]:
        return self.entries.get(strategy_id)
