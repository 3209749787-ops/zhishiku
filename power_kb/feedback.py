"""样本回流（差分增量自学习闭环的写入侧）。

背景（任务 4）：
  前端每次「攻击 → 检测 → 调度 → 结果」收敛后，自动产生一条样本回流到知识库。
  本模块只负责**接收并差分增量写入 + 去重**，不实现「样本影响推荐策略」——
  样本回流是否反向改变推荐，须等业务确认后再做（本模块不触发任何状态机、不下发策略）。

设计边界（严格遵守 AGENTS.MD 第 1 节 / 档案红线）：
  1. 样本用 ``DeltaStore`` 差分增量落盘（基线 + 补丁链），不做无脑全量追加；
  2. 去重按**链路特征指纹**：强度 + 攻击类型 + 目标节点 + 影响规模 + 调度决策 + 误差率
     组合判定。同一次攻击的重复上报只记一条；真正不同的攻击各记一条；
  3. 样本记录标 ``source_kind="runtime"``、``record_type="feedback_sample"``，
     属于运行时回流样本，**不是** 149 条来源存量、**不写 sha256、不写 Excel 行号**，
     不计入 source_records，也不混入 approved 候选；
  4. 不调用 KnowledgeStore 的 transition / register_candidate / record_execution /
     release 等任何状态机方法；execution_allowed 恒为 false；
  5. 本模块是独立叠加层，样本只进 ``state/delta`` 的反馈分支，不回写慢库 records。
"""
from __future__ import annotations

import copy
import hashlib
import json
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from .delta_store import DeltaStore, RECORDS_PREFIX

# 反馈样本专用分支（与主库 main 分支隔离，避免污染来源存量快照）
FEEDBACK_BRANCH = "feedback_samples"

# 样本记录类型（非 Schema 10 类，独立运行时回流类型）
SAMPLE_RECORD_TYPE = "feedback_sample"

# 参与去重指纹的链路特征字段（顺序即指纹拼接顺序，固定保证确定性）
_FINGERPRINT_FIELDS = (
    "strength",           # 攻击强度（弱/中/强/极强）
    "attack_type",        # 攻击类型
    "target_node",        # 攻击目标节点 id
    "affected_count",     # 影响规模（受影响节点数）
    "detected_delay",     # 检出延迟（tick）
    "routing",            # 调度决策：路由算法编号
    "encryption",         # 调度决策：加解密算法编号
    "error_rate",         # 调度结果：联合误差率（真实值）
)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _canonical(v: Any) -> Any:
    """把值规范化为可比较形式（保证指纹跨浮点表示稳定）。"""
    if isinstance(v, float):
        # 误差率等浮点统一 8 位，避免二进制抖动造成误判
        return round(v, 8)
    if isinstance(v, bool):
        return 1 if v else 0
    return v


def fingerprint(sample: dict) -> str:
    """按链路特征字段生成去重指纹（确定性、字段顺序固定）。

    同一次攻击的重复上报（同强度/类型/目标/规模/决策/误差率）指纹相同 → 去重；
    真正不同的攻击（任一特征不同）指纹不同 → 各记一条。
    """
    parts = []
    for f in _FINGERPRINT_FIELDS:
        v = sample.get(f)
        parts.append(f"{f}={json.dumps(_canonical(v), ensure_ascii=False, sort_keys=True)}")
    digest = hashlib.sha1("|".join(parts).encode("utf-8")).hexdigest()[:16]
    return f"fp-{digest}"


class FeedbackStore:
    """样本回流写入层：差分增量落盘 + 链路特征去重。

    持久化复用 DeltaStore（基线 + 补丁链），分支固定为 ``feedback_samples``，
    与主库分支隔离。首次使用时提交一份空基线，之后每条新样本追加一条 add 补丁。
    """

    def __init__(self, root_dir: str | None = None) -> None:
        self._delta = DeltaStore(root_dir)
        self._ensure_branch()

    # ---------- 分支与基线 ----------
    def _ensure_branch(self) -> None:
        """保证反馈分支存在；若 DeltaStore 尚无任何分支，先建空基线。"""
        branches = {b["name"] for b in self._delta.list_branches()}
        if not branches:
            # 空基线（records 为空），后续样本全走增量补丁
            self._delta.commit_baseline({"records": {}}, {
                "source": "feedback",
                "note": "样本回流空基线（差分增量起点）",
            })
            self._delta.create_branch(FEEDBACK_BRANCH,
                                      self._delta.list_branches()[0]["head"])
            self._delta.switch_branch(FEEDBACK_BRANCH)
        elif FEEDBACK_BRANCH not in branches:
            # 已有 main 分支但无反馈分支：从 head 分叉
            head = self._delta.list_branches()[0]["head"]
            self._delta.create_branch(FEEDBACK_BRANCH, head)
            self._delta.switch_branch(FEEDBACK_BRANCH)
        else:
            self._delta.switch_branch(FEEDBACK_BRANCH)

    # ---------- 查询 ----------
    def samples(self) -> List[dict]:
        """返回当前分支已回流的全部样本（按记录 id 稳定排序）。"""
        snap = self._delta.materialize()
        records = snap.get("records", {})
        out = [copy.deepcopy(rec) for rid, rec in sorted(records.items())
               if rec.get("record_type") == SAMPLE_RECORD_TYPE]
        return out

    def has_fingerprint(self, fp: str) -> bool:
        """判断某指纹是否已存在（去重依据）。"""
        return any(s.get("fingerprint") == fp for s in self.samples())

    def count(self) -> int:
        return len(self.samples())

    # ---------- 写入 ----------
    def record_sample(self, sample: dict) -> dict:
        """接收一条链路样本，去重后差分增量写入；返回结果描述。

        返回::
            {"accepted": bool, "fingerprint": str, "record_id": str|None,
             "duplicate": bool, "reason": str}

        去重：sample 里带 fingerprint 字段时直接用；否则按 _FINGERPRINT_FIELDS 现算。
        """
        # 字段校验：至少要有强度、误差率、来源（任务 4 明确字段）
        if "strength" not in sample:
            return {"accepted": False, "fingerprint": None, "record_id": None,
                    "duplicate": False, "reason": "样本缺 strength 字段"}
        if "error_rate" not in sample:
            return {"accepted": False, "fingerprint": None, "record_id": None,
                    "duplicate": False, "reason": "样本缺 error_rate 字段"}
        if "source" not in sample and not sample.get("source_refs"):
            return {"accepted": False, "fingerprint": None, "record_id": None,
                    "duplicate": False, "reason": "样本缺来源（source / source_refs）"}

        fp = sample.get("fingerprint") or fingerprint(sample)

        # 去重：同指纹已存在 → 拒绝重复写入
        if self.has_fingerprint(fp):
            return {"accepted": False, "fingerprint": fp, "record_id": None,
                    "duplicate": True, "reason": "链路特征指纹已存在，去重跳过"}

        record_id = f"fs:{uuid.uuid4().hex[:12]}"
        rec = copy.deepcopy(sample)
        rec.update({
            "record_type": SAMPLE_RECORD_TYPE,
            "record_id": record_id,
            "fingerprint": fp,
            "source_kind": "runtime",
            "observed_at": rec.get("observed_at") or _now_iso(),
            "schema_version": rec.get("schema_version", "1.0.0"),
        })
        # 来源：优先用 sample.source_refs，否则用 source 字段包装成 source_refs
        if not rec.get("source_refs") and rec.get("source"):
            rec["source_refs"] = [{
                "source_kind": "runtime",
                "source_name": str(rec.pop("source", "router-runtime")),
            }]
        rec.pop("source", None)

        self._delta.append_patch(
            "add", f"{RECORDS_PREFIX}.{record_id}",
            before=None, after=rec,
            reason="feedback_sample", source_ref=rec.get("source_refs"),
        )
        return {"accepted": True, "fingerprint": fp, "record_id": record_id,
                "duplicate": False, "reason": "样本已差分增量写入"}

    def stats(self) -> dict:
        """样本回流统计（供界面 / 测试展示闭环效果）。"""
        samples = self.samples()
        return {
            "sample_count": len(samples),
            "branch": FEEDBACK_BRANCH,
            "fingerprints": sorted({s.get("fingerprint") for s in samples if s.get("fingerprint")}),
        }

    # ---------- 组合误差率聚合（方向二：让反馈样本真正参与决策打分） ----------
    def to_error_by_combo(self) -> Dict[str, float]:
        """把反馈样本按「路由×加密」聚合成实测误差率，供决策打分修正。

        反馈样本里 routing / encryption / error_rate 是真实调度回流值（零造数）。
        这里按 (routing, encryption) 分组取 error_rate 均值，作为该候选组合在真实
        回流里的联合误差率表现。多条件本同组合时取均值（稳定、可复算），无样本的
        组合不产出键（调用方据此保持原值不变，不臆造）。

        返回：::
            {(routing, encryption): mean_error_rate}
        """
        acc: Dict[tuple, List[float]] = {}
        for s in self.samples():
            r = s.get("routing")
            e = s.get("encryption")
            err = s.get("error_rate")
            if r is None or e is None or not isinstance(err, (int, float)):
                continue
            acc.setdefault((r, e), []).append(float(err))
        return {k: round(sum(v) / len(v), 8) for k, v in acc.items()}

    # ---------- 历史基线同构转换（任务：双决策对比） ----------
    def to_history_baselines(self, requirement: Optional[dict] = None) -> List[dict]:
        """把反馈样本转成与 scheduler._norm_history 输出同构的历史基线记录。

        目的：让「加入反馈样本后的知识库决策」能与「原始决策」跑同一套历史对比 /
        相似历史检索逻辑，产出可对比、可审计的第二个决策。

        字段补齐规则（诚实、不猜值）：
          - 优先取反馈样本自带的约束字段（data_type / sensitivity / sensitivity_band /
            max_delay_s / max_error_rate / min_security_level）；
          - 缺省时回退到当前 requirement（即本次调度请求的需求）；
          - 两者都缺则置 None，不在本层臆造数值。
        反馈样本本身没有这些约束字段时，回退 requirement 会得到「当前需求」的值——
        这是「同一需求下的运行时回流证据」，语义上自洽，但会在多处重复出现，
        对相似度排序的实际扰动可能很小（如实反映，不硬造差异）。
        """
        req = requirement or {}
        baselines: List[dict] = []
        for s in self.samples():
            sel = {
                "encryption": s.get("encryption"),
                "anomaly_detection": s.get("detector"),
                "anomaly_recovery": s.get("recovery"),
                "dos_detection": s.get("dos_detection"),
                "routing": s.get("routing"),
            }
            baselines.append({
                "record_id": s.get("record_id") or s.get("fingerprint"),
                "sample_id": s.get("sample_id", req.get("sample_id")),
                "data_type": s.get("data_type", req.get("data_type")),
                "sensitivity": s.get("sensitivity", req.get("sensitivity")),
                "sensitivity_band": s.get("sensitivity_band"),
                "max_delay_s": s.get("max_delay_s", req.get("max_delay_s")),
                "max_error_rate": s.get("max_error_rate", req.get("max_error_rate")),
                "min_security_level": s.get("min_security_level", req.get("min_security_level")),
                "algorithm_selection": sel,
                "transmission_delay_s": s.get("transmission_delay_s"),
                "combination_error_rate": s.get("error_rate"),
                "selected_security_level": s.get("security_level"),
                "reference_objective_value": None,
                "constraint_status": "runtime_feedback",
                "is_feedback_sample": True,
            })
        return baselines
