"""知识库对外的四个只读/异步接口（AGENTS.MD 第 5 节推荐的接口名）。

接口语义（安全优先）：
  - match_candidates：按数据类型、灵敏度、适用范围筛选，返回候选列表；
    不匹配/无候选/故障时返回"不可执行"，绝不自动执行未知策略。
  - get_strategy：精确取已批准策略；未批准返回 not_found。
  - get_fallback：无主策略时返回已批准的兜底策略；无则 unavailable。
  - report_outcome：异步上报执行结果，不阻塞实时链路；self_reported 不冒充 confirmed_success。
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from .store import KnowledgeStore, FastStore
from .importer import sensitivity_band


class Executable:
    """查询结果包装：区分"可执行候选"与"不可执行 + 原因"。"""

    def __init__(self, ok: bool, candidates: Optional[List[dict]] = None,
                 reason: str = ""):
        self.ok = ok
        self.candidates = candidates or []
        self.reason = reason

    def to_dict(self) -> dict:
        return {"executable": self.ok, "candidates": self.candidates,
                "reason": self.reason}


class QueryService:
    def __init__(self, slow: KnowledgeStore, fast: FastStore):
        self.slow = slow
        self.fast = fast
        # 当前来源哈希（可选），由部署层在查询前注入；为空则触发保守拒绝
        self.current_source_hashes: Optional[Dict[str, str]] = None

    def set_source_hashes(self, hashes: Dict[str, str]) -> None:
        """注入查询时的实时来源哈希，用于来源完整性校验（F01）。"""
        self.current_source_hashes = hashes

    def _sources_invalid(self) -> List[str]:
        """返回来源完整性校验失败（哈希不一致/缺失）的来源名。"""
        return self.slow.verify_sources(self.current_source_hashes)

    # ---------- match_candidates ----------
    def match_candidates(self, requirement: dict, context: Optional[dict] = None) -> Executable:
        context = context or {}
        data_type = requirement.get("data_type")
        sens = requirement.get("sensitivity")
        band = sensitivity_band(sens)
        scenario_id = context.get("scenario_id")

        if data_type is None:
            return Executable(False, reason="缺少 data_type，无法匹配")
        if band is None:
            return Executable(False, reason=f"灵敏度越界或非法: {sens!r}")

        # 来源完整性校验：任何登记来源哈希不一致/缺失时，拒绝作为可执行依据
        invalid_sources = self._sources_invalid()
        if invalid_sources:
            return Executable(False, reason=f"来源完整性校验失败: {', '.join(invalid_sources)}")

        # 只在快库（已批准策略）里匹配，历史 strategy_record 不进可执行结果
        matches = []
        for cid, c in self.fast.entries.items():
            if data_type not in c["applicable_data_types"]:
                continue
            if band not in c["applicable_sensitivity_bands"]:
                continue
            if scenario_id and c.get("applicable_scenario_ids") and \
                    scenario_id not in c["applicable_scenario_ids"]:
                continue
            matches.append(dict(c))

        if not matches:
            return Executable(False, reason="无已批准的匹配策略，保持现有配置")

        # 高灵敏度优先选择经验证候选（这里快库内均为 approved，直接返回）
        return Executable(True, candidates=matches)

    # ---------- get_strategy ----------
    def get_strategy(self, strategy_id: str, version: Optional[str] = None) -> dict:
        c = self.fast.get(strategy_id)
        if c is None:
            return {"found": False, "reason": "not_found"}
        if version and c["strategy_version"] != version:
            return {"found": False, "reason": "version_mismatch"}
        return {"found": True, "strategy": dict(c)}

    # ---------- get_fallback ----------
    def get_fallback(self, context: Optional[dict] = None) -> dict:
        context = context or {}
        for cid, c in self.fast.entries.items():
            # 返回任意一条已批准策略作为兜底；生产需按安全区/设备匹配
            if context.get("scenario_id") and c.get("applicable_scenario_ids") and \
                    context["scenario_id"] not in c["applicable_scenario_ids"]:
                continue
            return {"available": True, "strategy": dict(c)}
        return {"available": False, "reason": "unavailable"}

    # ---------- get_schedule（综合调度适配层入口）----------
    def get_schedule(self, request: dict) -> dict:
        """综合调度求解入口。

        复用现有来源完整性校验（F01）：来源哈希不一致/缺失时拒绝作为可执行依据；
        求解无可行方案时保持不可执行。适配层永不授权执行（execution_allowed 恒 false）。
        本入口只做候选枚举、约束过滤、评分排序与方案对比，不直接执行任何策略。
        """
        invalid_sources = self._sources_invalid()
        if invalid_sources:
            return {"ok": False, "execution_allowed": False,
                    "reason": f"来源完整性校验失败: {', '.join(invalid_sources)}"}

        from . import scheduler  # 局部导入，避免与存储层形成循环依赖

        result = scheduler.solve(request, dataset=self.slow)
        # 硬约束：适配层永不授权执行
        result["execution_allowed"] = False
        return result

    # ---------- report_outcome ----------
    def report_outcome(self, event_summary: dict) -> dict:
        """异步上报执行结果。实时链路不依赖本调用。"""
        result_status = event_summary.get("result_status")
        allowed = {"confirmed_success", "confirmed_failure", "self_reported",
                   "not_executed", "timeout", "interrupted", "unknown"}
        if result_status not in allowed:
            return {"accepted": False, "reason": f"非法 result_status: {result_status!r}"}
        # self_reported 会被如实记录，绝不改写为 confirmed_success
        rec = self.slow.record_execution(
            strategy_id=event_summary.get("strategy_id", ""),
            scenario_id=event_summary.get("scenario_id", ""),
            event_type=event_summary.get("event_type", "other"),
            result_status=result_status,
            measured_metrics=event_summary.get("measured_metrics"),
            sample_id=event_summary.get("sample_id"),
        )
        return {"accepted": True, "run_id": rec["run_id"],
                "result_status": rec["result_status"]}
