"""王博综合调度算法的 ExternalDispatcher 适配器。

把 ``wang_algorithm.multi_object``（多目标 0/1 整数规划）包装成
``scheduler.ExternalDispatcher`` 契约的实现，接入知识库调度引擎，替换
``PlaceholderDispatcher`` 占位求解器。

契约（对齐 scheduler.ExternalDispatcher.dispatch）：
  输入：
    requirement  : 需求约束 dict（data_type / max_delay_s / max_error_rate /
                   min_security_level / sensitivity）
    candidates   : 适配层枚举出的候选列表（本适配器不消费，仅透传；真正选型由
                   整数规划全局求解，不按候选列表局部打分）
    constraints  : 限值 dict（兼容占位，实际约束从 requirement 取）
    weights      : 权重 dict（王博目标函数等权，本适配器原样接入、不使用权重；
                   保留入参仅为契约一致，将来加权重时在此处消费）
    timeout_s    : 超时秒数（保留入参；pulp 单次求解无内置超时，超时不做强制中断，
                   但不抛异常穿透）
  输出 dict：
    status            : "selected" | "failed"
    decision          : 算法选择五元组映射（encryption/anomaly_detection/
                        anomaly_recovery/dos_detection/routing）
    external_objective: 王博目标函数值（真实整数规划 min 值）
    solver            : "wang-pulp"

与王博算法的参数映射（契约固定，见 wang_algorithm.solve_for_requirement）：
  a ← max_delay_s（总时延上限）
  b ← max_error_rate（误差率上限）
  c ← min_security_level（需求安全等级上限，王博 <= 语义，未改；与知识库侧
       min_security_level 下限语义相反，待确认）
  d ← data_type（数据类型 1~4）
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

SOLVER_WANG_PULP = "wang-pulp"


class WangDispatcher:
    """王博综合调度算法派发器（真实整数规划求解，非占位）。"""

    def __init__(self, quiet: bool = True):
        self.quiet = quiet

    def dispatch(self, requirement: dict, candidates: List[dict],
                 constraints: dict, weights: dict,
                 timeout_s: float = 5.0) -> Dict[str, Any]:
        """执行王博多目标优化求解，返回符合 ExternalDispatcher 契约的结果。

        不抛异常穿透：任何异常/不可行都返回 status="failed"，由调度引擎回退到
        占位排序；execution_allowed 仍由引擎层恒置 false。
        """
        try:
            from .wang_algorithm import solve_for_requirement  # 延迟导入，隔离依赖

            data_type = requirement.get("data_type")
            max_delay_s = requirement.get("max_delay_s")
            max_error_rate = requirement.get("max_error_rate")
            # 安全等级：已统一为「越大越安全」单一口径（wang_algorithm.SAFETY_LEVEL）。
            # 直接用 min_security_level（越大越安全，下限语义），无需方向互转。
            min_security_level = requirement.get("min_security_level")

            # 契约前置校验：缺 data_type 或约束值则不可解
            if data_type is None or max_delay_s is None or \
                    max_error_rate is None or min_security_level is None:
                return self._fail("missing_constraint",
                                  "需求缺 data_type / max_delay_s / max_error_rate / "
                                  "min_security_level 任一约束，无法调用王博算法")

            if not isinstance(data_type, (int, float)) or \
                    int(data_type) not in (1, 2, 3, 4):
                return self._fail("bad_data_type", f"data_type={data_type!r} 须为 1~4")

            result = solve_for_requirement(
                max_delay_s=float(max_delay_s),
                max_error_rate=float(max_error_rate),
                min_security_level=int(min_security_level),
                data_type=int(data_type),
                quiet=self.quiet,
            )

            if not result.get("feasible"):
                return self._fail(result.get("status") or "Infeasible",
                                  "王博算法可行域内无解（约束过紧或冲突）")

            selection = result["selection_int"]
            decision = {
                "encryption": selection[0],
                "anomaly_detection": selection[1],
                "anomaly_recovery": selection[2],
                "dos_detection": selection[3],
                "routing": selection[4],
                "selection": result["selection"],
            }

            return {
                "status": "selected",
                "decision": decision,
                "external_objective": result["objective_value"],
                "solver": SOLVER_WANG_PULP,
                "note": "王博综合调度算法（多目标 0/1 整数规划，安全等级约束 <= 王博原样）",
            }
        except Exception as e:  # noqa: BLE001 - 求解异常隔离，不抛栈给调用方
            return self._fail("exception", f"{type(e).__name__}: {e}")

    def _fail(self, reason: str, detail: str) -> Dict[str, Any]:
        return {
            "status": "failed",
            "decision": None,
            "external_objective": None,
            "solver": SOLVER_WANG_PULP,
            "fail_reason": reason,
            "note": f"王博算法求解失败（{reason}）：{detail}",
        }
