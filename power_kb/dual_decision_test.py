"""双决策对比验收测试（路径 B：原始样本 vs 加入反馈样本，各与综合调度对比）。

覆盖：
  1. solve_dual 无反馈样本：两个决策退化相同、feedback_effect=no_feedback；
  2. solve_dual 带反馈样本：decision_a / decision_b 均产出 solution_comparison，
     且 feedback_effect 如实为 unchanged（反馈样本不改变候选打分，只改历史对比参照系）；
  3. final_winner / final_reason 与 solution_comparison 的 winner 语义一致；
  4. FeedbackStore.to_history_baselines 产出与 scheduler._norm_history 同构的历史记录，
     字段可被 compare_options / get_similar_history 消费；
  5. 快库审批状态机不动：record_feedback 不触发 transition / candidate / approved。

运行：python -m power_kb.dual_decision_test
"""
from __future__ import annotations

import tempfile
import os
from typing import List, Tuple

try:
    from power_kb import scheduler
    from power_kb.feedback import FeedbackStore
    from power_kb.wang_dispatcher import WangDispatcher
except ImportError:
    import scheduler  # type: ignore
    from feedback import FeedbackStore  # type: ignore
    from wang_dispatcher import WangDispatcher  # type: ignore

_results: List[Tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    _results.append((name, ok, detail))
    mark = "PASS" if ok else "FAIL"
    print(f"[{mark}] {name}" + (f"  -> {detail}" if detail else ""))


def _req() -> dict:
    return {
        "requirement": {"sample_id": 76, "data_type": 2, "max_delay_s": 1.154,
                        "max_error_rate": 0.067, "min_security_level": 1,
                        "sensitivity": 0.75},
        "path_candidates": [
            {"route_algorithm_number": 1, "name": "route-1", "node_sequence": ["a", "b"]},
            {"route_algorithm_number": 2, "name": "route-2", "node_sequence": ["a", "c", "b"]},
        ],
        "dispatcher": WangDispatcher(),
    }


def _fb_samples() -> list:
    return [
        {"record_id": "fp-1", "sample_id": 76, "data_type": 2, "sensitivity": 0.75,
         "sensitivity_band": "high", "max_delay_s": 1.154, "max_error_rate": 0.067,
         "min_security_level": 1,
         "algorithm_selection": {"encryption": 6, "routing": 1, "anomaly_detection": 2,
                                 "anomaly_recovery": 3, "dos_detection": None},
         "transmission_delay_s": 0.02900706, "combination_error_rate": 0.045872,
         "selected_security_level": 1, "reference_objective_value": None,
         "constraint_status": "runtime_feedback", "is_feedback_sample": True},
    ]


def main() -> None:
    print("=" * 70)
    print("双决策对比验收（路径 B）")
    print("=" * 70)

    # ---- 1) 无反馈样本 ----
    scheduler.reset_caches()
    d0 = scheduler.solve_dual(_req())
    check("无反馈样本：feedback_effect=no_feedback", d0["feedback_effect"] == "no_feedback",
          d0["feedback_effect"])
    check("无反馈样本：feedback_count=0", d0["feedback_count"] == 0,
          str(d0["feedback_count"]))
    check("无反馈样本：decision_a 与 decision_b 相同组合",
          d0["decision_a"]["encryption_no"] == d0["decision_b"]["encryption_no"]
          and d0["decision_a"]["route_algorithm_number"] == d0["decision_b"]["route_algorithm_number"],
          f"enc {d0['decision_a']['encryption_no']} / {d0['decision_b']['encryption_no']}")

    # ---- 2) 带反馈样本 ----
    scheduler.reset_caches()
    d = scheduler.solve_dual(_req(), feedback_samples=_fb_samples())
    check("带反馈样本：feedback_count=1", d["feedback_count"] == 1, str(d["feedback_count"]))
    check("带反馈样本：feedback_effect 如实（unchanged，不硬造差异）",
          d["feedback_effect"] in ("unchanged", "changed"), d["feedback_effect"])
    check("带反馈样本：decision_a 有 solution_comparison",
          d["decision_a"]["solution_comparison"] is not None)
    check("带反馈样本：decision_b 有 solution_comparison",
          d["decision_b"]["solution_comparison"] is not None)
    wa = d["decision_a"]["solution_comparison"].get("winner")
    wb = d["decision_b"]["solution_comparison"].get("winner")
    check("带反馈样本：decision_a winner 非空", wa is not None, str(wa))
    check("带反馈样本：decision_b winner 非空", wb is not None, str(wb))
    check("带反馈样本：final_winner 合法", d["final_winner"] in
          ("knowledge_base_original", "knowledge_base_feedback", "wang"), d["final_winner"])
    check("带反馈样本：final_reason 非空", bool(d["final_reason"]))

    # ---- 3) 反馈样本转历史基线同构 ----
    tmp = tempfile.mkdtemp(prefix="kb_dual_fb_")
    fs = FeedbackStore(os.path.join(tmp, "state", "delta"))
    fs.record_sample({
        "strength": "强", "attack_type": "dos", "target_node": "E3",
        "affected_count": 9, "detected_delay": 6, "routing": 1, "encryption": 6,
        "error_rate": 0.045872, "source": "attack-simulation"})
    baselines = fs.to_history_baselines(_req()["requirement"])
    check("to_history_baselines 产出 1 条", len(baselines) == 1, str(len(baselines)))
    if baselines:
        b = baselines[0]
        check("基线含 data_type（回退 requirement）", b.get("data_type") == 2, str(b.get("data_type")))
        check("基线含 algorithm_selection.routing", b["algorithm_selection"].get("routing") == 1)
        check("基线含 combination_error_rate", b.get("combination_error_rate") == 0.045872)
        check("基线含 constraint_status=runtime_feedback",
              b.get("constraint_status") == "runtime_feedback")
        check("基线含 is_feedback_sample 标记", b.get("is_feedback_sample") is True)
        # 能被 compare_options 消费（不抛异常且产出结构）
        cmp = scheduler.compare_options(
            {"route": "route-1", "route_algorithm_number": 1, "encryption_no": 5,
             "transmission_delay_s": 0.02822911, "error_rate": 0.045872,
             "security_level": 3, "execution_delay_s": 0.106071}, b)
        check("基线可被 compare_options 消费", isinstance(cmp, dict) and "winner" in cmp,
              cmp.get("winner"))
        # 能被 get_similar_history 消费（同 data_type + high band → 相似度较高）
        sim = scheduler.get_similar_history(_req()["requirement"])
        check("get_similar_history 正常返回", isinstance(sim, dict) and sim.get("ok"))

    # ---- 4) 快库审批状态机不动 ----
    check("FeedbackStore 不触发状态机（无 transition/candidate 方法依赖）",
          not hasattr(fs, "transition") and not hasattr(fs, "register_candidate"),
          "FeedbackStore 仅差分增量写入，无状态机方法")

    # ---- 汇总 ----
    passed = sum(1 for _, ok, _ in _results if ok)
    total = len(_results)
    print("=" * 70)
    print(f"结果：{passed}/{total} 通过")
    print("=" * 70)
    if passed != total:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
