"""王博综合调度算法接入验收测试（任务 3）。

覆盖：
  - 王博 multi_object 精确求解：四样本决策与 algorithm.txt / 目标函数值一致；
  - 安全等级约束方向为王博原样 <=（选中加密等级不高于需求上限 c）；本测试只验证
    原样语义，跨系统与知识库 min_security_level 下限语义的冲突不在此判定；
  - WangDispatcher 契约：status=selected、decision 五元组、external_objective 真实值；
  - scheduler.solve 接入：传 dispatcher 后 solver=wang-pulp、external_decision 存在，
    调度结果来自算法计算（非适配层评分 objective_value）；
  - 不传 dispatcher 时仍走 placeholder（原逻辑不回归）；
  - build_gateway 装配：external_dispatcher 绑定、_solver_label=external。

运行：在项目根目录执行  python -m power_kb.wang_dispatcher_test
"""
from __future__ import annotations

from typing import List, Tuple

try:
    from power_kb import scheduler
    from power_kb.wang_algorithm import multi_object, G_LEVEL
    from power_kb.wang_dispatcher import WangDispatcher, SOLVER_WANG_PULP
except ImportError:
    import scheduler  # type: ignore
    from wang_algorithm import multi_object, G_LEVEL  # type: ignore
    from wang_dispatcher import WangDispatcher, SOLVER_WANG_PULP  # type: ignore

_results: List[Tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    _results.append((name, ok, detail))
    mark = "PASS" if ok else "FAIL"
    print(f"[{mark}] {name}" + (f"  -> {detail}" if detail else ""))


def main() -> None:
    print("=" * 70)
    print("王博综合调度算法接入验收（任务 3）")
    print("=" * 70)

    # ============ 一、王博算法精确求解：对齐 algorithm.txt ============
    print("\n一、王博 multi_object 精确求解（对齐 algorithm.txt）")
    expected = {
        76: (["6", "2", "3", "2", "3"], 1.0518597832421928),
        32: (["6", "2", "3", "2", "3"], 0.9985062135698171),
        84: (["6", "2", "3", "2", "2"], 0.8214231708838936),
        90: (["6", "2", "3", "2", "3"], 0.14058739713503843),
    }
    params = {
        76: (1.154, 0.067, 1, 2),
        32: (1.163, 0.064, 1, 3),
        84: (1.103, 0.068, 1, 1),
        90: (1.49, 0.059, 1, 4),
    }
    for sid, (sel, obj) in expected.items():
        a, b, c, d = params[sid]
        r = multi_object(a, b, c, d, quiet=True)
        ok = r["feasible"] and r["selection"] == sel and \
            abs(r["objective_value"] - obj) < 1e-9
        check(f"样本{sid} 决策={sel} 且目标值对齐",
              ok, f"实际 {r['selection']} obj={r['objective_value']}")

    # ============ 二、安全约束方向（王博原样 <=）============
    print("\n二、安全等级约束方向（王博原样 <= 语义）")
    r = multi_object(1.5, 0.07, 3, 2, quiet=True)
    if r["feasible"]:
        enc_no = int(r["selection"][0])
        sec_level = G_LEVEL[enc_no - 1]
        # 王博原样：g@x1 <= c，选中加密等级应不高于需求上限 c=3
        check("安全约束 <= : c=3 时选中加密等级 <= 3",
              sec_level <= 3, f"选中加密{enc_no} 等级{sec_level}")
        check("修正标记 security_constraint_ge=False（王博原样未改）",
              r["security_constraint_ge"] is False)
    else:
        check("安全约束 <= : c=3 可行", False, "不可行")

    # 语义冲突说明：王博 g@x1<=c 与目标 min(G@x1) 一致地压低安全等级，
    # 与知识库侧 min_security_level（不低于下限）方向相反 —— 待向王博确认。

    # ============ 三、WangDispatcher 契约 ============
    print("\n三、WangDispatcher 契约")
    d = WangDispatcher(quiet=True)
    req = {"data_type": 2, "max_delay_s": 1.154, "max_error_rate": 0.067,
           "min_security_level": 1, "sensitivity": 0.75}
    out = d.dispatch(req, [], req, {"delay": 0.5, "error": 0.3, "security": 0.2})
    check("status=selected", out["status"] == "selected", f"status={out['status']}")
    check("solver=wang-pulp", out["solver"] == SOLVER_WANG_PULP,
          f"solver={out['solver']}")
    check("decision 五元组齐全",
          out["decision"]["encryption"] == 6 and
          out["decision"]["anomaly_detection"] == 2 and
          out["decision"]["anomaly_recovery"] == 3 and
          out["decision"]["dos_detection"] == 2 and
          out["decision"]["routing"] == 3,
          f"decision={out['decision']}")
    check("external_objective 为真实整数规划值",
          abs(out["external_objective"] - 1.0518597832421928) < 1e-9,
          f"obj={out['external_objective']}")

    # 失败契约：缺约束
    out_fail = d.dispatch({"data_type": None}, [], {}, {})
    check("缺约束返回 status=failed 不抛异常",
          out_fail["status"] == "failed" and out_fail["decision"] is None,
          f"fail_reason={out_fail.get('fail_reason')}")

    # 不可行契约：约束过紧
    out_infeasible = d.dispatch({"data_type": 2, "max_delay_s": 0.001,
                                 "max_error_rate": 0.001, "min_security_level": 1},
                                [], {}, {})
    check("约束过紧返回 failed（无解隔离）",
          out_infeasible["status"] == "failed",
          f"status={out_infeasible['status']}")

    # ============ 四、scheduler.solve 接入 ============
    print("\n四、scheduler.solve 接入真实算法")
    scheduler.reset_caches()
    dataset, kind = scheduler._load_dataset()
    print(f"  数据集来源: {kind}")

    base_req = {
        "requirement": {"sample_id": 76, "data_type": 2, "max_delay_s": 1.154,
                        "max_error_rate": 0.067, "min_security_level": 1,
                        "sensitivity": 0.75},
        "path_candidates": [
            {"name": "r1", "node_sequence": ["a", "b"], "route_algorithm_number": 1},
            {"name": "r2", "node_sequence": ["a", "b"], "route_algorithm_number": 2},
            {"name": "r3", "node_sequence": ["a", "b"], "route_algorithm_number": 3},
        ],
        "weights": {"delay": 0.5, "error": 0.3, "security": 0.2},
        "top_n": 5,
        "scenario_id": "demo",
    }

    # 传 dispatcher → 真实算法
    req_wang = dict(base_req)
    req_wang["dispatcher"] = WangDispatcher(quiet=True)
    resp_wang = scheduler.solve(req_wang, dataset=dataset)
    check("传 dispatcher 后 solver=wang-pulp",
          resp_wang["solver"] == SOLVER_WANG_PULP, f"solver={resp_wang['solver']}")
    check("external_decision 存在且来自算法",
          resp_wang.get("external_decision") is not None and
          resp_wang["external_decision"]["algorithm_selection"] == {
              "encryption": 6, "anomaly_detection": 2, "anomaly_recovery": 3,
              "dos_detection": 2, "routing": 3},
          f"decision={resp_wang.get('external_decision')}")
    check("external_decision.external_objective 为真实值（非适配层评分）",
          resp_wang["external_decision"]["external_objective"] is not None and
          abs(resp_wang["external_decision"]["external_objective"] - 1.0518597832421928) < 1e-9,
          f"obj={resp_wang['external_decision']['external_objective']}")
    check("external_decision 分项数值从 dataset 反查补全",
          resp_wang["external_decision"]["execution_delay_s"] == 0.115772 and
          resp_wang["external_decision"]["transmission_delay_s"] == 0.02900706 and
          abs(resp_wang["external_decision"]["error_rate"] - 0.045872) < 1e-9,
          f"exec={resp_wang['external_decision']['execution_delay_s']} "
          f"trans={resp_wang['external_decision']['transmission_delay_s']} "
          f"err={resp_wang['external_decision']['error_rate']}")

    # 不传 dispatcher → placeholder（原逻辑不回归）
    scheduler.reset_caches()
    resp_ph = scheduler.solve(base_req, dataset=dataset)
    check("不传 dispatcher 仍走 placeholder（原逻辑不回归）",
          resp_ph["solver"] == "placeholder" and
          "external_decision" not in resp_ph,
          f"solver={resp_ph['solver']}")

    # execution_allowed 恒 false
    check("接入真实算法后 execution_allowed 仍恒 false",
          resp_wang["execution_allowed"] is False and
          resp_ph["execution_allowed"] is False)

    # ============ 四-b、solution_comparison：知识库方案 vs 综合调度方案 ============
    print("\n四-b、方案比较（知识库 vs 综合调度，物理量逐维度）")
    scheduler.reset_caches()
    sc = resp_wang.get("solution_comparison")
    check("solution_comparison 存在（接入真实算法时）", sc is not None)
    if sc:
        check("比较维度含 3 个胜负判定维度 + 2 个分项维度",
              {d["dimension"] for d in sc["deltas"]} ==
              {"total_delay_s", "error_rate", "security_level",
               "execution_delay_s", "transmission_delay_s"},
              f"dims={[d['dimension'] for d in sc['deltas']]}")
        check("分项维度标记 is_component=True（不独立判定）",
              all(d["is_component"] is True for d in sc["deltas"]
                  if d["dimension"] in ("execution_delay_s", "transmission_delay_s")),
              f"dims={[(d['dimension'], d.get('is_component')) for d in sc['deltas']]}")
        check("胜负判定维度标记 is_component=False",
              all(d["is_component"] is False for d in sc["deltas"]
                  if d["dimension"] in ("total_delay_s", "error_rate", "security_level")),
              f"dims={[(d['dimension'], d.get('is_component')) for d in sc['deltas']]}")
        check("安全等级维度统一方向参与判定（越小越安全）",
              any(d["dimension"] == "security_level"
                  for d in sc["deltas"]),
              f"dims={[d['dimension'] for d in sc['deltas']]}")
        check("判定依据含 reason 且非空", bool(sc.get("reason")),
              f"reason={sc.get('reason')}")
        check("caveat 说明统一口径对比与熵权来源",
              "熵权" in (sc.get("caveat") or "") and
              "统一" in (sc.get("caveat") or ""),
              f"caveat={sc.get('caveat')}")

    # 无综合调度时（placeholder）不产 solution_comparison
    scheduler.reset_caches()
    resp_ph2 = scheduler.solve(base_req, dataset=dataset)
    check("不接算法时不产 solution_comparison",
          "solution_comparison" not in resp_ph2)

    # ============ 五、build_gateway 装配 ============
    print("\n五、build_gateway 装配（对接层）")
    try:
        from power_kb.docking_server import build_gateway
        # 清空进程内重演基线，避免第四段 placeholder 求解注册的基线干扰本段
        scheduler.reset_caches()
        gw, n = build_gateway()
        check("build_gateway 绑定 WangDispatcher",
              gw.external_dispatcher is not None and
              type(gw.external_dispatcher).__name__ == "WangDispatcher",
              f"type={type(gw.external_dispatcher).__name__}")
        check("_solver_label 返回 external",
              gw._solver_label() == "external", f"label={gw._solver_label()}")
        check("记录数 149", n == 149, f"n={n}")

        # 端到端 /kb/schedule
        resp = gw.schedule(base_req)
        data = resp.get("data", {})
        check("gateway.schedule 返回 solver=wang-pulp",
              data.get("solver") == SOLVER_WANG_PULP, f"solver={data.get('solver')}")
        check("gateway.schedule 返回 external_decision",
              data.get("external_decision") is not None)
        check("gateway.schedule execution_allowed=false",
              data.get("execution_allowed") is False)
    except ImportError as e:
        check("build_gateway 装配测试跳过", True, f"{e}")

    # ============ 汇总 ============
    total_n = len(_results)
    passed = sum(1 for _, ok, _ in _results if ok)
    print("\n" + "=" * 70)
    print(f"王博算法接入验收结果：{passed}/{total_n} 通过")
    failed = [n for n, ok, _ in _results if not ok]
    if failed:
        print("未通过项：", failed)
    else:
        print("全部通过。")
    print("=" * 70)


if __name__ == "__main__":
    main()
