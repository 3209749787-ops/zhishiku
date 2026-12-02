"""第一阶段离线验收测试（对照验收标准 P0/P1 项）。

模式口径（契约 L0-6 验收口径调整）：
  - 真实三份数据源可定位时进入 **real 模式**，跑全部来源记录断言；
  - 任一数据源缺失时自动进入 **fixture 模式**，改用 synthetic 演示夹具，
    并在输出里明确打印当前模式；不静默降级、不伪造 Excel 与哈希。

覆盖：数量/主键/灵敏度边界/样本76回归/损坏公式隔离/幂等导入/负例拒绝/
      模式校验/状态机/查询接口/快慢库边界；fixture 模式另含拓扑与合成数据断言。
"""
from __future__ import annotations

from pathlib import Path

from power_kb.importer import (ExcelImporter, sensitivity_band, resolve_source,
                               INPUT_LOGIC_NAME, ALGO_LOGIC_NAME, SCHEMA_LOGIC_NAME)
from power_kb.schemas import SchemaRegistry
from power_kb.store import KnowledgeStore, FastStore
from power_kb.query import QueryService

BASE = Path(__file__).resolve().parent.parent

_results = []


def check(name: str, ok: bool, detail: str = "") -> None:
    _results.append((name, ok, detail))
    mark = "PASS" if ok else "FAIL"
    print(f"[{mark}] {name}" + (f"  -> {detail}" if detail else ""))


def detect_mode() -> str:
    """三份数据源全部可定位 → real；否则 fixture。"""
    names = (INPUT_LOGIC_NAME, ALGO_LOGIC_NAME, SCHEMA_LOGIC_NAME)
    if all(resolve_source(n)["found"] for n in names):
        return "real"
    return "fixture"


# ---------------------------------------------------------------- real 模式

def run_real(check) -> None:
    schema_res = resolve_source(SCHEMA_LOGIC_NAME)
    reg = SchemaRegistry(schema_res["path"] or str(BASE / SCHEMA_LOGIC_NAME))
    imp = ExcelImporter(INPUT_LOGIC_NAME, ALGO_LOGIC_NAME)
    res = imp.run()
    store = KnowledgeStore()
    store.load_records(res.records)

    # ---------- A/S：数量与模式 ----------
    check("S01 Schema.jsonl 恰为10行", len(reg.raw_lines) == 10, f"实际 {len(reg.raw_lines)}")
    check("S03 10类record_type唯一", len(reg.record_types) == 10)
    id_ok = all(reg.schema_ids[rt].rsplit(":", 1)[-1] == rt for rt in reg.record_types)
    check("S04 record_type 与 $id 末段一一对应", id_ok)
    check("A01 记录总数=149", len(res.records) == 149, f"实际 {len(res.records)}")
    check("A01 data_requirement=100", res.count("data_requirement") == 100)
    check("A01 algorithm_profile=21", res.count("algorithm_profile") == 21)
    check("A01 error_combination=9", res.count("error_combination") == 9)
    check("A01 route_profile=12", res.count("route_profile") == 12)
    check("A01 strategy_record=4", res.count("strategy_record") == 4)
    check("A01 sensitivity_rule=3", res.count("sensitivity_rule") == 3)

    # 149 条全部通过模式校验
    s_fail = sum(1 for r in res.records if reg.validate(r))
    check("S05 149条记录全部通过模式校验", s_fail == 0, f"失败 {s_fail}")

    # 样本编号 0..99 各一次
    ids = sorted(r["sample_id"] for r in res.records if r["record_type"] == "data_requirement")
    check("A07 样本编号0..99各一次", ids == list(range(100)))

    # 非加解密 security_level 为 null
    non_enc = [r for r in res.records if r["record_type"] == "algorithm_profile"
               and r["category"] != "encryption"]
    check("A11 非加解密 security_level 全为 null",
          all(r["security_level"] is None for r in non_enc))

    # 算法主键 category:number，跨类别同编号不冲突
    keys = [r["algorithm_key"] for r in res.records if r["record_type"] == "algorithm_profile"]
    check("A09 算法键唯一(21条)", len(keys) == len(set(keys)) == 21)

    # ---------- 损坏公式隔离 ----------
    strat = [r for r in res.records if r["record_type"] == "strategy_record"]
    check("A20 4条 estimated_total_delay_s=null",
          all(r["estimated_total_delay_s"] is None for r in strat))
    check("A21 4条 constraint_status=unknown",
          all(r["constraint_status"] == "unknown" for r in strat))
    check("A22 4条 verification_status=needs_review",
          all(r["verification_status"] == "needs_review" for r in strat))
    check("A23 formula_issues 记录 M/Q 单元格",
          all({"M%d" % i, "Q%d" % i} <= set(r["formula_issues"])
              for i, r in enumerate(strat, start=2)))

    # ---------- 灵敏度边界 ----------
    check("R01 0/0.299999->low", sensitivity_band(0) == "low" and sensitivity_band(0.299999) == "low")
    check("R02 0.3/0.699999->medium", sensitivity_band(0.3) == "medium" and sensitivity_band(0.699999) == "medium")
    check("R03 0.7/1->high", sensitivity_band(0.7) == "high" and sensitivity_band(1.0) == "high")
    check("R04 越界拒绝", sensitivity_band(-0.01) is None and sensitivity_band(1.01) is None)

    # ---------- 样本76 回归 ----------
    s76 = next(r for r in res.records if r["record_type"] == "data_requirement"
               and r["sample_id"] == 76)
    check("C01 data_type=2", s76["data_type"] == 2)
    check("C02 max_delay_s=1.154", s76["max_delay_s"] == 1.154)
    check("C03 max_error_rate=0.067", s76["max_error_rate"] == 0.067)
    check("C04 min_security_level=1", s76["min_security_level"] == 1)
    check("C05 sensitivity=0.75/band=high", s76["sensitivity"] == 0.75 and s76.get("sensitivity_band") == "high")

    # 样本76 的历史策略
    s76r = next(r for r in strat if r["sample_id"] == 76)
    sel = s76r["algorithm_selection"]
    combo = [sel["encryption"], sel["anomaly_detection"], sel["anomaly_recovery"],
             sel["dos_detection"], sel["routing"]]
    check("C06 算法组合=[6,2,3,2,3]", combo == [6, 2, 3, 2, 3], f"实际 {combo}")
    check("C07 组合误差率=0.045872", s76r["combination_error_rate"] == 0.045872)
    check("C08 传输时延=0.02900706", s76r["transmission_delay_s"] == 0.02900706)

    # 固定值回归：矩阵查询
    ec = next(r for r in res.records if r["record_type"] == "error_combination"
              and r["detector_algorithm_number"] == 2 and r["recovery_algorithm_number"] == 3)
    check("A14 检测2恢复3=0.045872", ec["combination_error_rate"] == 0.045872)
    rp = next(r for r in res.records if r["record_type"] == "route_profile"
              and r["route_algorithm_number"] == 3 and r["data_type"] == 2)
    check("A16 路由3类型2=0.02900706", rp["transmission_delay_s"] == 0.02900706)

    # ---------- 幂等导入 ----------
    store2 = KnowledgeStore()
    store2.load_records(res.records)
    store2.load_records(res.records)  # 第二次导入
    check("A25 幂等导入不重复", len(store2.records) == 149, f"实际 {len(store2.records)}")

    # ---------- 负例拒绝 ----------
    bad = dict(res.records[0]); bad["record_type"] = "unknown_type"
    check("S04 未知record_type拒绝", bool(reg.validate(bad)))
    bad2 = dict(res.records[0]); del bad2["sample_id"]
    check("S04 缺必需字段拒绝", bool(reg.validate(bad2)))

    # ---------- 状态机与查询接口 ----------
    store.register_candidate("S-1", {"encryption": 6, "anomaly_detection": 2,
                                     "anomaly_recovery": 3, "dos_detection": 2, "routing": 3},
                             data_types=[2], bands=["high"])
    # 未验证不能直接 approved
    try:
        store.transition("S-1", "approved", approval_ref="A-1")
        check("K03 candidate不能直接approved", False)
    except ValueError:
        check("K03 candidate不能直接approved", True)
    # candidate -> validated 需证据
    try:
        store.transition("S-1", "validated")
        check("K04 validated需证据", False)
    except ValueError:
        check("K04 validated需证据", True)
    # 正确晋级
    store.transition("S-1", "validated", evidence_ids=["EV-1", "EV-2"])
    store.transition("S-1", "approved", approval_ref="APR-1")
    check("K02 正确晋级 candidate->validated->approved",
          store.get_candidate("S-1")["review_status"] == "approved")

    fast = FastStore(store)
    fast.sync()
    q = QueryService(store, fast)

    # match_candidates：样本76 高灵敏度、类型2
    m = q.match_candidates({"data_type": 2, "sensitivity": 0.75})
    check("Q01 匹配已批准候选", m.ok and len(m.candidates) == 1)
    # 类型不匹配
    m2 = q.match_candidates({"data_type": 4, "sensitivity": 0.75})
    check("Q04 类型不匹配不可执行", not m2.ok)
    # 灵敏度越界
    m3 = q.match_candidates({"data_type": 2, "sensitivity": 1.5})
    check("Q05 灵敏度越界拒绝", not m3.ok and "越界" in m3.reason)

    # get_strategy / get_fallback
    g = q.get_strategy("S-1")
    check("get_strategy 命中", g["found"] is True)
    g2 = q.get_strategy("S-not-exist")
    check("get_strategy 未批准返回not_found", g2["found"] is False)

    # report_outcome：self_reported 不冒充 confirmed_success
    out = q.report_outcome({"strategy_id": "S-1", "scenario_id": "sc-1",
                            "event_type": "normal", "result_status": "self_reported"})
    check("report_outcome self_reported 如实记录",
          out["accepted"] and out["result_status"] == "self_reported")
    bad_out = q.report_outcome({"result_status": "hacked"})
    check("report_outcome 非法状态拒绝", bad_out["accepted"] is False)


# ---------------------------------------------------------------- fixture 模式

def run_fixture(check) -> None:
    from power_kb.demo_fixture import load_demo_dataset, build_demo_store
    from power_kb.demo_topology import build_topology, generate_rogue_topology

    ds = load_demo_dataset()

    # 顶层键固定
    expected_keys = {"scenario_id", "topology_version", "algorithm_profiles",
                     "error_combinations", "route_profiles", "requirements",
                     "decisions", "scenario", "demo_records_count"}
    check("F01 数据集顶层键齐全", expected_keys == set(ds.keys()),
          f"实际 {sorted(ds.keys())}")

    # 需求 100 条、编号 0–99、四类覆盖
    reqs = ds["requirements"]
    ids = sorted(r["sample_id"] for r in reqs)
    check("F02 需求=100 且编号0..99", len(reqs) == 100 and ids == list(range(100)))
    types = {r["data_type"] for r in reqs}
    check("F03 四类 data_type 覆盖", types == {1, 2, 3, 4}, f"实际 {sorted(types)}")
    bands = {r["band"] for r in reqs}
    check("F04 band 仅 low/medium/high", bands <= {"low", "medium", "high"},
          f"实际 {sorted(bands)}")

    # 算法 21 正规 + 1 明文基线；加密候选合计 10
    algos = ds["algorithm_profiles"]
    enc = [a for a in algos if a["category"] == "encryption"]
    check("F05 算法=22(21+plain基线)", len(algos) == 22, f"实际 {len(algos)}")
    check("F06 加密候选=10(9+plain)", len(enc) == 10, f"实际 {len(enc)}")
    non_enc = [a for a in algos if a["category"] != "encryption"]
    check("F07 非加密 security_level 为 null",
          all(a["security_level"] is None for a in non_enc))

    # 误差 9、路由 12，锚点一致
    check("F08 误差组合=9", len(ds["error_combinations"]) == 9)
    check("F09 路由传输=12", len(ds["route_profiles"]) == 12)
    anchor_err = next(e for e in ds["error_combinations"]
                      if e["detector_no"] == 2 and e["recovery_no"] == 3)
    check("F10 锚点 检测2恢复3=0.045872", anchor_err["joint_error_rate"] == 0.045872)
    anchor_rt = next(r for r in ds["route_profiles"]
                     if r["route_algorithm_number"] == 3 and r["data_type"] == 2)
    check("F11 锚点 路由3类型2=0.02900706", anchor_rt["transmission_delay_s"] == 0.02900706)

    # 历史固化方案 ≥4，覆盖两路径、不同加密号，source_kind=synthetic
    decs = ds["decisions"]
    check("F12 固化方案≥4", len(decs) >= 4, f"实际 {len(decs)}")
    routes = {d["routes"] for d in decs}
    check("F13 覆盖 a->b 与 a->c->b", routes == {"a->b", "a->c->b"}, f"实际 {routes}")
    check("F14 加密号不全相同", len({d["encryption_no"] for d in decs}) >= 2)
    check("F15 方案均 synthetic/unknown",
          all(d["source_kind"] == "synthetic" and d["constraint_status"] == "unknown"
              for d in decs))

    # 灵敏度边界（与数据源无关的纯函数，两模式通用）
    check("R01 0/0.299999->low", sensitivity_band(0) == "low" and sensitivity_band(0.299999) == "low")
    check("R02 0.3/0.699999->medium", sensitivity_band(0.3) == "medium" and sensitivity_band(0.699999) == "medium")
    check("R03 0.7/1->high", sensitivity_band(0.7) == "high" and sensitivity_band(1.0) == "high")
    check("R04 越界拒绝", sensitivity_band(-0.01) is None and sensitivity_band(1.01) is None)

    # 拓扑：50 = 1/13/36，BFS 连通；75/125 节点数与层数正确
    t50 = build_topology(50)
    check("T01 50节点分层 1/13/36",
          t50["layer_counts"] == {"cloud": 1, "edge": 13, "terminal": 36},
          f"实际 {t50['layer_counts']}")
    check("T02 50拓扑连通", t50["metrics"]["connected"] is True)
    for n in (75, 125):
        t = build_topology(n)
        check(f"T03 拓扑{n}节点数与连通", t["n_nodes"] == n and t["metrics"]["connected"])

    # 肉鸽：同 seed 两次逐字段相等，2–3 节点可用且连通
    g1 = generate_rogue_topology(42, 10)
    g2 = generate_rogue_topology(42, 10)
    check("T04 肉鸽同seed逐字段相等", g1 == g2)
    g3 = generate_rogue_topology(7, 2)
    check("T05 肉鸽2节点连通", g3["metrics"]["connected"] is True and g3["n_nodes"] == 2)

    # 慢库：synthetic 单列 demo_records，不计 source_records；无 sha256/行号
    store = build_demo_store()
    inv = store.inventory_summary()
    check("F16 demo_records 不计入 source_records",
          inv["demo_records"] == inv["total"] and inv["source_records"] == 0,
          f"{inv['source_records']}/{inv['demo_records']}")
    leaked_sha = [r for r in store.records if "sha256" in r]
    check("F17 synthetic 记录无 sha256 字段", len(leaked_sha) == 0)

    # 演示候选走状态机到 approved；历史方案不自动进快库
    fast = FastStore(store)
    fast.sync()
    check("F18 演示候选已 approved",
          any(c["review_status"] == "approved" for c in store.approved_candidates()))
    check("F19 快库不含历史 strategy_record",
          all("record_type" not in c for c in fast.entries.values()))
    sp = [r for r in store.records if r["record_type"] == "scenario_profile"]
    check("F20 场景登记 scenario_profile 为 synthetic",
          len(sp) == 1 and all(r.get("source_kind") == "synthetic" for r in sp))


def main() -> None:
    mode = detect_mode()
    print("=" * 60)
    print(f"运行模式：{mode.upper()}" + ("（真实数据源）" if mode == "real" else
                                      "（数据源缺失，自动降级 fixture/demo）"))
    print("=" * 60)

    if mode == "real":
        run_real(check)
    else:
        run_fixture(check)

    # ---------- 汇总 ----------
    total = len(_results)
    passed = sum(1 for _, ok, _ in _results if ok)
    print("\n" + "=" * 60)
    print(f"[{mode.upper()} 模式] 验收结果：{passed}/{total} 通过")
    failed = [n for n, ok, _ in _results if not ok]
    if failed:
        print("未通过项：", failed)
    else:
        print("全部通过。")
    print("=" * 60)


if __name__ == "__main__":
    main()
