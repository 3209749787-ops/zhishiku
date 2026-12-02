"""第一阶段离线验收测试（对照验收标准 P0/P1 项）。

覆盖：数量/主键/灵敏度边界/样本76回归/损坏公式隔离/幂等导入/负例拒绝/
      模式校验/状态机/查询接口/快慢库边界。
"""
from __future__ import annotations

import json
from pathlib import Path

from power_kb.importer import ExcelImporter, sensitivity_band
from power_kb.schemas import SchemaRegistry
from power_kb.store import KnowledgeStore, FastStore
from power_kb.query import QueryService

BASE = Path(__file__).resolve().parent.parent  # 项目根

_results = []


def check(name: str, ok: bool, detail: str = "") -> None:
    _results.append((name, ok, detail))
    mark = "PASS" if ok else "FAIL"
    print(f"[{mark}] {name}" + (f"  -> {detail}" if detail else ""))


def main() -> None:
    reg = SchemaRegistry(str(BASE / "Schema.jsonl"))
    imp = ExcelImporter(str(BASE / "副本输入数据.xlsx"),
                        str(BASE / "综合调度_算法量化指标汇总.xlsx"))
    res = imp.run()
    store = KnowledgeStore()
    store.load_records(res.records)

    # ---------- A/S：数量与模式 ----------
    check("S01 Schema.jsonl 恰为10行", len(reg.raw_lines) == 10, f"实际 {len(reg.raw_lines)}")
    check("S03 10类record_type唯一", len(reg.record_types) == 10)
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
    strat = res.records_of if hasattr(res, "records_of") else None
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

    # ---------- 汇总 ----------
    total = len(_results)
    passed = sum(1 for _, ok, _ in _results if ok)
    print("\n" + "=" * 60)
    print(f"验收结果：{passed}/{total} 通过")
    failed = [n for n, ok, _ in _results if not ok]
    if failed:
        print("未通过项：", failed)
    else:
        print("全部通过。")
    print("=" * 60)


if __name__ == "__main__":
    main()
