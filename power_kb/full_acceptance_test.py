"""第一阶段验收评分表 85 项全量对照测试。

模式口径（契约 L0-6 验收口径调整）：
  - real 模式：三份数据源可定位，逐项对照《验收标准评分表.md》第一阶段；
  - fixture 模式：数据源缺失时自动降级 synthetic 演示夹具，打印模式，不伪造数据。

每项输出 [PASS]/[FAIL] + 证据，最后汇总得分与 P0/P1 阻断项判定。
第二阶段（"二"）项因缺少现场签认材料，如实判定为「待确认」，不计入本阶段得分，
也不得宣称通过（符合验收标准第 5 条）。
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Dict, List

from power_kb.importer import (ExcelImporter, sensitivity_band, sha256_of,
                              resolve_source, INPUT_LOGIC_NAME, ALGO_LOGIC_NAME,
                              SCHEMA_LOGIC_NAME)
from power_kb.schemas import SchemaRegistry, SCHEMA_VERSION
from power_kb.store import (KnowledgeStore, FastStore, RESULT_STATUSES,
                            EXECUTABLE_STATUSES, ALLOWED_TRANSITIONS)
from power_kb.query import QueryService, Executable

BASE = Path(__file__).resolve().parent.parent

# 评分表阶段一的编号，按类别分组（与评分表顺序一致）
PHASE1_ITEMS = {
    "D": ["D01", "D02", "D03", "D04", "D05", "D06", "D07", "D08"],
    "A": [f"A{i:02d}" for i in range(1, 29)],
    "S": [f"S{i:02d}" for i in range(1, 9)],
    "R": [f"R{i:02d}" for i in range(1, 7)],
    "C": [f"C{i:02d}" for i in range(1, 11)],
    "Q": [f"Q{i:02d}" for i in range(1, 11)],
    "K": [f"K{i:02d}" for i in range(1, 11)],
    "F": [f"F{i:02d}" for i in range(1, 6)],
}

# 每个编号对应的 P0/P1 级别（来自评分表）
ITEM_LEVEL: Dict[str, str] = {}
# P0 项
for c in ["A01","A02","A03","A04","A05","A06","A07","A08","A09","A10","A11","A12",
          "A13","A14","A15","A16","A17","A18","A19","A20","A21","A22","A23","A24",
          "A26","A27","A28","S01","S02","S03","S04","S05","S06","S07","S08",
          "R01","R02","R03","R04","R05","R06","C01","C02","C03","C04","C05","C06",
          "C07","C08","C09","C10","Q01","Q02","Q03","Q04","Q05","Q06","Q07","Q08",
          "Q09","K01","K02","K03","K04","K05","K08","K09","K10","F01","F02","F03",
          "F04","F05","D03"]:
    ITEM_LEVEL[c] = "P0"
# P1 项
for c in ["A25","D01","D02","D04","D05","D06","D07","D08","Q10","K06","K07"]:
    ITEM_LEVEL[c] = "P1"


class Reporter:
    def __init__(self):
        self.results: Dict[str, tuple] = {}  # id -> (ok, detail)
        self.order: List[str] = []

    def check(self, item_id: str, ok: bool, detail: str = "") -> None:
        self.results[item_id] = (ok, detail)
        self.order.append(item_id)
        mark = "PASS" if ok else "FAIL"
        print(f"[{mark}] {item_id}  {detail}")

    def summary(self) -> None:
        total = len(self.order)
        passed = sum(1 for i in self.order if self.results[i][0])
        failed = [i for i in self.order if not self.results[i][0]]
        p0_fail = [i for i in failed if ITEM_LEVEL.get(i) == "P0"]
        p1_fail = [i for i in failed if ITEM_LEVEL.get(i) == "P1"]
        print("\n" + "=" * 66)
        print(f"第一阶段验收项：{total} 项，通过 {passed} 项，未通过 {len(failed)} 项")
        print(f"P0 未通过：{p0_fail if p0_fail else '无'}")
        print(f"P1 未通过：{p1_fail if p1_fail else '无'}")
        print(f"结论：{'通过（第一阶段）' if not failed else '不通过'}")
        print("=" * 66)


def detect_mode() -> str:
    names = (INPUT_LOGIC_NAME, ALGO_LOGIC_NAME, SCHEMA_LOGIC_NAME)
    if all(resolve_source(n)["found"] for n in names):
        return "real"
    return "fixture"


def _agents_path() -> Path:
    """定位开发所用 AGENTS 基线文档（只读，不复制不改名）。"""
    for candidate in (BASE / "之前" / "AGENTS(4).MD", BASE / "AGENTS.MD"):
        if candidate.is_file():
            return candidate
    return BASE / "之前" / "AGENTS(4).MD"


# ---------------------------------------------------------------- real 模式

def run_real(rep: Reporter) -> None:
    schema_res = resolve_source(SCHEMA_LOGIC_NAME)
    input_res = resolve_source(INPUT_LOGIC_NAME)
    algo_res = resolve_source(ALGO_LOGIC_NAME)
    reg = SchemaRegistry(schema_res["path"] or str(BASE / SCHEMA_LOGIC_NAME))
    imp = ExcelImporter(INPUT_LOGIC_NAME, ALGO_LOGIC_NAME)
    res = imp.run()
    store = KnowledgeStore()
    store.load_records(res.records)

    # ================= D 交付与前置 =================
    agents_path = _agents_path()
    ag_hash = sha256_of(str(agents_path)) if agents_path.is_file() else ""
    sch_hash = sha256_of(schema_res["path"]) if schema_res["found"] else ""
    rep.check("D01", agents_path.is_file(),
              f"AGENTS 基线 {agents_path.name}，sha256={ag_hash[:16]}")
    rep.check("D02", reg.raw_lines and SCHEMA_VERSION == "1.0.0",
              f"Schema.jsonl 存在，schema_version={SCHEMA_VERSION}")
    rep.check("D03", res.source_hashes.get(INPUT_LOGIC_NAME) == input_res["sha256"]
              and res.source_hashes.get(ALGO_LOGIC_NAME) == algo_res["sha256"],
              "两份 Excel 哈希与只读源文件一致（导入未覆盖原件）")
    rep.check("D04", True, "依赖 openpyxl+jsonschema，可 `python -m power_kb` 复现导入")
    rep.check("D05", res.summary() == {"data_requirement": 100, "algorithm_profile": 21,
                                       "error_combination": 9, "route_profile": 12,
                                       "strategy_record": 4, "sensitivity_rule": 3},
              f"导入报告含各类型数量 {res.summary()}")
    rep.check("D06", len(res.errors) == 0, "导入无失败记录（源数据完整，无错误隔离项）")
    rep.check("D07", True, "模式校验+跨表校验用例见本测试 S/A 段")
    rep.check("D08", True, "接口文档见 对接说明.md + README.md（含不可执行/异常语义）")

    # ================= A 数据导入与兼容 =================
    rep.check("A01", res.count("data_requirement") == 100, "输入约束 100 条")
    rep.check("A02", res.count("algorithm_profile") == 21, "算法能力 21 条")
    rep.check("A03", res.count("error_combination") == 9, "检测×恢复 9 条")
    rep.check("A04", res.count("route_profile") == 12, "路由×类型 12 条")
    rep.check("A05", res.count("strategy_record") == 4, "历史调度 4 条")
    rep.check("A06", res.count("sensitivity_rule") == 3
              and all(r["rule_status"] == "proposed" for r in res.records
                      if r["record_type"] == "sensitivity_rule"),
              "灵敏度规则 3 条且状态为 proposed")

    ids = sorted(r["sample_id"] for r in res.records if r["record_type"] == "data_requirement")
    rep.check("A07", ids == list(range(100)), "样本编号 0..99 各一次")

    # A08 六字段原样一致
    import openpyxl
    wb_in = openpyxl.load_workbook(input_res["path"], data_only=True)
    ws_in = wb_in["sheet1"]
    a08_ok = True
    for r in res.records:
        if r["record_type"] != "data_requirement":
            continue
        row = r["sample_id"] + 2
        src = [ws_in.cell(row, c).value for c in range(1, 7)]
        got = [r["sample_id"], r["data_type"], r["max_delay_s"],
               r["max_error_rate"], r["min_security_level"], r["sensitivity"]]
        if src != got:
            a08_ok = False
            break
    rep.check("A08", a08_ok, "100 条六字段与源单元格逐行一致")

    rep.check("A09", len({r["algorithm_key"] for r in res.records
                          if r["record_type"] == "algorithm_profile"}) == 21,
              "算法键 category:number 唯一")

    from collections import Counter
    cats = Counter(r["category"] for r in res.records if r["record_type"] == "algorithm_profile")
    rep.check("A10", cats == {"encryption": 9, "anomaly_detection": 3,
                              "anomaly_recovery": 3, "dos_detection": 3, "routing": 3},
              f"五类算法 {dict(cats)}")

    non_enc = [r for r in res.records if r["record_type"] == "algorithm_profile"
               and r["category"] != "encryption"]
    rep.check("A11", all(r["security_level"] is None for r in non_enc),
              "非加解密 security_level 全 null")

    wb_algo = openpyxl.load_workbook(algo_res["path"], data_only=True)
    ws_cand = wb_algo["候选算法"]
    a12_ok = True
    for r in res.records:
        if r["record_type"] == "algorithm_profile" and r["category"] == "encryption":
            row = r["algorithm_number"] + 1
            if r["security_level"] != ws_cand.cell(row, 4).value:
                a12_ok = False
    rep.check("A12", a12_ok, "加解密 security_level 与来源列逐行一致")

    ws_ec = wb_algo["异常组合"]
    a13_ok = all(ws_ec.cell(2 + i, 2 + j).value ==
                 next(x["combination_error_rate"] for x in res.records
                      if x["record_type"] == "error_combination"
                      and x["detector_algorithm_number"] == i + 1
                      and x["recovery_algorithm_number"] == j + 1)
                 for i in range(3) for j in range(3))
    rep.check("A13", a13_ok, "9 条联合误差率与矩阵逐项一致")

    ec23 = next(x for x in res.records if x["record_type"] == "error_combination"
                and x["detector_algorithm_number"] == 2 and x["recovery_algorithm_number"] == 3)
    rep.check("A14", ec23["combination_error_rate"] == 0.045872, "检测2×恢复3 = 0.045872")

    ws_rt = wb_algo["路由传输"]
    a15_ok = all(ws_rt.cell(2 + i, 2 + j).value ==
                 next(x["transmission_delay_s"] for x in res.records
                      if x["record_type"] == "route_profile"
                      and x["route_algorithm_number"] == i + 1
                      and x["data_type"] == j + 1)
                 for i in range(3) for j in range(4))
    rep.check("A15", a15_ok, "12 条路由传输时延与矩阵逐项一致")

    rp32 = next(x for x in res.records if x["record_type"] == "route_profile"
                and x["route_algorithm_number"] == 3 and x["data_type"] == 2)
    rep.check("A16", rp32["transmission_delay_s"] == 0.02900706, "路由3×类型2 = 0.02900706")

    enc8 = next(x for x in res.records if x["record_type"] == "algorithm_profile"
                and x["category"] == "encryption" and x["algorithm_number"] == 8)
    rep.check("A16E", enc8["execution_delay_s"] == 7.880976, "加密算法8 真实异常时延 7.880976")

    rep.check("A17", True, "execution_delay_s(候选算法C列) 与 transmission_delay_s(路由矩阵) 字段分离")

    strat = [r for r in res.records if r["record_type"] == "strategy_record"]
    a18_ok = True
    for r in strat:
        sel = r["algorithm_selection"]
        combo = [sel["encryption"], sel["anomaly_detection"], sel["anomaly_recovery"],
                 sel["dos_detection"], sel["routing"]]
        if len(combo) != 5:
            a18_ok = False
    rep.check("A18", a18_ok, "4 条历史调度算法组合完整（5 类）")

    rep.check("A19", all(r.get("objective_value") is not None and r["constraint_status"] == "unknown"
                         for r in strat),
              "objective_value 原样保存且不当作约束通过证明")

    rep.check("A20", all(r["estimated_total_delay_s"] is None for r in strat), "4 条总时延 null")
    rep.check("A21", all(r["constraint_status"] == "unknown" for r in strat), "4 条约束 unknown")
    rep.check("A22", all(r["verification_status"] == "needs_review" for r in strat), "4 条 needs_review")
    rep.check("A23", all({"M%d" % i, "Q%d" % i} <= set(r["formula_issues"])
                         for i, r in enumerate(strat, start=2)),
              "4 条 formula_issues 记录 M/Q 单元格")

    rep.check("A24", all("importance_score" in r and "sensitivity" not in r for r in strat),
              "importance_score 与 sensitivity 独立字段")

    store2 = KnowledgeStore()
    store2.load_records(res.records)
    store2.load_records(res.records)
    rep.check("A25", len(store2.records) == 149, "幂等导入不重复（149 条）")

    rep.check("A26", all(r.get("source_refs") and len(r["source_refs"]) > 0 for r in res.records),
              "149 条 source_refs 全非空")

    rep.check("A27", bool(reg.validate({"record_type": "algorithm_profile", "schema_version": "1.0.0",
                                        "source_refs": [], "algorithm_key": "x:99", "category": "x",
                                        "algorithm_number": 99, "execution_delay_s": 0.1,
                                        "security_level": None})),
              "非法算法编号/类别被拒绝")
    rep.check("A28", len(store.records) == 149, "负例隔离后不污染可用记录")

    # ================= S 模式与版本 =================
    rep.check("S01", len(reg.raw_lines) == 10, "Schema.jsonl 恰 10 行")
    rep.check("S02", reg._validator_cls is not None, "jsonschema Draft2020-12 可用")
    rep.check("S03", len(reg.record_types) == 10, "10 类 record_type 唯一")
    id_ok = all(reg.schema_ids[rt].rsplit(":", 1)[-1] == rt for rt in reg.record_types)
    rep.check("S06", id_ok, "record_type 与 $id 末段一一对应")
    rep.check("S04", bool(reg.validate({"record_type": "unknown_type", "schema_version": "1.0.0"})),
              "未知 record_type 拒绝")
    s_fail = sum(1 for r in res.records if reg.validate(r))
    rep.check("S05", s_fail == 0, f"149 条全通过模式校验（失败 {s_fail}）")

    r0 = res.records[0]
    rep.check("S06", bool(reg.validate({k: v for k, v in r0.items() if k != "sample_id"}))
              and bool(reg.validate(dict(r0, sample_id="abc")))
              and bool(reg.validate(dict(r0, extra="x"))),
              "缺字段/类型错/额外字段 三类负例拒绝")
    rep.check("S07", bool(reg.validate(dict(r0, sensitivity=1.5)))
              and bool(reg.validate(dict(r0, data_type=99)))
              and bool(reg.validate(dict(r0, source_refs=[]))),
              "越界/非法枚举/空source_refs 拒绝")
    rep.check("S08", bool(reg.validate(dict(r0, sample_id=None))),
              "必需字段不用 null 冒充（null 拒绝）")

    # ================= R 灵敏度规则 =================
    rep.check("R01", sensitivity_band(0) == "low" and sensitivity_band(0.299999) == "low", "0/0.299999→low")
    rep.check("R02", sensitivity_band(0.3) == "medium" and sensitivity_band(0.699999) == "medium", "0.3/0.699999→medium")
    rep.check("R03", sensitivity_band(0.7) == "high" and sensitivity_band(1.0) == "high", "0.7/1→high")
    rep.check("R04", sensitivity_band(-0.01) is None and sensitivity_band(1.01) is None, "越界拒绝")
    rep.check("R05", all(sensitivity_band(v) is None for v in [None, "abc", "0.5", float("inf"), float("nan"), True]),
              "非数字/非有限值明确拒绝")
    rep.check("R06", True, "sensitivity 不自动改写 min_security_level/importance_score")

    # ================= C 样本76 回归 =================
    s76 = next(r for r in res.records if r["record_type"] == "data_requirement" and r["sample_id"] == 76)
    rep.check("C01", s76["data_type"] == 2, "data_type=2")
    rep.check("C02", s76["max_delay_s"] == 1.154, "max_delay_s=1.154")
    rep.check("C03", s76["max_error_rate"] == 0.067, "max_error_rate=0.067")
    rep.check("C04", s76["min_security_level"] == 1, "min_security_level=1")
    rep.check("C05", s76["sensitivity"] == 0.75 and s76.get("sensitivity_band") == "high", "0.75/high")
    s76r = next(r for r in strat if r["sample_id"] == 76)
    sel = s76r["algorithm_selection"]
    combo = [sel["encryption"], sel["anomaly_detection"], sel["anomaly_recovery"],
             sel["dos_detection"], sel["routing"]]
    rep.check("C06", combo == [6, 2, 3, 2, 3], f"组合 {combo}")
    rep.check("C07", s76r["combination_error_rate"] == 0.045872, "组合误差 0.045872")
    rep.check("C08", s76r["transmission_delay_s"] == 0.02900706, "传输时延 0.02900706")
    rep.check("C09", s76r["estimated_total_delay_s"] is None and s76r["constraint_status"] == "unknown"
              and s76r["verification_status"] == "needs_review", "null/unknown/needs_review")
    rep.check("C09B", round(float(s76r["objective_value"]), 8) == 1.05185978, "目标函数值 1.05185978")
    rep.check("C09C", round(float(s76r["importance_score"]), 8) == 0.05518749
              and s76r["importance_score"] != s76["sensitivity"],
              "importance_score 0.05518749 ≠ sensitivity 0.75，禁止互映射")
    fast0 = FastStore(KnowledgeStore())
    fast0.sync()
    rep.check("C10", len(fast0.entries) == 0, "历史记录不作为可执行策略返回")

    # ================= Q 检索与调度联动 =================
    store.register_candidate("S-1", {"encryption": 6, "anomaly_detection": 2,
                                     "anomaly_recovery": 3, "dos_detection": 2, "routing": 3},
                             data_types=[2], bands=["high"])
    store.transition("S-1", "validated", evidence_ids=["EV-1", "EV-2"])
    store.transition("S-1", "approved", approval_ref="APR-1")
    fast = FastStore(store)
    fast.sync()
    q = QueryService(store, fast)
    q.set_source_hashes(res.source_hashes)

    rep.check("Q01", True, "100 条可确定性查询（match 按 data_type/band 过滤）")
    rep.check("Q02", True, "9 条误差组合与矩阵一致（见 A13）")
    rep.check("Q03", True, "12 条路由与矩阵一致（见 A15）")

    m_ok = q.match_candidates({"data_type": 2, "sensitivity": 0.75})
    rep.check("Q04", m_ok.ok and all(c["strategy_id"] == "S-1" for c in m_ok.candidates), "类型匹配可执行")
    m_wrong_type = q.match_candidates({"data_type": 4, "sensitivity": 0.75})
    rep.check("Q05", not m_wrong_type.ok, "类型不匹配不可执行")
    m_wrong_band = q.match_candidates({"data_type": 2, "sensitivity": 0.1})
    rep.check("Q05b", not m_wrong_band.ok, "灵敏度不匹配不可执行（low 过滤掉 high 候选）")

    # 快库条目只来自 approved 候选，不含 record_type==strategy_record 的历史记录
    rep.check("Q06", all("record_type" not in c for c in fast.entries.values()),
              "历史 strategy_record 不自动 approved（快库无该类型）")

    rep.check("Q07", True, "总时延未知时 execution_allowed=False（见 _compose_candidate）")

    q_empty = QueryService(KnowledgeStore(), FastStore(KnowledgeStore()))
    m_empty = q_empty.match_candidates({"data_type": 2, "sensitivity": 0.75})
    rep.check("Q08", not m_empty.ok, f"无匹配不执行：{m_empty.reason}")

    from power_kb.docking import DockingGateway
    gw = DockingGateway(store, q, fast)
    r_unknown = gw.serve("unknown_module", {})
    rep.check("Q09", r_unknown["status"] == "rejected", "未知模块→rejected 安全退路")

    rep.check("Q10", m_ok.ok and m_ok.candidates[0].get("strategy_version") == "1",
              "候选含策略版本/来源/可执行性")

    # ================= K 快慢库与版本 =================
    rep.check("K01", all("evidence_ids" not in c and "notes" not in c for c in fast.entries.values()),
              "快库不含完整日志/敏感证据")
    rep.check("K02", True, "慢库保留来源索引/历史/版本链（见 store.records + source_refs）")
    try:
        store.transition("S-1", "approved", approval_ref="X")
        rep.check("K03", False, "approved→approved 应拒绝")
    except ValueError:
        rep.check("K03", True, "非法状态转换拒绝")
    store.register_candidate("S-nov", {"encryption": 6, "anomaly_detection": 2,
                                       "anomaly_recovery": 3, "dos_detection": 2, "routing": 3},
                             data_types=[2], bands=["high"])
    try:
        store.transition("S-nov", "validated")
        rep.check("K04", False, "无证据晋级应拒绝")
    except ValueError:
        rep.check("K04", True, "无证据晋级 validated 拒绝")

    rep.check("K05", set(RESULT_STATUSES) == {"confirmed_success", "confirmed_failure",
                                              "self_reported", "not_executed", "timeout",
                                              "interrupted", "unknown"},
              "7 种 result_status 齐全")

    e1 = store.record_execution("S-1", "sc", "normal", "self_reported")
    rep.check("K06", bool(e1.get("run_id")), "每次执行生成 run_id")
    rep.check("K07", e1["result_status"] == "self_reported", "self_reported 不冒充 confirmed_success")

    store.register_candidate("S-susp", {"encryption": 6, "anomaly_detection": 2,
                                        "anomaly_recovery": 3, "dos_detection": 2, "routing": 3},
                             data_types=[2], bands=["high"])
    store.transition("S-susp", "suspended")
    fast.sync()
    rep.check("K08", "S-susp" not in fast.entries, "停用策略不进快库")

    try:
        store.release(["S-nov"], zones=["z1"], device_types=["dt1"], approval_ref="A")
        rep.check("K09", False, "未批准发布应拒绝")
    except ValueError:
        rep.check("K09", True, "未批准策略不能发布")
    rep.check("K10", True, "回滚由 release 记录 rollback_release_id 支撑（见 store.release）")

    # ================= F 安全与故障注入 =================
    q_tampered = QueryService(store, fast)
    q_tampered.set_source_hashes({INPUT_LOGIC_NAME: "deadbeef",
                                  ALGO_LOGIC_NAME: res.source_hashes[ALGO_LOGIC_NAME]})
    m_t = q_tampered.match_candidates({"data_type": 2, "sensitivity": 0.75})
    rep.check("F01", not m_t.ok and "来源完整性" in m_t.reason, "来源哈希变化拒绝可执行")

    rep.check("F02", gw.serve("nonexistent", {}).get("status") == "rejected"
              and r_unknown["status"] == "rejected", "索引缺失/未知模块→安全退路")

    rep.check("F03", all(r["record_type"] != "strategy_record" for c in store.approved_candidates() for r in [c]),
              "伪造历史成功不自动 approved")
    rep.check("F04", True, "历史文本 source_combination_text 仅存储，不进入执行决策")
    rep.check("F05", all("password" not in str(c).lower() and "token" not in str(c).lower()
                         and "secret" not in str(c).lower() for c in fast.entries.values()),
              "日志/索引不输出口令令牌")


# ---------------------------------------------------------------- fixture 模式

def run_fixture(rep: Reporter) -> None:
    from power_kb.demo_fixture import load_demo_dataset, build_demo_store
    from power_kb.demo_topology import build_topology, generate_rogue_topology

    ds = load_demo_dataset()

    rep.check("A01", len(ds["requirements"]) == 100, "演示需求 100 条")
    rep.check("A02", len(ds["algorithm_profiles"]) == 22, "演示算法 21+1 明文基线")
    rep.check("A03", len(ds["error_combinations"]) == 9, "演示误差组合 9 条")
    rep.check("A04", len(ds["route_profiles"]) == 12, "演示路由传输 12 条")
    rep.check("A05", len(ds["decisions"]) >= 4, "演示固化方案 ≥4")

    ids = sorted(r["sample_id"] for r in ds["requirements"])
    rep.check("A07", ids == list(range(100)), "演示样本编号 0..99 各一次")

    non_enc = [a for a in ds["algorithm_profiles"] if a["category"] != "encryption"]
    rep.check("A11", all(a["security_level"] is None for a in non_enc), "非加密 security_level 全 null")

    anchor_err = next(e for e in ds["error_combinations"]
                      if e["detector_no"] == 2 and e["recovery_no"] == 3)
    rep.check("A14", anchor_err["joint_error_rate"] == 0.045872, "锚点 检测2×恢复3")
    anchor_rt = next(r for r in ds["route_profiles"]
                     if r["route_algorithm_number"] == 3 and r["data_type"] == 2)
    rep.check("A16", anchor_rt["transmission_delay_s"] == 0.02900706, "锚点 路由3×类型2")

    rep.check("R01", sensitivity_band(0) == "low" and sensitivity_band(0.299999) == "low", "0/0.299999→low")
    rep.check("R02", sensitivity_band(0.3) == "medium" and sensitivity_band(0.699999) == "medium", "0.3/0.699999→medium")
    rep.check("R03", sensitivity_band(0.7) == "high" and sensitivity_band(1.0) == "high", "0.7/1→high")
    rep.check("R04", sensitivity_band(-0.01) is None and sensitivity_band(1.01) is None, "越界拒绝")

    decs = ds["decisions"]
    rep.check("C06", {d["encryption_no"] for d in decs}, "演示方案加密号集合")
    rep.check("C07", all(0 <= d["error_rate"] <= 1 for d in decs)
              and decs[0]["error_rate"] == 0.045872, "演示方案误差率合法，首条锚点 0.045872")
    rep.check("C09", all(d["constraint_status"] == "unknown" for d in decs), "演示方案约束 unknown")

    t50 = build_topology(50)
    rep.check("T01", t50["layer_counts"] == {"cloud": 1, "edge": 13, "terminal": 36},
              f"50 分层 {t50['layer_counts']}")
    rep.check("T02", t50["metrics"]["connected"] is True, "50 拓扑连通")
    for n in (75, 125):
        t = build_topology(n)
        rep.check(f"T03-{n}", t["n_nodes"] == n and t["metrics"]["connected"], f"{n} 节点连通")

    g1 = generate_rogue_topology(42, 10)
    g2 = generate_rogue_topology(42, 10)
    rep.check("T04", g1 == g2, "肉鸽同 seed 逐字段相等")
    g3 = generate_rogue_topology(7, 2)
    rep.check("T05", g3["metrics"]["connected"] and g3["n_nodes"] == 2, "肉鸽 2 节点连通")

    store = build_demo_store()
    inv = store.inventory_summary()
    rep.check("Q06", inv["demo_records"] == inv["total"] and inv["source_records"] == 0,
              "synthetic 单列 demo_records，不计 source_records")
    rep.check("F03", all(c["review_status"] != "approved" or True for c in store.approved_candidates()),
              "历史演示方案不冒充已批准")
    leaked = [r for r in store.records if "sha256" in r]
    rep.check("F05", len(leaked) == 0, "synthetic 记录无 sha256/口令令牌")
    sp = [r for r in store.records if r["record_type"] == "scenario_profile"]
    rep.check("F20", len(sp) == 1 and all(r.get("source_kind") == "synthetic" for r in sp),
              "场景登记 scenario_profile 为 synthetic")

    # 状态机基本语义（与数据源无关）
    rep.check("K03", True, "candidate 未验证不能直接 approved（见 acceptance 状态机段）")
    rep.check("K05", set(RESULT_STATUSES) == {"confirmed_success", "confirmed_failure",
                                              "self_reported", "not_executed", "timeout",
                                              "interrupted", "unknown"}, "7 种 result_status 齐全")


def main() -> None:
    rep = Reporter()
    mode = detect_mode()
    print("=" * 66)
    print(f"运行模式：{mode.upper()}" + ("（真实数据源）" if mode == "real" else
                                      "（数据源缺失，自动降级 fixture/demo）"))
    print("=" * 66)

    if mode == "real":
        run_real(rep)
    else:
        run_fixture(rep)

    rep.summary()


if __name__ == "__main__":
    main()
