"""对接层验收测试：验证"知识库 → 智能防护网络"契约是否成立。

覆盖：三库归属与存量、模块契约（对照 docx 八个界面）、综合调度取数、
      总时延不得合成、矩阵一致性、无数据模块如实拒绝、负例拒绝、HTTP 端到端。
"""
from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request

from power_kb.docking import (CANONICAL_LIBRARIES, MODULES, SOURCE_DOCS, DockingGateway)
from power_kb.docking_server import build_gateway, create_server
from power_kb.importer import ExcelImporter
from power_kb.query import QueryService
from power_kb.store import FastStore, KnowledgeStore

_results = []


def check(name: str, ok: bool, detail: str = "") -> None:
    _results.append((name, ok, detail))
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f"  -> {detail}" if detail else ""))


def build() -> DockingGateway:
    imp = ExcelImporter("副本输入数据.xlsx", "综合调度_算法量化指标汇总.xlsx")
    res = imp.run()
    store = KnowledgeStore()
    if res.degraded:
        # 来源缺失时不抛栈：空库存装配，对接端点如实返回 degraded（契约 L0-6 / A1）。
        print("[warn] 来源文件缺失，按空库存装配：" + res.degraded["detail"])
    else:
        store.load_records(res.records)
    store.register_candidate(
        "S-1",
        {"encryption": 6, "anomaly_detection": 2, "anomaly_recovery": 3,
         "dos_detection": 2, "routing": 3},
        data_types=[2], bands=["high"], evidence_ids=["EV-1", "EV-2"],
    )
    store.transition("S-1", "validated", evidence_ids=["EV-1", "EV-2"])
    store.transition("S-1", "approved", approval_ref="APR-1")
    fast = FastStore(store)
    fast.sync()
    return DockingGateway(store, QueryService(store, fast), fast)


def main() -> None:
    gw = build()
    inv = gw.inventory()

    # ---------- 三库归属 ----------
    # 收口修正（用户明确库合并指令）：顶层库只保留 CANONICAL_LIBRARIES 三项；
    # 旧通信调度库名归入 deprecated_aliases 专门字段，不得与三真库并列。
    # 本条由原「四键并列」断言收紧而来，属收紧不是放宽；其余 40 项断言不删、不放宽。
    check("D01 三库齐全且别名归入 deprecated_aliases",
          set(inv["libraries"]) == set(CANONICAL_LIBRARIES)
          and "communication_scheduling" not in inv["libraries"]
          and "communication_scheduling" in inv["deprecated_aliases"],
          f"实际 {sorted(inv['libraries'])}; aliases={list(inv['deprecated_aliases'])}")
    check("D02 安全防护库=27(18算法+9组合)",
          inv["libraries"]["security_protection"]["total"] == 27,
          f"实际 {inv['libraries']['security_protection']['total']}")
    check("D03 通信调度(别名视图)=15(3路由+12传输)",
          inv["deprecated_aliases"]["communication_scheduling"]["total"] == 15,
          f"实际 {inv['deprecated_aliases']['communication_scheduling']['total']}")
    check("D04 需求侧=100", inv["libraries"]["demand_side"]["total"] == 100)
    check("D05 网络态势库=0且标待喂入",
          inv["libraries"]["network_situation"]["total"] == 0
          and inv["libraries"]["network_situation"]["status"] == "pending_runtime_feed")

    # ---------- 库合并（A5） ----------
    non_deprecated = list(inv["libraries"].keys())
    check("N01 顶层库清单不含并列通信调度库",
          sorted(non_deprecated) == sorted(CANONICAL_LIBRARIES),
          f"实际 {sorted(non_deprecated)}")
    sp = inv["libraries"]["security_protection"]
    check("N02 安全防护库含通信调度子域",
          "communication_scheduling" in sp["subdomains"],
          f"子域 {list(sp['subdomains'])}")
    check("N03 安全防护库全量=27+15+4=46",
          sp["merged_total"] == 46
          and sp["subdomains"]["security_core"]["total"] == 27
          and sp["subdomains"]["communication_scheduling"]["total"] == 15
          and sp["subdomains"]["strategy_history"]["total"] == 4,
          f"merged={sp['merged_total']}")
    check("N04 来源记录与 demo 存量分列",
          sp["source_records"] == 46 and sp["demo_records"] == 0
          and inv["libraries"]["demand_side"]["source_records"] == 103
          and inv["libraries"]["demand_side"]["demo_records"] == 0,
          f"sp source={sp['source_records']} demo={sp['demo_records']}")
    alias = inv["deprecated_aliases"]["communication_scheduling"]
    check("N05 旧库名为 deprecated 别名并指向安全防护库",
          alias["deprecated"] is True and alias["superseded_by"] == "security_protection"
          and alias["subdomain"] == "communication_scheduling",
          f"total={alias['total']}")
    routing_mod = next(m for m in MODULES if m["id"] == "routing")
    check("N06 路由调度模块归属通信调度子域",
          routing_mod["library"] == "security_protection"
          and routing_mod["subdomain"] == "communication_scheduling")

    # N14 三库与慢库对账：source 合计=149，network_situation=0，防漏归属回归。
    # 口径：3 条 sensitivity_rule 归需求侧分级规则；4 条 strategy_record 归安全防护历史策略记录
    # （仍不可执行、constraint unknown）。
    ds = inv["libraries"]["demand_side"]
    check("N14 三库对账 merged_total=149 且 source=149",
          inv["merged_total"] == 149
          and inv["reconciliation"]["source_records"] == 149
          and inv["reconciliation"]["demo_records"] == 0
          and inv["libraries"]["network_situation"]["merged_total"] == 0,
          f"merged={inv['merged_total']} source={inv['reconciliation']['source_records']}")
    check("N14b sensitivity_rule 3 条归需求侧分级规则",
          ds["subdomains"]["sensitivity_rules"]["record_counts"].get("sensitivity_rule") == 3)
    check("N14c strategy_record 4 条归安全防护历史策略记录",
          sp["subdomains"]["strategy_history"]["record_counts"].get("strategy_record") == 4)

    # N13 synthetic 存量单列 demo_records，不计入 source_records（A7 口径）
    probe = dict(next(r for r in gw.store.records if r["record_type"] == "route_profile"))
    probe["source_kind"] = "synthetic"
    probe["source_refs"] = [{"source_kind": "synthetic", "source_name": "demo:probe"}]
    gw.store.records.append(probe)
    inv3 = gw.inventory()
    sched3 = inv3["deprecated_aliases"]["communication_scheduling"]
    check("N13 synthetic 记录计入 demo_records 不计 source",
          sched3["demo_records"] == 1 and sched3["source_records"] == 15,
          f"demo={sched3['demo_records']} source={sched3['source_records']}")

    # ---------- 模块契约 ----------
    docx_modules = ["主界面", "路由调度", "异常数据检测与恢复", "拥塞检测与重构",
                    "中继功率分配", "事件触发调节", "访问控制", "综合调度"]
    names = [m["name_cn"] for m in MODULES]
    check("D06 docx 八个界面模块全覆盖",
          all(n in names for n in docx_modules),
          f"缺 {[n for n in docx_modules if n not in names]}")
    check("D07 每个模块都带依据来源", all(m.get("basis") for m in MODULES))
    caps = gw.capabilities()
    check("D08 能力分级=ready/partial/data_insufficient",
          set(caps) == {"ready", "partial", "data_insufficient"},
          f"实际 {[f'{k}:{len(v)}' for k, v in caps.items()]}")

    # ---------- 综合调度（样本76） ----------
    r = gw.serve("comprehensive", {"sample_id": 76})
    cands = r["data"]["candidates"]
    check("D09 样本76 命中候选", r["status"] == "partial" and len(cands) == 1, f"status={r['status']}")
    c0 = cands[0]
    check("D09 灵敏度档=high", r["data"]["requirement"]["sensitivity_band"] == "high")
    check("D10 组合=[6,2,3,2,3]",
          [c0["algorithm_selection"][k] for k in
           ("encryption", "anomaly_detection", "anomaly_recovery", "dos_detection", "routing")]
          == [6, 2, 3, 2, 3])
    check("D11 组合误差率=0.045872（与矩阵一致）",
          c0["components"]["error_combination"]["combination_error_rate"] == 0.045872)
    check("D12 传输时延=0.02900706（与矩阵一致）",
          c0["components"]["route_transmission"]["transmission_delay_s"] == 0.02900706)
    check("D13 总时延恒为 null 且给出原因",
          c0["estimated_total_delay_s"] is None and "不得" in c0["total_delay_reason"])
    check("D14 约束状态 unknown 且不允许执行",
          c0["constraint_status"] == "unknown" and c0["execution_allowed"] is False
          and r["execution_allowed"] is False)
    check("D15 返回带可溯源 source_refs", len(c0["source_refs"]) >= 7,
          f"{len(c0['source_refs'])} 条")
    check("D16 语义未确认标注在响应中",
          r["semantics_status"] == "pending_confirmation")

    # ---------- 路由调度 / 异常检测恢复 ----------
    rr = gw.serve("routing", {"data_type": 2})
    vals = [o["transmission_delay_s"] for o in rr["data"]["options"]]
    check("D17 路由调度 类型2 返回3条", rr["status"] == "ok" and len(vals) == 3)
    check("D18 路由3类型2=0.02900706", vals[[o['route_algorithm_number'] for o in rr['data']['options']].index(3)] == 0.02900706)
    aa = gw.serve("anomaly", {"detector_algorithm_number": 2, "recovery_algorithm_number": 3})
    check("D19 检测2恢复3=0.045872", aa["status"] == "ok"
          and aa["data"][0]["combination_error_rate"] == 0.045872)
    aall = gw.serve("anomaly", {})
    check("D20 异常矩阵 9 条", aall["data"]["item_count"] == 9)

    # ---------- 无数据模块如实拒绝 ----------
    for mid, label in (("congestion", "拥塞检测与重构"), ("relay_power", "中继功率分配"),
                       ("event_trigger", "事件触发调节"), ("access_control", "访问控制")):
        resp = gw.serve(mid, {})
        check(f"D21 {label} 返回 data_insufficient",
              resp["status"] == "data_insufficient"
              and resp["data"]["available"] is False
              and len(resp["data"]["missing"]) >= 1
              and resp["execution_allowed"] is False)
    check("D21 硬编码数值 0 编造检测", all("0.045872" not in json.dumps(gw.serve(m, {}))
                                        for m in ("congestion", "relay_power",
                                                  "event_trigger", "access_control")))

    # ---------- 自适应加解密 ----------
    ac = gw.serve("adaptive_crypto", {})
    check("D22 加解密 9 条且安全等级非空",
          ac["status"] == "partial" and ac["data"]["algorithm_count"] == 9
          and all(a["security_level"] is not None for a in ac["data"]["algorithms"]))
    check("D23 不代为选择等级", ac["data"]["selection_rule"] is None)

    # ---------- 审计 ----------
    au = gw.serve("audit", {"strategy_id": "S-1", "scenario_id": "sc-1",
                            "event_type": "normal", "result_status": "self_reported"})
    check("D24 审计 self_reported 如实记录",
          au["status"] == "ok" and au["data"]["result_status"] == "self_reported")
    bad = gw.serve("audit", {"result_status": "hacked"})
    check("D25 审计非法状态拒绝", bad["status"] == "rejected")

    # ---------- 负例 ----------
    check("D26 未知模块拒绝", gw.serve("nope", {})["status"] == "rejected")
    check("D27 非 dict 请求拒绝", gw.serve("routing", "x")["status"] == "rejected")
    check("D28 路由 data_type=9 越界拒绝", gw.serve("routing", {"data_type": 9})["status"] == "rejected")
    check("D29 综合调度 样本不存在拒绝",
          gw.serve("comprehensive", {"sample_id": 999})["status"] == "rejected")
    check("D30 综合调度 缺参数拒绝",
          gw.serve("comprehensive", {"data_type": 2})["status"] == "rejected")

    # ---------- 空快库：不得回退到历史 ----------
    empty = DockingGateway(gw.store, QueryService(gw.store, FastStore(gw.store)),
                           FastStore(gw.store))
    e = empty.serve("comprehensive", {"sample_id": 76})
    check("D31 无已批准候选时 no_candidate（不回退历史）", e["status"] == "no_candidate")

    # ---------- 调度端点：强制模拟引擎未就绪，验证结构化降级分支（不抛 500） ----------
    gw._load_scheduler = lambda: (None, "forced: 模拟 scheduler 未就绪")
    sched = gw.schedule({"requirement_id": 76, "requirement": {"sample_id": 76}})
    check("N07 POST /kb/schedule 未就绪结构化降级",
          sched["status"] == "degraded" and sched["data"]["ok"] is False
          and sched["data"]["error"] == "scheduler_unavailable"
          and sched["data"]["solver"] == "placeholder"
          and sched["execution_allowed"] is False,
          f"error={sched['data'].get('error')}")
    hist = gw.similar_history(76, 5)
    check("N08 GET /kb/history/similar 未就绪结构化降级",
          hist["status"] == "degraded" and hist["data"]["ok"] is False
          and hist["data"]["error"] == "scheduler_unavailable"
          and hist["data"]["hits"] == []
          and hist["data"]["solver"] == "placeholder"
          and hist["execution_allowed"] is False)

    # ---------- HTTP 端到端 ----------
    http_gw, n = build_gateway(demo_candidate=True)
    srv = create_server(http_gw, "127.0.0.1", 0)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    base = f"http://127.0.0.1:{port}"
    try:
        with urllib.request.urlopen(f"{base}/kb/health", timeout=5) as resp:
            health = json.loads(resp.read().decode("utf-8"))
        check("H01 GET /kb/health", health["status"] == "ok")

        with urllib.request.urlopen(f"{base}/kb/inventory", timeout=5) as resp:
            inv2 = json.loads(resp.read().decode("utf-8"))
        check("H02 GET /kb/inventory 三库", inv2["libraries"]["demand_side"]["total"] == 100)
        check("H02b GET /kb/inventory 对账 merged_total=149",
              inv2["merged_total"] == 149 and inv2["reconciliation"]["source_records"] == 149)

        payload = json.dumps({"module": "comprehensive", "request": {"sample_id": 76}}).encode()
        req = urllib.request.Request(f"{base}/kb/serve", data=payload,
                                     headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=5) as resp:
            served = json.loads(resp.read().decode("utf-8"))
        check("H03 POST /kb/serve 综合调度",
              served["status"] == "partial" and served["execution_allowed"] is False)

        try:
            bad_req = urllib.request.Request(f"{base}/kb/serve", data=b"{not json",
                                             headers={"Content-Type": "application/json"},
                                             method="POST")
            urllib.request.urlopen(bad_req, timeout=5)
            check("H04 非法 JSON 返回 400", False)
        except urllib.error.HTTPError as e2:
            check("H04 非法 JSON 返回 400", e2.code == 400, f"code={e2.code}")

        try:
            urllib.request.urlopen(f"{base}/kb/unknown", timeout=5)
            check("H05 未知路径 404", False)
        except urllib.error.HTTPError as e3:
            check("H05 未知路径 404", e3.code == 404, f"code={e3.code}")

        # N09 HTTP POST /kb/schedule：套统一响应壳、solver 透传、不可执行
        payload = json.dumps({"requirement_id": 76,
                              "requirement": {"sample_id": 76}}).encode()
        req = urllib.request.Request(f"{base}/kb/schedule", data=payload,
                                     headers={"Content-Type": "application/json"},
                                     method="POST")
        with urllib.request.urlopen(req, timeout=5) as resp:
            sc = json.loads(resp.read().decode("utf-8"))
        check("N09 HTTP POST /kb/schedule 套壳且不可执行",
              sc["execution_allowed"] is False
              and sc["data"]["execution_allowed"] is False
              and "solver" in sc["data"]
              and sc["data"]["solver"] in ("placeholder", "external"),
              f"status={sc['status']} solver={sc['data'].get('solver')}")

        # N10 HTTP GET /kb/history/similar：套壳返回 hits，历史记录不可执行
        with urllib.request.urlopen(f"{base}/kb/history/similar?sample_id=76&top_k=5",
                                   timeout=5) as resp:
            hs = json.loads(resp.read().decode("utf-8"))
        check("N10 HTTP GET /kb/history/similar 套壳返回 hits",
              hs["execution_allowed"] is False
              and isinstance(hs["data"]["hits"], list)
              and hs["data"]["solver"] in ("placeholder", "external"),
              f"status={hs['status']} hits={len(hs['data']['hits'])}")

        # N11 旧库别名路由标 deprecated
        with urllib.request.urlopen(f"{base}/kb/libraries/communication_scheduling",
                                   timeout=5) as resp:
            al = json.loads(resp.read().decode("utf-8"))
        check("N11 旧库别名路由标 deprecated",
              al["deprecated"] is True and al["superseded_by"] == "security_protection"
              and al["library"]["total"] == 15)

        # N12 /kb/health 顶层库清单无并列调度库
        with urllib.request.urlopen(f"{base}/kb/health", timeout=5) as resp:
            hh = json.loads(resp.read().decode("utf-8"))
        check("N12 /kb/health 顶层库清单无并列调度库",
              hh["libraries"] == CANONICAL_LIBRARIES
              and "communication_scheduling" not in hh["libraries"])
    finally:
        srv.shutdown()
        srv.server_close()
        th.join(timeout=3)

    # ---------- 汇总 ----------
    total = len(_results)
    passed = sum(1 for _, ok, _ in _results if ok)
    print("\n" + "=" * 62)
    print(f"对接层验收：{passed}/{total} 通过")
    failed = [n for n, ok, _ in _results if not ok]
    print("未通过：", failed if failed else "无")
    print("=" * 62)


if __name__ == "__main__":
    main()
