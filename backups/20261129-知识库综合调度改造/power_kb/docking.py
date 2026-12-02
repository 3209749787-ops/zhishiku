"""知识库 → 智能防护网络 对接层（Docking Layer）。

依据（只读引用，不改动原文件）：
  [SRC-PPT] 《安全防护适配增强系统-智能防护网络.pptx》19 页（南邮-专家交流 2024.12.18）
      · 第5页「核心组件设计1：安全中心」——
          网络态势库：存储并更新通信网络的实时状态信息
          安全防护库：存储并更新加解密算法等网络安全策略
          通信调度库：存储并更新路由调度算法等通信策略
      · 第5页 安全中心功能：综合调度 / 路由优化调度 / 中继功率分配 / 访问控制 / 事件触发参数调节
      · 第6页 智能路由器功能：异常数据检测 / DoS攻击检测 / 异常数据恢复 / 路由动态重构 /
          自适应加解密 / 审计信息回传
      · 第18页 自适应加解密：提取数据包紧急标识位，实现加解密等级自适应调整
  [SRC-DOCX] 《智能防护网络界面.docx》
      · 界面模块：主界面 / 路由调度 / 异常数据检测与恢复 / 拥塞检测与重构 /
          中继功率分配 / 事件触发调节 / 访问控制 / 综合调度
      · 综合调度子场景：(1) 中等拥塞路径重构 (2) 严重拥塞事件触发 (3) 轻度拥塞访问控制

边界（严格遵守 AGENTS.MD，不得越界）：
  1. 对接层只做「把知识库存量按模块契约查出来并编排」，不下发决策、不执行策略；
  2. 知识库内不实现任何算法本体（算法在适配算法侧 / m3mtot_deploy，本层不涉及）；
  3. data_type 1—4、security_level 1—3 的业务语义未确认 —— 一律按"整数原样匹配"并标注
     pending_confirmation，不命名、不推断；
  4. 不合成总时延：原表 调度结果!M 列含 #REF!，只给可溯源分项，total_delay_s 恒为 null；
  5. 无来源数据的模块返回 data_insufficient 并列出缺什么，绝不编造数值；
  6. 历史 strategy_record 是导入事实，不等于可执行；可执行候选只来自已批准的 strategy_candidate。
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from .importer import sensitivity_band
from .query import QueryService
from .store import FastStore, KnowledgeStore

# ---------------------------------------------------------------- 数据来源（两份 Excel = 用户指定的"两个文件"）
# 知识库全部 149 条来源记录由这两份 Excel 导入；下方 SOURCE_DOCS 只提供对接模块契约，不是数据来源。
DATA_SOURCES: List[dict] = [
    {"file": "副本输入数据.xlsx", "role": "data_requirement（100 条输入样本）",
     "sheet": "sheet1", "sha256": "141fe1004b6f5b60ea2ae7c22ee62c3810e4c51ebf1690466a01587e68e9952b"},
    {"file": "综合调度_算法量化指标汇总.xlsx",
     "role": "algorithm_profile(21)/error_combination(9)/route_profile(12)/strategy_record(4)",
     "sheet": "候选算法/异常组合/路由传输/调度结果",
     "sha256": "ab86f4c327d97c3a595fee0a1347c6f19f8ebc7341e2a65e5878bcef47ccb762"},
]

# ---------------------------------------------------------------- 对接契约依据（非数据来源，仅用于模块划分/三库归属）
SOURCE_DOCS: List[dict] = [
    {"doc_id": "SRC-PPT", "name": "安全防护适配增强系统-智能防护网络.pptx",
     "pages": "5, 6, 18", "kind": "architecture"},
    {"doc_id": "SRC-DOCX", "name": "智能防护网络界面.docx",
     "pages": "-", "kind": "ui-modules"},
]

SEMANTICS_NOTE = "data_type 1—4 与 security_level 1—3 的业务语义未由业务负责人确认，按原始整数匹配，不命名、不推断"
SEMANTICS_STATUS = "pending_confirmation"

# ---------------------------------------------------------------- 三库归属
LIBRARIES: Dict[str, dict] = {
    "network_situation": {
        "name_cn": "网络态势库",
        "quote": "存储并更新通信网络的实时状态信息",
        "basis": "SRC-PPT 第5页",
    },
    "security_protection": {
        "name_cn": "安全防护库",
        "quote": "存储并更新加解密算法等网络安全策略",
        "basis": "SRC-PPT 第5页",
    },
    "communication_scheduling": {
        "name_cn": "通信调度库",
        "quote": "存储并更新路由调度算法等通信策略",
        "basis": "SRC-PPT 第5页",
    },
    "demand_side": {
        "name_cn": "决策控制需求（非三库之一，对接必需输入）",
        "quote": "面向决策控制需求，结合态势感知结果，完成通信资源和安全防护资源适配",
        "basis": "SRC-PPT 第4、7页",
    },
}

# 每个库承接的 record_type（可带 category 过滤）
LIBRARY_CONTENT: Dict[str, List[Tuple[str, Dict[str, Any]]]] = {
    "network_situation": [],  # 实时状态，无静态来源记录；需运行时喂数据
    "security_protection": [
        ("algorithm_profile", {"category": ["encryption", "anomaly_detection",
                                            "anomaly_recovery", "dos_detection"]}),
        ("error_combination", {}),
    ],
    "communication_scheduling": [
        ("algorithm_profile", {"category": ["routing"]}),
        ("route_profile", {}),
    ],
    "demand_side": [
        ("data_requirement", {}),
    ],
}

# ---------------------------------------------------------------- 模块契约
# capability: ready（可直接服务） / partial（部分可服务） / data_insufficient（无来源数据）
MODULES: List[dict] = [
    {
        "id": "overview", "name_cn": "主界面", "side": "安全中心",
        "capability": "ready", "basis": "SRC-DOCX 模块「主界面」；SRC-PPT 第9页 平台界面",
        "provides": ["三库存量统计", "模块能力清单", "待确认项清单"],
    },
    {
        "id": "comprehensive", "name_cn": "综合调度", "side": "安全中心",
        "capability": "partial", "basis": "SRC-PPT 第5页「安全防护适配系统-综合调度」；SRC-DOCX「综合调度」及其三子场景",
        "provides": ["按需求匹配已批准候选", "候选的五类算法档案与执行时延",
                     "检测×恢复联合误差率", "路由×数据类型的传输时延", "需求约束回显"],
        "missing": ["端到端总时延（原表 #REF!，不得补算）", "目标函数值与约束满足性（来源缺失）",
                    "综合调度的优化求解本体（属适配算法侧，不在知识库）"],
    },
    {
        "id": "routing", "name_cn": "路由调度", "side": "安全中心",
        "capability": "ready", "basis": "SRC-PPT 第15页「适配技术2：路由调度」；SRC-DOCX「路由调度」",
        "provides": ["3 个路由算法的档案与执行时延", "路由×数据类型的传输时延（12 条）"],
        "missing": ["路由优化求解本体与拓扑数据（属适配算法/态势感知侧）"],
    },
    {
        "id": "anomaly", "name_cn": "异常数据检测与恢复", "side": "智能路由器",
        "capability": "ready", "basis": "SRC-PPT 第8、10页「检测技术1/化解技术1」；SRC-DOCX「异常数据检测与恢复」",
        "provides": ["检测×恢复 3×3 联合误差率（9 条）", "检测/恢复算法档案与执行时延"],
        "missing": ["检测与恢复算法本体、训练模型（属适配算法侧）"],
    },
    {
        "id": "adaptive_crypto", "name_cn": "自适应加解密", "side": "智能路由器",
        "capability": "partial", "basis": "SRC-PPT 第18页「关键技术3：自适应加解密」",
        "provides": ["9 个加解密算法档案", "来源安全等级（仅加解密算法有）", "执行时延"],
        "missing": ["紧急标识位 → 加解密等级的映射规则（未确认）",
                    "security_level 1—3 的业务语义（未确认）"],
    },
    {
        "id": "audit", "name_cn": "审计信息回传", "side": "智能路由器 → 安全中心",
        "capability": "ready", "basis": "SRC-PPT 第6页「记录审计信息并发送至安全中心支撑实现知识库更新」",
        "provides": ["7 种 result_status 白名单校验", "run_id 生成", "执行历史落慢库"],
    },
    {
        "id": "congestion", "name_cn": "拥塞检测与重构", "side": "安全中心/智能路由器",
        "capability": "data_insufficient", "basis": "SRC-DOCX 模块「拥塞检测与重构」；SRC-PPT 第11—13页 化解技术",
        "provides": [],
        "missing": ["拥塞检测算法档案（21 条候选算法中无此类）", "拥塞等级判定阈值",
                    "重构候选集的来源与证据（局部重构 / 事件触发 / 故障态网络重构）"],
    },
    {
        "id": "relay_power", "name_cn": "中继功率分配", "side": "安全中心",
        "capability": "data_insufficient", "basis": "SRC-PPT 第16页「适配技术3：中继功率分配」；SRC-DOCX「中继功率分配」",
        "provides": [],
        "missing": ["功率分配算法档案", "中继器设备参数与功率上下限", "重要度评估口径"],
    },
    {
        "id": "event_trigger", "name_cn": "事件触发调节", "side": "安全中心",
        "capability": "data_insufficient", "basis": "SRC-PPT 第12页「化解技术3：事件触发参数调节」；SRC-DOCX「事件触发调节」",
        "provides": [],
        "missing": ["传感器参数调节规则与调节顺序依据", "拥塞溯源结果的数据结构"],
    },
    {
        "id": "access_control", "name_cn": "访问控制", "side": "安全中心",
        "capability": "data_insufficient", "basis": "SRC-PPT 第17页「适配技术4：访问控制」；SRC-DOCX「访问控制」",
        "provides": [],
        "missing": ["持续信任评估模型与信任度权重", "微分段/微隔离策略模板", "身份标识与风险值口径"],
    },
]

MODULE_INDEX: Dict[str, dict] = {m["id"]: m for m in MODULES}


def _algo_key(category: str, number: Any) -> str:
    return f"{category}:{number}"


class DockingGateway:
    """知识库对智能防护网络的只读对接服务。

    调用方（可视化平台 / 综合调度 / 路由器侧模块）通过 serve(module_id, request) 取数；
    本层永不返回"已执行"或"约束满足"，只返回候选、来源与缺口。
    """

    def __init__(self, store: KnowledgeStore, query: QueryService, fast: FastStore):
        self.store = store
        self.query = query
        self.fast = fast
        self._handlers = {
            "overview": self._h_overview,
            "comprehensive": self._h_comprehensive,
            "routing": self._h_routing,
            "anomaly": self._h_anomaly,
            "adaptive_crypto": self._h_adaptive_crypto,
            "audit": self._h_audit,
        }

    # ------------------------------------------------------------ 契约查询
    def modules(self) -> List[dict]:
        """返回模块契约清单（供对端平台读取能力边界）。"""
        return [{k: v for k, v in m.items()} for m in MODULES]

    def inventory(self) -> Dict[str, dict]:
        """按三库统计知识库存量。"""
        out: Dict[str, dict] = {}
        for lib, content in LIBRARY_CONTENT.items():
            counts: Dict[str, int] = {}
            for rt, filt in content:
                cats = filt.get("category")
                n = 0
                for r in self.store.records:
                    if r.get("record_type") != rt:
                        continue
                    if cats and r.get("category") not in cats:
                        continue
                    n += 1
                counts[rt] = n
            total = sum(counts.values())
            out[lib] = {
                "name_cn": LIBRARIES[lib]["name_cn"],
                "basis": LIBRARIES[lib]["basis"],
                "quote": LIBRARIES[lib]["quote"],
                "record_counts": counts,
                "total": total,
                "status": "ready" if total else ("pending_runtime_feed"
                                                 if lib == "network_situation"
                                                 else "empty"),
            }
        return out

    def capabilities(self) -> Dict[str, List[str]]:
        groups = {"ready": [], "partial": [], "data_insufficient": []}
        for m in MODULES:
            groups[m["capability"]].append(m["name_cn"])
        return groups

    # ------------------------------------------------------------ 统一响应壳
    def _envelope(self, module_id: str, status: str, data: Any = None,
                  reason: str = "", refs: Optional[List[dict]] = None,
                  execution_allowed: bool = False) -> dict:
        mod = MODULE_INDEX.get(module_id, {})
        return {
            "module": module_id,
            "module_name_cn": mod.get("name_cn"),
            "side": mod.get("side"),
            "status": status,
            "execution_allowed": execution_allowed,
            "data": data,
            "reason": reason,
            "source_refs": refs or [],
            "basis": mod.get("basis"),
            "semantics_status": SEMANTICS_STATUS,
            "semantics_note": SEMANTICS_NOTE,
        }

    # ------------------------------------------------------------ 取数原语
    def _algo(self, category: str, number: Any) -> Optional[dict]:
        key = _algo_key(category, number)
        for r in self.store.records_of("algorithm_profile"):
            if r["algorithm_key"] == key:
                return r
        return None

    def _combo(self, detector: Any, recovery: Any) -> Optional[dict]:
        for r in self.store.records_of("error_combination"):
            if (r["detector_algorithm_number"] == detector
                    and r["recovery_algorithm_number"] == recovery):
                return r
        return None

    def _route(self, route: Any, data_type: Any) -> Optional[dict]:
        for r in self.store.records_of("route_profile"):
            if r["route_algorithm_number"] == route and r["data_type"] == data_type:
                return r
        return None

    def _require_int(self, req: dict, name: str) -> Tuple[Optional[int], str]:
        v = req.get(name)
        if v is None:
            return None, f"缺少必填参数 {name}"
        if isinstance(v, bool) or not isinstance(v, int):
            return None, f"参数 {name} 必须为整数，实际 {v!r}"
        return v, ""

    # ------------------------------------------------------------ 模块实现
    def _h_overview(self, req: dict) -> dict:
        inv = self.inventory()
        caps = self.capabilities()
        data = {
            "libraries": inv,
            "module_count": len(MODULES),
            "capability_summary": {k: len(v) for k, v in caps.items()},
            "modules_ready": caps["ready"],
            "modules_partial": caps["partial"],
            "modules_data_insufficient": caps["data_insufficient"],
            "pending_items": [
                "data_type 1—4 业务语义未确认",
                "security_level 1—3 业务语义未确认",
                "历史 4 条调度的总时延与约束状态（#REF! 隔离中）",
                "网络态势库无静态来源记录，需运行时喂入",
            ],
        }
        return self._envelope("overview", "ok", data=data, refs=SOURCE_DOCS)

    def _h_comprehensive(self, req: dict) -> dict:
        rec = None
        sample_id = req.get("sample_id")
        if sample_id is not None:
            s, err = self._require_int(req, "sample_id")
            if err:
                return self._envelope("comprehensive", "rejected", reason=err)
            rec = next((r for r in self.store.records_of("data_requirement")
                        if r["sample_id"] == s), None)
            if rec is None:
                return self._envelope("comprehensive", "rejected",
                                      reason=f"输入表中不存在样本 {s}")
            data_type, sens = rec["data_type"], rec["sensitivity"]
        else:
            data_type, err1 = self._require_int(req, "data_type")
            if err1:
                return self._envelope("comprehensive", "rejected",
                                      reason="需提供 sample_id，或同时提供 data_type 与 sensitivity")
            sens = req.get("sensitivity")
            if sens is None:
                return self._envelope("comprehensive", "rejected",
                                      reason="提供 data_type 时必须同时提供 sensitivity")

        band = sensitivity_band(sens)
        if band is None:
            return self._envelope("comprehensive", "rejected",
                                  reason=f"灵敏度越界或非法: {sens!r}")

        matched = self.query.match_candidates(
            {"data_type": data_type, "sensitivity": sens},
            {"scenario_id": req.get("scenario_id")},
        )
        requirement = dict(rec) if rec else {"data_type": data_type, "sensitivity": sens}
        requirement["sensitivity_band"] = band

        if not matched.ok:
            return self._envelope(
                "comprehensive", "no_candidate",
                data={"requirement": requirement, "candidates": []},
                reason=f"{matched.reason}（对接层不回退到历史调度结果，历史事实不可执行）",
            )

        candidates = [self._compose_candidate(c, data_type, band) for c in matched.candidates]
        return self._envelope(
            "comprehensive", "partial",
            data={"requirement": requirement, "candidate_count": len(candidates),
                  "candidates": candidates},
            reason="已返回候选与可溯源分项指标；总时延与约束满足性未知，最终调度由现有适配算法判定",
            refs=[r for c in candidates for r in c.get("source_refs", [])],
        )

    def _compose_candidate(self, cand: dict, data_type: Any, band: str) -> dict:
        sel = cand.get("algorithm_selection", {})
        refs: List[dict] = []
        components: Dict[str, Any] = {}

        for field, category in (("encryption", "encryption"),
                                ("anomaly_detection", "anomaly_detection"),
                                ("anomaly_recovery", "anomaly_recovery"),
                                ("dos_detection", "dos_detection"),
                                ("routing", "routing")):
            num = sel.get(field)
            prof = self._algo(category, num)
            if prof is None:
                components[field] = {"algorithm_number": num, "available": False,
                                     "reason": "该编号在本库算法档案中不存在（数据不一致，待核验）"}
                continue
            refs.extend(prof.get("source_refs", []))
            item = {
                "algorithm_key": prof["algorithm_key"],
                "algorithm_number": num,
                "execution_delay_s": prof["execution_delay_s"],
                "available": True,
                "source_refs": prof.get("source_refs", []),
            }
            if category == "encryption":
                item["security_level"] = prof["security_level"]
            components[field] = item

        combo = self._combo(sel.get("anomaly_detection"), sel.get("anomaly_recovery"))
        if combo is not None:
            refs.extend(combo.get("source_refs", []))
            components["error_combination"] = {
                "detector_algorithm_number": combo["detector_algorithm_number"],
                "recovery_algorithm_number": combo["recovery_algorithm_number"],
                "combination_error_rate": combo["combination_error_rate"],
                "source_refs": combo.get("source_refs", []),
            }

        route = self._route(sel.get("routing"), data_type)
        if route is not None:
            refs.extend(route.get("source_refs", []))
            components["route_transmission"] = {
                "route_algorithm_number": route["route_algorithm_number"],
                "data_type": route["data_type"],
                "transmission_delay_s": route["transmission_delay_s"],
                "source_refs": route.get("source_refs", []),
            }

        return {
            "strategy_id": cand.get("strategy_id"),
            "strategy_version": cand.get("strategy_version"),
            "algorithm_selection": sel,
            "sensitivity_band": band,
            "components": components,
            "estimated_total_delay_s": None,
            "total_delay_reason": ("原表 调度结果!M 列含 #REF!，按约定不得补算，"
                                   "也不得将可计算的分项时延相加当作总时延"),
            "objective_value": None,
            "constraint_status": "unknown",
            "execution_allowed": False,
            "source_refs": refs,
        }

    def _h_routing(self, req: dict) -> dict:
        data_type, err = self._require_int(req, "data_type")
        if err:
            return self._envelope("routing", "rejected", reason=err)
        if data_type not in (1, 2, 3, 4):
            return self._envelope("routing", "rejected",
                                  reason=f"data_type 越界: {data_type}（来源表仅定义 1—4）")
        rows = [r for r in self.store.records_of("route_profile")
                if r["data_type"] == data_type]
        rows.sort(key=lambda r: r["route_algorithm_number"])
        options = []
        refs: List[dict] = []
        for r in rows:
            prof = self._algo("routing", r["route_algorithm_number"])
            refs.extend(r.get("source_refs", []))
            options.append({
                "route_algorithm_number": r["route_algorithm_number"],
                "transmission_delay_s": r["transmission_delay_s"],
                "execution_delay_s": prof["execution_delay_s"] if prof else None,
                "source_refs": r.get("source_refs", []),
            })
        if not options:
            return self._envelope("routing", "data_insufficient",
                                  data={"data_type": data_type, "options": []},
                                  reason="该数据类型无路由传输记录")
        return self._envelope(
            "routing", "ok",
            data={"data_type": data_type, "option_count": len(options), "options": options},
            reason="仅返回传输时延与算法档案；路径求解与拓扑数据不在知识库侧",
            refs=refs,
        )

    def _h_anomaly(self, req: dict) -> dict:
        det = req.get("detector_algorithm_number")
        rec = req.get("recovery_algorithm_number")
        if det is not None or rec is not None:
            d, e1 = self._require_int(req, "detector_algorithm_number") if det is not None else (None, "")
            r, e2 = self._require_int(req, "recovery_algorithm_number") if rec is not None else (None, "")
            if e1 or e2:
                return self._envelope("anomaly", "rejected", reason=e1 or e2)
            combo = self._combo(d, r)
            if combo is None:
                return self._envelope("anomaly", "data_insufficient",
                                      reason=f"检测{d}×恢复{r} 组合不存在（矩阵仅 1—3×1—3）")
            return self._envelope("anomaly", "ok", data=[{
                "detector_algorithm_number": combo["detector_algorithm_number"],
                "recovery_algorithm_number": combo["recovery_algorithm_number"],
                "combination_error_rate": combo["combination_error_rate"],
                "source_refs": combo.get("source_refs", []),
            }], refs=combo.get("source_refs", []))

        items = []
        refs: List[dict] = []
        for c in sorted(self.store.records_of("error_combination"),
                        key=lambda x: (x["detector_algorithm_number"],
                                       x["recovery_algorithm_number"])):
            refs.extend(c.get("source_refs", []))
            items.append({
                "detector_algorithm_number": c["detector_algorithm_number"],
                "recovery_algorithm_number": c["recovery_algorithm_number"],
                "combination_error_rate": c["combination_error_rate"],
                "source_refs": c.get("source_refs", []),
            })
        return self._envelope(
            "anomaly", "ok",
            data={"matrix_shape": "3x3", "item_count": len(items), "items": items},
            reason="组合误差率为检测×恢复的联合指标，不可拆成两个单算法误差相加",
            refs=refs,
        )

    def _h_adaptive_crypto(self, req: dict) -> dict:
        items = []
        refs: List[dict] = []
        profs = [r for r in self.store.records_of("algorithm_profile")
                 if r["category"] == "encryption"]
        profs.sort(key=lambda r: (r["security_level"] if r["security_level"] is not None else -1,
                                  r["algorithm_number"]))
        for p in profs:
            refs.extend(p.get("source_refs", []))
            items.append({
                "algorithm_key": p["algorithm_key"],
                "algorithm_number": p["algorithm_number"],
                "security_level": p["security_level"],
                "execution_delay_s": p["execution_delay_s"],
                "source_refs": p.get("source_refs", []),
            })
        return self._envelope(
            "adaptive_crypto", "partial",
            data={"algorithm_count": len(items), "algorithms": items,
                  "selection_rule": None},
            reason="可提供加解密算法档案与来源安全等级；'紧急标识位→等级'的映射规则未确认，不代为选择",
            refs=refs,
        )

    def _h_audit(self, req: dict) -> dict:
        allowed = {"confirmed_success", "confirmed_failure", "self_reported",
                   "not_executed", "timeout", "interrupted", "unknown"}
        status = req.get("result_status")
        if status not in allowed:
            return self._envelope("audit", "rejected",
                                  reason=f"result_status 不在白名单: {status!r}")
        out = self.query.report_outcome({
            "strategy_id": req.get("strategy_id", ""),
            "scenario_id": req.get("scenario_id", ""),
            "event_type": req.get("event_type", "other"),
            "result_status": status,
            "measured_metrics": req.get("measured_metrics"),
            "sample_id": req.get("sample_id"),
        })
        return self._envelope(
            "audit", "ok" if out.get("accepted") else "rejected",
            data=out,
            reason="审计异步落慢库，不阻塞实时链路；self_reported 不改写为 confirmed_success",
        )

    # ------------------------------------------------------------ 统一入口
    def serve(self, module_id: str, request: Optional[dict] = None) -> dict:
        request = request or {}
        if not isinstance(request, dict):
            return {"status": "rejected", "reason": "request 必须为 JSON 对象"}
        mod = MODULE_INDEX.get(module_id)
        if mod is None:
            return {"status": "rejected",
                    "reason": f"未知模块 {module_id!r}，可用模块: {[m['id'] for m in MODULES]}"}
        if mod["capability"] == "data_insufficient":
            return self._envelope(
                module_id, "data_insufficient",
                data={"available": False, "missing": mod.get("missing", [])},
                reason="该模块所需来源记录当前不在知识库中；不编造数值，待来源补录后开放",
            )
        handler = self._handlers.get(module_id)
        if handler is None:
            return self._envelope(module_id, "rejected", reason="模块暂无实现")
        return handler(request)
