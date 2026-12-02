"""synthetic 演示夹具：只服务场景拓扑、肉鸽生成、攻击注入与链路演示。

边界（对齐 AGENTS(4).MD 与契约 L0-6 A7）：
  - 本模块产出的全部记录 ``source_kind="synthetic"``、``source_name="demo:<用途>"``；
  - **绝不写 sha256、绝不写 Excel 行号**；不混入来源存量（inventory 单列 demo_records）；
  - 真实需求 / 算法 / 误差组合 / 路由传输记录一律来自 Excel，由 dataset_loader 提供；
  - 历史固化方案（decisions）仅作重演与对比基线，不可当可执行候选。

稳定入口（其他分片直接 import，签名不许改）：
  - ``load_demo_dataset() -> dict``
  - ``build_demo_store() -> KnowledgeStore``
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from .demo_topology import build_topology
from .schemas import SCHEMA_VERSION
from .store import KnowledgeStore

SCENARIO_ID = "demo-ieee33-50"
TOPOLOGY_VERSION = "tv-demo-50-001"

# 固定回归锚点（与真实矩阵口径一致，仅作演示断言用）
ANCHOR_ERROR_RATE = 0.045872      # 检测2 × 恢复3
ANCHOR_TRANSMISSION_DELAY = 0.02900706  # 路由3 × 类型2


def _synth_ref(usage: str) -> List[dict]:
    """synthetic 来源引用：无 sha256、无单元格行号。"""
    return [{"source_kind": "synthetic", "source_name": f"demo:{usage}"}]


def _requirements() -> List[dict]:
    """100 条合成需求：sample_id 0–99，四类 data_type 覆盖，band 由 sensitivity 推出。"""
    out: List[dict] = []
    for i in range(100):
        data_type = (i % 4) + 1
        sensitivity = round(((i * 13) % 100) / 100, 2)
        # 确定性约束值（演示用，业务语义未确认，端点归属标 proposed）
        max_delay_s = round(0.02 + (i % 5) * 0.01, 4)
        max_error_rate = round(0.01 + (i % 4) * 0.01, 4)
        min_security_level = 1 + (i % 3)
        band = _band_of(sensitivity)
        out.append({
            "sample_id": i,
            "data_type": data_type,
            "max_delay_s": max_delay_s,
            "max_error_rate": max_error_rate,
            "min_security_level": min_security_level,
            "sensitivity": sensitivity,
            "band": band,
            "sensitivity_band": band,
            "band_status": "proposed",
        })
    return out


def _band_of(s: float) -> Optional[str]:
    from .importer import sensitivity_band
    return sensitivity_band(s)


def _algorithm_profiles() -> List[dict]:
    """21 条正规算法 + 1 条 synthetic 明文基线 enc_plain，加密候选合计 10。"""
    out: List[dict] = []
    # encryption 1–9：安全等级 1/1/1/2/2/2/3/3/3
    enc_levels = [1, 1, 1, 2, 2, 2, 3, 3, 3]
    for n in range(1, 10):
        out.append({
            "category": "encryption", "number": n,
            "name": f"加密算法{n}", "execution_delay_s": round(0.1 + n * 0.02, 6),
            "security_level": enc_levels[n - 1],
        })
    # 其余四类各 3 条，无安全等级
    for category, label in (("anomaly_detection", "异常检测"),
                            ("anomaly_recovery", "异常恢复"),
                            ("dos_detection", "DoS检测"),
                            ("routing", "路由调度")):
        for n in range(1, 4):
            out.append({
                "category": category, "number": n,
                "name": f"{label}{n}", "execution_delay_s": round(0.001 + n * 0.0002, 6),
                "security_level": None,
            })
    # synthetic 明文基线：代表“不加密/明文传输”，不参与真实源表语义
    out.append({
        "category": "encryption", "number": 0, "name": "enc_plain",
        "execution_delay_s": 0.0, "security_level": 0,
        "is_plain_baseline": True,
    })
    return out


def _error_combinations() -> List[dict]:
    """9 条检测×恢复联合误差率；锚点 检测2×恢复3 = 0.045872。"""
    out: List[dict] = []
    for d in range(1, 4):
        for r in range(1, 4):
            rate = ANCHOR_ERROR_RATE if (d, r) == (2, 3) else round(0.046 + d * 0.0005 + r * 0.0003, 6)
            out.append({
                "detector_no": d, "recovery_no": r, "joint_error_rate": rate,
                # 落库兼容字段
                "detector_algorithm_number": d,
                "recovery_algorithm_number": r,
                "combination_error_rate": rate,
            })
    return out


def _route_profiles() -> List[dict]:
    """12 条路由×类型传输时延；锚点 路由3×类型2 = 0.02900706。"""
    out: List[dict] = []
    for route in range(1, 4):
        for dt in range(1, 5):
            delay = ANCHOR_TRANSMISSION_DELAY if (route, dt) == (3, 2) \
                else round(0.015 + route * 0.004 + dt * 0.002, 8)
            out.append({
                "route_algorithm_number": route, "data_type": dt,
                "transmission_delay_s": delay,
            })
    return out


def _decisions() -> List[dict]:
    """4 条已固化历史调度方案（synthetic），覆盖 a->b 与 a->c->b、不同加密号。"""
    rows = [
        {"record_id": "DEC-1", "requirement_id": 76, "routes": "a->b",
         "node_sequence": ["a", "b"], "encryption_no": 6,
         "execution_delay_s": 0.115772, "transmission_delay_s": 0.02900706,
         "error_rate": ANCHOR_ERROR_RATE, "objective_value": 0.41},
        {"record_id": "DEC-2", "requirement_id": 20, "routes": "a->c->b",
         "node_sequence": ["a", "c", "b"], "encryption_no": 2,
         "execution_delay_s": 0.328448, "transmission_delay_s": 0.0312,
         "error_rate": 0.046998, "objective_value": 0.44},
        {"record_id": "DEC-3", "requirement_id": 10, "routes": "a->b",
         "node_sequence": ["a", "b"], "encryption_no": 9,
         "execution_delay_s": 0.477982, "transmission_delay_s": 0.0274,
         "error_rate": 0.046478, "objective_value": 0.39},
        {"record_id": "DEC-4", "requirement_id": 55, "routes": "a->c->b",
         "node_sequence": ["a", "c", "b"], "encryption_no": 1,
         "execution_delay_s": 0.169828, "transmission_delay_s": 0.0331,
         "error_rate": 0.046892, "objective_value": 0.46},
    ]
    for row in rows:
        row.update({
            "scenario_id": SCENARIO_ID,
            "topology_version": TOPOLOGY_VERSION,
            "source_kind": "synthetic",
            "constraint_status": "unknown",
        })
    return rows


def make_realtime_state(topology: dict) -> dict:
    """由拓扑生成确定性实时快照：节点负载 / 链路时延 / 链路误码（演示时序）。"""
    loads: Dict[str, float] = {}
    delays: Dict[str, float] = {}
    errors: Dict[str, float] = {}
    for idx, node in enumerate(topology["nodes"]):
        loads[node["node_id"]] = round(((idx * 37) % 100) / 100, 3)
    for idx, edge in enumerate(topology["edges"]):
        key = f"{edge['u']}->{edge['v']}"
        delays[key] = round(edge["base_delay_ms"] + (idx % 3) * 0.5, 4)
        errors[key] = round(((idx * 13) % 100) / 1000, 4)
    return {
        "snapshot_at": "demo-snapshot-001",
        "node_loads": loads,
        "link_delays": delays,
        "link_errors": errors,
    }


def _scenario() -> dict:
    topology = build_topology(50)
    decisions = _decisions()
    return {
        "topology": topology,
        "history_data": {"decisions": decisions, "history_events": []},
        "realtime_state": make_realtime_state(topology),
    }


def load_demo_dataset() -> Dict[str, Any]:
    """返回与真实数据集同构的 synthetic 演示数据集。

    顶层键固定：scenario_id、topology_version、algorithm_profiles、error_combinations、
    route_profiles、requirements、decisions、scenario、demo_records_count。
    """
    requirements = _requirements()
    algorithm_profiles = _algorithm_profiles()
    error_combinations = _error_combinations()
    route_profiles = _route_profiles()
    decisions = _decisions()
    scenario = _scenario()

    demo_records_count = (len(requirements) + len(algorithm_profiles)
                          + len(error_combinations) + len(route_profiles)
                          + len(decisions))
    return {
        "scenario_id": SCENARIO_ID,
        "topology_version": TOPOLOGY_VERSION,
        "algorithm_profiles": algorithm_profiles,
        "error_combinations": error_combinations,
        "route_profiles": route_profiles,
        "requirements": requirements,
        "decisions": decisions,
        "scenario": scenario,
        "demo_records_count": demo_records_count,
    }


# ---------- 落库转换 ----------

def _to_store_records(dataset: Dict[str, Any]) -> List[dict]:
    """把数据集各列表转成慢库记录；全部标 synthetic，无 sha256、无 Excel 行号。"""
    records: List[dict] = []

    for req in dataset["requirements"]:
        records.append({
            "record_type": "data_requirement",
            "schema_version": SCHEMA_VERSION,
            "source_kind": "synthetic",
            "source_refs": _synth_ref("requirement"),
            "sample_id": req["sample_id"],
            "data_type": req["data_type"],
            "max_delay_s": req["max_delay_s"],
            "max_error_rate": req["max_error_rate"],
            "min_security_level": req["min_security_level"],
            "sensitivity": req["sensitivity"],
            "sensitivity_band": req["sensitivity_band"],
        })

    for prof in dataset["algorithm_profiles"]:
        number = prof["number"]
        records.append({
            "record_type": "algorithm_profile",
            "schema_version": SCHEMA_VERSION,
            "source_kind": "synthetic",
            "source_refs": _synth_ref("algorithm_profile"),
            "algorithm_key": f"{prof['category']}:{number}",
            "category": prof["category"],
            "algorithm_number": number,
            "number": number,
            "name": prof["name"],
            "execution_delay_s": prof["execution_delay_s"],
            "security_level": prof["security_level"],
        })

    for combo in dataset["error_combinations"]:
        records.append({
            "record_type": "error_combination",
            "schema_version": SCHEMA_VERSION,
            "source_kind": "synthetic",
            "source_refs": _synth_ref("error_combination"),
            "detector_algorithm_number": combo["detector_algorithm_number"],
            "recovery_algorithm_number": combo["recovery_algorithm_number"],
            "combination_error_rate": combo["combination_error_rate"],
        })

    for route in dataset["route_profiles"]:
        records.append({
            "record_type": "route_profile",
            "schema_version": SCHEMA_VERSION,
            "source_kind": "synthetic",
            "source_refs": _synth_ref("route_profile"),
            "route_algorithm_number": route["route_algorithm_number"],
            "data_type": route["data_type"],
            "transmission_delay_s": route["transmission_delay_s"],
        })

    for dec in dataset["decisions"]:
        records.append({
            "record_type": "strategy_record",
            "schema_version": SCHEMA_VERSION,
            "source_kind": "synthetic",
            "source_refs": _synth_ref("decision"),
            "sample_id": dec["requirement_id"],
            "data_type": 2,
            "importance_score": None,
            "max_delay_s": None,
            "max_error_rate": None,
            "min_security_level": None,
            "algorithm_selection": {
                "encryption": dec["encryption_no"],
                "anomaly_detection": 2,
                "anomaly_recovery": 3,
                "dos_detection": 2,
                "routing": 3,
            },
            "transmission_delay_s": dec["transmission_delay_s"],
            "estimated_total_delay_s": None,
            "combination_error_rate": dec["error_rate"],
            "selected_security_level": None,
            "objective_value": dec["objective_value"],
            "constraint_status": "unknown",
            "verification_status": "needs_review",
            "source_combination_text": dec["routes"],
            "formula_issues": [],
            "record_id": dec["record_id"],
            "routes": dec["routes"],
            "node_sequence": dec["node_sequence"],
            "execution_delay_s": dec["execution_delay_s"],
            "error_rate": dec["error_rate"],
            "scenario_id": dec["scenario_id"],
            "topology_version": dec["topology_version"],
        })

    # 50 节点演示场景登记（scenario_profile）；业务字段为演示占位，待业务方确认，不冒充真实设备/安全区。
    records.append({
        "record_type": "scenario_profile",
        "schema_version": SCHEMA_VERSION,
        "source_kind": "synthetic",
        "source_refs": _synth_ref("scenario"),
        "scenario_id": dataset["scenario_id"],
        "business_type": "demo-演示综合调度场景",
        "device_type": "demo-占位终端设备",
        "security_zone": "demo-未划分安全区",
        "critical_control_data": False,
        "allowed_channel_ids": [],
        "allowed_algorithm_keys": [],
        "max_delay_s": None,
        "risk_notes": "演示场景占位配置；业务类型/设备清单/安全区均待业务方确认，不作真实推断",
    })

    return records


def build_demo_store() -> KnowledgeStore:
    """把 synthetic 记录灌入慢库，并走正常状态机到 approved（仅演示候选）。"""
    dataset = load_demo_dataset()
    store = KnowledgeStore()
    store.load_records(_to_store_records(dataset))

    # 演示候选：样本76、类型2、高灵敏度；走 candidate -> validated -> approved
    store.register_candidate(
        "S-DEMO-76",
        {"encryption": 6, "anomaly_detection": 2, "anomaly_recovery": 3,
         "dos_detection": 2, "routing": 3},
        data_types=[2], bands=["high"],
        scenario_ids=[SCENARIO_ID],
        evidence_ids=["EV-DEMO-1", "EV-DEMO-2"],
    )
    store.transition("S-DEMO-76", "validated", evidence_ids=["EV-DEMO-1", "EV-DEMO-2"])
    store.transition("S-DEMO-76", "approved", approval_ref="APR-DEMO")
    return store
