"""真实数据集加载：把 Excel 来源记录转成与 demo 数据集完全同构的 dict。

与 ``demo_fixture.load_demo_dataset()`` 同构，供调度引擎与大屏直接消费：
顶层键 scenario_id / topology_version / algorithm_profiles / error_combinations /
route_profiles / requirements / decisions / scenario / demo_records_count。

边界（对齐 AGENTS(4).MD 第 1 节与契约 L0-6）：
  - decisions 来自调度结果 4 行真实数据，``constraint_status="unknown"``、
    ``source_kind="excel"``，record_id 溯源到工作表与行号；
  - 历史调度结果永不可当可执行候选，只作对比基线；
  - ``objective_value`` 是历史目标函数值（仅对比，不得与适配层加权评分混算）；
  - 源表未记录路径候选，``routes`` 以 ``a->b`` 占位并在备注标明，不冒充源表事实；
  - 数据源缺失时返回带 ``degraded`` 标记的空同构结构，不伪造数值与哈希。
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from .demo_fixture import make_realtime_state
from .demo_topology import build_topology
from .importer import ExcelImporter, resolve_source, SCHEMA_LOGIC_NAME
from .schemas import SCHEMA_VERSION

SCENARIO_ID = "demo-ieee33-50"
TOPOLOGY_VERSION = "tv-demo-50-001"


def _importer() -> ExcelImporter:
    # 传入逻辑文件名；内部按 resolve_source 三级定位真实落盘文件
    return ExcelImporter("副本输入数据.xlsx", "综合调度_算法量化指标汇总.xlsx")


def _profile_index(records: List[dict]) -> Dict[str, dict]:
    idx: Dict[str, dict] = {}
    for r in records:
        if r["record_type"] == "algorithm_profile":
            idx[r["algorithm_key"]] = r
    return idx


def _requirement_dicts(records: List[dict]) -> List[dict]:
    out: List[dict] = []
    for r in records:
        if r["record_type"] != "data_requirement":
            continue
        out.append({
            "sample_id": r["sample_id"],
            "data_type": r["data_type"],
            "max_delay_s": r["max_delay_s"],
            "max_error_rate": r["max_error_rate"],
            "min_security_level": r["min_security_level"],
            "sensitivity": r["sensitivity"],
            "band": r.get("sensitivity_band"),
            "sensitivity_band": r.get("sensitivity_band"),
        })
    out.sort(key=lambda x: x["sample_id"])
    return out


def _algorithm_dicts(records: List[dict]) -> List[dict]:
    out: List[dict] = []
    for r in records:
        if r["record_type"] != "algorithm_profile":
            continue
        out.append({
            "category": r["category"],
            "number": r["algorithm_number"],
            "name": r.get("source_algorithm_label") or f"{r['category']}{r['algorithm_number']}",
            "execution_delay_s": r["execution_delay_s"],
            "security_level": r["security_level"],
        })
    return out


def _error_dicts(records: List[dict]) -> List[dict]:
    out: List[dict] = []
    for r in records:
        if r["record_type"] != "error_combination":
            continue
        out.append({
            "detector_no": r["detector_algorithm_number"],
            "recovery_no": r["recovery_algorithm_number"],
            "joint_error_rate": r["combination_error_rate"],
            "detector_algorithm_number": r["detector_algorithm_number"],
            "recovery_algorithm_number": r["recovery_algorithm_number"],
            "combination_error_rate": r["combination_error_rate"],
        })
    return out


def _route_dicts(records: List[dict]) -> List[dict]:
    out: List[dict] = []
    for r in records:
        if r["record_type"] != "route_profile":
            continue
        out.append({
            "route_algorithm_number": r["route_algorithm_number"],
            "data_type": r["data_type"],
            "transmission_delay_s": r["transmission_delay_s"],
        })
    return out


def _decision_dicts(records: List[dict], profiles: Dict[str, dict]) -> List[dict]:
    out: List[dict] = []
    for r in records:
        if r["record_type"] != "strategy_record":
            continue
        sel = r["algorithm_selection"]
        enc_no = sel["encryption"]
        prof = profiles.get(f"encryption:{enc_no}")
        exec_delay = prof["execution_delay_s"] if prof else None
        ref = (r.get("source_refs") or [{}])[0]
        cell_range = ref.get("cell_range", "")
        out.append({
            "record_id": f"excel:调度结果:{cell_range or 'sample'}#sample{r['sample_id']}",
            "requirement_id": r["sample_id"],
            "routes": "a->b",  # 源表未记录路径候选，占位；不冒充源表事实
            "node_sequence": ["a", "b"],
            "encryption_no": enc_no,
            "execution_delay_s": exec_delay,
            "transmission_delay_s": r["transmission_delay_s"],
            "error_rate": r["combination_error_rate"],
            "objective_value": r["objective_value"],  # 历史目标函数值，仅对比
            "scenario_id": SCENARIO_ID,
            "topology_version": TOPOLOGY_VERSION,
            "source_kind": "excel",
            "constraint_status": "unknown",
            "reference_objective_value": r["objective_value"],
            "importance_score": r.get("importance_score"),  # ≠ sensitivity，独立字段
        })
    out.sort(key=lambda x: x["requirement_id"])
    return out


def _scenario(decisions: List[dict]) -> dict:
    topology = build_topology(50)
    return {
        "topology": topology,
        "history_data": {"decisions": decisions, "history_events": []},
        "realtime_state": make_realtime_state(topology),
    }


def load_real_dataset() -> Dict[str, Any]:
    """加载真实 Excel 数据集；缺源时返回带 degraded 的空同构结构。"""
    imp = _importer()
    res = imp.run()

    if res.degraded:
        empty: Dict[str, Any] = {
            "scenario_id": SCENARIO_ID,
            "topology_version": TOPOLOGY_VERSION,
            "algorithm_profiles": [],
            "error_combinations": [],
            "route_profiles": [],
            "requirements": [],
            "decisions": [],
            "scenario": _scenario([]),
            "demo_records_count": 0,
            "degraded": res.degraded,
        }
        return empty

    profiles = _profile_index(res.records)
    requirements = _requirement_dicts(res.records)
    algorithm_profiles = _algorithm_dicts(res.records)
    error_combinations = _error_dicts(res.records)
    route_profiles = _route_dicts(res.records)
    decisions = _decision_dicts(res.records, profiles)

    return {
        "scenario_id": SCENARIO_ID,
        "topology_version": TOPOLOGY_VERSION,
        "algorithm_profiles": algorithm_profiles,
        "error_combinations": error_combinations,
        "route_profiles": route_profiles,
        "requirements": requirements,
        "decisions": decisions,
        "scenario": _scenario(decisions),
        "demo_records_count": 0,
        "source_hashes": res.source_hashes,
        "import_errors": res.errors,
    }


def schema_available() -> bool:
    """Schema(1).jsonl 是否可定位（供测试决定 real/fixture 模式）。"""
    return resolve_source(SCHEMA_LOGIC_NAME)["found"]
