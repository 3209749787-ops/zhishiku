"""综合调度适配层引擎：路径选择 × 加解密方式 联合枚举、约束过滤、评分排序与方案对比。

═══════════════════════════════════════════════════════════════════════
边界声明（依据 AGENTS(4).MD 第 1 节，硬约束，不得突破）
───────────────────────────────────────────────────────────────────────
1. 本模块**不修改、不重写、不复现既有综合调度算法的目标函数、决策变量含义与
   优化逻辑**；知识库侧只提供有来源的候选策略、历史性能、适用约束与回退信息。
2. 字段语义拆分（两者**不得混算**）：
   - `objective_value`：本适配层自有的加权评分（自有权重，公式见 score_options，
     可人工复算），仅用于候选排序，**不是**既有目标函数值；
   - `reference_objective_value`：历史调度结果里记录的目标函数值，仅作对比展示，
     不得与适配层评分比较大小、不得声称等价。
3. 真正的优化求解走外部「综合调度算法」（王博多目标整数规划，已接入
   wang_dispatcher.WangDispatcher）。本模块留 `ExternalDispatcher` 接口与契约；
   未注入 dispatcher 时由 `PlaceholderDispatcher` 占位，响应 `solver="placeholder"`，
   界面据此标注「占位求解器，非最终算法」；注入真实 dispatcher 且求解成功时
   solver="wang-pulp"，外部算法决策写入 external_decision。
═══════════════════════════════════════════════════════════════════════

数据口径：
  - execution_delay_s 取自加密 profile；transmission_delay_s 取自 route_profile
    （route_algorithm_number × data_type）；error_rate 取自 error_combination 的
    detector × recovery 联合误差，禁止把两个单算法误差相加。
  - execution_delay_s 与 transmission_delay_s 非同源，永不互替、永不相加冒充总时延；
    无来源量保持 null 并进入 null_fields。
  - 历史 decisions / strategy_record（调度结果 4 行，M/Q 列 #REF!、约束 unknown）永不可
    当可执行候选，只能作对比基线，对比 confidence 不得为 high。
  - `execution_allowed` 恒为 false：引擎只给方案与分项出处，不直接执行任何策略。

数据集形态兼容：
  - dict 形态（dataset_loader / demo_fixture 同构）：algorithm_profiles /
    error_combinations / route_profiles / requirements / decisions；
  - 慢库形态（KnowledgeStore）：records_of(record_type) 记录列表。
"""
from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

# ---------------------------------------------------------------------------
# 常量与默认值
# ---------------------------------------------------------------------------

DEFAULT_WEIGHTS: Dict[str, float] = {"delay": 0.5, "error": 0.3, "security": 0.2}

# 约束淘汰原因枚举（契约冻结，不得新增同义别名）
REJECT_DELAY = "delay_exceeded"
REJECT_ERROR = "error_exceeded"
REJECT_SECURITY = "security_insufficient"
REJECT_SOURCE = "source_missing"
REJECT_REASONS = {REJECT_DELAY, REJECT_ERROR, REJECT_SECURITY, REJECT_SOURCE}

# 重演策略模式
MODE_AUTO = "auto"
MODE_REPLAY = "replay"
MODE_RESOLVE = "resolve"

# 综合调度算法自身运行时间（秒），与王博 dispatch.py 的 t_dispatch = 0.03 同源。
# 五维全枚举的总时延口径 = 五环执行时延 + 传输时延 + 本调度耗时，用于对齐
# multi_object 的时延约束 x1@t1+...+z@t_transfer+t_dispatch <= a。
_T_DISPATCH_S = 0.03

# 模块级三级缓存（进程内；测试可用 reset_caches 清空）
_ENUM_MEMO: Dict[str, dict] = {}            # 三级加速(a)：枚举/过滤/打分记忆化
_TOPO_CACHE: Dict[str, dict] = {}           # 三级加速(b)：按 topology_version 的短路候选缓存
_SOLVED_BASELINE: Dict[str, dict] = {}      # 重演基线：本次求解已批准决策（进程内）
_REPLAY_INDEX: Dict[str, List[str]] = {}    # 三级加速(c)：批量重演索引（sample_id -> hash）
_COLD_TIMING: Dict[str, float] = {}         # 冷跑总耗时登记（供 speedup 对比）
_DATASET_CACHE: Dict[str, Tuple[Any, str]] = {}  # 数据集加载缓存：指纹 -> (dataset, source_kind)


# ---------------------------------------------------------------------------
# 外部求解派发接口（已接入王博算法 wang_dispatcher.WangDispatcher；未注入时占位）
# ---------------------------------------------------------------------------

class ExternalDispatcher:
    """外部综合调度算法派发接口。

    契约（接入真实外部算法时遵守）：
      输入：
        requirement  : 需求约束 dict（data_type / max_delay_s / max_error_rate /
                       min_security_level / sensitivity）
        candidates   : 适配层枚举出的候选列表（含分项指标与出处）
        constraints  : 限值 dict
        weights      : 权重 dict
        timeout_s    : 超时秒数；超时按失败回退处理，不得阻塞实时链路
      输出 dict：
        status            : "selected" | "failed"
        decision          : 外部选定的决策（路径/加密等），失败为 None
        external_objective: 外部算法目标函数值，失败为 None
        solver            : 求解器标识
      失败回退：实现不得抛异常穿透；返回 status="failed"，适配层继续用占位排序，
                execution_allowed 恒 false。
    """

    def dispatch(self, requirement: dict, candidates: List[dict],
                 constraints: dict, weights: dict,
                 timeout_s: float = 5.0) -> Dict[str, Any]:
        raise NotImplementedError("外部综合调度算法未接入")


class PlaceholderDispatcher(ExternalDispatcher):
    """占位求解器：未接入外部算法时使用，明确标注非最终算法。"""

    def dispatch(self, requirement: dict, candidates: List[dict],
                 constraints: dict, weights: dict,
                 timeout_s: float = 5.0) -> Dict[str, Any]:
        return {
            "status": "failed",
            "decision": None,
            "external_objective": None,
            "solver": "placeholder",
            "note": "占位求解器，非最终算法；外部综合调度算法未接入",
        }


# ---------------------------------------------------------------------------
# 数据集归一化（dict 同构形态 / 慢库 KnowledgeStore 双兼容）
# ---------------------------------------------------------------------------

def _dict_list(dataset: Any, *aliases: str) -> List[dict]:
    """从 dict 形态按别名顺序取第一个非空列表。"""
    if not isinstance(dataset, dict):
        return []
    for a in aliases:
        v = dataset.get(a)
        if v:
            return list(v)
    return []


def _store_records(dataset: Any, record_type: str) -> List[dict]:
    if dataset is None:
        return []
    if hasattr(dataset, "records_of"):
        try:
            return list(dataset.records_of(record_type))
        except Exception:  # noqa: BLE001
            return []
    return []


def _dataset_meta(dataset: Any, key: str, default: Any = None) -> Any:
    if isinstance(dataset, dict):
        return dataset.get(key, default)
    return default


def _requirements_index(dataset: Any) -> Dict[Any, dict]:
    """sample_id -> requirement dict（dict 形态 requirements；慢库 data_requirement）。"""
    idx: Dict[Any, dict] = {}
    raw = _dict_list(dataset, "requirements", "data_requirement")
    if not raw:
        raw = _store_records(dataset, "data_requirement")
    for r in raw:
        sid = r.get("sample_id")
        if sid is not None:
            idx[sid] = r
    return idx


def _source_fingerprint() -> str:
    """只读目录项构造数据源指纹（stat-only，不打开文件内容）。

    指纹 = 三个逻辑源 resolve 后的实际路径 + ``mtime_ns`` + ``st_size``，拼接后取
    SHA256 摘要。

    选 mtime/size 而非内容 SHA256 的理由：回放（replay）热跑每次都要重算指纹，
    若按内容哈希，每次都得重新打开并通读两份 Excel，省不下 I/O，与数据集缓存目的
    相悖；``mtime_ns + size`` 只需目录项 stat，开销可忽略，足以识别正常编辑/替换/
    覆盖。内容完整性仍由 importer 自身的 source_hashes(SHA256) 负责，此处不重复算。
    源定位不可用（micro 回退）时用静态指纹 ``"micro-static"``，micro 数据集为常量。
    """
    try:
        from power_kb.importer import (  # type: ignore
            _candidate_paths, INPUT_LOGIC_NAME, ALGO_LOGIC_NAME, SCHEMA_LOGIC_NAME,
        )
    except Exception:  # noqa: BLE001
        try:
            from importer import (  # type: ignore
                _candidate_paths, INPUT_LOGIC_NAME, ALGO_LOGIC_NAME, SCHEMA_LOGIC_NAME,
            )
        except Exception:  # noqa: BLE001
            return "micro-static"

    parts: List[str] = []
    for name in (INPUT_LOGIC_NAME, ALGO_LOGIC_NAME, SCHEMA_LOGIC_NAME):
        resolved: Optional[Path] = None
        for cand in _candidate_paths(name):
            try:
                if cand.is_file():
                    resolved = cand
                    break
            except Exception:  # noqa: BLE001
                continue
        if resolved is None:
            parts.append(f"{name}|missing|0|0")
            continue
        try:
            st = resolved.stat()
            parts.append(f"{name}|{resolved}|{st.st_mtime_ns}|{st.st_size}")
        except Exception:  # noqa: BLE001
            parts.append(f"{name}|{resolved}|stat-fail|0")
    digest = hashlib.sha256(";".join(parts).encode("utf-8")).hexdigest()[:16]
    return f"stat:{digest}"


def _load_dataset() -> Tuple[Any, str]:
    """装载数据集（带进程内加载缓存，见 ``_DATASET_CACHE``）。

    命中指纹即复用已解析 dataset，不再重读 Excel；源文件 stat 变化导致指纹改变才
    重读。``reset_caches()`` 一并清空本缓存。
    返回 (dataset, source_kind)：source_kind ∈ {"real", "micro"}。
    """
    fingerprint = _source_fingerprint()
    cached = _DATASET_CACHE.get(fingerprint)
    if cached is not None:
        return cached
    dataset, kind = _do_load_dataset()
    _DATASET_CACHE[fingerprint] = (dataset, kind)
    return dataset, kind


def _do_load_dataset() -> Tuple[Any, str]:
    """实际装载：优先 dataset_loader.load_real_dataset；缺失时回退 micro-dataset。"""
    try:
        from dataset_loader import load_real_dataset  # type: ignore

        return load_real_dataset(), "real"
    except Exception:  # noqa: BLE001
        pass
    try:
        from power_kb.dataset_loader import load_real_dataset  # type: ignore

        return load_real_dataset(), "real"
    except Exception:  # noqa: BLE001
        return _micro_dataset(), "micro"


def _band(sensitivity: Any) -> Optional[str]:
    """灵敏度分级：low[0,0.3) / medium[0.3,0.7) / high[0.7,1]（与 importer 口径一致）。"""
    if sensitivity is None or isinstance(sensitivity, bool):
        return None
    if not isinstance(sensitivity, (int, float)):
        return None
    if isinstance(sensitivity, float) and (sensitivity != sensitivity or
                                          sensitivity in (float("inf"), float("-inf"))):
        return None
    if 0.0 <= sensitivity < 0.3:
        return "low"
    if 0.3 <= sensitivity < 0.7:
        return "medium"
    if 0.7 <= sensitivity <= 1.0:
        return "high"
    return None


# ---------------------------------------------------------------------------
# 自带 micro-dataset（仅在 dataset_loader 分片未交付时跑通引擎单测用）
#
# 数值对齐 L0-6 实测基线：9 条加密执行时延/安全等级、3×3 联合误差、3×4 传输时延、
# 4 行历史调度结果（reference_objective_value）。不含 sha256，不写 Excel 行号。
# 结构与 dataset_loader / demo_fixture 同构。
# ---------------------------------------------------------------------------

def _micro_dataset() -> dict:
    enc_rows = [
        (1, 0.169828, 1), (2, 0.328448, 3), (3, 0.378262, 2),
        (4, 0.273172, 2), (5, 0.106071, 3), (6, 0.115772, 1),
        (7, 0.135085, 3), (8, 7.880976, 1), (9, 0.477982, 2),
    ]
    algorithm_profiles = [
        {"category": "encryption", "number": n, "name": f"enc-{n}",
         "execution_delay_s": delay, "security_level": sec}
        for n, delay, sec in enc_rows
    ]

    route_rows = {
        1: [0.01573367, 0.01647572, 0.02226816, 0.02948417],
        2: [0.01490314, 0.02947122, 0.02541672, 0.02906765],
        3: [0.02564736, 0.02900706, 0.02822911, 0.01571977],
    }
    route_profiles: List[dict] = []
    for rno, row in route_rows.items():
        for dt, val in enumerate(row, start=1):
            route_profiles.append({"route_algorithm_number": rno, "data_type": dt,
                                   "transmission_delay_s": val})

    combo_grid = {
        (1, 1): 0.046892, (1, 2): 0.046222, (1, 3): 0.047012,
        (2, 1): 0.046392, (2, 2): 0.046998, (2, 3): 0.045872,
        (3, 1): 0.047092, (3, 2): 0.046287, (3, 3): 0.046478,
    }
    error_combinations = [
        {"detector_algorithm_number": d, "recovery_algorithm_number": r,
         "combination_error_rate": v}
        for (d, r), v in combo_grid.items()
    ]

    requirements = [
        {"sample_id": 76, "data_type": 2, "max_delay_s": 1.154,
         "max_error_rate": 0.067, "min_security_level": 1, "sensitivity": 0.75},
        {"sample_id": 32, "data_type": 3, "max_delay_s": 1.163,
         "max_error_rate": 0.064, "min_security_level": 1, "sensitivity": 0.756},
        {"sample_id": 84, "data_type": 1, "max_delay_s": 1.103,
         "max_error_rate": 0.068, "min_security_level": 1, "sensitivity": 0.564},
        {"sample_id": 90, "data_type": 4, "max_delay_s": 1.49,
         "max_error_rate": 0.059, "min_security_level": 1, "sensitivity": 0.687},
    ]

    decisions = [
        {"record_id": "hist-84", "requirement_id": 84, "routes": "a->b",
         "node_sequence": ["a", "b"], "encryption_no": 6,
         "transmission_delay_s": 0.01490314, "error_rate": 0.045872,
         "reference_objective_value": 0.82142317, "constraint_status": "unknown"},
        {"record_id": "hist-76", "requirement_id": 76, "routes": "a->b",
         "node_sequence": ["a", "b"], "encryption_no": 6,
         "transmission_delay_s": 0.02900706, "error_rate": 0.045872,
         "reference_objective_value": 1.05185978, "constraint_status": "unknown"},
        {"record_id": "hist-32", "requirement_id": 32, "routes": "a->c->b",
         "node_sequence": ["a", "c", "b"], "encryption_no": 6,
         "transmission_delay_s": 0.02822911, "error_rate": 0.045872,
         "reference_objective_value": 0.99850621, "constraint_status": "unknown"},
        {"record_id": "hist-90", "requirement_id": 90, "routes": "a->c->b",
         "node_sequence": ["a", "c", "b"], "encryption_no": 6,
         "transmission_delay_s": 0.01571977, "error_rate": 0.045872,
         "reference_objective_value": 0.1405874, "constraint_status": "unknown"},
    ]

    return {
        "scenario_id": "demo-ieee33-50",
        "topology_version": "demo-topo-v1",
        "algorithm_profiles": algorithm_profiles,
        "error_combinations": error_combinations,
        "route_profiles": route_profiles,
        "requirements": requirements,
        "decisions": decisions,
        "defaults": {"anomaly_detection": 2, "anomaly_recovery": 3},
    }


# ---------------------------------------------------------------------------
# 内部取数原语（归一化到引擎内部字段）
# ---------------------------------------------------------------------------

def _iter_encryption(dataset: Any, include_plain: bool = False) -> List[dict]:
    """全部加密候选（归一化）。

    默认仅取 category=encryption 的档案（真实 9 条，数量按实际档案，不硬编码）；
    `include_plain=True` 时追加 1 条标注 synthetic 的「明文/不加密」基线 enc_plain。
    数据集显式登记的 encryption_extra 一并纳入。
    """
    raw = _dict_list(dataset, "algorithm_profiles", "algorithm_profile")
    if not raw:
        raw = _store_records(dataset, "algorithm_profile")

    profs: List[dict] = []
    for p in raw:
        if p.get("category") != "encryption":
            continue
        number = p.get("algorithm_number", p.get("number"))
        name = p.get("algorithm_name", p.get("name"))
        profs.append({
            "algorithm_number": number,
            "algorithm_name": name,
            "algorithm_key": p.get("algorithm_key") or f"encryption:{number}",
            "execution_delay_s": p.get("execution_delay_s"),
            "security_level": p.get("security_level"),
            "synthetic": bool(p.get("is_plain_baseline", False)),
        })

    extras = list(_dataset_meta(dataset, "encryption_extra", []) or [])
    for p in extras:
        number = p.get("algorithm_number", p.get("number"))
        profs.append({
            "algorithm_number": number,
            "algorithm_name": p.get("algorithm_name", p.get("name")),
            "algorithm_key": p.get("algorithm_key") or f"encryption:{number}",
            "execution_delay_s": p.get("execution_delay_s"),
            "security_level": p.get("security_level"),
            "synthetic": True,
        })

    if include_plain:
        profs.append({
            "algorithm_number": 0,
            "algorithm_name": "enc_plain",
            "algorithm_key": "encryption:plain",
            "execution_delay_s": 0.0,
            "security_level": 1,
            "synthetic": True,
        })
    return profs


def _iter_category(dataset: Any, category: str) -> List[dict]:
    """按 category 取一类算法的全部候选（归一化，含 execution_delay_s / security_level）。

    用于检测 / 恢复 / DoS 三类的候选枚举；加密类请走 ``_iter_encryption``（含明文基线）。
    候选数按实际档案，不硬编码（检测/恢复/DoS 各 3 条）。
    """
    raw = _dict_list(dataset, "algorithm_profiles", "algorithm_profile")
    if not raw:
        raw = _store_records(dataset, "algorithm_profile")

    profs: List[dict] = []
    for p in raw:
        if p.get("category") != category:
            continue
        number = p.get("algorithm_number", p.get("number"))
        profs.append({
            "algorithm_number": number,
            "algorithm_name": p.get("algorithm_name", p.get("name")),
            "algorithm_key": p.get("algorithm_key") or f"{category}:{number}",
            "execution_delay_s": p.get("execution_delay_s"),
            "security_level": p.get("security_level"),
        })
    return profs


def _iter_detection(dataset: Any) -> List[dict]:
    """异常检测算法候选（3 条）。"""
    return _iter_category(dataset, "anomaly_detection")


def _iter_recovery(dataset: Any) -> List[dict]:
    """异常恢复算法候选（3 条）。"""
    return _iter_category(dataset, "anomaly_recovery")


def _iter_dos(dataset: Any) -> List[dict]:
    """DoS 检测算法候选（3 条）。"""
    return _iter_category(dataset, "dos_detection")


def _find_route(dataset: Any, route_no: Any, data_type: Any) -> Optional[dict]:
    raw = _dict_list(dataset, "route_profiles", "route_profile")
    if not raw:
        raw = _store_records(dataset, "route_profile")
    for r in raw:
        if r.get("route_algorithm_number") == route_no and r.get("data_type") == data_type:
            return r
    return None


def _find_combo(dataset: Any, detector: Any, recovery: Any) -> Optional[dict]:
    raw = _dict_list(dataset, "error_combinations", "error_combination")
    if not raw:
        raw = _store_records(dataset, "error_combination")
    for r in raw:
        d = r.get("detector_algorithm_number", r.get("detector_no"))
        rc = r.get("recovery_algorithm_number", r.get("recovery_no"))
        if d == detector and rc == recovery:
            return r
    return None


def _combo_rate(combo: Optional[dict]) -> Optional[float]:
    if combo is None:
        return None
    return combo.get("combination_error_rate", combo.get("joint_error_rate"))


def _category_exec_delay(dataset: Any, category: str, number: Any) -> Optional[float]:
    """按 category:number 反查算法执行时延（用于非枚举分支回填固定输入的时延）。"""
    raw = _dict_list(dataset, "algorithm_profiles", "algorithm_profile")
    if not raw:
        raw = _store_records(dataset, "algorithm_profile")
    for p in raw:
        if p.get("category") == category and p.get("algorithm_number", p.get("number")) == number:
            return p.get("execution_delay_s")
    return None


def _det_exec_delay(dataset: Any, number: Any) -> Optional[float]:
    return _category_exec_delay(dataset, "anomaly_detection", number)


def _rec_exec_delay(dataset: Any, number: Any) -> Optional[float]:
    return _category_exec_delay(dataset, "anomaly_recovery", number)


def _dos_exec_delay(dataset: Any, number: Any) -> Optional[float]:
    return _category_exec_delay(dataset, "dos_detection", number)


def _route_exec_delay(dataset: Any, number: Any) -> Optional[float]:
    return _category_exec_delay(dataset, "routing", number)


def _default_route_candidates(dataset: Any) -> List[dict]:
    """从数据集 route_profiles 去重构造默认路由候选（route_algorithm_number 升序）。

    用于五维枚举时路径候选缺失的兜底，不硬编码数量（真实数据 3 条）。
    """
    raw = _dict_list(dataset, "route_profiles", "route_profile")
    if not raw:
        raw = _store_records(dataset, "route_profile")
    seen: Dict[int, dict] = {}
    for r in raw:
        rno = r.get("route_algorithm_number")
        if rno is None or rno in seen:
            continue
        seen[rno] = {
            "route_algorithm_number": rno,
            "name": f"route-{rno}",
            "node_sequence": ["a", "b"],
        }
    return [seen[k] for k in sorted(seen)]


def _fixed_anomaly_pair(requirement: dict, dataset: Any) -> Tuple[Any, Any]:
    """确定本轮固定沿用的检测/恢复组合（检测/恢复不参与本轮枚举）。

    回退顺序：需求显式指定 → 数据集 defaults → 历史已批准决策的 selection →
    按历史联合误差率反查组合表（证据匹配，不硬编码编号）→ 组合表第一条。
    """
    det = requirement.get("anomaly_detection")
    rec = requirement.get("anomaly_recovery")
    hist: Optional[dict] = None
    if det is None or rec is None:
        defaults = _dataset_meta(dataset, "defaults", {}) or {}
        det = det if det is not None else defaults.get("anomaly_detection")
        rec = rec if rec is not None else defaults.get("anomaly_recovery")

    raw = _dict_list(dataset, "error_combinations", "error_combination")
    if not raw:
        raw = _store_records(dataset, "error_combination")

    if det is None or rec is None:
        hist = _history_for_requirement(requirement, dataset)
        if hist is not None:
            sel = hist.get("algorithm_selection") or {}
            det = det if det is not None else sel.get("anomaly_detection")
            rec = rec if rec is not None else sel.get("anomaly_recovery")

    if (det is None or rec is None) and hist is not None and \
            hist.get("combination_error_rate") is not None and raw:
        rate = hist["combination_error_rate"]
        for c in raw:
            if abs(_combo_rate(c) - rate) < 1e-9:
                det = det if det is not None else c.get("detector_algorithm_number",
                                                         c.get("detector_no"))
                rec = rec if rec is not None else c.get("recovery_algorithm_number",
                                                         c.get("recovery_no"))
                break

    if (det is None or rec is None) and raw:
        det = det if det is not None else raw[0].get("detector_algorithm_number",
                                                      raw[0].get("detector_no"))
        rec = rec if rec is not None else raw[0].get("recovery_algorithm_number",
                                                      raw[0].get("recovery_no"))
    return det, rec


def _constraint_deviation(req: dict, ref: dict) -> float:
    """输入偏离度（0~1，越小越接近重演基线）。

    口径（可复算）：
      delay_dev = |Δmax_delay| / max(|ref.max_delay|, eps)
      error_dev = |Δmax_error| / max(|ref.max_error|, eps)
      sec_dev   = |Δmin_sec - ref.min_sec| / 3
      type_dev  = 0 同 data_type，否则 1
      deviation = 四项均值；缺侧记 1。
    """
    eps = 1e-9

    def rel(a: Any, b: Any) -> float:
        if not isinstance(a, (int, float)) or not isinstance(b, (int, float)):
            return 1.0
        return abs(a - b) / max(abs(b), eps)

    delay_dev = rel(req.get("max_delay_s"), ref.get("max_delay_s"))
    error_dev = rel(req.get("max_error_rate"), ref.get("max_error_rate"))
    sec_a, sec_b = req.get("min_security_level"), ref.get("min_security_level")
    sec_dev = (abs(sec_a - sec_b) / 3.0 if isinstance(sec_a, (int, float)) and
               isinstance(sec_b, (int, float)) else 1.0)
    type_dev = 0.0 if req.get("data_type") == ref.get("data_type") else 1.0
    return round((delay_dev + error_dev + sec_dev + type_dev) / 4.0, 6)


def _requirement_fields(req: dict) -> dict:
    """抽取参与哈希/相似度的需求字段（不含路径与权重）。

    注意：anomaly_detection / anomaly_recovery 必须纳入本字段集——它们是
    ``_fixed_anomaly_pair`` 查 error_combination 联合误差率表的关键入参，
    若漏掉会导致不同「检测×恢复」组合算出相同 req_hash，从而命中同一份
    memo 枚举缓存、误差率被错误复用（缓存串扰）。dos_detection 同属需求
    约束，一并纳入保证缓存隔离。
    """
    return {
        "sample_id": req.get("sample_id"),
        "data_type": req.get("data_type"),
        "max_delay_s": req.get("max_delay_s"),
        "max_error_rate": req.get("max_error_rate"),
        "min_security_level": req.get("min_security_level"),
        "sensitivity": req.get("sensitivity"),
        "anomaly_detection": req.get("anomaly_detection"),
        "anomaly_recovery": req.get("anomaly_recovery"),
        "dos_detection": req.get("dos_detection"),
    }


def _requirement_hash(req: dict, scenario_id: str, weights: dict,
                      include_plain: bool,
                      feedback_error: Optional[Dict[tuple, float]] = None) -> str:
    """枚举记忆化键：requirement + scenario_id + weights + 明文基线开关 + 回流误差证据。

    feedback_error 纳入键：带反馈证据的决策不得命中无反馈决策的记忆化结果，
    否则反馈修正会被 memo 绕过、决策 B 退化为决策 A（方向二的关键隔离）。
    """
    fe_canon = None
    if feedback_error:
        fe_canon = {f"{r}|{e}": v for (r, e), v in sorted(feedback_error.items())}
    payload = {"req": _requirement_fields(req), "scenario_id": scenario_id,
               "weights": weights, "include_plain": include_plain,
               "feedback_error": fe_canon}
    canon = json.dumps(payload, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()[:16]


# ---------------------------------------------------------------------------
# 历史基线（decisions / strategy_record 归一化；仅对比，不可执行）
# ---------------------------------------------------------------------------

def _norm_history(h: dict, req_index: Optional[Dict[Any, dict]] = None) -> dict:
    """把 decision dict 或慢库 strategy_record 归一到统一历史基线结构。

    decision 形态缺约束字段时，按 sample_id/requirement_id 反查 requirements 补齐；
    补不到的字段保持 None，不猜值。
    """
    sel = h.get("algorithm_selection") or {}
    sid = h.get("sample_id", h.get("requirement_id"))
    req = (req_index or {}).get(sid, {})

    def pick(*keys: Any) -> Any:
        for k in keys:
            v = h.get(k)
            if v is not None:
                return v
            v = req.get(k)
            if v is not None:
                return v
        return None

    if "encryption_no" in h or "requirement_id" in h:
        norm = {
            "record_id": h.get("record_id"),
            "sample_id": sid,
            "data_type": pick("data_type"),
            "max_delay_s": pick("max_delay_s"),
            "max_error_rate": pick("max_error_rate"),
            "min_security_level": pick("min_security_level"),
            "sensitivity": pick("sensitivity"),
            "algorithm_selection": {
                "encryption": h.get("encryption_no", sel.get("encryption")),
                "anomaly_detection": sel.get("anomaly_detection"),
                "anomaly_recovery": sel.get("anomaly_recovery"),
                "dos_detection": sel.get("dos_detection"),
                "routing": h.get("routes", sel.get("routing")),
            },
            "transmission_delay_s": h.get("transmission_delay_s"),
            "combination_error_rate": h.get("combination_error_rate", h.get("error_rate")),
            "selected_security_level": h.get("selected_security_level", h.get("security_level")),
            "reference_objective_value": h.get("reference_objective_value", h.get("objective_value")),
            "constraint_status": h.get("constraint_status", "unknown"),
        }
    else:
        norm = {
            "record_id": h.get("record_id"),
            "sample_id": sid,
            "data_type": h.get("data_type", req.get("data_type")),
            "max_delay_s": h.get("max_delay_s", req.get("max_delay_s")),
            "max_error_rate": h.get("max_error_rate", req.get("max_error_rate")),
            "min_security_level": h.get("min_security_level", req.get("min_security_level")),
            "sensitivity": h.get("sensitivity", req.get("sensitivity")),
            "algorithm_selection": dict(sel),
            "transmission_delay_s": h.get("transmission_delay_s"),
            "combination_error_rate": h.get("combination_error_rate"),
            "selected_security_level": h.get("selected_security_level"),
            "reference_objective_value": h.get("reference_objective_value", h.get("objective_value")),
            "constraint_status": h.get("constraint_status", "unknown"),
        }
    return norm


def _history_baselines(dataset: Any) -> List[dict]:
    raw = _dict_list(dataset, "decisions", "strategy_record")
    if not raw:
        raw = _store_records(dataset, "strategy_record")
    req_index = _requirements_index(dataset)
    return [_norm_history(h, req_index) for h in raw]


def _history_for_requirement(req: dict, dataset: Any) -> Optional[dict]:
    """按 sample_id 精确取历史记录；无 sample_id 退到约束最接近的一条。"""
    records = _history_baselines(dataset)
    sid = req.get("sample_id")
    if sid is not None:
        for rec in records:
            if rec["sample_id"] == sid:
                return rec
    if not records:
        return None

    def dev(rec: dict) -> float:
        def rel(a: Any, b: Any) -> float:
            if not isinstance(a, (int, float)) or not isinstance(b, (int, float)):
                return 1.0
            return abs(a - b) / max(abs(b), 1e-9)
        return (rel(req.get("max_delay_s"), rec.get("max_delay_s")) +
                rel(req.get("max_error_rate"), rec.get("max_error_rate"))) / 2

    return min(records, key=dev)


def _history_for_requirement_with_feedback(req: dict, dataset: Any,
                                           feedback_samples: Optional[List[dict]]
                                           ) -> Optional[dict]:
    """历史对比基线：原始历史 + 反馈样本（已同构）合并后的参照系。

    反馈样本已由 FeedbackStore.to_history_baselines 归一为与 _norm_history 同构的
    结构，这里直接 append 到原始历史基线之后一起检索。优先精确匹配 sample_id；
    反馈样本若与当次需求同 sample_id，则作为「该需求的运行时回流证据」参与对比。
    """
    if not feedback_samples:
        return _history_for_requirement(req, dataset)

    records = _history_baselines(dataset)
    records = records + list(feedback_samples)
    sid = req.get("sample_id")
    if sid is not None:
        # 精确匹配：优先原始历史，其次反馈样本
        for rec in records:
            if rec.get("sample_id") == sid:
                return rec
    if not records:
        return None

    def dev(rec: dict) -> float:
        def rel(a: Any, b: Any) -> float:
            if not isinstance(a, (int, float)) or not isinstance(b, (int, float)):
                return 1.0
            return abs(a - b) / max(abs(b), 1e-9)
        return (rel(req.get("max_delay_s"), rec.get("max_delay_s")) +
                rel(req.get("max_error_rate"), rec.get("max_error_rate"))) / 2

    return min(records, key=dev)


# ---------------------------------------------------------------------------
# 1) 候选枚举
# ---------------------------------------------------------------------------

def enumerate_options(requirement: dict, dataset: Any = None,
                      include_plain_encryption: bool = False,
                      enumerate_anomaly: bool = False) -> List[dict]:
    """候选全枚举。默认（enumerate_anomaly=False）为「路径候选 × 全部加密 profile」
    二重枚举，检测/恢复/DoS 沿用需求固定输入（回退 _fixed_anomaly_pair），保持既有
    主决策链口径不变。

    当 ``enumerate_anomaly=True`` 时，升级为**五维全枚举**：
        检测(3) × 恢复(3) × DoS(3) × 加密(9) × 路由(3) = 729 组合，
    检测/恢复/DoS 各自从 algorithm_profiles 按 category 取候选（execution_delay_s 对齐
    王博 multi_object 的 T2/T3/T4 常量），纳入总时延与打分，使知识库能够**自己推荐**
    检测/恢复/DoS 三个算法（对齐综合调度的五元组口径），而非固定回填。

    每个 option 带五维编号、五维各自 execution_delay_s、联合误差率（检测×恢复查表）、
    加密安全等级及逐项出处。不硬编码候选数量。
    """
    if dataset is None:
        dataset, _ = _load_dataset()

    routes = requirement.get("path_candidates") or []
    encs = _iter_encryption(dataset, include_plain=include_plain_encryption)
    data_type = requirement.get("data_type")
    min_sec = requirement.get("min_security_level")
    enc_limit = requirement.get("encryption_limit")

    # 检测/恢复/DoS 候选集：五维枚举时取全部候选；否则沿用需求固定输入
    if enumerate_anomaly:
        det_cands = _iter_detection(dataset)
        rec_cands = _iter_recovery(dataset)
        dos_cands = _iter_dos(dataset)
    else:
        det, rec = _fixed_anomaly_pair(requirement, dataset)
        dos = requirement.get("dos_detection")
        det_cands = [{"algorithm_number": det, "algorithm_name": f"det-{det}",
                      "algorithm_key": f"anomaly_detection:{det}",
                      "execution_delay_s": _det_exec_delay(dataset, det),
                      "security_level": None}]
        rec_cands = [{"algorithm_number": rec, "algorithm_name": f"rec-{rec}",
                      "algorithm_key": f"anomaly_recovery:{rec}",
                      "execution_delay_s": _rec_exec_delay(dataset, rec),
                      "security_level": None}]
        dos_cands = [{"algorithm_number": dos, "algorithm_name": f"dos-{dos}",
                      "algorithm_key": f"dos_detection:{dos}",
                      "execution_delay_s": _dos_exec_delay(dataset, dos),
                      "security_level": None}]

    options: List[dict] = []
    for route in routes:
        rno = route.get("route_algorithm_number")
        route_name = route.get("name") or f"route-{rno}"
        route_rec = _find_route(dataset, rno, data_type)
        route_exec = _route_exec_delay(dataset, rno)
        trans_delay = route_rec.get("transmission_delay_s") if route_rec else None

        for det_c in det_cands:
            det_no = det_c["algorithm_number"]
            det_exec = det_c["execution_delay_s"]
            for rec_c in rec_cands:
                rec_no = rec_c["algorithm_number"]
                rec_exec = rec_c["execution_delay_s"]
                combo = _find_combo(dataset, det_no, rec_no)
                error_rate = _combo_rate(combo)
                for dos_c in dos_cands:
                    dos_no = dos_c["algorithm_number"]
                    dos_exec = dos_c["execution_delay_s"]
                    for enc in encs:
                        enc_no = enc["algorithm_number"]
                        enc_name = enc["algorithm_name"]
                        if enc_limit and enc_no not in enc_limit and enc_name not in enc_limit:
                            continue

                        exec_delay = enc["execution_delay_s"]
                        security_level = enc["security_level"]

                        missing: List[str] = []
                        if exec_delay is None:
                            missing.append("encryption.execution_delay_s")
                        if det_exec is None:
                            missing.append("anomaly_detection.execution_delay_s")
                        if rec_exec is None:
                            missing.append("anomaly_recovery.execution_delay_s")
                        if dos_exec is None:
                            missing.append("dos_detection.execution_delay_s")
                        if route_exec is None:
                            missing.append("routing.execution_delay_s")
                        if route_rec is None:
                            missing.append("route_profile:transmission_delay_s")
                        if combo is None:
                            missing.append("error_combination:combination_error_rate")
                        if security_level is None:
                            missing.append("encryption.security_level")

                        security_margin = None
                        if isinstance(security_level, (int, float)) and isinstance(min_sec, (int, float)):
                            # 越小越安全 → 余量 = 上限 - 等级（正数表示更安全）
                            security_margin = min_sec - security_level

                        option: Dict[str, Any] = {
                            "route": route_name,
                            "route_algorithm_number": rno,
                            "data_type": data_type,
                            "node_sequence": route.get("node_sequence"),
                            "encryption_no": enc_no,
                            "encryption_name": enc_name,
                            # 五维算法编号（五维枚举时 det/rec/dos 参与枚举）
                            "anomaly_detection": det_no,
                            "anomaly_recovery": rec_no,
                            "dos_detection": dos_no,
                            "security_level": security_level,
                            "security_margin": security_margin,
                            # 五维各自执行时延（对齐王博 T1/T2/T3/T4/T5 常量口径）
                            "encryption_execution_delay_s": exec_delay,
                            "anomaly_detection_execution_delay_s": det_exec,
                            "anomaly_recovery_execution_delay_s": rec_exec,
                            "dos_detection_execution_delay_s": dos_exec,
                            "routing_execution_delay_s": route_exec,
                            # 兼容旧字段：execution_delay_s 保持为加密执行时延（历史口径）
                            "execution_delay_s": exec_delay,
                            "transmission_delay_s": trans_delay,
                            "error_rate": error_rate,
                            "error_source": (f"error_combination:detector={det_no},recovery={rec_no}"
                                             if combo else None),
                            "sources": {
                                "execution_delay_s": enc["algorithm_key"],
                                "anomaly_detection_execution_delay_s": det_c["algorithm_key"],
                                "anomaly_recovery_execution_delay_s": rec_c["algorithm_key"],
                                "dos_detection_execution_delay_s": dos_c["algorithm_key"],
                                "routing_execution_delay_s": f"routing:{rno}",
                                "transmission_delay_s": (f"route_profile:r{rno}/t{data_type}"
                                                         if route_rec else None),
                                "error_rate": (f"error_combination:d{det_no}/r{rec_no}" if combo else None),
                                "security_level": enc["algorithm_key"],
                            },
                            "missing_sources": missing,
                            "feasible": True,
                            "reject_reason": None,
                            "reject_reasons": [],
                        }
                        options.append(option)
    return options


# ---------------------------------------------------------------------------
# 2) 约束过滤
# ---------------------------------------------------------------------------

def filter_by_constraints(options: List[dict], requirement: dict) -> List[dict]:
    """逐条判定 max_delay_s / max_error_rate / min_security_level / 来源缺失。

    时延口径（两种，按 option 是否含五维执行时延字段自动切换）：
      - 默认（非五维枚举）：execution 与 transmission 分别单独对照 max_delay_s，
        任一超预算即 delay_exceeded；两者不相加、不折算成总时延（保持既有口径）。
      - 五维枚举：加密 + 检测 + 恢复 + DoS + 路由五环执行时延 + 传输时延 + 调度自身
        耗时(0.03) 加总成总时延，对照 max_delay_s（对齐王博 multi_object 总时延口径）。
    误差率 / 安全等级过滤两径一致。来源缺失优先标 source_missing。
    """
    max_delay = requirement.get("max_delay_s")
    max_error = requirement.get("max_error_rate")
    min_sec = requirement.get("min_security_level")

    for opt in options:
        reasons: List[str] = []

        if opt["missing_sources"]:
            reasons.append(REJECT_SOURCE)

        # 五维枚举：总时延 = 五环执行时延 + 传输时延 + 调度自身耗时（对齐王博口径）
        if "encryption_execution_delay_s" in opt:
            parts = [
                opt.get("encryption_execution_delay_s"),
                opt.get("anomaly_detection_execution_delay_s"),
                opt.get("anomaly_recovery_execution_delay_s"),
                opt.get("dos_detection_execution_delay_s"),
                opt.get("routing_execution_delay_s"),
                opt.get("transmission_delay_s"),
                _T_DISPATCH_S,
            ]
            nums = [p for p in parts if isinstance(p, (int, float))]
            # 全部项齐备才做总时延判定；缺任一项标 source_missing（由 missing_sources 触发）
            if max_delay is not None and len(nums) == len(parts):
                total = sum(nums)
                opt["total_delay_s"] = total
                if total > max_delay:
                    reasons.append(REJECT_DELAY)
            elif max_delay is not None and len(nums) != len(parts):
                # 有缺项：不判时延，交由 source_missing 处理
                pass
        else:
            # 默认口径：分项各自对照预算（不相加）
            if max_delay is not None:
                if isinstance(opt["execution_delay_s"], (int, float)) and \
                        opt["execution_delay_s"] > max_delay:
                    reasons.append(REJECT_DELAY)
                elif isinstance(opt["transmission_delay_s"], (int, float)) and \
                        opt["transmission_delay_s"] > max_delay:
                    reasons.append(REJECT_DELAY)

        # 误差：联合误差率对照上限
        if max_error is not None and isinstance(opt["error_rate"], (int, float)):
            if opt["error_rate"] > max_error:
                reasons.append(REJECT_ERROR)

        # 安全等级：统一为「越小越安全」→ 不高于上限（security_level > min_sec 淘汰）
        if min_sec is not None and isinstance(opt["security_level"], (int, float)):
            if opt["security_level"] > min_sec:
                reasons.append(REJECT_SECURITY)

        opt["reject_reasons"] = reasons
        opt["feasible"] = len(reasons) == 0
        # 主原因按优先级 source > delay > error > security
        priority = [REJECT_SOURCE, REJECT_DELAY, REJECT_ERROR, REJECT_SECURITY]
        opt["reject_reason"] = next((r for r in priority if r in reasons), None)
    return options


# ---------------------------------------------------------------------------
# 3) 目标打分（适配层加权评分；归一化公式可人工复算）
# ---------------------------------------------------------------------------

def _normalize_weights(raw: Dict[str, float]) -> Dict[str, float]:
    """权重归一化：w_i = raw_i / sum(raw)。缺省 0.5/0.3/0.2。

    若原始和为 0，回退等权 1/3；非数值按 0 处理。
    """
    keys = ("delay", "error", "security")
    vals = {k: float(raw.get(k, DEFAULT_WEIGHTS[k]) or 0) for k in keys}
    total = sum(vals.values())
    if total <= 0:
        return {k: 1.0 / 3.0 for k in keys}
    return {k: vals[k] / total for k in keys}


def _minmax(values: List[Optional[float]]) -> Dict[int, Optional[float]]:
    """对数值列表做 min-max 归一化到 [0,1]；空集或全同值返回 0.0。

    公式：x' = (x - min) / (max - min)；max == min 时 x' = 0。
    非数值位置保持 None，由调用方按缺项处理。
    """
    nums = [v for v in values if isinstance(v, (int, float))]
    out: Dict[int, Optional[float]] = {i: None for i in range(len(values))}
    if not nums:
        return out
    lo, hi = min(nums), max(nums)
    span = hi - lo
    for i, v in enumerate(values):
        if isinstance(v, (int, float)):
            out[i] = 0.0 if span == 0 else (v - lo) / span
    return out


def score_options(options: List[dict], weights: Optional[Dict[str, float]] = None,
                  feedback_error: Optional[Dict[tuple, float]] = None,
                  feedback_weight: float = 0.5) -> List[dict]:
    """适配层加权打分；objective_value 越小越优（仅排序用，非既有目标函数）。

    归一化与打分公式（对枚举全集做 min-max，过滤后不改变尺度，便于复算）：
      1. 权重：w_delay/w_error/w_security 归一化到和为 1（见 _normalize_weights）。
      2. 时延分量：分别对 execution_delay_s、transmission_delay_s 做 min-max，
         取两者均值 delay_norm（打分混合，不是时间相加；不产生总时延字段）。
      3. 误差分量：error_rate min-max 得 error_norm（越低越优）。
      4. 安全分量：security_level min-max 得 sec_norm（越高越优），成本取 1 - sec_norm。
      5. 分项：
           delay     = w_delay    * delay_norm
           error     = w_error    * error_norm
           security  = w_security * (1 - sec_norm)
         objective_value = delay + error + security（越小越优）。
    缺项指标对应分量为 None；可计算分量仍参与 objective，缺项在 null_fields 标注。

    反馈回流修正（方向二，可复算、可回退，仅当传入 feedback_error 时生效）：
      候选组合 (route_algorithm_number, encryption_no) 若命中 feedback_error 里的
      「路由×加密」实测误差率，则把误差分量用调和公式修正为：
          blended_error = feedback_weight * feedback_error_rate
                        + (1 - feedback_weight) * error_rate
      再把 blended_error 纳入 min-max 重归一化，得到新的 error 分量。原 error_rate、
      原 error_norm、原 objective_value 全保留于独立审计字段，不覆盖、不混算：
        o["feedback_error_rate"]   = 命中的回流实测误差率（未命中为 None）
        o["feedback_adjustment"]   = 修正后 error 分量 − 原 error 分量（可正可负）
        o["error_rate_original"]   = 原 error_rate
      无命中组合的 error 分量保持原值，feedback_adjustment = 0.0。此修正不改既有权重、
      不改时延/安全分量，只让「真实回流里表现好/差的组合」按证据调整误差排序。
    """
    w = _normalize_weights(weights or DEFAULT_WEIGHTS)
    fb = feedback_error or {}
    fw = min(1.0, max(0.0, float(feedback_weight)))

    # 五维枚举时，时延/误差/安全分量的归一化尺度**对齐王博 multi_object 目标函数**：
    # 王博对每个环节/指标在各自「算法常量全集」上做 min-max（T1/T2/T3/T4/T5/
    # T_TRANSFER/E_RATE/G_LEVEL），而非对「当前可行解」做 min-max。若用当前可行解
    # 做 min-max，尺度随可行解变化，会导致同一路由的归一化值与王博不同、选优不一致
    # （如 data_type=3 时传输时延 route1 恰为可行解最小值→归一 0、route3 恰为最大
    # 值→归一 1，而王博全集尺度下两者为 0.505/0.914）。故五维分支改用王博全集尺度。
    # 否则沿用旧口径（加密执行时延），transmission_delay_s 两者都单独归一。
    _five_dim = ("encryption_execution_delay_s" in (options[0] if options else {}))
    if _five_dim:
        _scales = _wang_score_scales()

        def _lookup(norm_list, number):
            try:
                i = int(number) - 1
                return norm_list[i] if 0 <= i < len(norm_list) else None
            except (TypeError, ValueError):
                return None

        if _scales:
            # 用王博全集尺度：五环执行时延各自按编号查归一化值后求和（对齐
            # norm_T1+...+norm_T5），传输时延按 (route×data_type) 查 Tt_norm。
            def _exec_n(o: dict) -> Optional[float]:
                vals = [
                    _lookup(_scales["T1_norm"], o.get("encryption_no")),
                    _lookup(_scales["T2_norm"], o.get("anomaly_detection")),
                    _lookup(_scales["T3_norm"], o.get("anomaly_recovery")),
                    _lookup(_scales["T4_norm"], o.get("dos_detection")),
                    _lookup(_scales["T5_norm"], o.get("route_algorithm_number")),
                ]
                nums = [v for v in vals if v is not None]
                return sum(nums) if len(nums) == len(vals) else None

            def _tt_norm(o: dict) -> Optional[float]:
                r = o.get("route_algorithm_number")
                dt = o.get("data_type")
                try:
                    idx = (int(r) - 1) * 4 + (int(dt) - 1)
                    return _scales["Tt_norm"][idx] if 0 <= idx < len(_scales["Tt_norm"]) else None
                except (TypeError, ValueError):
                    return None

            exec_n = [_exec_n(o) for o in options]
            trans_n = [_tt_norm(o) for o in options]
            # 安全等级用王博 G_LEVEL 全集尺度（按加密编号查）
            sec_n = [_lookup(_scales["G_norm"], o.get("encryption_no")) for o in options]
        else:
            # 王博常量不可用：降级回「各环节独立 min-max + 直接相加」旧口径
            _stage_keys = ("encryption_execution_delay_s",
                           "anomaly_detection_execution_delay_s",
                           "anomaly_recovery_execution_delay_s",
                           "dos_detection_execution_delay_s",
                           "routing_execution_delay_s")
            _stage_norms = []
            for k in _stage_keys:
                _stage_norms.append(_minmax([o.get(k) for o in options]))
            def _exec_sum_norm(i: int) -> Optional[float]:
                vals = [_stage_norms[j][i] for j in range(len(_stage_keys))]
                nums = [v for v in vals if v is not None]
                return sum(nums) if len(nums) == len(vals) else None
            exec_n = [_exec_sum_norm(i) for i in range(len(options))]
            trans_n = _minmax([o["transmission_delay_s"] for o in options])
            sec_n = _minmax([o["security_level"] for o in options])
    else:
        exec_n = _minmax([o["execution_delay_s"] for o in options])
        trans_n = _minmax([o["transmission_delay_s"] for o in options])
        sec_n = _minmax([o["security_level"] for o in options])

    # 误差分量：先按原始 error_rate 做 min-max；命中回流证据的组合用调和误差重算
    base_err_n = _minmax([o["error_rate"] for o in options])

    blended_errors: List[Optional[float]] = []
    for o in options:
        key = (o.get("route_algorithm_number"), o.get("encryption_no"))
        err = o.get("error_rate")
        fb_err = fb.get(key)
        o["feedback_error_rate"] = fb_err
        o["error_rate_original"] = err
        o["feedback_adjustment"] = 0.0
        if fb_err is not None and isinstance(err, (int, float)):
            blended_errors.append(fw * float(fb_err) + (1 - fw) * float(err))
        else:
            blended_errors.append(err)

    err_n = _minmax(blended_errors)

    for i, o in enumerate(options):
        d_exec, d_tr = exec_n[i], trans_n[i]
        # 对齐王博 multi_object 目标函数：执行时延与传输时延**直接相加**（各全额计入），
        # 而非取平均。取平均会把两者各压到 50%，改变相对权重，导致路由执行时延
        # （T5，独立归一化后 0~1）与传输时延的取舍与王博不一致（王博为直接相加）。
        delay_parts = [x for x in (d_exec, d_tr) if x is not None]
        delay_norm = sum(delay_parts) if delay_parts else None
        error_norm = err_n[i]
        sec_norm = sec_n[i]

        breakdown: Dict[str, Optional[float]] = {"delay": None, "error": None, "security": None}
        if delay_norm is not None:
            breakdown["delay"] = round(w["delay"] * delay_norm, 6)
        if error_norm is not None:
            breakdown["error"] = round(w["error"] * error_norm, 6)
        if sec_norm is not None:
            # 安全等级统一为「越小越安全」：sec_norm 已 min-max 到 [0,1]，
            # 越小越优直接取 sec_norm（无需 1 - sec_norm 取反）
            breakdown["security"] = round(w["security"] * sec_norm, 6)

        # 记录回流修正带来的误差分量增量（可复算审计）
        fb_err = o.get("feedback_error_rate")
        if fb_err is not None and base_err_n[i] is not None and err_n[i] is not None:
            o["feedback_adjustment"] = round(
                w["error"] * (err_n[i] - base_err_n[i]), 6)

        comps = [v for v in breakdown.values() if v is not None]
        o["score_breakdown"] = breakdown
        o["objective_value"] = round(sum(comps), 6) if comps else None
        # 适配层不计算既有目标函数；历史 reference_objective_value 仅对比用
        o["reference_objective_value"] = None
    return options


# ---------------------------------------------------------------------------
# 类似历史检索（仅对比参考，不可执行）
# ---------------------------------------------------------------------------

def get_similar_history(req: dict, dataset: Any = None, top_k: int = 5) -> dict:
    """按 data_type × band × 约束相似度取 Top-K 历史方案。

    相似度公式（0~1，越高越相似）：
      同 data_type            贡献 0.40
      同灵敏度 band          贡献 0.30
      约束接近度 0.30 × (1 - 三约束归一化平均距离)
    约束距离：delay/error 用相对差，security 用等级差/3，取均值。
    """
    if dataset is None:
        dataset, _ = _load_dataset()

    band = _band(req.get("sensitivity"))
    hits: List[dict] = []
    for rec in _history_baselines(dataset):
        same_type = 1.0 if rec.get("data_type") == req.get("data_type") else 0.0
        rec_band = rec.get("sensitivity_band") or _band(rec.get("sensitivity"))
        same_band = 1.0 if rec_band == band else 0.0

        def dist(a: Any, b: Any, scale: float) -> float:
            if not isinstance(a, (int, float)) or not isinstance(b, (int, float)):
                return 1.0
            return min(1.0, abs(a - b) / scale)

        d_delay = dist(req.get("max_delay_s"), rec.get("max_delay_s"), 1.0)
        d_error = dist(req.get("max_error_rate"), rec.get("max_error_rate"), 0.1)
        d_sec = dist(req.get("min_security_level"), rec.get("min_security_level"), 3.0)
        constraint_close = 1.0 - (d_delay + d_error + d_sec) / 3.0

        similarity = round(0.40 * same_type + 0.30 * same_band + 0.30 * constraint_close, 6)
        reason_parts = []
        if same_type:
            reason_parts.append("同数据类型")
        if same_band:
            reason_parts.append("同灵敏度分级")
        reason_parts.append(f"约束接近度 {constraint_close:.3f}")
        hits.append({
            "record_id": rec.get("record_id") or rec.get("sample_id"),
            "sample_id": rec.get("sample_id"),
            "similarity": similarity,
            "reason": "，".join(reason_parts),
            "executable": False,
        })

    hits.sort(key=lambda h: h["similarity"], reverse=True)
    return {"ok": True, "query": _requirement_fields(req), "hits": hits[:top_k]}


# ---------------------------------------------------------------------------
# 采集画像 → 查询画像映射（任务一/二真正以 60 帧采集数据为输入）
# ---------------------------------------------------------------------------

def _clamp(v: Any, lo: float, hi: float) -> float:
    """数值夹取到 [lo, hi]，非数值返回 lo（宁缺勿造的保守下限）。"""
    if not isinstance(v, (int, float)):
        return float(lo)
    if v != v:  # NaN
        return float(lo)
    return float(max(lo, min(hi, v)))


def profile_from_collected(collected: dict) -> dict:
    """把 60 帧初始化采集的链路统计量映射为查询画像五元组。

    输入 ``collected``（前端上报，字段见下），输出可直接作查询画像的 dict：

      data_type          1~4：按全网边时延最坏值分档（越小越轻量）
      sensitivity        0~1：按时延波动系数（σ/μ 均值）映射（越小越平稳）
      max_delay_s        秒：全网边时延最坏值 max(μ+3σ)，ms→s
      max_error_rate     比例：全网边丢包最坏值 max(μ+3σ)
      min_security_level 1~3：按时延+丢包综合水平分档（越小越安全）

    映射是显式、可复算的启发式规则（数据驱动分档），所有阈值集中在
    ``_PROFILE_BANDS``，便于审阅与回归。任一统计量缺失时对应维度取保守值，
    且结果带 ``_derived`` 标记与 ``_raw`` 快照，便于审计溯源，不冒充历史事实。

    collected 结构（节点/边均为一帧一值采样后的聚合量）：
      {
        "edges": [{"delay_ms_mean": float, "delay_ms_sd": float,
                   "loss_mean": float, "loss_sd": float}, ...],
        "nodes": [{"calc_ms_mean": ..., "comm_ms_mean": ...,
                   "payload_ms_mean": ..., "cmd_ms_mean": ...}, ...],
      }
    """
    edges = (collected or {}).get("edges") or []
    nodes = (collected or {}).get("nodes") or []

    # 1) 时延：边时延最坏值（ms）。取每条边的 μ+3σ 上界，再取全网最大。
    delay_worst_ms = 0.0
    for e in edges:
        m = _clamp(e.get("delay_ms_mean"), 0.0, 1e6)
        s = _clamp(e.get("delay_ms_sd"), 0.0, 1e6)
        delay_worst_ms = max(delay_worst_ms, m + 3.0 * s)

    # 2) 丢包：边丢包最坏值（比例）。
    loss_worst = 0.0
    for e in edges:
        m = _clamp(e.get("loss_mean"), 0.0, 1.0)
        s = _clamp(e.get("loss_sd"), 0.0, 1.0)
        loss_worst = max(loss_worst, m + 3.0 * s)

    # 3) 时延波动系数：各边 σ/μ 的均值（衡量抖动，用于 sensitivity）。
    cv_sum = 0.0
    cv_n = 0
    for e in edges:
        m = _clamp(e.get("delay_ms_mean"), 0.0, 1e6)
        s = _clamp(e.get("delay_ms_sd"), 0.0, 1e6)
        if m > 1e-9:
            cv_sum += s / m
            cv_n += 1
    mean_cv = (cv_sum / cv_n) if cv_n else 0.0

    # 4) 节点通信时延均值（补充数据类型的轻量/重量判断）。
    comm_mean_ms = 0.0
    comm_n = 0
    for nd in nodes:
        c = nd.get("comm_ms_mean")
        if isinstance(c, (int, float)) and c == c:
            comm_mean_ms += c
            comm_n += 1
    if comm_n:
        comm_mean_ms /= comm_n

    # 5) 分档映射（阈值集中于此）。
    # data_type：按时延最坏值（ms）分 1~4 档；时延越大档位越高（越重）。
    if delay_worst_ms < 3.0:
        data_type = 1
    elif delay_worst_ms < 6.0:
        data_type = 2
    elif delay_worst_ms < 12.0:
        data_type = 3
    else:
        data_type = 4

    # sensitivity：按波动系数 σ/μ 分档，映射到 0.15/0.5/0.85 三个中心值，
    # 与历史样本 low[0,0.3)/medium[0.3,0.7)/high[0.7,1] 分带对齐。
    if mean_cv < 0.10:
        sensitivity = 0.15
    elif mean_cv < 0.25:
        sensitivity = 0.50
    else:
        sensitivity = 0.85

    # min_security_level：时延+丢包越差 → 安全要求越严（数值越小越安全）。
    risk = delay_worst_ms / 100.0 + loss_worst * 10.0
    if risk >= 0.10:
        min_security_level = 1
    elif risk >= 0.05:
        min_security_level = 2
    else:
        min_security_level = 3

    return {
        "data_type": data_type,
        "sensitivity": sensitivity,
        "max_delay_s": round(delay_worst_ms / 1000.0, 6),
        "max_error_rate": round(min(1.0, loss_worst), 6),
        "min_security_level": min_security_level,
        "_derived": {
            "delay_worst_ms": round(delay_worst_ms, 4),
            "loss_worst": round(loss_worst, 6),
            "mean_cv": round(mean_cv, 4),
            "comm_mean_ms": round(comm_mean_ms, 4),
        },
        "_raw": {"n_edges": len(edges), "n_nodes": len(nodes)},
    }


def _resolve_query(req: dict) -> dict:
    """解析查询画像：优先用采集画像 ``collected_profile``，否则用 req 显式字段。

    当请求携带 ``collected_profile``（60 帧采集统计量）时，用 profile_from_collected
    推导查询画像并回填到 req 的五元组字段，使任务一/二真正以采集数据为输入；
    否则保持现状（表单手填值 / 默认值），不改历史行为。
    """
    cp = req.get("collected_profile")
    if isinstance(cp, dict) and (cp.get("edges") or cp.get("nodes")):
        prof = profile_from_collected(cp)
        out = dict(req)
        for k in ("data_type", "sensitivity", "max_delay_s",
                  "max_error_rate", "min_security_level"):
            out[k] = prof[k]
        out["_profile_source"] = "collected"
        out["_profile_derived"] = prof["_derived"]
        return out
    out = dict(req)
    out["_profile_source"] = "requirement"
    return out


# ---------------------------------------------------------------------------
# 历史样本推荐（任务一：四约束推荐 / 任务二：最相关五元组处理方法推荐）
# ---------------------------------------------------------------------------

def recommend_constraints(req: dict, dataset: Any = None, top_k: int = 5) -> dict:
    """任务一：按当前电网画像在 100 条 requirements 上匹配最相似历史样本，
    返回该样本的四个约束推荐值（data_type / max_delay_s / max_error_rate /
    min_security_level），取最相似样本的**原始约束值**，零臆造、零换算。

    相似度内核与 ``get_similar_history`` 一致（0.40×同 data_type +
    0.30×同灵敏度 band + 0.30×约束接近度），仅在匹配范围上不同：
    本函数在 requirements（含完整约束字段）上匹配，而非 strategy_record。

    返回结构：
      ok / query（当前电网查询键）/ best（最相似样本约束）/ hits（Top-K 相似）
    """
    req = _resolve_query(req)

    if dataset is None:
        dataset, _ = _load_dataset()

    req_index = _requirements_index(dataset)
    if not req_index:
        return {"ok": False, "error": "no_requirements",
                "detail": "数据集无 requirements，无法匹配历史样本约束",
                "query": _requirement_fields(req), "best": None, "hits": []}

    q_type = req.get("data_type")
    q_band = _band(req.get("sensitivity"))

    def dist(a: Any, b: Any, scale: float) -> float:
        if not isinstance(a, (int, float)) or not isinstance(b, (int, float)):
            return 1.0
        return min(1.0, abs(a - b) / scale)

    hits: List[dict] = []
    for sid, rec in req_index.items():
        same_type = 1.0 if rec.get("data_type") == q_type else 0.0
        rec_band = rec.get("sensitivity_band") or _band(rec.get("sensitivity"))
        same_band = 1.0 if rec_band == q_band else 0.0

        d_delay = dist(req.get("max_delay_s"), rec.get("max_delay_s"), 1.0)
        d_error = dist(req.get("max_error_rate"), rec.get("max_error_rate"), 0.1)
        d_sec = dist(req.get("min_security_level"), rec.get("min_security_level"), 3.0)
        constraint_close = 1.0 - (d_delay + d_error + d_sec) / 3.0

        similarity = round(0.40 * same_type + 0.30 * same_band + 0.30 * constraint_close, 6)
        reason_parts = []
        if same_type:
            reason_parts.append("同数据类型")
        if same_band:
            reason_parts.append("同灵敏度分级")
        reason_parts.append(f"约束接近度 {constraint_close:.3f}")
        hits.append({
            "sample_id": sid,
            "data_type": rec.get("data_type"),
            "max_delay_s": rec.get("max_delay_s"),
            "max_error_rate": rec.get("max_error_rate"),
            "min_security_level": rec.get("min_security_level"),
            "sensitivity": rec.get("sensitivity"),
            "similarity": similarity,
            "reason": "，".join(reason_parts),
        })

    hits.sort(key=lambda h: h["similarity"], reverse=True)
    best = hits[0] if hits else None
    return {"ok": True, "query": _requirement_fields(req),
            "best": best, "hits": hits[:top_k]}


def recommend_method(req: dict, dataset: Any = None) -> dict:
    """任务二：五元组处理方法推荐。

    两条并行的产出（都返回作对照，零臆造）：
      1. 知识库自荐（kb_method）：用任务一匹配出的最相似历史样本的 4 约束，做
         **五维全枚举**（检测×恢复×DoS×加密×路由）+ 约束过滤 + 加权打分，取
         objective_value 最小的组合作为知识库自荐五元组——检测/恢复/DoS 由知识库
         自己推荐，对齐综合调度五元组口径。
      2. 王博对照（wang）：同一组 4 约束喂给王博 multi_object 真实整数规划求解，
         得到王博五元组，供对照。

    历史样本只作约束来源（入口）；两个五元组均由算法真实产出，不取历史残缺
    selection（strategy_record 仅记录加密=6，det/rec/dos 源表缺失）。

    返回结构：
      ok / best_constraints（任务一结果）/ kb_method（知识库自荐五元组）
      / wang（王博求解原始结果）/ method（= kb_method，向后兼容）
    """
    cons = recommend_constraints(req, dataset)
    if not cons.get("ok") or not cons.get("best"):
        return {"ok": False, "error": "no_similar_history",
                "detail": cons.get("detail") or "未匹配到最相似历史样本，无法推荐处理方法",
                "best_constraints": cons, "kb_method": None, "wang": None, "method": None}

    if dataset is None:
        dataset, _ = _load_dataset()

    best = cons["best"]
    # 路由候选：优先用请求传入的 path_candidates；缺失时从数据集 route_profiles
    # 去重构造默认候选（route 1/2/3），确保五维枚举有完整路由维度。
    path_candidates = req.get("path_candidates")
    if not path_candidates:
        path_candidates = _default_route_candidates(dataset)
    # 用最相似历史样本的 4 约束构造求解用的 requirement（data_type + 三约束）
    solve_req = {
        "data_type": best.get("data_type"),
        "max_delay_s": best.get("max_delay_s"),
        "max_error_rate": best.get("max_error_rate"),
        "min_security_level": best.get("min_security_level"),
        "sensitivity": best.get("sensitivity"),
        "path_candidates": path_candidates,
    }

    # ---- 知识库自荐：五维全枚举 + 过滤 + 打分，取最优五元组 ----
    kb_method = None
    try:
        opts = enumerate_options(solve_req, dataset, enumerate_anomaly=True)
        filtered = filter_by_constraints(opts, solve_req)
        feasible = [o for o in filtered if o.get("feasible")]
        scored = score_options(feasible, weights=None)
        scored.sort(key=lambda o: (o.get("objective_value") is None,
                                   o.get("objective_value", float("inf"))))
        if scored:
            top = scored[0]
            kb_method = {
                "encryption": top.get("encryption_no"),
                "anomaly_detection": top.get("anomaly_detection"),
                "anomaly_recovery": top.get("anomaly_recovery"),
                "dos_detection": top.get("dos_detection"),
                "routing": top.get("route_algorithm_number"),
                "objective_value": top.get("objective_value"),
                "total_delay_s": top.get("total_delay_s"),
                "error_rate": top.get("error_rate"),
                "security_level": top.get("security_level"),
                # 分项时延：知识库枚举时已算过（加密执行时延 + 路由传输时延），
                # 一并带出供「最优方案+理由」知识库列展示；无则 None。
                "execution_delay_s": top.get("execution_delay_s"),
                "transmission_delay_s": top.get("transmission_delay_s"),
                "enum_total": len(opts),
                "feasible_total": len(feasible),
            }
    except Exception as e:  # noqa: BLE001 - 五维枚举异常时如实降级，不抛栈
        kb_method = {"error": f"{type(e).__name__}: {e}"}

    # ---- 王博对照：同一组 4 约束喂 multi_object 求解 ----
    wang = None
    try:
        from .wang_algorithm import solve_for_requirement  # 延迟导入，隔离依赖
        wang = solve_for_requirement(
            max_delay_s=float(best["max_delay_s"]),
            max_error_rate=float(best["max_error_rate"]),
            min_security_level=int(best["min_security_level"]),
            data_type=int(best["data_type"]),
            quiet=True,
        )
    except Exception as e:  # noqa: BLE001 - 王博依赖缺失时如实降级，不抛栈
        wang = {"error": f"{type(e).__name__}: {e}", "feasible": False}

    wang_sel = None
    if isinstance(wang, dict) and wang.get("feasible"):
        sel = wang.get("selection_int")
        if isinstance(sel, (list, tuple)) and len(sel) >= 5:
            wang_sel = {
                "encryption": sel[0],
                "anomaly_detection": sel[1],
                "anomaly_recovery": sel[2],
                "dos_detection": sel[3],
                "routing": sel[4],
            }

    ok = isinstance(kb_method, dict) and kb_method.get("encryption") is not None

    # ---- 任务二对称对比：知识库自荐五元组 vs 王博对照五元组 ----
    # 两者输入刻意不同（知识库=采集画像驱动，王博=任务一约束驱动），用与
    # compare_solutions 完全同源的熵权判定算法给出 winner + confidence。
    method_comparison = _compare_methods(kb_method, wang_sel, best.get("data_type"))

    return {"ok": ok, "best_constraints": cons, "kb_method": kb_method,
            "wang": wang, "wang_method": wang_sel, "method": kb_method,
            "method_comparison": method_comparison}


# ---------------------------------------------------------------------------
# 方案对比
# ---------------------------------------------------------------------------

def _dim_row(dim: str, new_val: Any, old_val: Any, lower_better: bool,
             note: str = "") -> dict:
    """构造单维度对比行；口径不明或缺值标 None + better=tie + caveat 说明。

    lower_better 为 None 表示该维度不参与判定：数值如实展示，better 恒 tie。
    """
    if new_val is None or old_val is None:
        return {"dimension": dim, "new": new_val, "old": old_val, "delta": None,
                "better": "tie", "reason": "一侧无同源数值，不判定优劣",
                "caveat": note or "历史/新方案缺少该维度出处，保持 null"}

    delta = round(new_val - old_val, 6)
    if lower_better is None:
        return {"dimension": dim, "new": new_val, "old": old_val, "delta": delta,
                "better": "tie", "reason": "方向语义待签认，仅如实展示不判定",
                "caveat": note}
    if lower_better:
        better = "new" if new_val < old_val else ("old" if new_val > old_val else "tie")
    else:
        better = "new" if new_val > old_val else ("old" if new_val < old_val else "tie")
    reason = ("新方案更优" if better == "new" else "历史方案更优" if better == "old"
              else "两者持平")
    return {"dimension": dim, "new": new_val, "old": old_val, "delta": delta,
            "better": better, "reason": reason, "caveat": note}


def compare_options(new_best: Optional[dict], baseline: Optional[dict]) -> dict:
    """新方案 vs 历史固化方案逐维度对比。

    可比维度：transmission_delay（同源 route_profile）、error_rate（同源联合误差）、
    security_level（同源安全等级）；execution_delay 历史无出处 → null + caveat，
    不硬下结论。历史记录 M/Q 列 #REF!、约束 unknown，对比 confidence **不得为 high**。
    `reference_objective_value`（历史既有目标函数值）只在 baseline_history 展示，
    不与适配层 objective_value 混算。
    """
    if baseline is None:
        return {"baseline_history": None, "deltas": [], "winner": "tie",
                "reason": "无历史固化方案可对比", "confidence": "low",
                "caveat": "baseline 缺失，对比不成立"}

    sel = baseline.get("algorithm_selection", {}) or {}
    baseline_view = {
        "record_id": baseline.get("record_id"),
        "sample_id": baseline.get("sample_id"),
        "routes": sel.get("routing"),
        "encryption_no": sel.get("encryption"),
        "execution_delay_s": None,  # 历史记录无 execution 出处
        "transmission_delay_s": baseline.get("transmission_delay_s"),
        "error_rate": baseline.get("combination_error_rate"),
        "security_level": baseline.get("selected_security_level"),
        "reference_objective_value": baseline.get("reference_objective_value"),
        "objective_value": None,  # 历史无适配层评分，不混算
    }

    new = new_best or {}
    deltas = [
        _dim_row("transmission_delay_s", new.get("transmission_delay_s"),
                 baseline_view["transmission_delay_s"], lower_better=True,
                 note="同源 route_profile 传输时延；历史无 execution 出处，不做执行时延对比"),
        _dim_row("execution_delay_s", new.get("execution_delay_s"),
                 baseline_view["execution_delay_s"], lower_better=True,
                 note="历史 strategy_record 未记录加密执行时延，缺项不判定"),
        _dim_row("error_rate", new.get("error_rate"),
                 baseline_view["error_rate"], lower_better=True,
                 note="同源 error_combination 联合误差率"),
        _dim_row("security_level", new.get("security_level"),
                 baseline_view["security_level"], lower_better=None,
                 note="同源加密安全等级；方向语义待签认，仅如实展示不判优劣"),
    ]

    comparable = [d for d in deltas if d["delta"] is not None]
    new_wins = sum(1 for d in comparable if d["better"] == "new")
    old_wins = sum(1 for d in comparable if d["better"] == "old")
    null_dims = [d["dimension"] for d in deltas if d["delta"] is None]

    # 历史对比 confidence 封顶 medium（红线：不得为 high）
    confidence = "medium" if comparable else "low"

    if new_wins > old_wins:
        winner, reason = "new", f"可比维度 {new_wins} 项优于历史，{old_wins} 项落后"
    elif old_wins > new_wins:
        winner, reason = "old", f"历史方案 {old_wins} 项优于新方案，{new_wins} 项落后"
    else:
        winner, reason = "tie", "可比维度持平或数量相当"

    caveat_parts = ["历史调度结果 M/Q 列为 #REF!、约束满足 unknown，仅作对比参考"]
    if null_dims:
        caveat_parts.append("缺项维度：" + "、".join(null_dims))
    if baseline_view["reference_objective_value"] is not None:
        caveat_parts.append("reference_objective_value 为既有目标函数值，不与适配层评分比较")
    if confidence == "low":
        caveat_parts.append("口径不完整，结论仅供参考")

    return {"baseline_history": baseline_view, "deltas": deltas, "winner": winner,
            "reason": reason, "confidence": confidence,
            "caveat": "；".join(caveat_parts)}


def _wang_stage_delays() -> Dict[str, Any]:
    """惰性导入王博五环节时延常量（T2/T3/T4/T5/T_DISPATCH），用于统一总时延口径。

    这些常量与 wang_algorithm 完全同源；导入失败返回空 dict，调用方据此降级。
    """
    try:
        from . import wang_algorithm as _wa  # 延迟导入，隔离 pulp 依赖
        return {
            "T2": _wa.T2, "T3": _wa.T3, "T4": _wa.T4, "T5": _wa.T5,
            "T_DISPATCH": _wa.T_DISPATCH,
        }
    except Exception:  # noqa: BLE001 - 导入失败降级，不影响主流程
        return {}


def _wang_score_scales() -> Dict[str, Any]:
    """惰性导入王博 multi_object 目标函数用的**全集归一化尺度**，供知识库五维枚举
    打分对齐王博口径。

    王博目标函数对每个环节/指标在各自「算法常量全集」上做 min-max 归一化后求和：
      norm_T1[x1] + norm_T2[x2] + norm_T3[x3] + norm_T4[x4] + norm_T5[x5]
      + norm_E[y] + norm_G[x1] + norm_Tt[z]
    其中 T1/T2/T3/T4/T5 是五环节执行时延常量，T_TRANSFER 是 12 组传输时延常量，
    E_RATE 是 9 组联合误差率，G_LEVEL 是 9 个加密安全等级。

    知识库若对「当前枚举出的可行解」做 min-max，尺度会随可行解变化，导致与王博
    （固定全集尺度）对同一路由的归一化值不同、进而选优不一致（如 data_type=3 时
    传输时延 route1 恰为可行解最小值→归一 0、route3 恰为最大值→归一 1，与王博
    全集的 0.505/0.914 不同）。故此处提供王博全集尺度，供五维枚举分支复用。

    返回 {T1_norm..T5_norm, E_norm, G_norm, Tt_norm}（list[float]），导入失败返回空。
    """
    try:
        from . import wang_algorithm as _wa  # 延迟导入，隔离 pulp 依赖
    except Exception:  # noqa: BLE001
        return {}

    def _norm(arr):
        arr = [float(x) for x in arr]
        lo, hi = min(arr), max(arr)
        span = hi - lo
        return [0.0 if span == 0 else (x - lo) / span for x in arr]

    return {
        "T1_norm": _norm(_wa.T1),
        "T2_norm": _norm(_wa.T2),
        "T3_norm": _norm(_wa.T3),
        "T4_norm": _norm(_wa.T4),
        "T5_norm": _norm(_wa.T5),
        "E_norm": _norm(_wa.E_RATE),
        "G_norm": _norm(_wa.G_LEVEL),
        "Tt_norm": _norm(_wa.T_TRANSFER),
    }


def _unified_total_delay(enc_exec: Optional[float], det: Any, rec: Any, dos: Any,
                         route_no: Any, trans_delay: Optional[float]) -> Optional[float]:
    """按王博同源公式统一计算总时延（五环节相加 + 传输 + 调度）。

    加密执行时延 enc_exec 直接取方案已登记的 execution_delay_s（与 enc_no 对应，
    无需反查）；检测/恢复/DoS/路由环节时延取王博同源常量 T2/T3/T4/T5；传输时延
    取方案已登记的 transmission_delay_s。这是**统一可比口径**的显式加总，仅用于
    两套方案间公平对比，不改变分项出处的独立登记、不冒充原分项口径。

    任一环节缺失即返回 None（宁缺勿造）。
    """
    sd = _wang_stage_delays()
    if not sd:
        return None

    def _stage(arr, idx):
        try:
            i = int(idx) - 1
            return arr[i] if 0 <= i < len(arr) else None
        except (TypeError, ValueError):
            return None

    parts = [
        enc_exec,
        _stage(sd["T2"], det),
        _stage(sd["T3"], rec),
        _stage(sd["T4"], dos),
        _stage(sd["T5"], route_no),
        trans_delay,
        sd.get("T_DISPATCH"),
    ]
    if any(p is None for p in parts):
        return None
    return round(float(sum(parts)), 8)


def _entropy_weights(matrix: List[List[float]]) -> List[float]:
    """熵权法求各列（指标）权重；值越小越优的指标需先正向化。

    matrix：N 行（样本） × M 列（指标），返回长度 M 的权重列表（和=1）。
    数据不足 2 行或某列全同值 → 该列权重按 0 处理（无区分度）。
    """
    import math
    n = len(matrix)
    m = len(matrix[0]) if matrix else 0
    if n < 2 or m == 0:
        return [0.0] * m
    # 转置成列
    cols = [[row[j] for row in matrix] for j in range(m)]
    weights = []
    for col in cols:
        lo, hi = min(col), max(col)
        span = hi - lo
        # 归一化到 [0,1]；span=0 说明该列无区分度
        if span == 0:
            weights.append(0.0)
            continue
        norm = [(x - lo) / span for x in col]
        total = sum(norm)
        if total <= 0:
            weights.append(0.0)
            continue
        p = [v / total for v in norm]
        # 熵
        e = 0.0
        for v in p:
            if v > 0:
                e -= v * math.log(v)
        e /= math.log(n)
        d = 1 - e  # 差异系数
        weights.append(d)
    s = sum(weights)
    if s <= 0:
        return [1.0 / m] * m if m else []
    return [w / s for w in weights]


def _confidence_by_relative_gap(comparable_vals: List[tuple]) -> str:
    """按「原始指标的相对差距」分档置信度，替代归一化效用差的 0.05 阈值。

    归一化效用差在两方案场景下恒为 0 或 1，0.05 阈值形同虚设。改为衡量两方案
    在**原始指标值**上的相对差距（越小越优指标，用 |a-b|/max(|a|,|b|,eps) 计算），
    取所有可比维度的**最大相对差距**作为"差距程度"，据此三档：

      - 最大相对差距 > 0.05  → high   （高差距，结论可信）
      - 0.01 < 差距 <= 0.05   → medium（中差距，需留意）
      - 差距 <= 0.01（或无法计算）→ low（低差距，接近打平）

    相对差距是对称的（|a-b| 对称），不偏袒任何一方，保证两方向公平。
    """
    max_gap = 0.0
    for item in comparable_vals:
        # item 为 (name, kv, wv) 或 (name, kv, wv, lower_better)，取第 2、3 位数值
        kv, wv = item[1], item[2]
        try:
            a, b = float(kv), float(wv)
        except (TypeError, ValueError):
            continue
        denom = max(abs(a), abs(b), 1e-12)
        gap = abs(a - b) / denom
        if gap > max_gap:
            max_gap = gap
    if max_gap > 0.05:
        return "high"
    if max_gap > 0.01:
        return "medium"
    return "low"


def compare_solutions(kb_best: Optional[dict], wang_decision: Optional[dict],
                      requirement: dict) -> dict:
    """知识库方案 vs 综合调度（王博）方案的统一口径对比。

    两套方案目标函数量纲不同，**不直接比目标值**。本函数把两者拉回同一可比口径：

    1. 统一总时延 total_delay：按王博同源公式「加密 + 检测 + 恢复 + DoS + 路由
       + 传输 + 调度」显式加总（知识库侧检测/恢复/DoS 为需求固定输入，enc/route
       为选择结果，均可映射到王博五环节），使两套方案拥有同一个「时延」标尺；
    2. 误差率 error_rate：同源「检测×恢复」组合表，越低越优；
    3. 安全等级 security_level：**方向已统一**为「越小越安全」（据 Schema 证据：
       样本76 选 enc6 → selected_security_level=1，与 G_LEVEL[enc6]=1 一致），越小越优；
    4. 熵权加权效用：对 total_delay / error_rate / security_level 三列做熵权法导出
       权重（数据驱动的客观权重，替代拍脑袋的等权数票），再算统一效用得分，定量判定。

    判定规则：
      - 两方案各自算统一效用得分（越小越优），得分低者胜出；
      - 综合调度为全局 0/1 整数规划最优解，得分相同时默认优先综合调度；
      - 逐维度给出 delta 与依据文字，供前端可审计展示。

    返回：
      { winner, confidence, utility, weights, deltas, kb_view, wang_view,
        reason, caveat }
    """
    if wang_decision is None:
        return {
            "winner": "knowledge_base", "confidence": "low",
            "utility": None, "weights": None, "deltas": [],
            "kb_view": None, "wang_view": None,
            "reason": "综合调度未产出可行方案，仅知识库方案可用",
            "caveat": "外部算法未接入或未解出可行解，无法对比",
        }

    kb = kb_best or {}
    wg = wang_decision

    # 王博五元组（algorithm_selection 里有完整五元组）
    wg_sel = wg.get("algorithm_selection") or {}
    wg_det = wg_sel.get("anomaly_detection")
    wg_rec = wg_sel.get("anomaly_recovery")
    wg_dos = wg_sel.get("dos_detection")
    wg_route = wg.get("route_algorithm_number")

    # 知识库侧检测/恢复/DoS 为需求固定输入
    kb_det = kb.get("anomaly_detection", requirement.get("anomaly_detection"))
    kb_rec = kb.get("anomaly_recovery", requirement.get("anomaly_recovery"))
    kb_dos = kb.get("dos_detection", requirement.get("dos_detection"))
    kb_route = kb.get("route_algorithm_number")

    # 统一总时延（同源公式）
    kb_total = _unified_total_delay(
        kb.get("execution_delay_s"), kb_det, kb_rec, kb_dos, kb_route,
        kb.get("transmission_delay_s"))
    wg_total = _unified_total_delay(
        wg.get("execution_delay_s"), wg_det, wg_rec, wg_dos, wg_route,
        wg.get("transmission_delay_s"))

    # 三个可比维度（安全等级方向已统一，纳入比较）
    kb_sec = kb.get("security_level")
    wg_sec = wg.get("security_level")
    kb_err = kb.get("error_rate")
    wg_err = wg.get("error_rate")

    # 分项时延（供对比表展示；它们是统一总时延的分项，不独立参与胜负判定）
    kb_exec = kb.get("execution_delay_s")
    wg_exec = wg.get("execution_delay_s")
    kb_trans = kb.get("transmission_delay_s")
    wg_trans = wg.get("transmission_delay_s")

    dims = [
        ("total_delay_s", kb_total, wg_total, True, "统一总时延越低越优", False),
        ("error_rate", kb_err, wg_err, True, "误差率越低越优", False),
        ("security_level", kb_sec, wg_sec, True, "安全等级越低越优（越小越安全，方向已统一）", False),
        ("execution_delay_s", kb_exec, wg_exec, True, "执行时延（统一总时延分项，不独立判定）", True),
        ("transmission_delay_s", kb_trans, wg_trans, True, "传输时延（统一总时延分项，不独立判定）", True),
    ]

    deltas = []
    comparable_vals = []  # 用于熵权的 (kb, wang) 数值对
    for name, kv, wv, lower_better, note, is_component in dims:
        if kv is None or wv is None:
            deltas.append({"dimension": name, "kb": kv, "wang": wv, "delta": None,
                           "better": "unknown", "reason": "任一方该维度缺失，不参与判定",
                           "note": note, "is_component": is_component})
            continue
        delta = round(wv - kv, 8)
        better = "wang" if (wv < kv) == lower_better else (
            "kb" if (wv > kv) == lower_better else "tie")
        reason = ("综合调度更优" if better == "wang" else
                  "知识库方案更优" if better == "kb" else "两者持平")
        deltas.append({"dimension": name, "kb": kv, "wang": wv,
                       "delta": delta, "better": better, "reason": reason,
                       "note": note, "is_component": is_component})
        # 分项不进入熵权/效用判定（它们已被统一总时延涵盖，避免重复计数）
        if not is_component:
            comparable_vals.append((name, kv, wv, lower_better))

    # 熵权法：对可比维度做数据驱动的客观权重
    weights = None
    utility = None
    if len(comparable_vals) >= 2:
        # 构造 N×M 矩阵：N=2（两方案），M=可比维度数；越小越优的指标先正向化
        mat = []
        for name, kv, wv, lower_better in comparable_vals:
            a, b = (kv, wv)
            if lower_better:
                # 越小越优 → 取负号正向化（越大越优）
                a, b = -a, -b
            mat.append([a, b])
        # 转置成 2×M
        matrix = [[mat[j][i] for j in range(len(mat))] for i in range(2)]
        try:
            w_vec = _entropy_weights(matrix)  # 长度 M
            weights = {comparable_vals[i][0]: round(w_vec[i], 6)
                       for i in range(len(comparable_vals))}
            # 统一效用得分（越小越优）：对各维度归一化后加权
            import math
            utility = {"kb": None, "wang": None}
            kb_util = 0.0
            wg_util = 0.0
            for i, (name, kv, wv, lower_better) in enumerate(comparable_vals):
                lo, hi = min(kv, wv), max(kv, wv)
                span = hi - lo
                if span == 0:
                    kvn = wvn = 0.0
                else:
                    kvn = (kv - lo) / span
                    wvn = (wv - lo) / span
                if not lower_better:
                    # 越大越优 → 转成越小越优（取 1 - norm）
                    kvn = 1 - kvn
                    wvn = 1 - wvn
                kb_util += w_vec[i] * kvn
                wg_util += w_vec[i] * wvn
            utility = {"kb": round(kb_util, 6), "wang": round(wg_util, 6)}
        except Exception:  # noqa: BLE001 - 熵权失败降级，不影响逐维度展示
            weights = None
            utility = None

    # 判定：效用得分低者胜；置信度按原始相对差距分档；打平输出 tie（不默认王博）
    comparable = [d for d in deltas if d["better"] != "unknown"]
    if utility is not None and utility["kb"] != utility["wang"]:
        winner = "knowledge_base" if utility["kb"] < utility["wang"] else "wang"
        confidence = _confidence_by_relative_gap(comparable_vals)
        reason = (f"统一效用得分：知识库 {utility['kb']} vs 综合调度 {utility['wang']}，"
                  f"（熵权 {weights}）{'知识库方案' if winner == 'knowledge_base' else '综合调度'}更优")
    else:
        # 无法定量（维度不足或效用持平）→ 看是否存在严格更优维度；全打平则输出 tie
        wang_wins = sum(1 for d in comparable if d["better"] == "wang")
        kb_wins = sum(1 for d in comparable if d["better"] == "kb")
        if not comparable:
            winner, confidence, reason = "wang", "low", "无可比维度，默认采用全局最优的综合调度方案"
        elif kb_wins == 0 and wang_wins == 0:
            # 所有可比维度完全持平：诚实输出 tie，不默认王博，置信度为低差距
            winner, confidence, reason = "tie", "low", \
                f"知识库与综合调度在全部 {len(comparable)} 个可比维度完全持平，无显著差距"
        elif kb_wins == 0:
            winner, confidence, reason = "wang", "medium", \
                f"综合调度在全部 {len(comparable)} 个可比维度均不劣于知识库方案（全局最优）"
        elif wang_wins == 0:
            winner, confidence, reason = "knowledge_base", "medium", \
                f"知识库方案在全部 {len(comparable)} 个可比维度均不劣于综合调度方案"
        elif wang_wins > kb_wins:
            winner, confidence, reason = "wang", "medium", \
                f"综合调度 {wang_wins} 维更优、{kb_wins} 维落后，作为全局最优方案优先采用"
        else:
            winner, confidence, reason = "knowledge_base", "medium", \
                f"知识库方案 {kb_wins} 维更优、综合调度 {wang_wins} 维落后，建议复核综合调度约束"

    return {
        "winner": winner,
        "confidence": confidence,
        "utility": utility,
        "weights": weights,
        "deltas": deltas,
        "kb_view": {
            "route": kb.get("route"), "encryption_no": kb.get("encryption_no"),
            "route_algorithm_number": kb.get("route_algorithm_number"),
            "encryption_name": kb.get("encryption_name"),
            "anomaly_detection": kb_det,
            "anomaly_recovery": kb_rec,
            "dos_detection": kb_dos,
            "execution_delay_s": kb.get("execution_delay_s"),
            "transmission_delay_s": kb.get("transmission_delay_s"),
            "total_delay_s": kb_total,
            "error_rate": kb_err,
            "security_level": kb_sec,
            "objective_value": kb.get("objective_value"),
        },
        "wang_view": {
            "route": wg.get("route"), "encryption_no": wg.get("encryption_no"),
            "route_algorithm_number": wg.get("route_algorithm_number"),
            "encryption_name": wg.get("encryption_name"),
            "algorithm_selection": wg.get("algorithm_selection"),
            "execution_delay_s": wg.get("execution_delay_s"),
            "transmission_delay_s": wg.get("transmission_delay_s"),
            "total_delay_s": wg_total,
            "error_rate": wg_err,
            "security_level": wg_sec,
            "external_objective": wg.get("external_objective"),
        },
        # 选型对齐（以综合调度王博为基准）：逐项给出知识库 vs 王博的选型是否一致，
        # 供前端「选型对齐」列直接渲染，避免前端自行拼字段二次出错。
        "selection_alignment": {
            "encryption": {"kb": kb.get("encryption_no"), "wang": wg.get("encryption_no"),
                           "aligned": kb.get("encryption_no") == wg.get("encryption_no")},
            "anomaly_detection": {"kb": kb_det, "wang": wg_det, "aligned": kb_det == wg_det},
            "anomaly_recovery": {"kb": kb_rec, "wang": wg_rec, "aligned": kb_rec == wg_rec},
            "dos_detection": {"kb": kb_dos, "wang": wg_dos, "aligned": kb_dos == wg_dos},
            "routing": {"kb": kb_route, "wang": wg_route, "aligned": kb_route == wg_route},
        },
        "reason": reason,
        "caveat": "统一口径对比：total_delay 按王博同源五环节公式显式加总（仅用于方案间"
                  "公平对比，不改变分项出处的独立登记）；误差率同源「检测×恢复」组合表；"
                  "安全等级方向已统一为「越小越安全」（据 Schema 证据，与王博 g 口径一致）；"
                  "权重由熵权法从两方案数据导出，非拍脑袋等权",
    }


def _wang_method_metrics(sel: dict, data_type: Any) -> Optional[dict]:
    """从任务二王博五元组（encryption/anomaly_detection/anomaly_recovery/dos_detection/
    routing）按王博同源常量反查三个可比指标，供 ``_compare_methods`` 做熵权对比。

    与 ``compare_solutions`` 中王博侧指标口径完全一致：
      error_rate    = E_RATE[(det-1)*3 + (rec-1)]（检测×恢复联合误差）
      security_level= G_LEVEL[enc-1]（加密安全等级，越小越安全）
      total_delay_s = T1[enc-1]+T2[det-1]+T3[rec-1]+T4[dos-1]+T5[route-1]
                      + T_TRANSFER[(route-1)*4+(data_type-1)] + T_DISPATCH
    任一编号越界或缺 data_type（传输时延无法反查）时返回 None，宁缺勿造。
    """
    try:
        from . import wang_algorithm as _wa  # 延迟导入，隔离依赖
    except Exception:  # noqa: BLE001
        return None
    if not isinstance(sel, dict):
        return None
    enc = sel.get("encryption")
    det = sel.get("anomaly_detection")
    rec = sel.get("anomaly_recovery")
    dos = sel.get("dos_detection")
    route = sel.get("routing")
    try:
        dt = int(data_type)
    except (TypeError, ValueError):
        return None
    def _idx(v, lo, hi):
        try:
            i = int(v)
            return (i - 1) if lo <= i <= hi else None
        except (TypeError, ValueError):
            return None
    e = _idx(enc, 1, 9)
    d = _idx(det, 1, 3)
    r = _idx(rec, 1, 3)
    o = _idx(dos, 1, 3)
    t = _idx(route, 1, 3)
    if e is None or d is None or r is None or o is None or t is None:
        return None
    if not (1 <= dt <= 4):
        return None
    try:
        err = float(_wa.E_RATE[d * 3 + r])
        sec = float(_wa.G_LEVEL[e])
        trans = float(_wa.T_TRANSFER[t * 4 + (dt - 1)])
        exec_delay = float(_wa.T1[e])
        total = (exec_delay + float(_wa.T2[d]) + float(_wa.T3[r])
                 + float(_wa.T4[o]) + float(_wa.T5[t]) + trans + float(_wa.T_DISPATCH))
    except Exception:  # noqa: BLE001
        return None
    return {
        "encryption_no": enc,
        "anomaly_detection": det,
        "anomaly_recovery": rec,
        "dos_detection": dos,
        "route_algorithm_number": route,
        "error_rate": err,
        "security_level": sec,
        "total_delay_s": total,
        "execution_delay_s": exec_delay,
        "transmission_delay_s": trans,
    }


def _compare_methods(kb_method: Optional[dict], wang_method: Optional[dict],
                     data_type: Any) -> dict:
    """任务二「知识库自荐五元组 vs 王博综合调度对照」的对称对比。

    与 ``compare_solutions`` 完全同源、同一套判定算法（熵权法定权重 → 归一化加权
    效用得分 → 分低者胜 → confidence 三档），仅输入不同：
      - 知识库侧：kb_method（采集画像驱动，本身已带 total_delay_s/error_rate/
        security_level）。
      - 王博侧：wang_method 五元组（任务一约束驱动），指标由 ``_wang_method_metrics``
        按王博同源口径反查补齐。
    两者输入刻意不同（知识库=采集画像，王博=任务一约束），正是要对比的差异来源。

    返回 { winner, confidence, utility, weights, deltas, kb_view, wang_view, reason }。
    任一侧缺失指标（无法定量）时 confidence 为 low。
    """
    # 王博侧指标反查
    wang_view = _wang_method_metrics(wang_method, data_type) if wang_method else None
    if kb_method is None and wang_view is None:
        return {"winner": "infeasible", "confidence": "low", "utility": None,
                "weights": None, "deltas": [],
                "kb_view": None, "wang_view": None,
                "reason": "知识库与王博均未产出可行五元组，无法对比"}
    if wang_view is None:
        return {"winner": "knowledge_base", "confidence": "low", "utility": None,
                "weights": None, "deltas": [],
                "kb_view": kb_method, "wang_view": None,
                "reason": "王博未产出可行五元组或指标无法反查，仅知识库方案可用"}
    if kb_method is None:
        return {"winner": "wang", "confidence": "low", "utility": None,
                "weights": None, "deltas": [],
                "kb_view": None, "wang_view": wang_view,
                "reason": "知识库未产出可行五元组，仅王博方案可用"}

    # 三个可比维度（与 compare_solutions 相同：total_delay_s / error_rate / security_level，
    # 均越小越优）
    kb_total = kb_method.get("total_delay_s")
    wg_total = wang_view.get("total_delay_s")
    kb_err = kb_method.get("error_rate")
    wg_err = wang_view.get("error_rate")
    kb_sec = kb_method.get("security_level")
    wg_sec = wang_view.get("security_level")

    dims = [
        ("total_delay_s", kb_total, wg_total, "统一总时延越低越优"),
        ("error_rate", kb_err, wg_err, "误差率越低越优"),
        ("security_level", kb_sec, wg_sec, "安全等级越低越优（越小越安全）"),
    ]

    deltas = []
    comparable_vals = []
    for name, kv, wv, note in dims:
        if kv is None or wv is None:
            deltas.append({"dimension": name, "kb": kv, "wang": wv, "delta": None,
                           "better": "unknown", "reason": "任一方该维度缺失，不参与判定",
                           "note": note, "is_component": False})
            continue
        delta = round(wv - kv, 8)
        better = "wang" if wv < kv else ("kb" if wv > kv else "tie")
        reason = ("王博更优" if better == "wang" else
                  "知识库更优" if better == "kb" else "两者持平")
        deltas.append({"dimension": name, "kb": kv, "wang": wv, "delta": delta,
                       "better": better, "reason": reason, "note": note,
                       "is_component": False})
        comparable_vals.append((name, kv, wv))

    weights = None
    utility = None
    if len(comparable_vals) >= 2:
        mat = [[-kv, -wv] for (_, kv, wv) in comparable_vals]  # 越小越优 → 取负正向化
        matrix = [[mat[j][i] for j in range(len(mat))] for i in range(2)]
        try:
            w_vec = _entropy_weights(matrix)
            weights = {comparable_vals[i][0]: round(w_vec[i], 6)
                       for i in range(len(comparable_vals))}
            kb_util = 0.0
            wg_util = 0.0
            for i, (name, kv, wv) in enumerate(comparable_vals):
                lo, hi = min(kv, wv), max(kv, wv)
                span = hi - lo
                if span == 0:
                    kvn = wvn = 0.0
                else:
                    kvn = (kv - lo) / span
                    wvn = (wv - lo) / span
                kb_util += w_vec[i] * kvn
                wg_util += w_vec[i] * wvn
            utility = {"kb": round(kb_util, 6), "wang": round(wg_util, 6)}
        except Exception:  # noqa: BLE001
            weights = None
            utility = None

    if utility is not None and utility["kb"] != utility["wang"]:
        winner = "knowledge_base" if utility["kb"] < utility["wang"] else "wang"
        confidence = _confidence_by_relative_gap(comparable_vals)
        reason = (f"统一效用得分：知识库 {utility['kb']} vs 王博 {utility['wang']}，"
                  f"（熵权 {weights}）{'知识库' if winner == 'knowledge_base' else '王博'}更优")
    else:
        comparable = [d for d in deltas if d["better"] != "unknown"]
        wang_wins = sum(1 for d in comparable if d["better"] == "wang")
        kb_wins = sum(1 for d in comparable if d["better"] == "kb")
        if not comparable:
            winner, confidence, reason = "wang", "low", "无可比维度，默认采用全局最优的王博方案"
        elif kb_wins == 0 and wang_wins == 0:
            winner, confidence, reason = "tie", "low", \
                f"知识库与王博在全部 {len(comparable)} 个可比维度完全持平，无显著差距"
        elif kb_wins == 0:
            winner, confidence, reason = "wang", "medium", \
                f"王博在全部 {len(comparable)} 个可比维度均不劣于知识库方案（全局最优）"
        elif wang_wins == 0:
            winner, confidence, reason = "knowledge_base", "medium", \
                f"知识库方案在全部 {len(comparable)} 个可比维度均不劣于王博方案"
        elif wang_wins > kb_wins:
            winner, confidence, reason = "wang", "medium", \
                f"王博 {wang_wins} 维更优、{kb_wins} 维落后，作为全局最优方案优先采用"
        else:
            winner, confidence, reason = "knowledge_base", "medium", \
                f"知识库 {kb_wins} 维更优、王博 {wang_wins} 维落后，建议复核王博约束"

    return {
        "winner": winner,
        "confidence": confidence,
        "utility": utility,
        "weights": weights,
        "deltas": deltas,
        "kb_view": kb_method,
        "wang_view": wang_view,
        "reason": reason,
    }


def _compare_methods_two_dim(kb_method: Optional[dict], wang_method: Optional[dict]) -> dict:
    """两维对比（剔除安全等级）：只用「时延 + 误差率」熵权打分，效用低者胜。

    用户口径 2026-12-10：安全等级概念较虚、难以量化比较，打分评估中剔除，
    仅保留总时延(total_delay_s) 与 误差率(error_rate) 两个确切指标。
    方法与 _compare_methods 同源（熵权定权重 → min-max 归一化 → 效用低者胜）。
    """
    if kb_method is None and wang_method is None:
        return {"winner": "infeasible", "confidence": "low", "utility": None,
                "weights": None, "deltas": [],
                "kb_view": None, "wang_view": None,
                "reason": "知识库与综合调度均未产出可行五元组"}
    if wang_method is None:
        return {"winner": "knowledge_base", "confidence": "low", "utility": None,
                "weights": None, "deltas": [],
                "kb_view": kb_method, "wang_view": None,
                "reason": "综合调度未产出可行五元组，仅知识库方案可用"}
    if kb_method is None:
        return {"winner": "wang", "confidence": "low", "utility": None,
                "weights": None, "deltas": [],
                "kb_view": None, "wang_view": wang_method,
                "reason": "知识库未产出可行五元组，仅综合调度方案可用"}

    dims = [
        ("total_delay_s", kb_method.get("total_delay_s"), wang_method.get("total_delay_s"),
         "总时延越低越优"),
        ("error_rate", kb_method.get("error_rate"), wang_method.get("error_rate"),
         "误差率越低越优"),
    ]
    deltas = []
    comparable_vals = []
    for name, kv, wv, note in dims:
        if kv is None or wv is None:
            deltas.append({"dimension": name, "kb": kv, "wang": wv, "delta": None,
                           "better": "unknown", "reason": "任一方该维度缺失",
                           "note": note})
            continue
        delta = round(wv - kv, 8)
        better = "wang" if wv < kv else ("kb" if wv > kv else "tie")
        reason = ("综合调度更优" if better == "wang" else
                  "知识库更优" if better == "kb" else "两者持平")
        deltas.append({"dimension": name, "kb": kv, "wang": wv, "delta": delta,
                       "better": better, "reason": reason, "note": note})
        comparable_vals.append((name, kv, wv))

    weights = None
    utility = None
    if len(comparable_vals) >= 2:
        mat = [[-kv, -wv] for (_, kv, wv) in comparable_vals]
        matrix = [[mat[j][i] for j in range(len(mat))] for i in range(2)]
        try:
            w_vec = _entropy_weights(matrix)
            weights = {comparable_vals[i][0]: round(w_vec[i], 6)
                       for i in range(len(comparable_vals))}
            kb_util = 0.0
            wg_util = 0.0
            for i, (name, kv, wv) in enumerate(comparable_vals):
                lo, hi = min(kv, wv), max(kv, wv)
                span = hi - lo
                if span == 0:
                    kvn = wvn = 0.0
                else:
                    kvn = (kv - lo) / span
                    wvn = (wv - lo) / span
                kb_util += w_vec[i] * kvn
                wg_util += w_vec[i] * wvn
            utility = {"kb": round(kb_util, 6), "wang": round(wg_util, 6)}
        except Exception:  # noqa: BLE001
            weights = None
            utility = None

    if utility is not None and utility["kb"] != utility["wang"]:
        winner = "knowledge_base" if utility["kb"] < utility["wang"] else "wang"
        confidence = _confidence_by_relative_gap(comparable_vals)
        reason = (f"两维效用得分：知识库 {utility['kb']} vs 综合调度 {utility['wang']}，"
                  f"（熵权 {weights}）{'知识库' if winner == 'knowledge_base' else '综合调度'}更优")
    else:
        comparable = [d for d in deltas if d["better"] != "unknown"]
        wang_wins = sum(1 for d in comparable if d["better"] == "wang")
        kb_wins = sum(1 for d in comparable if d["better"] == "kb")
        if not comparable:
            winner, confidence, reason = "wang", "low", "无可比维度，默认采用综合调度方案"
        elif kb_wins == 0 and wang_wins == 0:
            winner, confidence, reason = "tie", "low", "知识库与综合调度在两维完全持平"
        elif kb_wins == 0:
            winner, confidence, reason = "wang", "medium", "综合调度在两维均不劣于知识库方案"
        elif wang_wins == 0:
            winner, confidence, reason = "knowledge_base", "medium", "知识库方案在两维均不劣于综合调度"
        elif wang_wins > kb_wins:
            winner, confidence, reason = "wang", "medium", "综合调度在两维更优，优先采用"
        else:
            winner, confidence, reason = "knowledge_base", "medium", "知识库方案在两维更优"

    return {
        "winner": winner,
        "confidence": confidence,
        "utility": utility,
        "weights": weights,
        "deltas": deltas,
        "kb_view": kb_method,
        "wang_view": wang_method,
        "reason": reason,
    }


# ---------------------------------------------------------------------------
# 主求解入口
# ---------------------------------------------------------------------------

def solve(request: dict, dataset: Any = None,
          feedback_samples: Optional[List[dict]] = None,
          feedback_error: Optional[Dict[tuple, float]] = None,
          feedback_weight: float = 0.5) -> dict:
    """联合决策求解主入口（签名固定）。

    ``feedback_samples``：可选，已转成历史基线同构的反馈样本列表（见
    ``FeedbackStore.to_history_baselines``）。传入时，历史对比参照系会把反馈样本
    合并进历史基线，用于观察「加入反馈样本后」的对比变化；不传则用纯原始历史基线。

    ``feedback_error``：可选，``(routing, encryption) -> 实测误差率`` 的聚合映射（见
    ``FeedbackStore.to_error_by_combo``）。传入时，候选的误差分量会按回流实测值做
    调和修正（feedback_weight 控制回流证据占比），从而**真正改变候选打分与排序**；
    不传则保持纯静态评分。这是方向二的落地：反馈样本从「只改参照系」升级为「参与
    打分排序」。

    返回契约冻结的顶层字段；execution_allowed 恒 false。
    """
    started = time.perf_counter()
    trace: List[dict] = []
    null_fields: List[dict] = []

    # ---- 步骤 1：输入解析 ----
    requirement = request.get("requirement") or request
    policy = request.get("replay_policy") or {}
    mode_policy = policy.get("mode", MODE_AUTO)
    threshold = float(policy.get("deviation_threshold", 0.2))
    weights = request.get("weights") or DEFAULT_WEIGHTS
    top_n = int(request.get("top_n") or 5)
    scenario_id = request.get("scenario_id") or "default-scenario"
    include_plain = bool(request.get("include_plain_encryption", False))

    if dataset is None:
        dataset, _source_kind = _load_dataset()
    topology_version = _dataset_meta(dataset, "topology_version", "unknown-topo")

    trace.append({"step": 1, "name": "输入解析", "status": "ok", "detail": {
        "scenario_id": scenario_id, "topology_version": topology_version,
        "mode_policy": mode_policy, "deviation_threshold": threshold,
        "include_plain_encryption": include_plain,
        "requirement": _requirement_fields(requirement),
    }})

    # 基础完整性：缺 data_type 直接不可解
    if requirement.get("data_type") is None:
        trace[0]["status"] = "rejected"
        trace[0]["detail"]["replay_miss_reason"] = "missing_data_type"
        return _finalize(ok=False, mode="resolve", replay=False, scenario_id=scenario_id,
                         requirement=requirement, candidates_total=0, candidates=[],
                         top_n=[], best=None, trace=trace,
                         comparison=compare_options(None, None),
                         null_fields=[_null("combined_delay_s",
                                            "execution 与 transmission 非同源，不加总")],
                         timing_ms=_zero_timing(), solver="placeholder",
                         cache={"hit": False, "key": "", "topology_version": topology_version},
                         error="missing_data_type: 缺少 data_type，无法求解")

    req_hash = _requirement_hash(requirement, scenario_id, weights, include_plain,
                                 feedback_error)

    # ---- 重演判定：基线 = 本次求解已批准决策（进程内）；历史 4 行不作重演依据 ----
    solved_baseline = _SOLVED_BASELINE.get(req_hash)
    force_resolve = mode_policy == MODE_RESOLVE
    deviation = (_constraint_deviation(requirement, solved_baseline.get("requirement", {}))
                 if solved_baseline else 1.0)
    replay_hit = solved_baseline is not None and deviation <= threshold

    if mode_policy in (MODE_AUTO, MODE_REPLAY) and replay_hit and not force_resolve:
        # 命中重演：复用已批准决策，不重新枚举/求解
        history_baseline = _history_for_requirement(requirement, dataset)
        comparison = compare_options(None, history_baseline)
        replay_best = dict(solved_baseline["decision"])
        replay_best["source"] = "replay:solved-baseline"
        trace.append({"step": 2, "name": "候选枚举", "status": "replay",
                      "detail": {"reused_baseline": True}})
        trace.append({"step": 3, "name": "约束过滤", "status": "replay", "detail": {}})
        trace.append({"step": 4, "name": "目标打分", "status": "replay", "detail": {}})
        trace.append({"step": 5, "name": "Top-N 排序", "status": "replay", "detail": {}})
        trace.append({"step": 6, "name": "历史对比", "status": "ok",
                      "detail": {"baseline_record_id": (history_baseline or {}).get("record_id")
                                 or (history_baseline or {}).get("sample_id")}})
        trace.append({"step": 7, "name": "输出与落库", "status": "ok", "detail": {}})

        total_ms = (time.perf_counter() - started) * 1000.0
        cold_total = _COLD_TIMING.get(req_hash, total_ms)
        return _finalize(
            ok=True, mode="replay", replay=True, scenario_id=scenario_id,
            requirement=requirement, candidates_total=0, candidates=[], top_n=[replay_best],
            best=replay_best, trace=trace, comparison=comparison,
            null_fields=[_null("combined_delay_s", "execution 与 transmission 非同源，不加总"),
                         _null("best.execution_delay_s", "重演基线未携带执行时延出处")],
            timing_ms={"enumerate": 0, "filter": 0, "score": 0,
                       "total": round(total_ms, 6), "cold_total": round(cold_total, 6),
                       "speedup": round(cold_total / total_ms, 4) if total_ms > 0 else 0.0},
            solver=solved_baseline.get("solver", "placeholder"),
            cache={"hit": True, "key": req_hash, "topology_version": topology_version})

    # 强制 replay 且无进程内已批准基线（或偏离超阈值）→ 不可回放
    if mode_policy == MODE_REPLAY and not replay_hit:
        trace[0]["detail"]["replay_miss_reason"] = (
            "deviation_exceeded" if solved_baseline else "no_solved_baseline")
        for step, name in ((2, "候选枚举"), (3, "约束过滤"), (4, "目标打分"),
                          (5, "Top-N 排序"), (6, "历史对比")):
            trace.append({"step": step, "name": name, "status": "skipped", "detail": {}})
        trace.append({"step": 7, "name": "输出与落库", "status": "rejected", "detail": {}})
        return _finalize(ok=False, mode="replay", replay=False, scenario_id=scenario_id,
                         requirement=requirement, candidates_total=0, candidates=[],
                         top_n=[], best=None, trace=trace,
                         comparison=compare_options(None, None),
                         null_fields=[_null("combined_delay_s", "execution 与 transmission 非同源，不加总")],
                         timing_ms=_zero_timing(), solver="placeholder",
                         cache={"hit": False, "key": req_hash, "topology_version": topology_version},
                         error="no_replay_baseline")

    if solved_baseline is None:
        trace[0]["detail"]["replay_miss_reason"] = "no_solved_baseline"
    elif not replay_hit:
        trace[0]["detail"]["replay_miss_reason"] = "deviation_exceeded"
    else:
        trace[0]["detail"]["replay_miss_reason"] = "policy_resolve"

    # 枚举用需求视图：path_candidates / encryption_limit 在请求顶层，并入需求副本
    enum_requirement = dict(requirement)
    enum_requirement["path_candidates"] = request.get("path_candidates") or []
    enum_requirement["encryption_limit"] = request.get("encryption_limit")

    # ---- 三级加速(a)：枚举/过滤/打分记忆化 ----
    memo = _ENUM_MEMO.get(req_hash)
    cold_total_ms = _COLD_TIMING.get(req_hash)
    enumerate_ms = filter_ms = score_ms = 0.0
    if memo is not None:
        options = [dict(o) for o in memo["options"]]
        trace.append({"step": 2, "name": "候选枚举", "status": "memo_hit",
                      "detail": memo["enum_detail"]})
    else:
        # 三级加速(b)：拓扑版本缓存；版本变更即失效（键含 scenario_id + topology_version）
        topo_key = f"{scenario_id}:{topology_version}"
        _TOPO_CACHE.get(topo_key)  # 命中检查；拓扑变更时键自然不同即失效
        t0 = time.perf_counter()
        options = enumerate_options(enum_requirement, dataset,
                                    include_plain_encryption=include_plain)
        enumerate_ms = (time.perf_counter() - t0) * 1000.0

        t0 = time.perf_counter()
        options = filter_by_constraints(options, requirement)
        filter_ms = (time.perf_counter() - t0) * 1000.0

        t0 = time.perf_counter()
        options = score_options(options, weights,
                                feedback_error=feedback_error,
                                feedback_weight=feedback_weight)
        score_ms = (time.perf_counter() - t0) * 1000.0

        enum_detail = {"encryption_count": len(_iter_encryption(dataset, include_plain)),
                       "route_count": len(requirement.get("path_candidates") or []),
                       "combos": len(options)}
        memo = {"options": options, "enum_detail": enum_detail}
        _ENUM_MEMO[req_hash] = memo
        _TOPO_CACHE[topo_key] = {"shortlist": [o["route"] + "/" + str(o["encryption_no"])
                                               for o in options if o["feasible"]]}
        trace.append({"step": 2, "name": "候选枚举", "status": "ok", "detail": enum_detail})

    rejected = [{"route": o["route"], "encryption_no": o["encryption_no"],
                 "reason": o["reject_reason"],
                 "value": (o["execution_delay_s"] if o["reject_reason"] == REJECT_DELAY
                           else o["error_rate"] if o["reject_reason"] == REJECT_ERROR
                           else o["security_level"] if o["reject_reason"] == REJECT_SECURITY
                           else None),
                 "limit": (requirement.get("max_delay_s") if o["reject_reason"] == REJECT_DELAY
                           else requirement.get("max_error_rate")
                           if o["reject_reason"] == REJECT_ERROR
                           else requirement.get("min_security_level")
                           if o["reject_reason"] == REJECT_SECURITY else None)}
                for o in options if not o["feasible"]]
    trace.append({"step": 3, "name": "约束过滤", "status": "ok",
                  "detail": {"total": len(options), "rejected": rejected,
                             "feasible": sum(1 for o in options if o["feasible"])}})

    feasible = [o for o in options if o["feasible"]]
    feasible.sort(key=lambda o: (o["objective_value"] if o["objective_value"] is not None
                                 else float("inf")))
    top_list = feasible[:top_n]
    best = feasible[0] if feasible else None
    trace.append({"step": 4, "name": "目标打分", "status": "ok",
                  "detail": {"weighted": _normalize_weights(weights)}})
    trace.append({"step": 5, "name": "Top-N 排序", "status": "ok",
                  "detail": {"feasible": len(feasible), "top_n": len(top_list)}})

    # ---- 历史对比（仅对比，confidence 封顶 medium）----
    # 若传入了反馈样本（已同构），合并进历史基线参照系；决策本身不变，仅对比参照系变化
    history_baseline = _history_for_requirement_with_feedback(
        requirement, dataset, feedback_samples)
    comparison = compare_options(best, history_baseline)
    trace.append({"step": 6, "name": "历史对比", "status": "ok",
                  "detail": {"winner": comparison["winner"],
                             "confidence": comparison["confidence"]}})
    trace.append({"step": 7, "name": "输出与落库", "status": "ok",
                  "detail": {"execution_allowed": False}})

    # ---- 外部求解派发（未接入 → 占位求解器；已接入 → 真实算法结果覆盖 best）----
    dispatcher = request.get("dispatcher") or PlaceholderDispatcher()
    dispatch = dispatcher.dispatch(requirement, options, requirement, weights)
    solver = dispatch.get("solver", "placeholder")

    total_ms = (time.perf_counter() - started) * 1000.0
    if cold_total_ms is None:
        cold_total_ms = total_ms
        _COLD_TIMING[req_hash] = total_ms
    speedup = round(cold_total_ms / total_ms, 4) if total_ms > 0 else 0.0

    # 外部算法成功选定 → 用真实算法决策覆盖 best（任务④：调度结果来自算法计算）
    external_decision: Optional[dict] = None
    if dispatch.get("status") == "selected" and dispatch.get("decision"):
        external_decision = _apply_external_decision(
            dispatch["decision"], dispatch.get("external_objective"),
            requirement, dataset, best)

    # 求解成功：登记进程内已批准决策，作为同 request 第二次调用的重演基线
    if best is not None:
        decision = {
            "route": best["route"],
            "route_algorithm_number": best["route_algorithm_number"],
            "encryption_no": best["encryption_no"],
            "encryption_name": best["encryption_name"],
            "execution_delay_s": best["execution_delay_s"],
            "transmission_delay_s": best["transmission_delay_s"],
            "error_rate": best["error_rate"],
            "security_level": best["security_level"],
            "objective_value": best["objective_value"],
            "score_breakdown": best["score_breakdown"],
            "reference_objective_value": None,
        }
        _SOLVED_BASELINE[req_hash] = {"decision": decision, "solver": solver,
                                       "requirement": _requirement_fields(requirement)}
        sid = requirement.get("sample_id")
        if sid is not None:
            _REPLAY_INDEX.setdefault(str(sid), []).append(req_hash)

    # null 字段登记
    null_fields.append(_null("combined_delay_s", "execution 与 transmission 非同源，不加总"))
    null_fields.append(_null("reference_objective_value",
                             "适配层不计算既有目标函数；该字段仅历史对比，新方案保持 null"))
    if best is not None:
        for f in ("execution_delay_s", "transmission_delay_s", "error_rate"):
            if best.get(f) is None:
                null_fields.append(_null(f, "对应来源档案缺失，保持 null"))

    # 知识库方案 vs 综合调度方案：物理量层面对比（任务：判定哪个方案更好及依据）
    solution_comparison = compare_solutions(best, external_decision, requirement) \
        if external_decision is not None else None

    return _finalize(
        ok=best is not None, mode="solve", replay=False, scenario_id=scenario_id,
        requirement=requirement, candidates_total=len(options), candidates=options,
        top_n=top_list, best=best, trace=trace, comparison=comparison,
        null_fields=null_fields,
        timing_ms={"enumerate": round(enumerate_ms, 6), "filter": round(filter_ms, 6),
                   "score": round(score_ms, 6), "total": round(total_ms, 6),
                   "cold_total": round(cold_total_ms, 6), "speedup": speedup},
        solver=solver,
        cache={"hit": memo is not None and req_hash in _ENUM_MEMO, "key": req_hash,
               "topology_version": topology_version},
        error=None if best is not None else "无满足约束的可行组合，保持现有配置",
        external_decision=external_decision,
        solution_comparison=solution_comparison)


def _apply_external_decision(decision: dict, external_objective: Optional[float],
                             requirement: dict, dataset: Any,
                             best: Optional[dict]) -> Optional[dict]:
    """把外部算法（王博多目标优化）的 5 元组决策归一化到引擎 best 口径。

    王博 decision 字段：
      encryption（1~9）、anomaly_detection（1~3）、anomaly_recovery（1~3）、
      dos_detection（1~3）、routing（1~3）
    映射到知识库：
      encryption        → best["encryption_no"]
      routing           → best["route_algorithm_number"]（同为路由算法编号 1~3）
      anomaly_* / dos_* → 完整 algorithm_selection（知识库 best 原本不含，新增）
      external_objective→ best["external_objective"]（真实目标函数值，非适配层评分）

    分项数值（execution_delay_s / transmission_delay_s / error_rate / security_level）
    按选中编号从 dataset 反查补全（同源出处置信），补不到保持 None 并如实标注。
    返回归一化后的 best dict；原 best 仅作适配层评分参考，真实决策以本返回为准。
    """
    enc_no = decision.get("encryption")
    routing_no = decision.get("routing")
    det = decision.get("anomaly_detection")
    rec = decision.get("anomaly_recovery")
    dos = decision.get("dos_detection")
    data_type = requirement.get("data_type")

    # 反查加密档案
    enc_rec: Optional[dict] = None
    for p in _iter_encryption(dataset):
        if p["algorithm_number"] == enc_no:
            enc_rec = p
            break
    exec_delay = enc_rec.get("execution_delay_s") if enc_rec else None
    sec_level = enc_rec.get("security_level") if enc_rec else None
    enc_name = enc_rec.get("algorithm_name") if enc_rec else f"encryption:{enc_no}"

    # 反查路由传输时延
    route_rec = _find_route(dataset, routing_no, data_type)
    trans_delay = route_rec.get("transmission_delay_s") if route_rec else None

    # 反查检测×恢复联合误差
    combo = _find_combo(dataset, det, rec)
    error_rate = _combo_rate(combo)

    result: Dict[str, Any] = {
        "route": f"route-{routing_no}",
        "route_algorithm_number": routing_no,
        "node_sequence": None,
        "encryption_no": enc_no,
        "encryption_name": enc_name,
        "security_level": sec_level,
        "security_margin": (requirement.get("min_security_level") - sec_level
                            if isinstance(sec_level, (int, float)) and
                            isinstance(requirement.get("min_security_level"), (int, float))
                            else None),
        "execution_delay_s": exec_delay,
        "transmission_delay_s": trans_delay,
        "error_rate": error_rate,
        "algorithm_selection": {
            "encryption": enc_no,
            "anomaly_detection": det,
            "anomaly_recovery": rec,
            "dos_detection": dos,
            "routing": routing_no,
        },
        "external_objective": external_objective,
        "external_solver": "wang-pulp",
        # 适配层评分字段：外部算法不产适配层评分，标 None 不混算
        "objective_value": None,
        "score_breakdown": None,
        "reference_objective_value": None,
        "sources": {
            "execution_delay_s": (f"algorithm_profile:encryption:{enc_no}"
                                  if enc_rec else None),
            "transmission_delay_s": (f"route_profile:r{routing_no}/t{data_type}"
                                     if route_rec else None),
            "error_rate": (f"error_combination:d{det}/r{rec}" if combo else None),
            "security_level": (f"algorithm_profile:encryption:{enc_no}"
                               if enc_rec else None),
        },
        "missing_sources": [f for f in (
            "encryption.execution_delay_s" if exec_delay is None else None,
            "route_profile:transmission_delay_s" if trans_delay is None else None,
            "error_combination:combination_error_rate" if error_rate is None else None,
            "encryption.security_level" if sec_level is None else None,
        ) if f],
        "feasible": True,
        "reject_reason": None,
        "reject_reasons": [],
    }
    return result


def _zero_timing() -> dict:
    return {"enumerate": 0, "filter": 0, "score": 0, "total": 0,
            "cold_total": 0, "speedup": 0}


def _null(field: str, reason: str) -> dict:
    return {"field": field, "reason": reason}


def _finalize(ok: bool, mode: str, replay: bool, scenario_id: str, requirement: dict,
              candidates_total: int, candidates: List[dict], top_n: List[dict],
              best: Optional[dict], trace: List[dict], comparison: dict,
              null_fields: List[dict], timing_ms: dict, solver: str, cache: dict,
              error: Optional[str] = None,
              external_decision: Optional[dict] = None,
              solution_comparison: Optional[dict] = None) -> dict:
    out: Dict[str, Any] = {
        "ok": ok,
        "mode": mode,
        "replay": replay,
        "scenario_id": scenario_id,
        "requirement": requirement,
        "candidates_total": candidates_total,
        "candidates": candidates,
        "top_n": top_n,
        "best": best,
        "trace": trace,
        "comparison": comparison,
        "null_fields": null_fields,
        "timing_ms": timing_ms,
        "solver": solver,
        "cache": cache,
        "execution_allowed": False,  # 硬约束：恒 false
    }
    if external_decision is not None:
        # 外部算法决策：真实调度结果（来自算法计算），best 仍保留适配层评分参考
        out["external_decision"] = external_decision
    if solution_comparison is not None:
        # 知识库方案 vs 综合调度方案的物理量层面对比（任务：判定哪个方案更好及依据）
        out["solution_comparison"] = solution_comparison
    if error:
        out["error"] = error
    return out


def solve_dual(request: dict, dataset: Any = None,
               feedback_samples: Optional[List[dict]] = None,
               feedback_error: Optional[Dict[tuple, float]] = None,
               feedback_weight: float = 0.5) -> dict:
    """双决策对比：原始知识库决策 vs 加入反馈样本后的知识库决策，各与综合调度对比。

    产出两个知识库决策（决策 A = 原始样本，决策 B = 加入反馈样本后），分别与
    王博综合调度方案对比，给出三者谁最优及逐维度理由，供前端「双决策对比」面板渲染。

    实现方式（诚实、复用同一套逻辑）：
      - 决策 A：``solve(request)``（不传反馈样本、不传 feedback_error）→ 纯静态决策。
      - 决策 B：``solve(request, feedback_samples=..., feedback_error=...)``：
          · ``feedback_samples`` 合并进历史对比参照系；
          · ``feedback_error``（``(routing,encryption)->实测误差率``）让反馈样本真正
            参与候选误差分量的调和修正，从而改变打分与排序。
      - 因此决策 best 在「有反馈证据且证据足以翻盘」时会真实变化；本函数如实返回
        ``feedback_effect``（changed/unchanged），不硬造差异。

    返回结构（前端契约）：:
        {
          "ok": bool,
          "decision_a": {...},      # 原始知识库决策（best 口径 + solution_comparison）
          "decision_b": {...},      # 加反馈后的知识库决策
          "feedback_effect": "unchanged" | "changed" | "no_feedback",
          "feedback_count": int,
          "final_winner": "knowledge_base_original" | "knowledge_base_feedback" | "wang" | "infeasible",
          "final_reason": str,
        }
    """
    # 决策 A：原始（不掺反馈样本、不掺 feedback_error）；强制 resolve 确保产出 solution_comparison
    req_a = dict(request)
    req_a.pop("feedback_samples", None)
    replay_policy_a = dict(request.get("replay_policy") or {})
    replay_policy_a["mode"] = MODE_RESOLVE
    req_a["replay_policy"] = replay_policy_a
    result_a = solve(req_a, dataset=dataset)

    has_feedback_evidence = bool(feedback_error) and len(feedback_error) > 0

    if not feedback_samples and not has_feedback_evidence:
        # 无反馈样本且无回流误差证据：两个决策退化为同一个，如实标注
        fw = _dual_final_winner(result_a, result_a)
        if fw == "infeasible":
            reason = ("当前需求约束下知识库与综合调度均无可行解（可行域为空），"
                      "无法判定谁更优；请放宽时延/误差/安全约束后重试")
        else:
            reason = ("当前无反馈样本，两个知识库决策相同；"
                      "最终结论以决策 A 与综合调度的对比为准")
        return {
            "ok": result_a.get("ok", False),
            "decision_a": _dual_decision_view(result_a, "原始样本"),
            "decision_b": _dual_decision_view(result_a, "加入反馈样本"),
            "feedback_effect": "no_feedback",
            "feedback_count": 0,
            "final_winner": fw,
            "final_reason": reason,
        }

    # 决策 B：合并反馈样本进历史对比参照系 + 用回流误差证据修正打分
    # 强制 resolve，避免命中进程内 replay 缓存导致缺 solution_comparison。
    req_b = dict(request)
    req_b.pop("feedback_samples", None)
    replay_policy = dict(request.get("replay_policy") or {})
    replay_policy["mode"] = MODE_RESOLVE
    req_b["replay_policy"] = replay_policy
    result_b = solve(req_b, dataset=dataset, feedback_samples=feedback_samples,
                     feedback_error=feedback_error, feedback_weight=feedback_weight)

    effect = _dual_effect(result_a, result_b)
    return {
        "ok": result_a.get("ok", False) or result_b.get("ok", False),
        "decision_a": _dual_decision_view(result_a, "原始样本"),
        "decision_b": _dual_decision_view(result_b, "加入反馈样本"),
        "feedback_effect": effect,
        "feedback_count": len(feedback_samples or []),
        "final_winner": _dual_final_winner(result_a, result_b),
        "final_reason": _dual_final_reason(result_a, result_b, effect),
    }


def _dual_decision_view(result: dict, label: str) -> dict:
    """把单次 solve 结果提炼为「一个知识库决策」的可展示视图。

    知识库侧的异常检测 / 异常恢复 / DoS 检测三个编号不是枚举变量，而是来自需求
    ``requirement`` 的固定约束值（见 ``enumerate_options`` 的 ``_fixed_anomaly_pair``
    与 ``dos_detection``），因此从 ``result["requirement"]`` 回填，与王博五元组选型
    对齐，保证三方对比同口径。
    """
    best = result.get("best") or {}
    req = result.get("requirement") or {}
    sc = result.get("solution_comparison") or {}
    # 统一总时延优先从 solution_comparison.kb_view 取（solve 已算好），否则 None
    kb_view = sc.get("kb_view") or {}
    return {
        "label": label,
        "ok": result.get("ok", False),
        "route": best.get("route"),
        "route_algorithm_number": best.get("route_algorithm_number"),
        "encryption_no": best.get("encryption_no"),
        "encryption_name": best.get("encryption_name"),
        "anomaly_detection": best.get("anomaly_detection", req.get("anomaly_detection")),
        "anomaly_recovery": best.get("anomaly_recovery", req.get("anomaly_recovery")),
        "dos_detection": best.get("dos_detection", req.get("dos_detection")),
        "execution_delay_s": best.get("execution_delay_s"),
        "transmission_delay_s": best.get("transmission_delay_s"),
        "total_delay_s": kb_view.get("total_delay_s"),
        "error_rate": best.get("error_rate"),
        "security_level": best.get("security_level"),
        "objective_value": best.get("objective_value"),
        "solver": result.get("solver"),
        "solution_comparison": sc,
    }


def _dual_effect(result_a: dict, result_b: dict) -> str:
    """判定「加反馈样本」是否改变了知识库决策（按 best 的加密+路由组合比较）。"""
    best_a = result_a.get("best") or {}
    best_b = result_b.get("best") or {}
    key = lambda b: (b.get("encryption_no"), b.get("route_algorithm_number"))
    if best_a and best_b and key(best_a) != key(best_b):
        return "changed"
    return "unchanged"


def _dual_final_winner(result_a: dict, result_b: dict) -> str:
    """三者（知识库原始 / 知识库加反馈 / 综合调度）谁最优。

    无可行解（知识库与王博均未解出可行方案）时返回 "infeasible"，不得误判为
    综合调度最优。综合调度（王博）为全局最优，默认优先；仅当两个知识库决策都在
    可比维度严格更优时才翻盘。这里沿用 compare_solutions 的 winner 语义。
    """
    ok_a = result_a.get("ok", False)
    ok_b = result_b.get("ok", False)
    # 无可行解：知识库两决策都未解出方案（王博也必无解），如实标注，不兜底成 wang
    if not ok_a and not ok_b:
        return "infeasible"
    sc_a = (result_a.get("solution_comparison") or {}).get("winner")
    sc_b = (result_b.get("solution_comparison") or {}).get("winner")
    # 两个知识库决策若都输给王博 → 王博最优
    if sc_a == "wang" and sc_b == "wang":
        return "wang"
    # 决策 B（加反馈）若翻盘优于王博而 A 没有 → 加反馈决策最优
    if sc_b == "knowledge_base" and sc_a != "knowledge_base":
        return "knowledge_base_feedback"
    # 其余（含 A 单独优于王博）→ 原始决策最优
    if sc_a == "knowledge_base":
        return "knowledge_base_original"
    return "wang"


def _dual_final_reason(result_a: dict, result_b: dict, effect: str) -> str:
    sc_a = (result_a.get("solution_comparison") or {})
    sc_b = (result_b.get("solution_comparison") or {})
    winner = _dual_final_winner(result_a, result_b)
    if winner == "infeasible":
        return ("当前需求约束下知识库与综合调度均无可行解（可行域为空），"
                "无法判定谁更优；请放宽时延/误差/安全约束后重试")
    if winner == "wang":
        return ("综合调度（王博全局最优）在两个知识库决策对比中均不劣于知识库方案；"
                f"知识库决策反馈效果={effect}，未改变最终结论")
    if winner == "knowledge_base_feedback":
        return (f"加入反馈样本后，知识库决策在可比维度严格更优（{sc_b.get('reason', '')}），"
                "优于综合调度与原始决策")
    return (f"原始知识库决策在可比维度严格更优（{sc_a.get('reason', '')}），"
            f"反馈效果={effect}，未改变结论")


# ---------------------------------------------------------------------------
# 电网原始数据驱动的案例库模式（用户 2026-12-09 需求）
# ---------------------------------------------------------------------------
# 与既有"约束驱动"路径完全隔离：仅当请求携带 grid_state / realtime_grid_state 时启用。
# 200 条合成案例按 (n, seed, n_nodes) 缓存，进程内只生成一次（生成约 24s）。
_CASE_LIBRARY_CACHE: Dict[tuple, dict] = {}


def get_case_library(n: int = 200, seed: int = 20261209,
                     n_edges: int = 8, *, regenerate: bool = False) -> dict:
    """取得（或首次生成）边级电网案例库；同参数幂等返回，不重复求解 200 次。"""
    key = (int(n), int(seed), int(n_edges))
    if regenerate or key not in _CASE_LIBRARY_CACHE:
        from .grid_case_kb import generate_edge_cases
        _CASE_LIBRARY_CACHE[key] = generate_edge_cases(
            n=n, seed=seed, n_edges=n_edges)
    return _CASE_LIBRARY_CACHE[key]


def recommend_by_grid_state(request: dict, dataset: Any = None) -> dict:
    """案例模式入口：输入单条边（路由器→安全中心）的五维数据，输出匹配到的五元组策略。

    输入（request 内任一即可）：
      link_state          —— 外部传入的某条边的五维数据（采集/计算/通信时延 + 丢包 + data_type）
      realtime_link_state —— 为 True 时现场生成一条模拟实时五维数据作为输入
      realtime_seed       —— 实时数据的确定性种子（决定采集哪条边 + 五维数值）
      case_config         —— {n, seed, n_edges} 案例库参数（默认 200 条 / 8 边）

    口径（用户 2026-12-10）：
      - 每条边有固定四维约束（时延/误差/安全/类型），约束是预先固定的，不随实时数据推导。
      - 历史样本按 data_type 严格分类，匹配严格同等级、禁止跨级。
      - 知识库五元组 = 匹配到的最优历史样本的五元组（不再实时求解）。
      - 综合调度五元组 = 用该边固定约束喂王博 multi_object 求解。
      - 对比只用「时延 + 误差率」两维熵权打分，剔除安全等级。
    """
    from .grid_case_kb import (match_case, make_realtime_link_state,
                               link_state_summary, edge_constraint_summary,
                               build_edge_constraints, _solve_strategy, _strategy_metrics)

    cfg = dict(request.get("case_config") or {})
    n = int(cfg.get("n", 200))
    seed = int(cfg.get("seed", 20261209))
    n_edges = int(cfg.get("n_edges", 8))

    link_state = request.get("link_state")
    generated = False
    if not link_state and request.get("realtime_link_state"):
        rt_seed = request.get("realtime_seed")
        link_state = make_realtime_link_state(
            seed=int(rt_seed) if rt_seed is not None else None)
        generated = True
    if not link_state:
        return {"ok": False, "error": "missing_link_state",
                "detail": "案例模式需要 link_state 或 realtime_link_state=true",
                "task1": None, "task2": None}

    library = get_case_library(n=n, seed=seed, n_edges=n_edges)
    edges = library.get("edges", [])
    # 案例库健康诊断
    _status_stat: Dict[str, int] = {}
    for _c in library.get("cases", []):
        _s = _c.get("strategy_status") or "unknown"
        _status_stat[_s] = _status_stat.get(_s, 0) + 1
    _sample_note = next((c.get("strategy_note") for c in library.get("cases", [])
                         if c.get("strategy_note")), "")

    # 该边固定四维约束：由实时五维数据的 data_type + edge_id 定位到所属边
    q_edge_id = link_state.get("edge_id")
    edge_constraint = next((e for e in edges if e.get("edge_id") == q_edge_id), None)
    if edge_constraint is None:
        # 兜底：按 data_type 找一条同类型边
        edge_constraint = next((e for e in edges
                                if e.get("data_type") == link_state.get("data_type")), edges[0])

    matched = match_case(link_state, library["cases"],
                         edge_constraint=edge_constraint, top_k=1)

    # 综合调度（王博）五元组：用该边固定四维约束求解
    wang_result = _solve_strategy(edge_constraint)
    wang_method = None
    if wang_result and wang_result.get("strategy"):
        ws = wang_result["strategy"]
        wm = _strategy_metrics(ws, edge_constraint)
        wang_method = {
            "encryption": ws.get("encryption"),
            "anomaly_detection": ws.get("anomaly_detection"),
            "anomaly_recovery": ws.get("anomaly_recovery"),
            "dos_detection": ws.get("dos_detection"),
            "routing": ws.get("routing"),
            "total_delay_s": wm.get("total_delay_s"),
            "error_rate": wm.get("error_rate"),
            "security_level": wm.get("security_level"),
            "objective_value": wang_result.get("objective_value"),
            "strategy_status": wang_result.get("strategy_status"),
            "strategy_note": wang_result.get("strategy_note"),
        }

    best_case = matched["best"]
    task1 = {
        "ok": bool(best_case),
        "mode": "grid_case",
        "query": link_state_summary(link_state),
        "query_generated": generated,
        "best": None,
        "reason": matched["reason"],
        "case_count": len(library["cases"]),
        "config": library["config"],
    }
    task2 = {
        "ok": bool(best_case and best_case.get("strategy")),
        "mode": "grid_case",
        "kb_method": None,
        "wang_method": wang_method,
        "method_comparison": None,
        "reason": matched["reason"],
    }
    if best_case:
        cid = best_case["case_id"]
        full = next((c for c in library["cases"] if c.get("case_id") == cid), None)
        task1["best"] = {
            "case_id": cid,
            "score": best_case.get("score"),
            "link_state": link_state_summary(full["link_state"]) if full else None,
            "constraints": best_case.get("constraints"),
            "source_kind": best_case.get("source_kind"),
            "source_ref": best_case.get("source_ref"),
        }
        s = best_case.get("strategy")
        if s:
            task2["kb_method"] = {
                "encryption": s.get("encryption"),
                "anomaly_detection": s.get("anomaly_detection"),
                "anomaly_recovery": s.get("anomaly_recovery"),
                "dos_detection": s.get("dos_detection"),
                "routing": s.get("routing"),
                "total_delay_s": (best_case.get("metrics") or {}).get("total_delay_s"),
                "error_rate": (best_case.get("metrics") or {}).get("error_rate"),
                "security_level": (best_case.get("metrics") or {}).get("security_level"),
                "case_id": cid,
                "strategy_status": best_case.get("strategy_status"),
                "source_ref": best_case.get("source_ref"),
            }

    # 案例库精简清单（供前端"历史案例可视化表格"）
    case_library_summary = []
    for _c in library.get("cases", []):
        _ls = _c.get("link_state") or {}
        _st = _c.get("strategy") or {}
        _cs = _c.get("constraints") or {}
        case_library_summary.append({
            "case_id": _c.get("case_id"),
            "edge_id": _ls.get("edge_id"),
            "data_type": _ls.get("data_type"),
            "collect_delay_ms": _ls.get("collect_delay_ms"),
            "calc_delay_ms": _ls.get("calc_delay_ms"),
            "comm_delay_ms": _ls.get("comm_delay_ms"),
            "loss_rate": _ls.get("loss_rate"),
            "max_delay_s": _cs.get("max_delay_s"),
            "max_error_rate": _cs.get("max_error_rate"),
            "min_security_level": _cs.get("min_security_level"),
            "encryption": _st.get("encryption"),
            "anomaly_detection": _st.get("anomaly_detection"),
            "anomaly_recovery": _st.get("anomaly_recovery"),
            "dos_detection": _st.get("dos_detection"),
            "routing": _st.get("routing"),
            "objective_value": _c.get("objective_value"),
            "strategy_status": _c.get("strategy_status"),
        })

    # 最终融合决策：两路五元组一致 → 直接采纳；不一致 → 「时延/误差」两维熵权打分。
    kb_method = task2.get("kb_method")
    final_decision = None
    if kb_method and wang_method:
        kb_tuple = [kb_method.get(k) for k in
                    ("encryption", "anomaly_detection", "anomaly_recovery",
                     "dos_detection", "routing")]
        wg_tuple = [wang_method.get(k) for k in
                    ("encryption", "anomaly_detection", "anomaly_recovery",
                     "dos_detection", "routing")]
        if kb_tuple == wg_tuple:
            # 两路一致时也计算两维熵权对比，供前端「策略演示」展示权重/效用分的完整推导；
            # 此时两维各自 span=0、无区分度，熵权权重退化为 [0,0]，效用分均为 0。
            cmp = _compare_methods_two_dim(kb_method, wang_method)
            final_decision = {
                "decision": "consistent",
                "winner": "both",
                "final_method": {k: kb_method.get(k) for k in
                                 ("encryption", "anomaly_detection", "anomaly_recovery",
                                  "dos_detection", "routing")},
                "reason": "知识库匹配五元组与综合调度五元组完全一致，直接采纳",
                "comparison": cmp,
            }
        else:
            cmp = _compare_methods_two_dim(kb_method, wang_method)
            winner_method = (kb_method if cmp.get("winner") == "knowledge_base"
                             else wang_method)
            final_decision = {
                "decision": "divergent",
                "winner": cmp.get("winner"),
                "final_method": {k: winner_method.get(k) for k in
                                 ("encryption", "anomaly_detection", "anomaly_recovery",
                                  "dos_detection", "routing")},
                "reason": "两路五元组不一致，按「时延/误差率」熵权法打分选优：" + str(cmp.get("reason")),
                "comparison": cmp,
            }
        task2["method_comparison"] = final_decision.get("comparison")

    return {
        "ok": bool(task2["ok"]),
        "mode": "grid_case",
        "task1": task1,
        "task2": task2,
        "edge_constraint": edge_constraint_summary(edge_constraint),
        "constraint_check": matched.get("constraint_check"),
        "fallback_trail": matched.get("fallback_trail"),
        "similarity_method": matched.get("similarity_method"),
        "final_decision": final_decision,
        "case_health": {"strategy_status": _status_stat, "sample_note": _sample_note},
        "case_library_summary": case_library_summary,
        "edges": [edge_constraint_summary(e) for e in edges],
        "sources": ["grid_case_kb:synthetic", "wang_algorithm:multi_object"],
    }


def reset_caches() -> None:
    """清空进程内三级缓存、重演基线、冷跑计时与数据集加载缓存（测试隔离用）。"""
    _ENUM_MEMO.clear()
    _TOPO_CACHE.clear()
    _SOLVED_BASELINE.clear()
    _REPLAY_INDEX.clear()
    _COLD_TIMING.clear()
    _DATASET_CACHE.clear()
    _CASE_LIBRARY_CACHE.clear()
