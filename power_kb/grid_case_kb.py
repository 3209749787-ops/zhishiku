"""电网五维数据驱动的案例知识库（synthetic 案例层，与真实 Excel 记录隔离）。

设计目标（用户需求 2026-12-10 重构）：
  - 拓扑：8 个端点 → 8 个路由器 → 1 个安全中心（星型汇聚）。每条"路由器→安全中心"
    链路是一条独立的边，共 8 条边。知识库嵌入安全中心。
  - 知识库输入是**单条边（A→B，路由器到安全中心）的五维数据**：
      采集时延(ms) / 计算时延(ms) / 通信时延(ms) / 丢包率 / data_type(数据重要等级 1~4)
    不再包含邻接矩阵，也不再是全电网信息。
  - 每条边有一个**固定四维约束**（时延上限 / 误差率上限 / 安全等级 / data_type），
    不同边的约束不同（代表不同边）。约束是预先确定、固定的，不随实时数据推导。
  - 历史样本按边分组、按 data_type 分类；匹配时**严格同 data_type 匹配，禁止跨级**。
  - 每条历史样本 = 五维数据 + 所属边固定四维约束 + 五元组策略（王博求解器按该边约束
    真实求解得到）。
  - 知识库匹配：先在当前 data_type 对应的同等级历史样本中，按五维特征（3 时延 + 丢包）
    做多距离相似度匹配，取最相似样本的五元组策略；该策略须满足该边固定四维约束，
    否则回退次优同等级样本。

边界（对齐 AGENTS.md）：
  - 本模块只产出 synthetic 案例与演示策略，不冒充真实 Excel 记录；
  - 五元组策略由王博 multi_object 对每条边的固定约束真实求解生成（可复算）；
  - 真实算法参数（T1..T5 / E_RATE / G_LEVEL / T_TRANSFER）仍取自 wang_algorithm；
  - 所有随机性由 seed 控制，同 seed 同结果；不使用全局 random。

对外接口：
  generate_edge_cases(n=200, seed=..., n_edges=8) -> dict
      {cases, edges, config}  （cases 每项见 _make_case，edges 为边级固定约束）
  match_case(link_state, cases, edge_constraint, top_k=1) -> dict
      {ok, matches, best, constraint_check, reason}
  edge_constraint_summary(edge_constraint) -> dict
  make_realtime_link_state(seed) -> dict  （模拟采集一帧"某条边"的五维数据）
"""
from __future__ import annotations

import math
import random
from typing import Any, Dict, List, Optional, Sequence

from . import wang_algorithm as _wa

DEFAULT_CASE_COUNT = 200
DEFAULT_SEED = 20261209
DEFAULT_N_EDGES = 8

# 数据重要等级（data_type）1~4 的时延/误差/安全约束基准区间（对齐 Excel 量级）：
#   data_type 越小越"重要"，约束越严（时延上限更小、误差率上限更小、安全等级更低）。
# 每条边在这些区间内由 seed 确定性取一个固定值，作为该边的固定四维约束。
_DATATYPE_CONSTRAINT_RANGE = {
    # data_type: (时延上限区间 s, 误差率上限区间, 安全等级区间)
    1: ((1.10, 1.35), (0.060, 0.080), (1, 2)),   # 最重要：最严
    2: ((1.30, 1.50), (0.075, 0.095), (1, 3)),
    3: ((1.45, 1.60), (0.085, 0.100), (2, 3)),
    4: ((1.50, 1.65), (0.090, 0.105), (2, 3)),   # 最不敏感：最松
}


def _rng(seed: int) -> random.Random:
    return random.Random(seed)


# ---------------------------------------------------------------------------
# 边级固定约束生成
# ---------------------------------------------------------------------------

def build_edge_constraints(n_edges: int = DEFAULT_N_EDGES,
                           seed: int = DEFAULT_SEED) -> List[Dict[str, Any]]:
    """为每条边（路由器→安全中心）生成一个固定四维约束。

    约束是预先确定、固定的（同一 seed 永远相同），代表不同边的差异化需求：
      data_type  数据重要等级 1~4（决定约束松紧与匹配分组）
      max_delay_s / max_error_rate / min_security_level 由 data_type 的区间确定性取值
    边的 data_type 在 1~4 间轮转分配，保证 8 条边覆盖 4 个等级各 2 条。
    """
    rng = _rng(seed)
    edges: List[Dict[str, Any]] = []
    for i in range(n_edges):
        data_type = (i % 4) + 1   # 轮转分配，8 条边每级各 2 条
        d_range, e_range, s_range = _DATATYPE_CONSTRAINT_RANGE[data_type]
        max_delay_s = round(rng.uniform(*d_range), 4)
        max_error_rate = round(rng.uniform(*e_range), 4)
        min_security_level = rng.randint(*s_range)
        edges.append({
            "edge_id": f"R{i + 1}",
            "edge_name": f"路由器{i + 1} → 安全中心",
            "data_type": data_type,
            "max_delay_s": max_delay_s,
            "max_error_rate": max_error_rate,
            "min_security_level": min_security_level,
        })
    return edges


# ---------------------------------------------------------------------------
# 五维数据（单条边：路由器→安全中心）的样本生成
# ---------------------------------------------------------------------------

def _make_link_state(edge: Dict[str, Any], rng: random.Random,
                     jitter: float = 0.15) -> Dict[str, Any]:
    """为某条边生成一帧五维数据（采集/计算/通信时延 + 丢包 + data_type）。

    五维含义（单位）：
      collect_delay_ms  采集时延：端侧采集数据到上报的耗时（ms）
      calc_delay_ms     计算时延：安全中心/路由器计算处理耗时（ms）
      comm_delay_ms     通信时延：路由器→安全中心链路的传输耗时（ms）
      loss_rate         丢包率：该边链路的丢包比例（0~1）
      data_type         数据重要等级 1~4（继承自该边固定约束）
    数值由该边的 data_type 决定量级（越重要时延越严），叠加受控抖动，体现同等级内差异。
    """
    data_type = edge["data_type"]
    # data_type 1(最重要) 时延最小、丢包最低；4(最松) 反之
    base_collect = {1: 0.8, 2: 1.2, 3: 1.8, 4: 2.4}[data_type]
    base_calc = {1: 0.6, 2: 0.9, 3: 1.3, 4: 1.7}[data_type]
    base_comm = {1: 1.0, 2: 1.5, 3: 2.2, 4: 3.0}[data_type]
    base_loss = {1: 0.0008, 2: 0.0015, 3: 0.0030, 4: 0.0050}[data_type]

    return {
        "edge_id": edge["edge_id"],
        "data_type": data_type,
        "collect_delay_ms": round(max(0.1, base_collect * (1 + rng.uniform(-jitter, jitter))), 5),
        "calc_delay_ms": round(max(0.1, base_calc * (1 + rng.uniform(-jitter, jitter))), 5),
        "comm_delay_ms": round(max(0.1, base_comm * (1 + rng.uniform(-jitter, jitter))), 5),
        "loss_rate": round(min(0.5, max(0.0, base_loss * (1 + rng.uniform(-jitter, jitter)))), 6),
    }


def generate_edge_cases(n: int = DEFAULT_CASE_COUNT, seed: int = DEFAULT_SEED,
                        n_edges: int = DEFAULT_N_EDGES) -> Dict[str, Any]:
    """生成历史案例库：n 条历史样本，均匀分布到 n_edges 条边上。

    每条样本 = 五维数据 + 所属边的固定四维约束 + 五元组策略（王博求解）。
    样本的 data_type 继承自所属边，保证"边内同等级、跨边分级"。
    """
    rng = _rng(seed)
    edges = build_edge_constraints(n_edges=n_edges, seed=seed)
    cases: List[Dict[str, Any]] = []
    per_edge = n // n_edges
    rem = n % n_edges
    case_idx = 0
    for edge in edges:
        cnt = per_edge + (1 if rem > 0 else 0)
        rem -= 1 if rem > 0 else 0
        for _ in range(cnt):
            ls = _make_link_state(edge, rng)
            # 用该边固定四维约束求解五元组策略
            solved = _solve_strategy(edge)
            cases.append({
                "case_id": f"grid-case-{case_idx + 1:04d}",
                "edge_id": edge["edge_id"],
                "link_state": ls,
                "constraints": dict(edge),   # 该边固定四维约束（含 data_type）
                "strategy": solved["strategy"],
                "strategy_status": solved["strategy_status"],
                "strategy_note": solved["strategy_note"],
                "objective_value": solved["objective_value"],
                "source_kind": "synthetic",
                "source_ref": f"grid_edge_kb:seed={seed}:edge={edge['edge_id']}:index={case_idx}",
            })
            case_idx += 1
    return {
        "cases": cases,
        "edges": edges,
        "config": {"n": int(n), "seed": int(seed), "n_edges": int(n_edges)},
        "policy": "synthetic edge cases; strategies solved by wang.multi_object per-edge fixed constraints",
    }


def _solve_strategy(constraints: Dict[str, Any]) -> Dict[str, Any]:
    """用一条边的固定四维约束调用王博求解器，得到五元组策略。

    优先王博 multi_object（cbc 整数规划）；cbc 不可用时降级纯 Python 穷举（数学等价）。
    """
    try:
        r = _wa.solve_for_requirement(
            max_delay_s=float(constraints["max_delay_s"]),
            max_error_rate=float(constraints["max_error_rate"]),
            min_security_level=int(constraints["min_security_level"]),
            data_type=int(constraints["data_type"]),
            quiet=True,
        )
    except Exception as e:  # noqa: BLE001
        fb = _solve_strategy_bruteforce(constraints)
        fb["strategy_note"] = f"王博 cbc 求解失败（{type(e).__name__}），降级穷举；{fb['strategy_note']}"
        return fb
    if not r.get("feasible"):
        return {"strategy": None, "strategy_status": r.get("status") or "infeasible",
                "strategy_note": "王博可行域内无解", "objective_value": None}
    sel = r.get("selection_int") or []
    keys = ("encryption", "anomaly_detection", "anomaly_recovery", "dos_detection", "routing")
    if len(sel) < 5:
        return {"strategy": None, "strategy_status": "bad_selection",
                "strategy_note": "求解器返回五元组长度不足", "objective_value": None}
    return {
        "strategy": {k: int(v) for k, v in zip(keys, sel[:5])},
        "strategy_status": "solved",
        "strategy_note": "王博 multi_object 真实求解",
        "objective_value": r.get("objective_value"),
    }


def _solve_strategy_bruteforce(constraints: Dict[str, Any]) -> Dict[str, Any]:
    """纯 Python 确定性穷举：729 组五元组中取满足约束、目标函数最小者。

    数学上等价于 wang_algorithm.multi_object 的 0/1 整数规划（决策变量、约束、
    目标函数逐项一致），仅求解方式从 cbc 分支定界改为全枚举。不依赖 pulp/cbc。
    """
    import numpy as np
    a = float(constraints["max_delay_s"])
    b = float(constraints["max_error_rate"])
    c = int(constraints["min_security_level"])
    d = int(constraints["data_type"]) - 1  # 0-based

    T1 = _wa.T1.tolist() if hasattr(_wa.T1, "tolist") else list(_wa.T1)
    T2 = _wa.T2.tolist() if hasattr(_wa.T2, "tolist") else list(_wa.T2)
    T3 = _wa.T3.tolist() if hasattr(_wa.T3, "tolist") else list(_wa.T3)
    T4 = _wa.T4.tolist() if hasattr(_wa.T4, "tolist") else list(_wa.T4)
    T5 = _wa.T5.tolist() if hasattr(_wa.T5, "tolist") else list(_wa.T5)
    E_RATE = _wa.E_RATE.tolist() if hasattr(_wa.E_RATE, "tolist") else list(_wa.E_RATE)
    G_LEVEL = _wa.G_LEVEL.tolist() if hasattr(_wa.G_LEVEL, "tolist") else list(_wa.G_LEVEL)
    T_TRANSFER = _wa.T_TRANSFER.tolist() if hasattr(_wa.T_TRANSFER, "tolist") else list(_wa.T_TRANSFER)
    T_DISPATCH = float(_wa.T_DISPATCH)

    def _minmax(arr):
        lo, hi = min(arr), max(arr)
        if hi - lo == 0:
            return [0.0] * len(arr)
        return [(x - lo) / (hi - lo) for x in arr]

    nT1, nT2, nT3, nT4, nT5 = map(_minmax, (T1, T2, T3, T4, T5))
    nE, nG, nTtr = _minmax(E_RATE), _minmax(G_LEVEL), _minmax(T_TRANSFER)

    best = None
    best_obj = float("inf")
    for e in range(9):
        if G_LEVEL[e] > c:  # 安全等级约束 g <= c
            continue
        for det in range(3):
            for rec in range(3):
                for dos in range(3):
                    for rou in range(3):
                        delay = (T1[e] + T2[det] + T3[rec] + T4[dos] + T5[rou]
                                 + T_TRANSFER[rou * 4 + d] + T_DISPATCH)
                        err = E_RATE[det * 3 + rec]
                        if delay > a or err > b:
                            continue
                        obj = (nT1[e] + nT2[det] + nT3[rec] + nT4[dos]
                               + nE[det * 3 + rec] + nG[e] + nT5[rou]
                               + nTtr[rou * 4 + d])
                        if obj < best_obj:
                            best_obj = obj
                            best = [e + 1, det + 1, rec + 1, dos + 1, rou + 1]
    if best is None:
        return {"strategy": None, "strategy_status": "infeasible",
                "strategy_note": "穷举 729 组合无可行解", "objective_value": None}
    keys = ("encryption", "anomaly_detection", "anomaly_recovery", "dos_detection", "routing")
    return {
        "strategy": {k: int(v) for k, v in zip(keys, best)},
        "strategy_status": "solved",
        "strategy_note": "纯 Python 等价穷举（无 cbc 环境）",
        "objective_value": round(best_obj, 8),
    }


# ---------------------------------------------------------------------------
# 五元组策略指标反查（用王博同源常量，供约束校验与对比打分）
# ---------------------------------------------------------------------------

def _strategy_metrics(strategy: Optional[dict], constraints: dict) -> Dict[str, Any]:
    """用王博同源常量反查五元组策略的指标：total_delay_s / error_rate / security_level。"""
    if not strategy:
        return {}
    try:
        e = int(strategy["encryption"]) - 1
        d = int(strategy["anomaly_detection"]) - 1
        r = int(strategy["anomaly_recovery"]) - 1
        o = int(strategy["dos_detection"]) - 1
        t = int(strategy["routing"]) - 1
        dt = int(constraints.get("data_type", 1)) - 1
        T1 = list(_wa.T1); T2 = list(_wa.T2); T3 = list(_wa.T3)
        T4 = list(_wa.T4); T5 = list(_wa.T5)
        E_RATE = list(_wa.E_RATE); G_LEVEL = list(_wa.G_LEVEL)
        T_TRANSFER = list(_wa.T_TRANSFER); T_DISPATCH = float(_wa.T_DISPATCH)
        if not (0 <= e < 9 and 0 <= d < 3 and 0 <= r < 3 and 0 <= o < 3 and 0 <= t < 3 and 0 <= dt < 4):
            return {}
        return {
            "total_delay_s": round(float(T1[e] + T2[d] + T3[r] + T4[o]
                                         + T5[t] + T_TRANSFER[t * 4 + dt]
                                         + T_DISPATCH), 8),
            "error_rate": float(E_RATE[d * 3 + r]),
            "security_level": int(G_LEVEL[e]),
        }
    except Exception:  # noqa: BLE001
        return {}


def _check_constraints(metrics: dict, edge: dict) -> Dict[str, Any]:
    """校验策略指标是否满足该边固定四维约束（时延/误差/安全，均越小越优）。"""
    checks: List[dict] = []
    ok = True
    for key, limit_key, note in (("total_delay_s", "max_delay_s", "总时延上限"),
                                  ("error_rate", "max_error_rate", "误差率上限"),
                                  ("security_level", "min_security_level", "安全等级上限")):
        limit = edge.get(limit_key)
        val = metrics.get(key)
        if limit is None or val is None:
            continue
        passed = float(val) <= float(limit)
        ok = ok and passed
        checks.append({"dimension": key, "value": val, "limit": limit,
                       "passed": passed, "note": note})
    return {"ok": ok, "checks": checks}


# ---------------------------------------------------------------------------
# 五维特征相似度（多距离 + 熵权自适应加权）
# ---------------------------------------------------------------------------

def _feature_vector(link_state: dict) -> List[float]:
    """五维特征向量中的 4 个数值维度（不含 data_type，data_type 用于严格分组）。"""
    return [
        float(link_state.get("collect_delay_ms", 0.0)),
        float(link_state.get("calc_delay_ms", 0.0)),
        float(link_state.get("comm_delay_ms", 0.0)),
        float(link_state.get("loss_rate", 0.0)),
    ]


def _cosine_sim(a: Sequence[float], b: Sequence[float]) -> float:
    import math as _m
    dot = sum(x * y for x, y in zip(a, b))
    na = _m.sqrt(sum(x * x for x in a))
    nb = _m.sqrt(sum(y * y for y in b))
    if na < 1e-12 or nb < 1e-12:
        return 0.5
    return round(0.5 + 0.5 * max(-1.0, min(1.0, dot / (na * nb))), 6)


def _euclidean_sim(a: Sequence[float], b: Sequence[float]) -> float:
    import math as _m
    d = _m.sqrt(sum((x - y) ** 2 for x, y in zip(a, b)))
    return round(1.0 / (1.0 + d), 6)


def _manhattan_sim(a: Sequence[float], b: Sequence[float]) -> float:
    d = sum(abs(x - y) for x, y in zip(a, b))
    return round(1.0 / (1.0 + d), 6)


def _entropy_weights(sim_matrix: Sequence[Sequence[float]]) -> List[float]:
    """熵权法：对每种相似度在全部候选上的分布求信息熵，熵越小权重越大。"""
    import math as _m
    if not sim_matrix:
        return []
    n = len(sim_matrix)
    m = len(sim_matrix[0])
    weights: List[float] = []
    for j in range(m):
        col = [row[j] for row in sim_matrix]
        s = sum(col)
        if s <= 1e-12:
            weights.append(0.0)
            continue
        p = [v / s for v in col]
        ent = 0.0
        for pv in p:
            if pv > 1e-12:
                ent -= pv * _m.log(pv)
        ent /= _m.log(n) if n > 1 else 1.0
        weights.append(1.0 - ent)
    sw = sum(weights)
    if sw <= 1e-12:
        return [1.0 / m] * m
    return [round(w / sw, 6) for w in weights]


def _entropy_detail(sim_matrix: Sequence[Sequence[float]]) -> Dict[str, Any]:
    """熵权法中间量：返回每列（每种距离）的样本数 n、信息熵 e、差异系数 d、权重 w。

    供前端「策略演示」把 pᵢ→e→d→w 的数值代入完整展示出来。
    """
    import math as _m
    detail: Dict[str, Any] = {"n": len(sim_matrix), "columns": []}
    if not sim_matrix:
        return detail
    n = len(sim_matrix)
    m = len(sim_matrix[0])
    raw_d = []
    for j in range(m):
        col = [row[j] for row in sim_matrix]
        s = sum(col)
        if s <= 1e-12:
            raw_d.append({"e": None, "d": 0.0, "w": 0.0,
                          "col_min": min(col), "col_max": max(col)})
            continue
        p = [v / s for v in col]
        ent = 0.0
        for pv in p:
            if pv > 1e-12:
                ent -= pv * _m.log(pv)
        ent /= _m.log(n) if n > 1 else 1.0
        d = 1.0 - ent
        # 熵/差异系数保留足够多的小数位（余弦列常接近 1/0，6 位会直接抹成 1.0/0.0）
        raw_d.append({"e": round(ent, 12), "d": round(d, 12), "w": 0.0,
                      "col_min": round(min(col), 6), "col_max": round(max(col), 6)})
    sw = sum(x["d"] for x in raw_d)
    for x in raw_d:
        x["w"] = round(x["d"] / sw, 8) if sw > 1e-12 else round(1.0 / m, 8)
    detail["columns"] = raw_d
    return detail


# ---------------------------------------------------------------------------
# 匹配：同 data_type 严格分组 + 五维特征相似度
# ---------------------------------------------------------------------------

def match_case(link_state: dict, cases: Sequence[dict],
               edge_constraint: Optional[dict] = None,
               top_k: int = 1) -> Dict[str, Any]:
    """在当前 data_type 对应的同等级历史样本中匹配最相似样本。

    关键约束（用户口径）：
      1. 历史数据按 data_type（数据重要等级）分类，匹配**严格同等级**，禁止跨级匹配。
      2. 相似度基于五维数据中的 4 个数值维度（采集/计算/通信时延 + 丢包），
         多距离（余弦/欧式/曼哈顿）+ 熵权法自适应加权融合。
      3. 最相似样本的五元组策略须满足该边固定四维约束，否则回退次优同等级样本。
    """
    if not link_state or not cases:
        return {"ok": False, "matches": [], "best": None,
                "constraint_check": None, "reason": "缺少五维数据或历史样本",
                "fallback_trail": []}

    q_dt = link_state.get("data_type")
    # 严格同等级过滤（禁止跨级匹配）
    same_dt = [c for c in cases
               if (c.get("link_state") or {}).get("data_type") == q_dt]
    if not same_dt:
        return {"ok": False, "matches": [], "best": None,
                "constraint_check": None,
                "reason": f"data_type={q_dt} 的历史样本不存在，无法匹配",
                "fallback_trail": []}

    qv = _feature_vector(link_state)
    per_case: List[dict] = []
    sim_matrix: List[List[float]] = []
    for c in same_dt:
        cv = _feature_vector(c.get("link_state") or {})
        cos = _cosine_sim(qv, cv)
        euc = _euclidean_sim(qv, cv)
        man = _manhattan_sim(qv, cv)
        sim_matrix.append([cos, euc, man])
        per_case.append({"case": c, "cosine": cos, "euclidean": euc, "manhattan": man})

    w = _entropy_weights(sim_matrix)
    w_cos, w_euc, w_man = (w + [0.0, 0.0, 0.0])[:3] if w else (1/3, 1/3, 1/3)

    ranked: List[dict] = []
    for pc in per_case:
        feat_fused = w_cos * pc["cosine"] + w_euc * pc["euclidean"] + w_man * pc["manhattan"]
        ranked.append({
            "case_id": pc["case"]["case_id"],
            "score": round(feat_fused, 6),
            "feature_cosine": pc["cosine"],
            "feature_euclidean": pc["euclidean"],
            "feature_manhattan": pc["manhattan"],
            "case": pc["case"],
        })
    ranked.sort(key=lambda x: x["score"], reverse=True)

    sim_method = {
        "name": "多距离熵权融合（同 data_type 严格分组）",
        "distance_weights": {"cosine": w_cos, "euclidean": w_euc, "manhattan": w_man},
        "data_type_group": q_dt,
        "entropy_detail": _entropy_detail(sim_matrix),
        "description": "同等级样本内，综合相似度 = w₁·余弦 + w₂·欧式 + w₃·曼哈顿，"
                       "w 由熵权法对三种距离在同等级样本上的分布自适应确定",
    }

    # 用该边固定四维约束校验（若未显式传入，取该样本自身约束，即其所属边约束）
    edge = edge_constraint or (ranked[0]["case"].get("constraints") if ranked else None)

    fallback_trail: List[dict] = []
    for item in ranked:
        c = item["case"]
        if not c.get("strategy"):
            continue
        metrics = _strategy_metrics(c["strategy"], c.get("constraints") or {})
        check = _check_constraints(metrics, edge) if edge else {"ok": True, "checks": []}
        fallback_trail.append({
            "case_id": c.get("case_id"),
            "score": item["score"],
            "passed": check["ok"],
            "failed_dimensions": [ch["dimension"] for ch in check["checks"] if not ch["passed"]],
        })
        if check["ok"]:
            return {
                "ok": True,
                "matches": [{k: v for k, v in it.items() if k != "case"}
                            for it in ranked[:max(top_k, 1)]],
                "best": {
                    "case_id": c.get("case_id"),
                    "strategy": c["strategy"],
                    "strategy_status": c.get("strategy_status"),
                    "constraints": c.get("constraints"),
                    "metrics": metrics,
                    "score": item["score"],
                    "source_kind": c.get("source_kind"),
                    "source_ref": c.get("source_ref"),
                    "attempted_before_hit": len(fallback_trail) - 1,
                },
                "constraint_check": check,
                "fallback_trail": fallback_trail,
                "similarity_method": sim_method,
                "reason": f"同 data_type={q_dt} 样本内多距离熵权匹配，第 {len(fallback_trail)} 条候选满足该边约束",
            }
    return {"ok": False, "matches": [], "best": None,
            "constraint_check": None,
            "fallback_trail": fallback_trail,
            "similarity_method": sim_method,
            "reason": f"同 data_type={q_dt} 样本遍历 {len(fallback_trail)} 条，五元组均不满足该边约束"}


# ---------------------------------------------------------------------------
# 摘要与实时模拟
# ---------------------------------------------------------------------------

def link_state_summary(link_state: dict) -> Dict[str, Any]:
    """五维数据的展示摘要（供前端）。"""
    if not link_state:
        return {}
    return {
        "edge_id": link_state.get("edge_id"),
        "data_type": link_state.get("data_type"),
        "collect_delay_ms": link_state.get("collect_delay_ms"),
        "calc_delay_ms": link_state.get("calc_delay_ms"),
        "comm_delay_ms": link_state.get("comm_delay_ms"),
        "loss_rate": link_state.get("loss_rate"),
    }


def edge_constraint_summary(edge: dict) -> Dict[str, Any]:
    """边级固定四维约束摘要（供前端）。"""
    if not edge:
        return {}
    return {
        "edge_id": edge.get("edge_id"),
        "edge_name": edge.get("edge_name"),
        "data_type": edge.get("data_type"),
        "max_delay_s": edge.get("max_delay_s"),
        "max_error_rate": edge.get("max_error_rate"),
        "min_security_level": edge.get("min_security_level"),
    }


def make_realtime_link_state(seed: Optional[int] = None,
                             edge_id: Optional[str] = None) -> Dict[str, Any]:
    """模拟采集一帧"某条边（路由器→安全中心）"的五维数据。

    edge_id 指定采集哪条边；None 时由 seed 在 8 条边中确定性选一条。
    data_type 继承自该边的固定约束。
    """
    s = seed if seed is not None else DEFAULT_SEED + 9999
    rng = _rng(s)
    edges = build_edge_constraints(n_edges=DEFAULT_N_EDGES, seed=DEFAULT_SEED)
    if edge_id is None:
        edge = edges[s % len(edges)]
    else:
        edge = next((e for e in edges if e["edge_id"] == edge_id), edges[0])
    ls = _make_link_state(edge, rng)
    return ls
