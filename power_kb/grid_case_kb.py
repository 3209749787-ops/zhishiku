"""电网原始数据驱动的案例知识库（synthetic 案例层，与真实 Excel 记录隔离）。

设计目标（用户需求 2026-12-09）：
  任务一/二的输入是电网原始数据：邻接矩阵 + 链路/节点特征，全部提前模拟生成；
  预置 200 条历史案例，每条 = (电网原始数据, 五元组策略)；
  新来的模拟实时数据按相似度匹配历史案例，直接给出该案例的五元组策略；
  安全等级 / 时延 / 误差率等需求退为系统级最低约束，用于校验策略是否可执行，
  不满足则回退到满足约束的次优案例；无满足项返回 unavailable（不臆造策略）。

边界（对齐 AGENTS.md 第 1、3 节）：
  - 本模块只产出 synthetic 案例与演示策略，不冒充真实 Excel 记录；
  - 五元组策略由王博 multi_object 对每条案例的约束真实求解生成（可复算），
    求解失败/不可行的案例如实标注 strategy_status，不填默认五元组；
  - 真实算法参数（T1..T5 / E_RATE / G_LEVEL / T_TRANSFER）仍取自 wang_algorithm，
    源出 Excel 导入；本模块不改写任何算法常量，不覆盖任何源文件；
  - 所有随机性由 seed 控制，同 seed 同结果；不使用全局 random。

对外接口：
  generate_grid_cases(n=200, seed=..., n_nodes=50, dataset=None) -> dict
      {cases, config, generated_at_policy}  （cases 每项见 _make_case）
  match_case(grid_state, cases, hard_constraints=None, top_k=1) -> dict
      {ok, matches[], best, constraint_check, reason}
  grid_state_summary(grid_state) -> dict  （供前端展示邻接矩阵/特征摘要）
"""
from __future__ import annotations

import math
import random
from typing import Any, Dict, List, Optional, Sequence, Tuple

from . import demo_topology as _topo

DEFAULT_CASE_COUNT = 200
DEFAULT_SEED = 20261209
DEFAULT_N_NODES = 50

# 系统级最低约束（用户口径：安全等级/时间需求等是系统最低约束，不是主输入）
# g 越小越安全（与 wang_algorithm.SAFETY_LEVEL 一致）；时延/误差为上限。
DEFAULT_HARD_CONSTRAINTS: Dict[str, Any] = {
    "total_delay_s": 1.5,
    "error_rate": 0.08,
    "security_level": 3,
}


# ---------------------------------------------------------------------------
# 案例生成
# ---------------------------------------------------------------------------

def _rng(seed: int) -> random.Random:
    return random.Random(seed)


# 八维电网数据：节点侧四类时延 + 链路侧四类特征（用户口径 2026-12-09 确认）。
# 节点四维（每节点，单位 ms）：calc 计算 / comm 通信 / payload 载荷处理 / cmd 命令响应
# 链路四维（每条边）：up 上行流量 kbps / down 下行流量 kbps / delay 传输时延 ms / loss 丢包率
# 分层理论中心值（对齐前端 theoreticalDelays 与 LINK_BASE）。
_NODE_DELAY_CENTER = {
    "cloud":    {"calc": 6.0, "comm": 1.2, "payload": 2.0, "cmd": 3.0},
    "edge":     {"calc": 2.4, "comm": 2.0, "payload": 1.2, "cmd": 1.8},
    "terminal": {"calc": 0.9, "comm": 1.4, "payload": 0.6, "cmd": 1.0},
}
_LINK_BASE = {
    "uplink":   {"bw": 2000, "delay": 8.0, "loss": 0.0040},
    "wire":     {"bw": 1000, "delay": 2.0, "loss": 0.0002},
    "mesh":     {"bw": 180,  "delay": 4.5, "loss": 0.0015},
    "terminal": {"bw": 80,   "delay": 1.2, "loss": 0.0008},
}


def _grid_state_from_topology(topo: dict, rng: random.Random, jitter: float,
                              delay_scale: float = 1.0) -> dict:
    """由拓扑 + 受控扰动构造一条电网原始状态快照（八维数据）。

    八维结构：
      邻接矩阵 adjacency_matrix（拓扑结构，1 项）
      节点状态 node_states：每节点四类时延 calc/comm/payload/cmd（4 维）
      链路状态 link_states：每条边 up/down/delay/loss（4 维）
    jitter 控制扰动幅度；delay_scale 控制链路时延整体量级（1~4 档，
    对应 data_type 1~4 的 3/6/9ms 分档），使不同案例的链路时延真实可区分。
    """
    nodes = topo.get("nodes", [])
    edges = topo.get("edges", [])
    adj = topo.get("adjacency_matrix", [])

    # 节点四类时延：按层取理论中心，叠加设备偏差与运行抖动
    node_states: Dict[str, Dict[str, float]] = {}
    for nd in nodes:
        nid = nd["node_id"]
        layer = nd.get("layer", "terminal")
        center = _NODE_DELAY_CENTER.get(layer, _NODE_DELAY_CENTER["terminal"])
        load = 0.3 + (nd.get("index", 0) * 37 % 70) / 100.0  # 确定性负载 0.3~1.0
        node_states[nid] = {
            "calc": round(max(0.05, center["calc"] * (0.7 + load) * (1 + rng.uniform(-jitter, jitter))), 5),
            "comm": round(max(0.05, center["comm"] * (0.8 + load / 1.2) * (1 + rng.uniform(-jitter, jitter))), 5),
            "payload": round(max(0.02, center["payload"] * (0.75 + load / 1.1) * (1 + rng.uniform(-jitter, jitter))), 5),
            "cmd": round(max(0.02, center["cmd"] * (0.85 + load / 1.3) * (1 + rng.uniform(-jitter, jitter))), 5),
        }

    # 链路四特征：带宽、时延、丢包按链路类型取基值，时延整体缩放 delay_scale
    link_states: List[dict] = []
    for idx, e in enumerate(edges):
        ltype = e.get("link_type", "wire")
        base = _LINK_BASE.get(ltype, _LINK_BASE["wire"])
        bw = e.get("bandwidth", base["bw"])
        # 上下行流量：带宽利用率 0.3~0.7 反推（终端上行占大头，云侧下行回传）
        up_ratio = 0.3 + (idx * 17 % 40) / 100.0
        down_ratio = 0.3 + (idx * 23 % 40) / 100.0
        link_states.append({
            "u": e["u"], "v": e["v"],
            "link_type": ltype,
            "up": round(bw * min(0.7, max(0.3, up_ratio + rng.uniform(-jitter, jitter))), 3),
            "down": round(bw * min(0.7, max(0.3, down_ratio + rng.uniform(-jitter, jitter))), 3),
            "delay": round(max(0.1, base["delay"] * delay_scale * (1 + rng.uniform(-jitter, jitter))), 5),
            "loss": round(min(0.5, max(0.0, base["loss"] * (1 + rng.uniform(-jitter, jitter)))), 6),
        })
    return {
        "topology_version": topo.get("topology_version"),
        "scenario_id": topo.get("scenario_id"),
        "node_ids": [nd["node_id"] for nd in nodes],
        "adjacency_matrix": adj,
        "node_states": node_states,
        "link_states": link_states,
        "n_nodes": len(nodes),
        "n_edges": len(edges),
    }


def _derive_constraints(grid_state: dict, rng: random.Random) -> Dict[str, Any]:
    """由八维电网状态推导王博四约束（a/b/c/d），供策略求解使用。

    四维约束（用户口径：王博四元组）作用在具体拓扑对象上：
      d (data_type)   ← 全网链路时延最坏值分档 1~4
      a (max_delay_s) ← 节点四时延(取全网最坏) + 链路传输时延最坏值，换算秒 + 调度余量
      b (max_error)   ← 全网链路丢包率最坏值（作为联合误差率上限的语义来源）
      c (security)    ← 节点负载/时延/丢包综合风险分档（1 最严、3 最松）
    约束数值来自八维模拟数据的统计量，不来自手填表单。
    """
    link_states = grid_state.get("link_states", [])
    node_states = grid_state.get("node_states", {})
    delays = [float(l.get("delay", 0.0)) for l in link_states if isinstance(l.get("delay"), (int, float))]
    losses = [float(l.get("loss", 0.0)) for l in link_states if isinstance(l.get("loss"), (int, float))]
    worst_delay_ms = max(delays) if delays else 3.0
    worst_loss = max(losses) if losses else 0.01

    # 节点四类时延全网最坏值（作为总时延的"对象化"来源）
    worst_node_ms = 0.0
    for st in node_states.values():
        for k in ("calc", "comm", "payload", "cmd"):
            v = st.get(k, 0.0)
            if isinstance(v, (int, float)):
                worst_node_ms = max(worst_node_ms, float(v))
    if worst_node_ms == 0.0:
        worst_node_ms = 6.0

    # data_type：按全网最坏链路时延分档（对象化的语义）
    if worst_delay_ms < 3.0:
        data_type = 1
    elif worst_delay_ms < 6.0:
        data_type = 2
    elif worst_delay_ms < 9.0:
        data_type = 3
    else:
        data_type = 4

    # 总时延上限：给足余量（王博最优策略总时延约 0.2~0.3s，含传输时延），
    # 下限 0.5s 保证 data_type 1~4 均有可行解，同时按场景时延保留真实差异。
    total_ms = worst_node_ms + worst_delay_ms
    max_delay_s = round(min(1.5, max(0.5, total_ms / 1000.0 + 0.5 + rng.uniform(0.0, 0.3))), 6)
    # 误差率上限：链路丢包率（量级 1e-3）映射到算法联合误差率（量级 5e-2）的可解区间。
    # 王博 E_RATE 最小约 0.0459，故上限下限取 0.05，按丢包风险在 0.05~0.2 间分散，
    # 保证 data_type 1~4 均有可行解，同时丢包越高的场景误差率上限越松（真实语义）。
    max_error_rate = round(min(0.2, max(0.05, 0.05 + worst_loss * 8.0 + rng.uniform(0.0, 0.05))), 6)
    # 安全等级：丢包 + 时延综合风险分档（越小越安全）
    risk = worst_loss * 10.0 + worst_delay_ms / 30.0
    if risk >= 0.5:
        sec = 1
    elif risk >= 0.25:
        sec = 2
    else:
        sec = 3
    return {
        "data_type": data_type,
        "max_delay_s": max_delay_s,
        "max_error_rate": max_error_rate,
        "min_security_level": sec,
        # —— 推导中间量（供前端解释"为什么会算出这个值"）——
        "derivation": {
            "worst_delay_ms": round(worst_delay_ms, 4),
            "worst_loss": round(worst_loss, 6),
            "worst_node_ms": round(worst_node_ms, 4),
            "total_ms": round(total_ms, 4),
            "risk": round(risk, 4),
        },
    }


def _solve_strategy(constraints: dict) -> Dict[str, Any]:
    """调用王博求解器为一条案例生成五元组策略，如实记录状态。

    求解路径：优先王博 multi_object（cbc 整数规划，真实求解）；若 cbc 子进程在
    当前运行环境不可用（如沙箱拦截，退出码非 0），降级到纯 Python 确定性穷举
    （729 组合 × 王博同源常量表），数学上等价于整数规划，不依赖任何外部求解器。
    两条路径均基于王博原常量（T1..T5 / E_RATE / G_LEVEL / T_TRANSFER），可复算。
    """
    try:
        from .wang_algorithm import solve_for_requirement
    except Exception as e:  # noqa: BLE001
        return {"strategy": None, "strategy_status": "solver_unavailable",
                "strategy_note": f"{type(e).__name__}: {e}", "objective_value": None}
    try:
        r = solve_for_requirement(
            max_delay_s=float(constraints["max_delay_s"]),
            max_error_rate=float(constraints["max_error_rate"]),
            min_security_level=int(constraints["min_security_level"]),
            data_type=int(constraints["data_type"]),
            quiet=True,
        )
    except Exception as e:  # noqa: BLE001
        # cbc 子进程执行失败（常见于沙箱/受限环境）→ 降级纯 Python 穷举，数学等价
        fb = _solve_strategy_bruteforce(constraints)
        fb["strategy_note"] = f"王博 cbc 求解器执行失败（{type(e).__name__}），" \
                              f"降级纯 Python 等价穷举；{fb['strategy_note']}"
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


def _solve_strategy_bruteforce(constraints: dict) -> Dict[str, Any]:
    """纯 Python 确定性穷举：729 组五元组中取满足约束、目标函数最小者。

    数学上等价于 wang_algorithm.multi_object 的 0/1 整数规划（决策变量、约束、
    目标函数逐项一致），仅求解方式从 cbc 分支定界改为全枚举。不依赖 pulp/cbc，
    因此在任何环境（含沙箱）均可复算。所用常量全部来自 wang_algorithm。
    """
    try:
        from . import wang_algorithm as _wa
        import numpy as _np

        a = float(constraints["max_delay_s"])
        b = float(constraints["max_error_rate"])
        c = int(constraints["min_security_level"])
        d = int(constraints["data_type"])

        norm_T1 = _wa._minmax(_wa.T1)
        norm_T2 = _wa._minmax(_wa.T2)
        norm_T3 = _wa._minmax(_wa.T3)
        norm_T4 = _wa._minmax(_wa.T4)
        norm_T5 = _wa._minmax(_wa.T5)
        norm_E = _wa._minmax(_wa.E_RATE)
        norm_G = _wa._minmax(_wa.G_LEVEL)
        norm_Tt = _wa._minmax(_wa.T_TRANSFER)

        best_sel = None
        best_obj = float("inf")
        for e in range(9):          # 加解密 0..8
            if _wa.G_LEVEL[e] > c:  # 安全等级约束：g <= c
                continue
            for det in range(3):    # 检测
                for rec in range(3):  # 恢复
                    err = _wa.E_RATE[det * 3 + rec]
                    if err > b:      # 联合误差率约束
                        continue
                    for dos in range(3):   # DoS
                        for route in range(3):  # 路由
                            t_trans = _wa.T_TRANSFER[route * 4 + (d - 1)]
                            total = (_wa.T1[e] + _wa.T2[det] + _wa.T3[rec]
                                     + _wa.T4[dos] + _wa.T5[route]
                                     + t_trans + _wa.T_DISPATCH)
                            if total > a:    # 总时延约束
                                continue
                            obj = (norm_T1[e] + norm_T2[det] + norm_T3[rec]
                                   + norm_T4[dos] + norm_E[det * 3 + rec]
                                   + norm_G[e] + norm_T5[route]
                                   + norm_Tt[route * 4 + (d - 1)])
                            if obj < best_obj:
                                best_obj = obj
                                best_sel = (e + 1, det + 1, rec + 1, dos + 1, route + 1)
        if best_sel is None:
            return {"strategy": None, "strategy_status": "infeasible",
                    "strategy_note": "穷举可行域内无解", "objective_value": None}
        keys = ("encryption", "anomaly_detection", "anomaly_recovery",
                "dos_detection", "routing")
        return {
            "strategy": {k: int(v) for k, v in zip(keys, best_sel)},
            "strategy_status": "solved",
            "strategy_note": "纯 Python 等价穷举（王博同源常量）",
            "objective_value": float(best_obj),
        }
    except Exception as e:  # noqa: BLE001
        return {"strategy": None, "strategy_status": "solver_error",
                "strategy_note": f"穷举降级也失败: {type(e).__name__}: {e}",
                "objective_value": None}


def generate_grid_cases(n: int = DEFAULT_CASE_COUNT, seed: int = DEFAULT_SEED,
                        n_nodes: int = DEFAULT_N_NODES,
                        dataset: Any = None) -> dict:
    """生成 n 条模拟历史案例（默认 200），seed 固定可复算。"""
    rng = _rng(seed)
    cases: List[dict] = []
    # 结构扰动：每 25 条换一个拓扑 seed，兼顾"同模板不同状态"与"不同结构"。
    # 时延尺度：按案例序号在 1~4 档轮转，使 data_type 覆盖 1~4（对应 3/6/9ms 分档）。
    for i in range(int(n)):
        topo_seed = seed + (i // 25) * 101
        topo = _topo.build_topology(n_nodes=n_nodes, seed=topo_seed)
        jitter = 0.02 + (i % 10) * 0.01
        # 时延尺度 0.35 / 0.9 / 1.9 / 4.5 → 链路最坏时延约 1.5~20ms，
        # data_type 真实落到 1/2/3/4 四档（对应 3/6/9ms 分档阈值）。
        delay_scale = [0.35, 0.9, 1.9, 4.5][i % 4]
        grid_state = _grid_state_from_topology(topo, rng, jitter, delay_scale=delay_scale)
        constraints = _derive_constraints(grid_state, rng)
        solved = _solve_strategy(constraints)
        cases.append({
            "case_id": f"grid-case-{i:04d}",
            "grid_state": grid_state,
            "constraints": constraints,
            "strategy": solved["strategy"],
            "strategy_status": solved["strategy_status"],
            "strategy_note": solved["strategy_note"],
            "objective_value": solved["objective_value"],
            "source_kind": "synthetic",
            "source_ref": f"grid_case_kb:seed={seed}:index={i}",
        })
    return {
        "cases": cases,
        "config": {"n": int(n), "seed": int(seed), "n_nodes": int(n_nodes)},
        "policy": "synthetic cases; strategies solved by wang.multi_object; not from Excel",
    }


# ---------------------------------------------------------------------------
# 相似度匹配
# ---------------------------------------------------------------------------

def _adj_similarity(a: Sequence[Sequence[int]], b: Sequence[Sequence[int]]) -> float:
    """邻接矩阵结构相似度：Jaccard（同规模时按位比较，不等规模返回 0）。"""
    if not a or not b or len(a) != len(b):
        return 0.0
    same = diff = 0
    for ra, rb in zip(a, b):
        if len(ra) != len(rb):
            return 0.0
        for x, y in zip(ra, rb):
            bx, by = (1 if x else 0), (1 if y else 0)
            if bx == by:
                same += 1
            else:
                diff += 1
    total = same + diff
    return same / total if total else 0.0


def _feature_similarity(q: dict, c: dict) -> float:
    """八维特征相似度：节点四时延 + 链路四特征，取全网均值做相对差。

    节点四维：calc / comm / payload / cmd 四类时延的均值（4 个均值）
    链路四维：up / down / delay / loss 四特征的均值（4 个均值）
    共 8 个统计量的平均相对接近度，越接近 1 越相似。
    """
    def mean_of(seq: Sequence[float]) -> float:
        return (sum(seq) / len(seq)) if seq else 0.0

    def rel(a: float, b: float) -> float:
        denom = max(abs(a), abs(b), 1e-12)
        return min(1.0, abs(a - b) / denom)

    q_nodes = q.get("node_states") or {}
    c_nodes = c.get("node_states") or {}
    q_links = q.get("link_states") or []
    c_links = c.get("link_states") or []

    diffs: List[float] = []
    # 节点四维：每类时延的全网均值相对差
    for k in ("calc", "comm", "payload", "cmd"):
        qm = mean_of([float(s.get(k, 0)) for s in q_nodes.values() if isinstance(s, dict)])
        cm = mean_of([float(s.get(k, 0)) for s in c_nodes.values() if isinstance(s, dict)])
        diffs.append(rel(qm, cm))
    # 链路四维：每类特征的全网均值相对差
    for k in ("up", "down", "delay", "loss"):
        qm = mean_of([float(l.get(k, 0)) for l in q_links if isinstance(l.get(k), (int, float))])
        cm = mean_of([float(l.get(k, 0)) for l in c_links if isinstance(l.get(k), (int, float))])
        diffs.append(rel(qm, cm))

    return round(1.0 - (sum(diffs) / len(diffs) if diffs else 1.0), 6)


def _feature_vector(grid_state: dict) -> List[float]:
    """提取八维特征向量：节点四时延均值 + 链路四特征均值（定长 8 维）。

    节点四维（calc/comm/payload/cmd 全网均值）+ 链路四维（up/down/delay/loss 全网均值）。
    用于多距离相似度计算（余弦 / 欧式 / 曼哈顿）。
    """
    def mean_of(seq: Sequence[float]) -> float:
        return (sum(seq) / len(seq)) if seq else 0.0

    nodes = grid_state.get("node_states") or {}
    links = grid_state.get("link_states") or []
    vec: List[float] = []
    for k in ("calc", "comm", "payload", "cmd"):
        vec.append(mean_of([float(s.get(k, 0)) for s in nodes.values() if isinstance(s, dict)]))
    for k in ("up", "down", "delay", "loss"):
        vec.append(mean_of([float(l.get(k, 0)) for l in links if isinstance(l.get(k), (int, float))]))
    return vec


def _cosine_sim(a: Sequence[float], b: Sequence[float]) -> float:
    """余弦相似度（归一化到 [0,1]）：(cosθ + 1) / 2。"""
    import math as _m
    dot = sum(x * y for x, y in zip(a, b))
    na = _m.sqrt(sum(x * x for x in a))
    nb = _m.sqrt(sum(y * y for y in b))
    if na < 1e-12 or nb < 1e-12:
        return 0.5
    return round(0.5 + 0.5 * max(-1.0, min(1.0, dot / (na * nb))), 6)


def _euclidean_sim(a: Sequence[float], b: Sequence[float]) -> float:
    """欧式距离相似度（归一化到 [0,1]）：1 / (1 + ‖a−b‖₂)。"""
    import math as _m
    d = _m.sqrt(sum((x - y) ** 2 for x, y in zip(a, b)))
    return round(1.0 / (1.0 + d), 6)


def _manhattan_sim(a: Sequence[float], b: Sequence[float]) -> float:
    """曼哈顿距离相似度（归一化到 [0,1]）：1 / (1 + ‖a−b‖₁)。"""
    d = sum(abs(x - y) for x, y in zip(a, b))
    return round(1.0 / (1.0 + d), 6)


def _entropy_weights(sim_matrix: Sequence[Sequence[float]]) -> List[float]:
    """熵权法：对每种相似度（每列）在全部案例上的分布求信息熵，熵越小权重越大。

    w_i = (1 − e_i) / Σ(1 − e_i)，e_i = −Σ p·ln p / ln n（p 为归一化占比）。
    语义：某种相似度若在不同案例间区分度低（分布均匀、熵大），则权重小；
    区分度高（熵小）的距离度量被赋予更大权重，实现"自适应加权"。
    """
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


def _feature_similarity_multi(q: dict, c: dict) -> Dict[str, float]:
    """八维特征多距离相似度：返回 {cosine, euclidean, manhattan} 三种归一化相似度。"""
    qv = _feature_vector(q)
    cv = _feature_vector(c)
    return {
        "cosine": _cosine_sim(qv, cv),
        "euclidean": _euclidean_sim(qv, cv),
        "manhattan": _manhattan_sim(qv, cv),
    }


def _strategy_metrics(strategy: Optional[dict], constraints: dict) -> Dict[str, Any]:
    """用王博同源常量反查策略指标，供硬约束校验（不冒充真实执行结果）。"""
    if not strategy:
        return {}
    try:
        from . import wang_algorithm as _wa
        e = int(strategy["encryption"]) - 1
        d = int(strategy["anomaly_detection"]) - 1
        r = int(strategy["anomaly_recovery"]) - 1
        o = int(strategy["dos_detection"]) - 1
        t = int(strategy["routing"]) - 1
        dt = int(constraints.get("data_type", 1)) - 1
        if not (0 <= e < 9 and 0 <= d < 3 and 0 <= r < 3 and 0 <= o < 3 and 0 <= t < 3 and 0 <= dt < 4):
            return {}
        return {
            "total_delay_s": round(float(_wa.T1[e] + _wa.T2[d] + _wa.T3[r] + _wa.T4[o]
                                         + _wa.T5[t] + _wa.T_TRANSFER[t * 4 + dt]
                                         + _wa.T_DISPATCH), 8),
            "error_rate": float(_wa.E_RATE[d * 3 + r]),
            "security_level": int(_wa.G_LEVEL[e]),
        }
    except Exception:  # noqa: BLE001
        return {}


def _check_hard_constraints(metrics: dict, hard: dict) -> Dict[str, Any]:
    """系统最低约束校验：越小越优指标必须 <= 上限。"""
    checks: List[dict] = []
    ok = True
    for key, note in (("total_delay_s", "总时延上限"),
                      ("error_rate", "误差率上限"),
                      ("security_level", "安全等级上限（越小越安全）")):
        limit = hard.get(key)
        val = metrics.get(key)
        if limit is None or val is None:
            continue
        passed = float(val) <= float(limit)
        ok = ok and passed
        checks.append({"dimension": key, "value": val, "limit": limit,
                       "passed": passed, "note": note})
    return {"ok": ok, "checks": checks}


def match_case(grid_state: dict, cases: Sequence[dict],
               hard_constraints: Optional[dict] = None,
               top_k: int = 1) -> dict:
    """按八维电网状态匹配历史案例，返回满足四维约束的最优案例。

    学术匹配方法（多距离 + 熵权法自适应加权融合）：
      1) 结构相似度：邻接矩阵 Jaccard（拓扑结构是否一致）。
      2) 特征相似度：八维特征向量在余弦 / 欧式 / 曼哈顿三种距离下的归一化相似度，
         经**熵权法**自适应加权融合（熵小→区分度高→权重大的距离度量被强化）。
      3) 综合相似度 = α·结构 Jaccard + (1−α)·特征融合（α=0.5，结构 / 特征各半）。
    按综合相似度降序逐条尝试：该案例五元组做四维约束校验，不满足则**下一条**
    次优样本继续，直到通过；全部不满足返回不可执行。回退过程记入 fallback_trail。
    """
    hard = dict(DEFAULT_HARD_CONSTRAINTS)
    if hard_constraints:
        hard.update(hard_constraints)
    if not grid_state or not cases:
        return {"ok": False, "matches": [], "best": None,
                "constraint_check": None, "reason": "缺少电网状态或历史案例",
                "fallback_trail": []}

    # 第一遍：逐条计算结构相似度 + 三种特征距离相似度（未融合）
    q_adj = grid_state.get("adjacency_matrix", [])
    per_case: List[dict] = []
    sim_matrix: List[List[float]] = []   # 行=案例，列=[cos, euc, man]
    for c in cases:
        cs = c.get("grid_state") or {}
        adj_sim = _adj_similarity(q_adj, cs.get("adjacency_matrix", []))
        fsim = _feature_similarity_multi(grid_state, cs)
        sim_matrix.append([fsim["cosine"], fsim["euclidean"], fsim["manhattan"]])
        per_case.append({
            "case": c,
            "adjacency_similarity": round(adj_sim, 6),
            "feature_cosine": fsim["cosine"],
            "feature_euclidean": fsim["euclidean"],
            "feature_manhattan": fsim["manhattan"],
        })

    # 熵权法：三种特征距离的自适应权重
    w = _entropy_weights(sim_matrix)
    w_cos, w_euc, w_man = (w + [0.0, 0.0, 0.0])[:3] if w else (1/3, 1/3, 1/3)
    ALPHA = 0.5  # 结构 vs 特征权重

    ranked: List[dict] = []
    for pc in per_case:
        feat_fused = w_cos * pc["feature_cosine"] + w_euc * pc["feature_euclidean"] \
                     + w_man * pc["feature_manhattan"]
        score = round(ALPHA * pc["adjacency_similarity"] + (1 - ALPHA) * feat_fused, 6)
        ranked.append({
            "case_id": pc["case"]["case_id"],
            "score": score,
            "adjacency_similarity": pc["adjacency_similarity"],
            "feature_similarity": round(feat_fused, 6),
            "feature_cosine": pc["feature_cosine"],
            "feature_euclidean": pc["feature_euclidean"],
            "feature_manhattan": pc["feature_manhattan"],
            "case": pc["case"],
        })
    ranked.sort(key=lambda x: x["score"], reverse=True)

    sim_method = {
        "name": "多距离熵权融合",
        "structure_weight": ALPHA,
        "feature_weight": round(1 - ALPHA, 6),
        "distance_weights": {"cosine": w_cos, "euclidean": w_euc, "manhattan": w_man},
        "description": "综合相似度 = α·邻接矩阵Jaccard + (1−α)·(w₁·余弦 + w₂·欧式 + w₃·曼哈顿)，"
                       "w 由熵权法对三种距离在案例库上的分布自适应确定",
    }

    # 逐条回退校验：从最相似开始，约束不满足就试下一条
    fallback_trail: List[dict] = []
    for item in ranked:
        c = item["case"]
        if not c.get("strategy"):
            continue
        metrics = _strategy_metrics(c["strategy"], c.get("constraints") or {})
        check = _check_hard_constraints(metrics, hard)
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
                "reason": f"按多距离熵权融合相似度匹配，第 {len(fallback_trail)} 条候选满足四维约束",
            }
    return {"ok": False, "matches": [], "best": None,
            "constraint_check": None,
            "fallback_trail": fallback_trail,
            "similarity_method": sim_method,
            "reason": f"遍历 {len(fallback_trail)} 个相似案例，五元组策略均不满足四维约束，保持不可执行"}


def grid_state_summary(grid_state: dict) -> dict:
    """供前端展示的八维数据结构摘要（不返回完整 50×50 矩阵）。

    返回节点四时延、链路四特征的全网均值，便于前端展示"采集到的一帧八维数据"。
    """
    if not grid_state:
        return {}
    adj = grid_state.get("adjacency_matrix") or []
    links = grid_state.get("link_states") or []
    nodes = grid_state.get("node_states") or {}

    def mean_of(seq: Sequence[float]) -> float:
        return (sum(seq) / len(seq)) if seq else 0.0

    node_means = {}
    for k in ("calc", "comm", "payload", "cmd"):
        vals = [float(s.get(k, 0)) for s in nodes.values() if isinstance(s, dict)]
        node_means[k] = round(mean_of(vals), 5) if vals else None
    link_means = {}
    for k in ("up", "down", "delay", "loss"):
        vals = [float(l.get(k, 0)) for l in links if isinstance(l.get(k), (int, float))]
        link_means[k] = round(mean_of(vals), 5) if vals else None

    return {
        "n_nodes": grid_state.get("n_nodes") or len(adj),
        "n_edges": grid_state.get("n_edges") or len(links),
        "topology_version": grid_state.get("topology_version"),
        "scenario_id": grid_state.get("scenario_id"),
        "node_means": node_means,   # 节点四时延均值（4 维）
        "link_means": link_means,   # 链路四特征均值（4 维）
    }


def make_realtime_grid_state(seed: Optional[int] = None,
                             n_nodes: int = DEFAULT_N_NODES,
                             delay_scale: Optional[float] = None) -> dict:
    """生成一条模拟实时电网状态（新输入数据，非历史案例）。

    时延尺度 delay_scale 决定这条实时数据的链路时延量级（进而决定推导出的
    data_type 与四维约束松紧）。为 None 时由 seed 在 0.35~4.5 间确定性取值，
    使不同实时数据产生不同的约束（可触发"回退下一条"）。
    """
    s = seed if seed is not None else DEFAULT_SEED + 9999
    rng = _rng(s)
    topo = _topo.build_topology(n_nodes=n_nodes, seed=s + 777)
    if delay_scale is None:
        # 由 seed 确定性映射到 0.35/0.9/1.9/4.5 四档，覆盖 data_type 1~4
        delay_scale = [0.35, 0.9, 1.9, 4.5][s % 4]
    return _grid_state_from_topology(topo, rng, jitter=0.05, delay_scale=delay_scale)
