"""演示场景拓扑生成器（synthetic 场景层，不污染真实 Excel 记录）。

口径对齐大屏分片：
  - 规模可配：默认 50（1 云 + 13 边 + 36 端），支持 50 / 75 / 125 及任意 3–300 整数；
  - 分层比例固定：云 1、边约 26%、端约 74%；50 节点时精确等于 1 / 13 / 36；
  - 形态恒为：骨干环 + 边缘无线 Mesh（度域 2–4、冗余链路 ≥2）+ 末端树；
  - 禁止规则格子：边层用环 + 短弦（非正交网格），末端按取模挂载到路由器；
  - 全图连通、无孤立节点；同 seed 同结果，不使用全局 random。

注意：本模块产出的拓扑只属于 synthetic 场景（scenario_profile / 演示 / 攻击注入），
真实需求、算法、误差组合、路由传输记录一律来自 Excel，不从本模块生成。
"""
from __future__ import annotations

import random
from collections import deque
from typing import Dict, List, Optional, Sequence, Tuple

# 规模上下限（与大屏自定义输入一致）
MIN_NODES = 3
MAX_NODES = 300

# 分层比例：云 1，边占剩余节点的约 26%，其余为终端
EDGE_RATIO = 0.26

LINK_WIRE = "wire"          # 安全中心 → 网关路由器（有线骨干）
LINK_MESH = "mesh"          # 路由器之间无线 Mesh
LINK_TERMINAL = "terminal" # 路由器 → 终端（末端树）


def _layer_counts(n_nodes: int, edge_ratio: float = EDGE_RATIO) -> Tuple[int, int, int]:
    """按比例切分层级；50 时返回 (1, 13, 36)。

    ``edge_ratio`` 只在显式传入时改变分层比例，默认仍走 ``EDGE_RATIO``，
    因此既有的 1/13/36 口径不变。
    """
    n = max(MIN_NODES, min(MAX_NODES, int(n_nodes)))
    ratio = EDGE_RATIO if edge_ratio is None else max(0.05, min(0.6, float(edge_ratio)))
    cloud = 1
    rest = n - cloud
    edge = round(rest * ratio)
    edge = max(1, min(edge, rest - 1))
    terminal = rest - edge
    return cloud, edge, terminal


def _node_id(layer: str, index: int) -> str:
    prefix = {"cloud": "C", "edge": "E", "terminal": "T"}[layer]
    return f"{prefix}{index}"


def _bfs_connected(nodes: Sequence[dict], edges: Sequence[dict]) -> bool:
    """从首个节点 BFS，校验全图连通、无孤立节点。"""
    if not nodes:
        return False
    adj: Dict[str, List[str]] = {n["node_id"]: [] for n in nodes}
    for e in edges:
        adj.setdefault(e["u"], []).append(e["v"])
        adj.setdefault(e["v"], []).append(e["u"])
    start = nodes[0]["node_id"]
    seen = {start}
    queue = deque([start])
    while queue:
        cur = queue.popleft()
        for nxt in adj.get(cur, []):
            if nxt not in seen:
                seen.add(nxt)
                queue.append(nxt)
    return len(seen) == len(nodes)


def _mesh_degrees(edge_ids: Sequence[str], edges: Sequence[dict]) -> Dict[str, int]:
    """统计路由器之间（wire/mesh 骨干与 Mesh 边）的度，不含末端树边。"""
    deg: Dict[str, int] = {e: 0 for e in edge_ids}
    edge_set = set(edge_ids)
    for e in edges:
        if e["link_type"] in (LINK_WIRE, LINK_MESH):
            if e["u"] in edge_set and e["v"] in edge_set:
                deg[e["u"]] += 1
                deg[e["v"]] += 1
    return deg


def _chord_target(edge_n: int, avg_degree=None, mesh_density=None) -> int:
    """环外补弦条数。三个入口都收敛到同一默认值 ``edge_n // 2``。

    环本身给每个路由器 2 度，每补一条弦加 2 度：
      avg_degree=d  -> 弦数 = (d-2) * n / 2，d=3.0 时等于 n/2；
      mesh_density -> 弦数 = n * density，density=0.5 时等于 n/2。
    """
    if edge_n < 4:
        return 0
    max_pairs = edge_n * (edge_n - 1) // 2
    if avg_degree is not None:
        d = max(2.0, min(6.0, float(avg_degree)))
        return max(0, min(max_pairs, int(round((d - 2.0) * edge_n / 2.0))))
    if mesh_density is not None:
        rho = max(0.0, min(1.0, float(mesh_density)))
        return max(0, min(max_pairs, int(round(edge_n * rho))))
    return edge_n // 2


def _component_count(nodes: Sequence[dict], edges: Sequence[dict]) -> int:
    """连通分量数，用于计算环度 μ = E - V + C（连通图时 C=1）。"""
    if not nodes:
        return 0
    adj: Dict[str, List[str]] = {n["node_id"]: [] for n in nodes}
    for e in edges:
        adj.setdefault(e["u"], []).append(e["v"])
        adj.setdefault(e["v"], []).append(e["u"])
    seen = set()
    comps = 0
    for n in nodes:
        start = n["node_id"]
        if start in seen:
            continue
        comps += 1
        seen.add(start)
        queue = deque([start])
        while queue:
            cur = queue.popleft()
            for nxt in adj.get(cur, []):
                if nxt not in seen:
                    seen.add(nxt)
                    queue.append(nxt)
    return comps


def build_topology(n_nodes: int = 50, seed: Optional[int] = None,
                   edge_ratio: Optional[float] = None,
                   avg_degree: Optional[float] = None,
                   mesh_density: Optional[float] = None) -> dict:
    """生成确定性三层拓扑。

    Args:
        n_nodes: 总节点数，钳制到 [3, 300]；50 时为 1/13/36。
        seed: 给定则用独立 ``random.Random(seed)`` 选弦；None 用确定性步长弦。
        edge_ratio: 边层占除云外节点的比例，默认 0.26；仅在需要改变分层比例时传入。
        avg_degree: 路由器层目标平均度（2–6）。默认 None 等价于 3.0。
        mesh_density: 冗余弦比例（0–1）。默认 None 等价于 0.5。
            两者都给时 ``avg_degree`` 优先。

    Returns:
        dict，含 scenario_id、n_nodes、layer_counts、nodes、edges、
        adjacency_matrix、metrics（Mesh 度统计、冗余判定、环度）。
    """
    cloud_n, edge_n, term_n = _layer_counts(n_nodes, edge_ratio)
    total = cloud_n + edge_n + term_n
    rng = random.Random(seed) if seed is not None else None

    nodes: List[dict] = []
    for i in range(cloud_n):
        nodes.append({"node_id": _node_id("cloud", i), "node_type": "cloud",
                      "layer": "cloud", "index": i})
    edge_ids = [_node_id("edge", i) for i in range(edge_n)]
    for i, nid in enumerate(edge_ids):
        nodes.append({"node_id": nid, "node_type": "edge", "layer": "edge", "index": i})
    term_ids = [_node_id("terminal", i) for i in range(term_n)]
    for i, nid in enumerate(term_ids):
        nodes.append({"node_id": nid, "node_type": "terminal", "layer": "terminal", "index": i})

    edge_map: Dict[Tuple[str, str], dict] = {}

    def add_edge(u: str, v: str, link_type: str, bandwidth: int, delay_ms: float) -> None:
        key = tuple(sorted((u, v)))
        if key in edge_map or u == v:
            return
        edge_map[key] = {"u": u, "v": v, "link_type": link_type,
                         "bandwidth": bandwidth, "base_delay_ms": round(delay_ms, 4)}

    # 1) 骨干 wire：安全中心双上联到前两个网关路由器（冗余上联）
    c0 = _node_id("cloud", 0)
    add_edge(c0, edge_ids[0], LINK_WIRE, 1000, 2.0)
    if edge_n >= 2:
        add_edge(c0, edge_ids[1], LINK_WIRE, 1000, 2.0)

    # 2) 边缘 Mesh：环（保证连通与环上双路径冗余）+ 短弦（非规则格子）
    for i in range(edge_n):
        nxt = (i + 1) % edge_n
        add_edge(edge_ids[i], edge_ids[nxt], LINK_MESH, 54, 4.0 + (i % 3))

    # 弦：约一半路由器加环距 2 的短弦，把平均 Mesh 度拉到约 3，度域控制在 2–4
    chord_target = _chord_target(edge_n, avg_degree, mesh_density)
    chords: List[Tuple[str, str]] = []
    if rng is not None:
        candidates = [(i, (i + 2) % edge_n) for i in range(edge_n) if edge_n >= 4]
        rng.shuffle(candidates)
        if chord_target > len(candidates):
            # 需要比环距 2 更多的弦：补上其余节点对（环上相邻边已存在，跳过）。
            # 默认密度不会进入这里，因此默认结果与历史逐条一致。
            used = {tuple(sorted(c)) for c in candidates}
            extra: List[Tuple[int, int]] = []
            for a in range(edge_n):
                for b in range(a + 1, edge_n):
                    if (b - a) in (1, edge_n - 1):
                        continue
                    if (a, b) in used:
                        continue
                    extra.append((a, b))
            rng.shuffle(extra)
            candidates = candidates + extra
        for i, j in candidates:
            if len(chords) >= chord_target:
                break
            chords.append((edge_ids[i], edge_ids[j]))
    else:
        for i in range(0, edge_n, 2):
            if edge_n >= 4 and len(chords) < chord_target:
                chords.append((edge_ids[i], edge_ids[(i + 2) % edge_n]))
        # 只在密度高于默认值时才走下面的补齐：按环距 3、4… 继续找新对，
        # 保证默认参数下的弦序列与历史结果逐条一致。
        if len(chords) < chord_target and edge_n >= 4:
            used = {tuple(sorted(p)) for p in chords}
            for dist in range(3, edge_n):
                for i in range(edge_n):
                    if len(chords) >= chord_target:
                        break
                    pair = tuple(sorted((edge_ids[i], edge_ids[(i + dist) % edge_n])))
                    if pair[0] == pair[1] or pair in used:
                        continue
                    used.add(pair)
                    chords.append(pair)
                if len(chords) >= chord_target:
                    break
    for u, v in chords:
        add_edge(u, v, LINK_MESH, 54, 5.0)

    # 3) 末端树：终端按取模均匀挂载到路由器（非正交网格排布）
    for j, tid in enumerate(term_ids):
        parent = edge_ids[j % edge_n]
        add_edge(parent, tid, LINK_TERMINAL, 10, 1.0 + (j % 2))

    edges = list(edge_map.values())

    # 邻接矩阵（0/1），节点顺序与 nodes 一致
    index_of = {n["node_id"]: i for i, n in enumerate(nodes)}
    adjacency = [[0] * total for _ in range(total)]
    for e in edges:
        a, b = index_of[e["u"]], index_of[e["v"]]
        adjacency[a][b] = 1
        adjacency[b][a] = 1

    deg = _mesh_degrees(edge_ids, edges)
    deg_values = list(deg.values()) or [0]
    mesh_avg = round(sum(deg_values) / len(deg_values), 3)
    mesh_min = min(deg_values)
    mesh_max = max(deg_values)
    # 冗余链路：环结构本身使任意两路由器存在两条环上路径；上联双链路记为冗余上联
    redundant_links = 2 if edge_n >= 2 else 1

    connected = _bfs_connected(nodes, edges)
    # 环度（cyclomatic number）：μ = E - V + C，连通图时即 E - V + 1
    cyclomatic = len(edges) - total + _component_count(nodes, edges)

    return {
        "scenario_id": "demo-ieee33-50",
        "n_nodes": total,
        "layer_counts": {"cloud": cloud_n, "edge": edge_n, "terminal": term_n},
        "nodes": nodes,
        "edges": edges,
        "adjacency_matrix": adjacency,
        "metrics": {
            "mesh_avg_degree": mesh_avg,
            "mesh_min_degree": mesh_min,
            "mesh_max_degree": mesh_max,
            "redundant_links": redundant_links,
            "connected": connected,
            "cyclomatic": cyclomatic,
            "edge_count": len(edges),
            "topology_shape": "backbone-ring + edge-mesh + terminal-tree",
        },
    }


def generate_rogue_topology(seed: int, n_nodes: int) -> dict:
    """肉鸽随机拓扑：同 seed 同结果，最少 2–3 节点可用，必须连通。

    - 使用独立 ``random.Random(seed)``，不触碰全局 random；
    - 先生成链式生成树保证连通，再随机补若干弦；
    - 节点类型在 cloud/edge/terminal 间随机分配，至少保留一个 cloud。
    """
    n = max(2, min(MAX_NODES, int(n_nodes)))
    rng = random.Random(seed)

    nodes: List[dict] = []
    ids = [f"R{i}" for i in range(n)]
    # 固定第一个为 cloud，其余随机分层
    nodes.append({"node_id": ids[0], "node_type": "cloud", "layer": "cloud", "index": 0})
    for i in range(1, n):
        t = rng.choice(["edge", "terminal", "edge", "terminal"])
        nodes.append({"node_id": ids[i], "node_type": t, "layer": t, "index": i})

    edge_map: Dict[Tuple[str, str], dict] = {}

    def add_edge(u: str, v: str, link_type: str, bandwidth: int, delay_ms: float) -> None:
        key = tuple(sorted((u, v)))
        if key in edge_map or u == v:
            return
        edge_map[key] = {"u": u, "v": v, "link_type": link_type,
                         "bandwidth": bandwidth, "base_delay_ms": round(delay_ms, 4)}

    # 链式生成树：保证连通无孤立
    for i in range(n - 1):
        add_edge(ids[i], ids[i + 1], LINK_MESH, rng.choice([24, 54, 100]),
                 round(rng.uniform(1.0, 8.0), 4))

    # 随机补弦（不超过 n-2 条），避免完全图
    extra = rng.randint(0, max(0, n - 2))
    for _ in range(extra):
        a, b = rng.sample(ids, 2)
        add_edge(a, b, LINK_MESH, rng.choice([24, 54, 100]),
                 round(rng.uniform(1.0, 8.0), 4))

    edges = list(edge_map.values())
    index_of = {nid: i for i, nid in enumerate(ids)}
    adjacency = [[0] * n for _ in range(n)]
    for e in edges:
        a, b = index_of[e["u"]], index_of[e["v"]]
        adjacency[a][b] = 1
        adjacency[b][a] = 1

    return {
        "scenario_id": "rogue",
        "n_nodes": n,
        "layer_counts": {
            "cloud": 1,
            "edge": sum(1 for x in nodes if x["node_type"] == "edge"),
            "terminal": sum(1 for x in nodes if x["node_type"] == "terminal"),
        },
        "nodes": nodes,
        "edges": edges,
        "adjacency_matrix": adjacency,
        "metrics": {"connected": _bfs_connected(nodes, edges), "seed": seed},
    }
