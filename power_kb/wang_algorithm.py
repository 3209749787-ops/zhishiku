"""王博综合调度算法（多目标 0/1 整数规划）的可导入封装。

来源：``综合调度/综合调度/dispatch.py`` 的 ``multi_object`` 与 ``sort.py`` 的
``sort_data``（王博原始代码，数学建模原样保留）。本模块**只做三件事**：

1. 把 ``multi_object`` 包装成可被知识库直接 import 的函数（原文件依赖 ``pulp``
   老 API 且 print 到控制台，这里改成返回结构化结果 + 可选静默）。
2. **原样保留安全等级约束方向**：``g @ x1 <= c``（选中加密算法安全等级**不高于**
   需求上限 c）。注意：此方向与目标函数 ``min(G @ x1)``（``G = minmax(g)``，等级
   越高归一化值越大、被 min 惩罚）**一致地压低安全等级**。这是王博原算法的内在
   语义（非笔误），接入时保持原样、不做改动；此语义与知识库侧 ``min_security_level``
   （不低于下限）方向相反，属于**待向王博确认的跨系统语义冲突**，见
   ``SECURITY_SEMANTIC_NOTE``。
3. 原样保留 ``sort_data``（熵权法重要度排序），供主流程按数据类型选最重要样本。

数学建模（与原代码一致，决策变量 / 约束 / 目标逐项对应）：
  决策变量：
    x1(9) 加解密算法、x2(3) 异常检测、x3(3) 异常恢复、x4(3) DoS 检测、x5(3) 路由调度
    y(9)  = x2 × x3 联合（检测×恢复）、z(12) = x5 × data_type 联合（路由×类型）
  约束：
    sum(x_i) = 1（每流程选一个算法）、sum(y)=1、sum(z)=1
    y 由 x2/x3 线性化、z 由 x5/data_type 线性化
    x1@t1 + x2@t2 + x3@t3 + x4@t4 + x5@t5 + z@t_transfer + t_dispatch <= a  （总时延）
    e@y <= b                                                    （联合误差率）
    g@x1 <= c                                                    （安全等级上限，王博原样）
  目标（等权，未加权重）：
    min x1@T1 + x2@T2 + x3@T3 + x4@T4 + E@y + G@x1 + x5@T5 + z@T_transfer
  输出：
    5 元组 [加解密, 异常检测, 异常恢复, DoS 检测, 路由调度]

依赖：numpy、pulp（须为 pulp<2.9，老版内置 CBC 求解器；pulp 4.x 移除了 CBC 且
API 不兼容，本模块按老 API 编写）。
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

import numpy as np

# 注意：pulp 仅在 multi_object 内真正求解时使用，故惰性导入（见 multi_object 函数体）。
# 顶层不 import pulp，使「纯 Python 等价穷举」路径（grid_case_kb 仅 import 常量表与
# _minmax）在无 pulp/cbc 的受限环境（如沙箱）下仍可复算。

# ---------------------------------------------------------------------------
# 算法常量（与王博 dispatch.py 原样一致；数据口径对齐 L0-6 实测基线）
# ---------------------------------------------------------------------------

# 各流程候选算法运行时间（秒）
T1 = np.array([0.169828, 0.328448, 0.378262, 0.273172, 0.106071, 0.115772, 0.135085, 7.880976, 0.477982])  # 加解密 9
T2 = np.array([0.000447, 0.000448, 0.000459])  # 异常检测 3
T3 = np.array([0.044, 0.046, 0.04])            # 异常恢复 3
T4 = np.array([0.000757, 0.000732, 0.000789])  # DoS 检测 3
T5 = np.array([0.000138, 0.000133, 0.000119])  # 路由调度 3

# 检测×恢复联合误差率（9 组，按 y 的线性序 detector 先行）
E_RATE = np.array([0.046892, 0.046222, 0.047012, 0.046392, 0.046998, 0.045872,
                   0.047092, 0.046287, 0.046478])

# 加解密算法安全等级（1~3）
# 语义（据 Schema strategy_record.selected_security_level 与历史样本76 对齐）：
#   g 数值越小越安全（g=1 最安全，g=3 最不安全）。
#   证据：历史样本76 选 enc6，selected_security_level=1，而 enc6 的 g=1。
G_LEVEL = np.array([1, 3, 2, 2, 3, 1, 3, 1, 2])

# 路由调度 × 数据类型传输时延（12 组，按 z 的线性序 route 先行）
T_TRANSFER = np.array([0.01573367, 0.01647572, 0.02226816, 0.02948417, 0.01490314,
                       0.02947122, 0.02541672, 0.02906765, 0.02564736, 0.02900706,
                       0.02822911, 0.01571977])

# 综合调度算法自身运行时间（秒）
T_DISPATCH = 0.03

# 安全等级约束方向：王博原样为 <=（选中加密算法安全等级不高于需求上限 c，
# 即 g 越小越安全）。此方向与目标函数 min(G@x1)（等级越高归一化越大、被 min
# 惩罚）一致地压低安全等级，与「g 越小越安全」的原始语义自洽。
# 据 Schema 证据（样本76 选 enc6 → selected_security_level=1），该语义为正确方向，
# 知识库侧已统一对齐为「越小越安全」，跨系统语义冲突已消除。
SECURITY_CONSTRAINT_GE = False

SECURITY_SEMANTIC_NOTE = (
    "安全等级语义已统一为「越小越安全」（g=G_LEVEL，1~3，数值越小越安全）。"
    "据 Schema strategy_record.selected_security_level 证据：历史样本76 选 enc6，"
    "selected_security_level=1，与 G_LEVEL[enc6]=1 一致。"
    "约束 g@x1<=c（不高于上限 c），目标 min(G@x1) 均压低等级，方向自洽；"
    "知识库侧已对齐同一语义，跨系统冲突已消除。"
)


def _minmax(data: np.ndarray) -> np.ndarray:
    """min-max 归一化到 [0,1]；全同值返回全 0。"""
    lo = float(np.min(data, axis=0))
    hi = float(np.max(data, axis=0))
    span = hi - lo
    if span == 0:
        return np.zeros_like(data, dtype=float)
    return (data - lo) / span


def _get_data_type(d: int) -> np.ndarray:
    """数据类型 d(1~4) → 0/1 数组。"""
    data = np.zeros(4, dtype=int)
    data[d - 1] = 1
    return data


def multi_object(a: float, b: float, c: int, d: int, *,
                 quiet: bool = True) -> Dict[str, Any]:
    """综合调度多目标优化求解。

    参数（契约与王博 dispatch.multi_object 一致）：
      a : 时间约束（总时延上限，秒）
      b : 误差率约束（联合误差率上限）
      c : 安全等级约束（需求安全等级上限，语义为加密算法安全等级**不高于** c，
          王博原样 <= 未改）
      d : 数据类型（1~4，决定路由传输时延查哪一列）
      quiet : 为 True 时抑制控制台打印（默认 True，供服务侧调用）

    返回结构化 dict：
      status          : "Optimal" | "Infeasible" | "Unbounded" | "Not Solved"
      feasible        : 是否找到可行解
      selection       : [加解密, 异常检测, 异常恢复, DoS 检测, 路由调度] 五元组（str）
      selection_int   : 同上，int 形式
      objective_value : 目标函数值（min 值）
      security_constraint_ge : False（约束方向为王博原样 <=，未改）
    """
    import pulp  # 惰性导入：仅真实整数规划求解需要，穷举降级路径不依赖

    # 归一化
    norm_T1 = _minmax(T1)
    norm_T2 = _minmax(T2)
    norm_T3 = _minmax(T3)
    norm_T4 = _minmax(T4)
    norm_T5 = _minmax(T5)
    norm_E = _minmax(E_RATE)
    norm_G = _minmax(G_LEVEL)
    norm_T_transfer = _minmax(T_TRANSFER)

    data_type = _get_data_type(d)

    model = pulp.LpProblem("综合调度多目标优化", sense=pulp.LpMinimize)

    # 决策变量（0/1）
    x1 = [pulp.LpVariable(f"加解密算法{i}", cat="Binary") for i in range(1, 10)]
    x2 = [pulp.LpVariable(f"异常数据检测{i}", cat="Binary") for i in range(1, 4)]
    x3 = [pulp.LpVariable(f"异常数据恢复{i}", cat="Binary") for i in range(1, 4)]
    x4 = [pulp.LpVariable(f"Dos攻击检测{i}", cat="Binary") for i in range(1, 4)]
    x5 = [pulp.LpVariable(f"路由调度{i}", cat="Binary") for i in range(1, 4)]
    y = [pulp.LpVariable(f"y{i}", cat="Binary") for i in range(1, 10)]
    z = [pulp.LpVariable(f"z{i}", cat="Binary") for i in range(1, 13)]

    # 等式约束：每流程只选一个算法
    model += (pulp.lpSum(x1) == 1)
    model += (pulp.lpSum(x2) == 1)
    model += (pulp.lpSum(x3) == 1)
    model += (pulp.lpSum(x4) == 1)
    model += (pulp.lpSum(x5) == 1)
    model += (pulp.lpSum(y) == 1)
    model += (pulp.lpSum(z) == 1)

    # y 表示异常检测×恢复联合选择
    for i in range(len(x2)):
        for j in range(len(x3)):
            model += (y[i * 3 + j] <= x2[i])
            model += (y[i * 3 + j] <= x3[j])
            model += (y[i * 3 + j] >= x2[i] + x3[j] - 1)

    # z 表示路由调度×数据类型联合选择
    for i in range(len(x5)):
        for j in range(len(data_type)):
            model += (z[i * 4 + j] <= x5[i])
            model += (z[i * 4 + j] <= data_type[j])
            model += (z[i * 4 + j] >= x5[i] + data_type[j] - 1)

    # 不等式约束
    model += (pulp.lpDot(x1, T1) + pulp.lpDot(x2, T2) + pulp.lpDot(x3, T3)
              + pulp.lpDot(x4, T4) + pulp.lpDot(x5, T5)
              + pulp.lpDot(z, T_TRANSFER) + T_DISPATCH <= a)
    model += (pulp.lpDot(E_RATE, y) <= b)
    # 安全等级：越小越安全 → 不高于需求上限 c（王博原样 <=）
    model += (pulp.lpDot(G_LEVEL, x1) <= c)

    # 目标函数（等权，未加权重系数）
    model += (pulp.lpDot(x1, norm_T1) + pulp.lpDot(x2, norm_T2)
              + pulp.lpDot(x3, norm_T3) + pulp.lpDot(x4, norm_T4)
              + pulp.lpDot(norm_E, y) + pulp.lpDot(norm_G, x1)
              + pulp.lpDot(x5, norm_T5) + pulp.lpDot(z, norm_T_transfer))

    pulp.LpSolverDefault.msg = 0 if quiet else 1
    model.solve()

    status = pulp.LpStatus[model.status]
    if status != "Optimal":
        return {
            "status": status,
            "feasible": False,
            "selection": None,
            "selection_int": None,
            "objective_value": None,
            "security_constraint_ge": SECURITY_CONSTRAINT_GE,
        }

    # 提取选中的变量，按流程顺序排列为 [加解密, 检测, 恢复, DoS, 路由]
    sel_x1 = next(i for i, v in enumerate(x1) if v.varValue == 1) + 1
    sel_x2 = next(i for i, v in enumerate(x2) if v.varValue == 1) + 1
    sel_x3 = next(i for i, v in enumerate(x3) if v.varValue == 1) + 1
    sel_x4 = next(i for i, v in enumerate(x4) if v.varValue == 1) + 1
    sel_x5 = next(i for i, v in enumerate(x5) if v.varValue == 1) + 1

    objective_value = float(pulp.value(model.objective))

    return {
        "status": status,
        "feasible": True,
        "selection": [str(sel_x1), str(sel_x2), str(sel_x3), str(sel_x4), str(sel_x5)],
        "selection_int": [sel_x1, sel_x2, sel_x3, sel_x4, sel_x5],
        "objective_value": objective_value,
        "security_constraint_ge": SECURITY_CONSTRAINT_GE,
    }


# ---------------------------------------------------------------------------
# 熵权法重要度排序（与王博 sort.py 原样一致）
# ---------------------------------------------------------------------------

def sort_data(data_X: np.ndarray) -> Tuple[np.ndarray, int]:
    """熵权法计算各样本重要度得分，返回 (得分数组, 最重要样本索引)。

    参数 data_X：N×M 矩阵，前 3 列为成本型指标（时延/误差/安全需求，越小越重要，
    正向化后参与熵权），第 4 列（灵敏度）不参与正向化、直接标准化。
    返回 index[0] 为该类最重要数据的索引，其指标作为后续综合调度约束输入。
    """
    data_X = data_X.astype(float).copy()

    def f_log(p: np.ndarray) -> np.ndarray:
        lnp = np.zeros(len(p))
        for i in range(len(p)):
            lnp[i] = 0.0 if p[i] == 0 else np.log(p[i])
        return lnp

    # 前三列正向化（越大越重要 → 用 max - x 转为正向）
    max_2 = np.max(data_X[:, 0])
    max_3 = np.max(data_X[:, 1])
    max_4 = np.max(data_X[:, 2])
    data_X[:, 0] = max_2 - data_X[:, 0]
    data_X[:, 1] = max_3 - data_X[:, 1]
    data_X[:, 2] = max_4 - data_X[:, 2]

    # 标准化
    Z = data_X / np.sqrt(np.sum(data_X * data_X, axis=0))

    n, m = Z.shape
    D = np.zeros(m)
    for i in range(m):
        x = Z[:, i]
        p = x / np.sum(x)
        e = -np.sum(p * f_log(p)) / np.log(n)
        D[i] = 1 - e

    W = D / np.sum(D)
    weighted_average = Z @ W
    len_w = len(weighted_average)
    sum_w = sum(weighted_average)
    for i in range(len_w):
        weighted_average[i] /= sum_w

    index = sorted(range(len(weighted_average)),
                   key=lambda i: weighted_average[i], reverse=True)
    return weighted_average, index[0]


# ---------------------------------------------------------------------------
# 便捷入口：按需求约束直接求解（供 dispatcher 调用）
# ---------------------------------------------------------------------------

def solve_for_requirement(max_delay_s: float, max_error_rate: float,
                          min_security_level: int, data_type: int,
                          *, quiet: bool = True) -> Dict[str, Any]:
    """按需求约束求解算法组合（把王博 multi_object 的 a/b/c/d 映射为语义化参数）。

      a ← max_delay_s        总时延上限
      b ← max_error_rate     误差率上限
      c ← min_security_level 需求安全等级**上限**（王博 <= 语义，g 越小越安全，
                              据 Schema 证据该方向正确，与知识库侧已对齐）
      d ← data_type          数据类型 1~4
    """
    return multi_object(max_delay_s, max_error_rate, min_security_level,
                        data_type, quiet=quiet)
