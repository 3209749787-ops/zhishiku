# power_kb — 新型电力系统安全防护适配系统·知识库对接层

只读导入两份真实 Excel，按系统模块契约把知识库存量编排给智能防护网络。
**知识库侧只做适配层编排，不实现外部优化求解，不下发任何策略。**

## 边界（务必照此表述，防止被指"擅自改了算法"）

1. **适配层职责**：候选枚举（路径 × 加解密）、约束过滤、指标汇总、Top-N 排序、方案比较、过程留痕。
2. **外部求解**：真正的优化求解走外部 `ExternalDispatcher`（王春阳博士那套算法，尚未接入）；未接入时 `solver="placeholder"`，界面标注"占位求解器，非最终算法"。
3. **不改既有算法**：不修改、不重写既有目标函数与决策变量含义（AGENTS(4).MD 第 1 节）。`objective_value` 是适配层加权评分（仅排序用），`reference_objective_value` 是历史目标函数值（仅接比展示），两者不得混算。
4. **只读语义**：`execution_allowed` 恒 `false`；无候选回 `no_candidate`，不回退历史调度结果。

## 存量口径（真实数据，149 条）

| 记录类型 | 条数 | 说明 |
| --- | ---: | --- |
| `data_requirement` | 100 | 输入样本（样本编号 0–99） |
| `algorithm_profile` | 21 | 加密 9 + 异常检测 3 + 异常恢复 3 + DoS 检测 3 + 路由 3 |
| `error_combination` | 9 | 检测 × 恢复联合误差矩阵 |
| `route_profile` | 12 | 路由 × 数据类型传输时延 |
| `strategy_record` | 4 | 历史调度结果（仅接比基线，不可执行） |
| `sensitivity_rule` | 3 | 灵敏度分级规则 |

### 库归属（合并后）

顶层库清单（`CANONICAL_LIBRARIES`）：`network_situation`、`security_protection`、`demand_side`。

- 原**通信调度库**已并入**安全防护库**，降为其子域 `communication_scheduling`，不再作为独立顶层库接外暴露；旧库名收进 `deprecated_aliases` 字段与 `/kb/libraries/communication_scheduling` 别名路由，标 `deprecated=true`。
- 安全防护库：安全核心 27 条（18 算法 + 9 组合）+ 通信调度子域 15 条（3 路由 + 12 传输）+ 历史策略记录 4 条（`strategy_record`，仅接比基线、不可执行），合并全量 `merged_total = 46`。
- 决策控制需求库：需求 100 条 + 需求分级规则 3 条（`sensitivity_rule`），`merged_total = 103`；网络态势库 0 条（`pending_runtime_feed`，待运行时喂实时状态）。
- 三库 source 合计 **149**，与慢库记录总数接账一致（`inventory().merged_total` / `reconciliation`）。
- `inventory()` 返回 `libraries`（三顶层库）+ `deprecated_aliases`（别名视图）两层；分列 `source_records`（真实导入）与 `demo_records`（synthetic 演示存量），demo 不计入 source。

### Schema 口径

记录模式来自 `之前/Schema(1).jsonl`，10 类 `record_type`，模式 `$id` 形如
`urn:power-kb:schema:1.0.0:<record_type>`。对接层不新增记录类型。

## 目录结构

```
power_kb/
├── importer.py        # 只读解析两份 Excel → 来源记录；缺源返回 degraded
├── store.py           # 慢库（来源记录 + 候选状态机）+ 去重 + 来源哈希登记
├── query.py           # 快库索引 + 需求匹配（候选约束匹配，不做优化）
├── schemas.py         # Schema.jsonl 模式校验（只读约定）
├── scheduler.py       # 综合调度适配层引擎：枚举/过滤/打分/Top-N/历史接比/占位派发
├── docking.py         # 对接层：模块契约、库归属、统一响应壳、调度/历史检索入口
├── docking_server.py  # 本机回环 HTTP 服务（只读、无鉴权原型）
├── docking_test.py    # 对接层验收（58 项；原 41 项未删未放宽，新增 17 项）
├── acceptance_test.py / full_acceptance_test.py  # 既有阶段验收（非本层维护）
├── 对接说明.md         # 字段口径、端点示例、边界与保留位置清单
└── 之前/              # 原始 Excel、Schema.jsonl、验收标准与 AGENTS(4).MD（只读）
```

## 快速运行

```powershell
# 对接层验收
python -m power_kb.docking_test

# 起本机回环服务（8710）
python -m power_kb.docking_server --port 8710
python -m power_kb.docking_server --demo --port 8710   # 注册演示已批准候选

# 端点示例
Invoke-RestMethod http://127.0.0.1:8710/kb/health
Invoke-RestMethod http://127.0.0.1:8710/kb/modules
Invoke-RestMethod http://127.0.0.1:8710/kb/inventory
Invoke-RestMethod -Uri "http://127.0.0.1:8710/kb/serve" -Method Post `
  -ContentType "application/json; charset=utf-8" `
  -Body '{"module":"routing","request":{"data_type":2}}'

# 综合调度 / 历史相似检索
Invoke-RestMethod -Uri "http://127.0.0.1:8710/kb/schedule" -Method Post `
  -ContentType "application/json; charset=utf-8" `
  -Body '{"requirement":{"sample_id":76,"data_type":2}}'
Invoke-RestMethod "http://127.0.0.1:8710/kb/history/similar?sample_id=76&top_k=5"
```

## 已知边界与缺口

- 总时延不合成：原表 `调度结果!M` 列含 `#REF!`，分项时延各自独立呈现，`estimated_total_delay_s` 恒 `null`。
- 历史 `strategy_record` 约束状态 `unknown`，只作接比基线，接比 confidence 封顶 `medium`。
- `data_type` 1–4、`security_level` 1–3 业务语义未确认，响应统一带 `pending_confirmation` 标注。
- 无鉴权、无 TLS、无流控，仅限本机调试；生产环境必须换网关。
- 外部 `ExternalDispatcher` 未接入，调度结果 `solver="placeholder"`，非最终算法。

## 验收基线

- 对接层：`python -m power_kb.docking_test` → 58/58 通过（2026-11-29，真实数据）。
- 既有阶段验收以 `acceptance_test.py` / `full_acceptance_test.py` 为准；`S05` 模式校验遗留项归 importer / schema 分片处理。
