# power_kb 运行手册（Windows PowerShell 专用）

> **这是 `power_kb`（电力智能防护网络知识库）的手册，不是 `m3mtot_deploy` 的。**
> `power_kb` 只做知识库：导入两份 Excel、校验、按智能防护网络的模块接口提供数据，**不含任何 M3M-ToT / 大模型推理**。
>
> 适用：Windows PowerShell 5.1，在项目根目录 `E:\新建文件夹\研究生\论文\电力系统课题三` 下操作。
> 所有命令均已在真实环境逐条实测通过（2026-11-24）。

---

## 全流程一图看懂（5 步）

```
第0步 进目录  →  第1步 导入Excel生成149条  →  第2步 知识库验收44项
                                            →  第3步 对接层验收41项
                                            →  第4步 起HTTP服务  →  第5步 调接口看结果
```

- 第 0–3 步：**离线**验证（不开服务，纯本地跑数据）。
- 第 4–5 步：**在线**验证（起服务，模拟智能防护网络来取数）。

---

## ⚠️ 先说坑：为什么不能用 curl

PowerShell 里的 `curl` **不是**真正的 curl，而是 `Invoke-WebRequest` 的别名。
所以 `curl -s http://...` 会报「请为参数 Uri 提供值」。
强行用 `curl.exe` 也不行：JSON 引号会被吃掉、中文乱码。

**结论：一律用 PowerShell 原生的 `Invoke-RestMethod`。** 这是唯一稳定写法。

---

## 第 0 步：进入目录（每个新终端窗口先做）

```powershell
cd "E:/新建文件夹/研究生/论文/电力系统课题三"
```

**这步干了什么**：把当前工作目录切到项目根目录。`power_kb` 这个 Python 包、两份 Excel、`Schema.jsonl` 都在这里，不切过去后面命令会找不到文件。

可选——确认运行依赖已就绪：

```powershell
python -c "import openpyxl, jsonschema; print('deps OK')"
```

**这步干了什么**：确认 `openpyxl`（读 Excel）和 `jsonschema`（校验记录格式）已安装。输出 `deps OK` 即可，不需要再装任何东西。

---

## 第 1 步：导入数据 + 生成报告

```powershell
python -m power_kb
```

**这步干了什么**：这是整个知识库的"建库"动作，一次做完四件事——
1. 读 `Schema.jsonl`，加载 10 类记录的格式定义（规定每条记录必须有哪些字段）；
2. **只读**解析两份 Excel（`副本输入数据.xlsx` + `综合调度_算法量化指标汇总.xlsx`），生成 149 条带来源（工作簿/工作表/单元格/哈希）的记录；
3. 用 Schema 逐条校验这 149 条是否合规（字段名、类型、取值范围）；
4. 把结果写成 `import_report.json`（导入报告，可重放、可追溯）。

**这一步不联网、不写数据库、不动原始 Excel**，纯离线生成中间数据。

**怎么算成功**（实测输出）：

```
[1] Schema.jsonl 加载成功，record_type 数量 = 10
[2] 导入完成：149 条来源记录，0 条错误
[3] 模式校验：通过 149，失败 0
[4] 报告已写出：.../import_report.json
    汇总：{'data_requirement': 100, 'algorithm_profile': 21, 'error_combination': 9,
           'route_profile': 12, 'strategy_record': 4, 'sensitivity_rule': 3}
```
看到 `0 条错误`、`失败 0`、合计 `149` 就对了。![image-20261124195950486](C:\Users\86189\AppData\Roaming\Typora\typora-user-images\image-20261124195950486.png)

---

## 第 2 步：知识库验收（45 项）

```powershell
python -m power_kb.acceptance_test
```

**这步干了什么**：对第 1 步建好的知识库做"体检"，逐条核对老师验收标准里第一阶段的要求，包括：
- 数量对不对（100 需求 / 21 算法 / 9 异常组合 / 12 路由 / 4 调度）；
- 主键唯一、同编号不同类别不串表、非加解密算法安全等级为 `null`；
- 灵敏度边界 `0 / 0.3 / 0.7 / 1` 分级正确；
- 固定回归样本 76：灵敏度 `0.75/high`、组合 `[6,2,3,2,3]`、组合误差 `0.045872`、传输时延 `0.02900706`；
- 调度结果 4 条总时延为 `null`、约束 `unknown`（`#REF!` 损坏公式被正确隔离，没有瞎补）；
- 幂等导入（重复导入不产生重复记录）、策略状态机（未批准不能进快库）。

**怎么算成功**：结尾显示 `验收结果：44/44 通过，全部通过。`![image-20261124200031405](C:\Users\86189\AppData\Roaming\Typora\typora-user-images\image-20261124200031405.png)

---

## 第 3 步：对接层验收（58 项）

```powershell
python -m power_kb.docking_test
```

**这步干了什么**：验证"知识库 → 智能防护网络"这条对接链路的契约，包括：
- 10 个模块契约（主界面、路由调度、综合调度、异常检测恢复、访问控制……）的能力分级；
- 三库归属与存量（安全防护库 27、通信调度库 15、网络态势库 0、需求侧 100）；
- 没数据的模块如实返回 `data_insufficient`，且响应里不出现编造的数值；
- HTTP 接口行为：健康检查、非法 JSON 返回 400、未知路径返回 404、未知模块被拒绝；
- `execution_allowed` 恒为 `false`（知识库只给候选和证据，绝不下发执行）。

**怎么算成功**：结尾显示 `对接层验收：41/41 通过，未通过：无。`

> 第 2、3 步都是**自检**。全通过后，才说明建库和对接都正确，可以起服务给别人调用了。![image-20261124200054768](C:\Users\86189\AppData\Roaming\Typora\typora-user-images\image-20261124200054768.png)

---

## 第 4 步：启动 HTTP 服务（保持这个窗口别关）

```powershell
python -m power_kb.docking_server --demo --port 8710
```

**这步干了什么**：把第 1 步建好的知识库包装成一个本机 HTTP 服务，监听 `127.0.0.1:8710`，让智能防护网络的各个模块能通过真实 HTTP 请求来取数。它验证的是"接口层是否真的通"。

参数解释：
- `--demo`：注册一条**演示用**已批准候选（针对样本76）。因为按约定只有"已批准"策略才算可执行候选，没有它的话综合调度会如实返回 `no_candidate`（这是正确行为，不是错误）。**仅用于跑通链路，不能用于现场。**
- `--port 8710`：服务端口。
- 服务只绑 `127.0.0.1`（本机回环），无鉴权、无 TLS，仅原型验证用。

**怎么算成功**：命令开始监听、窗口不报错即为成功。**这个窗口要保持开着**，第 5 步才有响应。测完回这个窗口按 **Ctrl+C** 关闭。![image-20261124200320425](C:\Users\86189\AppData\Roaming\Typora\typora-user-images\image-20261124200320425.png)

---

## 第 5 步：另开一个 PowerShell 窗口，调用接口

**这步干了什么**：模拟"智能防护网络"的各个模块，通过 HTTP 向第 4 步的服务取数，看返回的数据是否符合约定。

先进入目录：

```powershell
cd "E:/新建文件夹/研究生/论文/电力系统课题三"
```

### 5.1 健康检查

```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:8710/kb/health"
```

**这步干了什么**：确认服务活着、只读、有 10 个模块。

实测返回：
```json
{"status":"ok","service":"power_kb.docking","read_only":true,"modules":10}
```

### ![image-20261124200412321](C:\Users\86189\AppData\Roaming\Typora\typora-user-images\image-20261124200412321.png)5.2 三库归属与模块能力

```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:8710/kb/inventory" | ConvertTo-Json -Depth 6
```

**这步干了什么**：看安全中心三库各存了多少条、哪些模块 ready / partial / 数据不足。这是"主界面"模块的数据来源。![image-20261124200637961](C:\Users\86189\AppData\Roaming\Typora\typora-user-images\image-20261124200637961.png)

### 5.3 综合调度（样本76，核心演示）

```powershell
$body = @{ module='comprehensive'; request=@{ sample_id=76 } } | ConvertTo-Json -Depth 5 -Compress
$r = Invoke-RestMethod -Uri "http://127.0.0.1:8710/kb/serve" -Method Post `
     -Body ([System.Text.Encoding]::UTF8.GetBytes($body)) `
     -ContentType "application/json; charset=utf-8"
$r | ConvertTo-Json -Depth 6
```

**这步干了什么**：这是最核心的演示——"给定一个样本需求（样本76），知识库能给出什么"。它把样本76的需求、已批准候选、五类算法的执行时延、检测×恢复的联合误差、路由×数据类型的传输时延，连同每条数据的来源单元格和哈希，一起打包返回。

- 第 1 行：构造请求体 JSON（`module=comprehensive`、`sample_id=76`）。
- 第 2–4 行：以 POST 发出；`UTF8.GetBytes` + `charset=utf-8` 是为了中文不乱码。
- 第 5 行：把返回结果显示出来。

实测关键值：
```
status              = partial
execution_allowed   = False
sensitivity         = 0.75     band = high
算法组合            = 6,2,3,2,3
组合误差率          = 0.045872
传输时延            = 0.02900706
估算总时延          = （空，原表 #REF! 按约定不补算）
```
`status=partial`、`execution_allowed=False`、总时延为空都是**正确行为**——知识库只给候选与证据，不替适配算法做最终调度，也不补算损坏的公式。![image-20261124201250352](C:\Users\86189\AppData\Roaming\Typora\typora-user-images\image-20261124201250352.png)

### 5.4 路由调度

```powershell
$body = @{ module='routing'; request=@{ data_type=2 } } | ConvertTo-Json -Depth 5 -Compress
Invoke-RestMethod -Uri "http://127.0.0.1:8710/kb/serve" -Method Post `
  -Body ([System.Text.Encoding]::UTF8.GetBytes($body)) `
  -ContentType "application/json; charset=utf-8" | ConvertTo-Json -Depth 5
```

**这步干了什么**：模拟"路由调度"模块来查询——给定数据类型 2，返回 3 个路由算法选项，每个都带传输时延、算法执行时延和来源单元格。注意传输时延（`transmission_delay_s`）和算法自身执行时延（`execution_delay_s`）是两个不同字段，不能互替。![image-20261124201350269](C:\Users\86189\AppData\Roaming\Typora\typora-user-images\image-20261124201350269.png)

### 5.5 模块清单

```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:8710/kb/modules" | ConvertTo-Json -Depth 5
```

**这步干了什么**：列出全部 10 个模块的契约（名称、属于安全中心还是智能路由器、能力状态、能提供什么、依据是哪份材料），对端据此了解知识库的能力边界。![image-20261124201449404](C:\Users\86189\AppData\Roaming\Typora\typora-user-images\image-20261124201449404.png)

---

## 速查表

| 你想要什么 | 命令 |
|-----------|------|
| 重新导入数据 | `python -m power_kb` |
| 验知识库对不对 | `python -m power_kb.acceptance_test` |
| 验对接层对不对 | `python -m power_kb.docking_test` |
| 起服务 | `python -m power_kb.docking_server --demo --port 8710` |
| 健康检查 | `Invoke-RestMethod -Uri "http://127.0.0.1:8710/kb/health"` |
| 调接口（POST） | 见 5.3 / 5.4 的 `$body` + `Invoke-RestMethod` 写法 |

---

## 三个要点

1. **别用 `curl`**，用 `Invoke-RestMethod`——PowerShell 里唯一稳定的方式。
2. POST 必须这样造 JSON：`@{...} | ConvertTo-Json -Depth 5 -Compress`，再用 `[System.Text.Encoding]::UTF8.GetBytes($body)` 转字节，中文才不乱码。
3. 第 4 步服务窗口要一直开着，第 5 步才有响应；测完回服务窗口按 Ctrl+C 关闭。

---

## 边界说明（原型性质，别在论文里写过头）

- 只绑本机 `127.0.0.1`，无鉴权、无 TLS、无流控，生产必须换带鉴权的网关。
- 综合调度的 `execution_allowed` 恒为 `false`：知识库只给候选与证据，不下发执行；最终调度由现有适配算法判定。
- 总时延与约束满足性未知（原表 `#REF!`），分项时延不相加、不补算。
- `data_type` / `security_level` 的业务语义未确认，按原始整数匹配，标 `pending_confirmation`。
- 这是"知识库这一侧"的实现，**不含 M3M-ToT / ToT 树搜索 / 大模型推理**。

综合调度算法，加解密方式最优路劲选择，如何选择最优的方案，

历史记录重演时，综合调度算法要执行吗？给出类似的历史记录

加速运行时间

知识库输出：知识库具有综合调度功能。优化出方案（综合调度）并根据历史记录a'b'（知识库）比较哪一个方案更好。

举例：数据a->b,（两个组合，加密解密、路径选择）从10种加密解密选1种最优方式，如果还有A->c,c->b,(与a->b比路径哪一条最优)

，怎么选出最优的呢？（结合综合调度算法？

知识库输入（电网图结构的邻接矩阵，历史数据（一部分），当下运行状态实时数据）

计划安排时间表

安全防护库、通信调度库功能相同可以合并为安全防护库。

推荐的过程可视化。
