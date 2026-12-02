"""电力智能防护网络知识库（慢库/快库）。

按 AGENTS.MD 与 Schema.jsonl 实现，只对接智能防护网络，不涉及 M3M-ToT。

子模块：
  - schemas.py   : Schema.jsonl 加载、record_type 路由、单条记录校验
  - importer.py  : 两份 Excel 只读解析 + 149 条来源记录生成（含 #REF! 隔离）
  - store.py     : 慢库/快库存储、策略状态机、四接口（match/get/fallback/report）
  - __main__.py  : 命令行入口（导入 + 报告）
"""
__version__ = "1.0.0"
