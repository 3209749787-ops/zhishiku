"""Schema.jsonl 加载与记录校验；Schema 缺失时可读降级，不抛异常栈。

- Schema.jsonl 每一行是一份独立的 JSON Schema（Draft 2020-12）。
- 记录类型识别顺序：properties.record_type.const → ``$id`` 末段 → title。
- 校验依赖 jsonschema 库；未安装时给出明确错误提示。
- Schema 文件缺失时：``degraded=True``、schemas 为空，validate 返回降级提示，
  不抛 FileNotFoundError，也不伪造模式。
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional

SCHEMA_VERSION = "1.0.0"


class SchemaRegistry:
    """加载 Schema.jsonl，按 record_type 路由并校验单条记录。"""

    def __init__(self, schema_path: str):
        self.schema_path = Path(schema_path)
        self.raw_lines: List[str] = []
        self.schemas: Dict[str, dict] = {}          # record_type -> schema
        self.schema_ids: Dict[str, str] = {}         # record_type -> $id
        self._validator_cls = None
        self.degraded = False
        self.degraded_reason: Optional[str] = None
        self._load()
        self._check_jsonschema()

    def _load(self) -> None:
        if not self.schema_path.is_file():
            # 数据源缺失：降级模式，留空模式表，不抛栈、不伪造 Schema
            self.degraded = True
            self.degraded_reason = f"Schema 文件不存在: {self.schema_path}"
            return
        text = self.schema_path.read_text(encoding="utf-8")
        # 按行拆分，跳过空行；每行必须是独立 JSON 对象
        for i, line in enumerate(text.splitlines(), start=1):
            line = line.strip()
            if not line:
                continue
            self.raw_lines.append(line)
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as e:
                raise ValueError(f"Schema.jsonl 第 {i} 行不是合法 JSON: {e}")
            rt = self._record_type_of(obj)
            if rt is None:
                raise ValueError(f"Schema.jsonl 第 {i} 行缺少 record_type 标识（const/$id/title）")
            if rt in self.schemas:
                raise ValueError(f"record_type 重复定义: {rt}")
            self.schemas[rt] = obj
            self.schema_ids[rt] = obj.get("$id", "")

    @staticmethod
    def _record_type_of(schema: dict) -> Optional[str]:
        # 1) properties.record_type.const（既有口径）
        const = schema.get("properties", {}).get("record_type", {}).get("const")
        if isinstance(const, str):
            return const
        # 2) $id 末段：urn:power-kb:schema:1.0.0:<record_type>
        sid = schema.get("$id")
        if isinstance(sid, str) and ":" in sid:
            tail = sid.rsplit(":", 1)[-1]
            if tail:
                return tail
        # 3) title
        title = schema.get("title")
        if isinstance(title, str) and title:
            return title
        return None

    def _check_jsonschema(self) -> None:
        try:
            import jsonschema
            self._validator_cls = jsonschema.Draft202012Validator
        except ImportError:
            # 延迟报错：仅在校验时抛出，加载/路由不依赖它
            self._validator_cls = None

    @property
    def record_types(self) -> List[str]:
        return list(self.schemas.keys())

    def has(self, record_type: str) -> bool:
        return record_type in self.schemas

    def validate(self, record: dict) -> List[str]:
        """校验单条记录，返回错误列表（空列表表示通过）。

        未知 record_type 直接拒绝；schema_version 必须为 1.0.0。
        降级模式（Schema 缺失）下返回降级提示，不执行结构校验。
        """
        if self.degraded:
            return [f"Schema 降级模式：{self.degraded_reason}，未执行结构校验"]
        errors: List[str] = []
        record_type = record.get("record_type")
        if record_type not in self.schemas:
            return [f"未知 record_type: {record_type!r}"]
        if record.get("schema_version") != SCHEMA_VERSION:
            errors.append(f"schema_version 必须为 {SCHEMA_VERSION}，实际 {record.get('schema_version')!r}")
        if self._validator_cls is None:
            return errors + ["未安装 jsonschema，无法执行结构校验（pip install jsonschema）"]
        validator = self._validator_cls(self.schemas[record_type])
        for e in sorted(validator.iter_errors(record), key=lambda x: list(x.path)):
            path = ".".join(str(p) for p in e.path) or "(root)"
            errors.append(f"{path}: {e.message}")
        return errors
