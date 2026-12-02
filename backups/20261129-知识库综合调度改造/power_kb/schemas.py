"""Schema.jsonl 加载与记录校验。

- Schema.jsonl 每一行是一份独立的 JSON Schema（Draft 2020-12）。
- 用 properties.record_type.const 识别记录类型。
- 校验依赖 jsonschema 库；未安装时给出明确错误提示。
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
        self._validator_cls = None
        self._load()
        self._check_jsonschema()

    def _load(self) -> None:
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
                raise ValueError(f"Schema.jsonl 第 {i} 行缺少 properties.record_type.const")
            if rt in self.schemas:
                raise ValueError(f"record_type 重复定义: {rt}")
            self.schemas[rt] = obj

    @staticmethod
    def _record_type_of(schema: dict) -> Optional[str]:
        const = schema.get("properties", {}).get("record_type", {}).get("const")
        return const if isinstance(const, str) else None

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
        """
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
