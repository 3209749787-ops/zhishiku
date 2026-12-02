"""命令行入口：只读导入两份 Excel -> 模式校验 -> 输出导入报告。

用法：
    python -m power_kb                    # 在含两份 Excel 的目录下执行
    python -m power_kb --input 副本输入数据.xlsx --algo 综合调度_算法量化指标汇总.xlsx

报告口径（对齐验收要求）：含三份数据源的实际绝对路径与 SHA256、降级状态、
Schema 路径与记录类型；只写报告文件，不写回原 Excel。
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from .importer import ExcelImporter, resolve_source, SCHEMA_LOGIC_NAME
from .schemas import SchemaRegistry


def _atomic_write_json(path: Path, payload: dict) -> None:
    """先写同目录临时文件再原子替换，避免半截 JSON 落盘。"""
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(path)


def main() -> None:
    here = Path.cwd()
    ap = argparse.ArgumentParser(description="电力智能防护网络知识库导入")
    ap.add_argument("--input", default=str(here / "副本输入数据.xlsx"))
    ap.add_argument("--algo", default=str(here / "综合调度_算法量化指标汇总.xlsx"))
    ap.add_argument("--schema", default=str(here / "Schema.jsonl"))
    ap.add_argument("--out", default=str(here / "import_report.json"))
    args = ap.parse_args()

    # 1) 三级定位 Schema（BASE/<名> -> BASE/<带(1)> -> BASE/之前/<带(1)>），拿实际路径与哈希
    schema_res = resolve_source(SCHEMA_LOGIC_NAME)
    schema_path = schema_res["path"] or args.schema
    reg = SchemaRegistry(schema_path)
    print(f"[1] Schema.jsonl 加载成功，record_type 数量 = {len(reg.record_types)}")

    # 2) 只读导入（内部同样三级定位两份 Excel；缺源返回 degraded，不抛栈、不伪造哈希）
    imp = ExcelImporter(args.input, args.algo)
    res = imp.run()
    print(f"[2] 导入完成：{len(res.records)} 条来源记录，{len(res.errors)} 条错误")

    # 3) 模式校验
    fail = 0
    for r in res.records:
        errs = reg.validate(r)
        if errs:
            fail += 1
            print(f"    校验失败 {r.get('record_type')}: {errs[:2]}")
    print(f"[3] 模式校验：通过 {len(res.records) - fail}，失败 {fail}")

    # 4) 输出报告：汇总 + 降级状态 + 三份数据源实际路径与哈希 + Schema 元信息
    report = {
        "summary": res.summary(),
        "total": len(res.records),
        "errors": res.errors,
        "schema_validation_failed": fail,
        "degraded": res.degraded,
        "source_hashes": res.source_hashes,
        "source_paths": res.source_paths,
        "schema": {
            "path": schema_path if Path(schema_path).is_file() else None,
            "sha256": schema_res["sha256"],
            "record_types": reg.record_types,
            "degraded": reg.degraded,
        },
    }
    out_path = Path(args.out)
    _atomic_write_json(out_path, report)
    print(f"[4] 报告已写出：{out_path}")
    print(f"    汇总：{res.summary()}")
    print(f"    数据源路径：{res.source_paths}")
    print(f"    Schema 路径：{report['schema']['path']}")


if __name__ == "__main__":
    main()
