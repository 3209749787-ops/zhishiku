"""两份 Excel 只读解析 + 来源记录生成；数据源缺失时可读降级，不抛异常栈。

严格遵守 AGENTS(4).MD 约定：
  - 只读解析，保留文件哈希与单元格范围作为 source_refs；
  - 字段原样映射，不改变单位/精度/编号语义；
  - 算法键用 category:number 联合主键；
  - 非加解密算法 security_level 必须为 null；
  - 异常组合/路由传输矩阵展开，不按行列顺序推断业务含义；
  - 调度结果的 #REF! 隔离（estimated_total_delay_s=null, constraint_status=unknown,
    verification_status=needs_review, formula_issues 记录 M/Q 单元格）；
  - importance_score 与 sensitivity 分开存储，禁止互相映射。

数据源定位（不复制、不重命名、不写回原文件）：
  resolve_source(basename) 按序查找
    1. BASE/<basename>  2. BASE/<stem>(1)<suffix>  3. BASE/之前/<stem>(1)<suffix>
  返回实际路径与 SHA256；三份数据源全部缺失时，导入返回
  {"degraded": "source_missing", "detail": ...}，不伪造 Excel、不伪造哈希。
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import openpyxl

from .schemas import SCHEMA_VERSION

# 原始类别 -> 标准 category
CATEGORY_MAP = {
    "加解密": "encryption",
    "异常数据检测": "anomaly_detection",
    "异常数据恢复": "anomaly_recovery",
    "DoS攻击检测": "dos_detection",
    "路由调度": "routing",
}

# 灵敏度分级（端点归属为待业务确认的 proposed 约定）
SENSITIVITY_RULES = [
    {"rule_id": "sensitivity-low", "band": "low", "lower_bound": 0.0,
     "upper_bound": 0.3, "lower_inclusive": True, "upper_inclusive": False,
     "policy_note": "低灵敏度：数据变化对系统影响较小"},
    {"rule_id": "sensitivity-medium", "band": "medium", "lower_bound": 0.3,
     "upper_bound": 0.7, "lower_inclusive": True, "upper_inclusive": False,
     "policy_note": "中灵敏度：数据变化可能产生一定影响"},
    {"rule_id": "sensitivity-high", "band": "high", "lower_bound": 0.7,
     "upper_bound": 1.0, "lower_inclusive": True, "upper_inclusive": True,
     "policy_note": "高灵敏度：数据变化可能产生较大影响，应优先考虑"},
]

# 逻辑文件名（source_hashes 的键，与对接层 DATA_SOURCES 对齐）
INPUT_LOGIC_NAME = "副本输入数据.xlsx"
ALGO_LOGIC_NAME = "综合调度_算法量化指标汇总.xlsx"
SCHEMA_LOGIC_NAME = "Schema.jsonl"


def project_base() -> Path:
    """项目根目录（power_kb 的上一级）。"""
    return Path(__file__).resolve().parent.parent


def _tagged_name(basename: str) -> str:
    """把 ``副本输入数据.xlsx`` 变成 ``副本输入数据(1).xlsx``。"""
    p = Path(basename)
    return f"{p.stem}(1){p.suffix}"


def _candidate_paths(basename: str) -> List[Path]:
    base = project_base()
    tagged = _tagged_name(basename)
    return [base / basename, base / tagged, base / "之前" / tagged]


def sha256_of(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def resolve_source(basename: str) -> dict:
    """按三级顺序定位数据源，返回实际路径与 SHA256；找不到时 found=False。

    返回结构::

        {"found": bool, "basename": str, "path": str | None,
         "sha256": str | None, "tried": [str, ...]}

    不读取文件内容、不修改原文件；缺失时不抛栈、不伪造哈希。
    """
    tried: List[str] = []
    for candidate in _candidate_paths(basename):
        tried.append(str(candidate))
        if candidate.is_file():
            return {"found": True, "basename": basename, "path": str(candidate),
                    "sha256": sha256_of(str(candidate)), "tried": tried}
    return {"found": False, "basename": basename, "path": None, "sha256": None, "tried": tried}


def _ref(logic_name: str, sha: Optional[str], sheet: str, rng: str) -> dict:
    # source_name 用逻辑文件名（与 source_hashes 键对齐，保证来源完整性校验可比对）；
    # 实际落盘路径记在 ImportResult.source_paths 层，不进单条记录（Schema 额外字段受限）。
    return {
        "source_kind": "spreadsheet",
        "source_name": logic_name,
        "sheet_name": sheet,
        "cell_range": rng,
        "sha256": sha,
    }


def sensitivity_band(s: float) -> Optional[str]:
    """确定性分级：low[0,0.3) medium[0.3,0.7) high[0.7,1]。

    非数值、非有限数值（NaN/Inf）、越界均返回 None（明确拒绝），不抛异常。
    """
    if s is None:
        return None
    # 拒绝 bool（bool 是 int 子类，需先排除）与非数值类型
    if isinstance(s, bool) or not isinstance(s, (int, float)):
        return None
    # 拒绝非有限数值
    if isinstance(s, float) and (s != s or s in (float("inf"), float("-inf"))):
        return None
    if 0.0 <= s < 0.3:
        return "low"
    if 0.3 <= s < 0.7:
        return "medium"
    if 0.7 <= s <= 1.0:
        return "high"
    return None


@dataclass
class ImportResult:
    records: List[dict] = field(default_factory=list)
    errors: List[dict] = field(default_factory=list)
    source_hashes: Dict[str, str] = field(default_factory=dict)
    # 逻辑文件名 -> 实际落盘路径（导入报告溯源用，不进单条 Schema 记录）
    source_paths: Dict[str, str] = field(default_factory=dict)
    # 数据源缺失时的降级说明；None 表示来源齐备（real 模式）
    degraded: Optional[dict] = None

    def count(self, record_type: str) -> int:
        return sum(1 for r in self.records if r["record_type"] == record_type)

    def summary(self) -> Dict[str, int]:
        out: Dict[str, int] = {}
        for r in self.records:
            out[r["record_type"]] = out.get(r["record_type"], 0) + 1
        return out


class ExcelImporter:
    """只读解析两份 Excel，生成来源记录；缺源时降级返回，不抛异常栈。"""

    def __init__(self, input_xlsx: str, algorithm_xlsx: str):
        # 保存调用方传入的原始路径（可能指向 BASE 下不存在的文件名）；
        # 真实路径在 run() 里通过 resolve_source 解析，构造期不碰文件、不算哈希。
        self.input_arg = Path(input_xlsx)
        self.algo_arg = Path(algorithm_xlsx)
        self.input_path: Optional[Path] = None
        self.algo_path: Optional[Path] = None
        self.input_sha: Optional[str] = None
        self.algo_sha: Optional[str] = None
        self.input_name: str = self.input_arg.name
        self.algo_name: str = self.algo_arg.name

    # ---------- 主入口 ----------
    def run(self) -> ImportResult:
        res = ImportResult()

        input_res = resolve_source(INPUT_LOGIC_NAME)
        algo_res = resolve_source(ALGO_LOGIC_NAME)

        if not input_res["found"] or not algo_res["found"]:
            missing = [r["basename"] for r in (input_res, algo_res) if not r["found"]]
            res.degraded = {
                "degraded": "source_missing",
                "detail": f"数据源缺失，已进入降级模式，未伪造 Excel 与哈希：{', '.join(missing)}",
                "missing": missing,
                "tried": {r["basename"]: r["tried"] for r in (input_res, algo_res)},
            }
            res.errors.append({"record_type": "(fatal)",
                                "error": res.degraded["detail"]})
            return res

        self.input_path = Path(input_res["path"])
        self.algo_path = Path(algo_res["path"])
        self.input_sha = input_res["sha256"]
        self.algo_sha = algo_res["sha256"]
        # source_name 统一用逻辑文件名（对齐 source_hashes 键）；实际落盘文件名见 source_paths
        self.input_name = self.input_path.name
        self.algo_name = self.algo_path.name

        res.source_hashes = {
            INPUT_LOGIC_NAME: self.input_sha,
            ALGO_LOGIC_NAME: self.algo_sha,
        }
        res.source_paths = {
            INPUT_LOGIC_NAME: str(self.input_path),
            ALGO_LOGIC_NAME: str(self.algo_path),
        }

        try:
            self._import_input(res)
            self._import_algorithms(res)
            self._import_combinations(res)
            self._import_routes(res)
            self._import_strategies(res)
        except Exception as e:  # noqa: BLE001
            res.errors.append({"record_type": "(fatal)", "error": str(e)})
        self._add_sensitivity_rules(res)
        return res

    # ---------- 输入数据（100 条 data_requirement） ----------
    def _import_input(self, res: ImportResult) -> None:
        wb = openpyxl.load_workbook(self.input_path, data_only=True, read_only=True)
        ws = wb["sheet1"]
        for r in range(2, 102):  # A2:F101
            row = [ws.cell(r, c).value for c in range(1, 7)]
            sample_id, data_type, max_delay_s, max_error_rate, min_sec, sens = row
            if sample_id is None:
                res.errors.append({"record_type": "data_requirement",
                                   "cell": f"sheet1!A{r}",
                                   "error": "sample_id 为空"})
                continue
            band = sensitivity_band(sens)
            rec = {
                "record_type": "data_requirement",
                "schema_version": SCHEMA_VERSION,
                "source_refs": [_ref(INPUT_LOGIC_NAME, self.input_sha,
                                     "sheet1", f"A{r}:F{r}")],
                "sample_id": sample_id,
                "data_type": data_type,
                "max_delay_s": max_delay_s,
                "max_error_rate": max_error_rate,
                "min_security_level": min_sec,
                "sensitivity": sens,
            }
            # sensitivity_band 是可选派生字段，仅在可确定时写入
            if band is not None:
                rec["sensitivity_band"] = band
            res.records.append(rec)
        wb.close()

    # ---------- 候选算法（21 条 algorithm_profile） ----------
    def _import_algorithms(self, res: ImportResult) -> None:
        wb = openpyxl.load_workbook(self.algo_path, data_only=True, read_only=True)
        ws = wb["候选算法"]
        for r in range(2, 23):  # A2:D22
            category_raw, label, delay, sec = [ws.cell(r, c).value for c in range(1, 5)]
            category = CATEGORY_MAP.get(category_raw)
            if category is None:
                res.errors.append({"record_type": "algorithm_profile",
                                   "cell": f"候选算法!A{r}",
                                   "error": f"未定义类别: {category_raw!r}"})
                continue
            number = self._parse_number(label, f"候选算法!B{r}")
            if number is None:
                res.errors.append({"record_type": "algorithm_profile",
                                   "cell": f"候选算法!B{r}",
                                   "error": f"无法解析编号: {label!r}"})
                continue
            key = f"{category}:{number}"
            # 仅加解密有安全等级，其余必须为 null
            security = sec if category == "encryption" else None
            res.records.append({
                "record_type": "algorithm_profile",
                "schema_version": SCHEMA_VERSION,
                "source_refs": [_ref(ALGO_LOGIC_NAME, self.algo_sha,
                                     "候选算法", f"A{r}:D{r}")],
                "algorithm_key": key,
                "category": category,
                "algorithm_number": number,
                "source_algorithm_label": label,
                "execution_delay_s": delay,
                "security_level": security,
            })
        wb.close()

    @staticmethod
    def _parse_number(label: Any, cell: str) -> Optional[int]:
        if isinstance(label, int):
            return label
        if isinstance(label, str):
            digits = "".join(ch for ch in label if ch.isdigit())
            return int(digits) if digits else None
        return None

    # ---------- 异常组合（9 条 error_combination） ----------
    def _import_combinations(self, res: ImportResult) -> None:
        wb = openpyxl.load_workbook(self.algo_path, data_only=True, read_only=True)
        ws = wb["异常组合"]
        # 行名 A2:A4 = 检测1..3；列名 B1:D1 = 恢复1..3
        for i in range(3):
            detector = i + 1
            for j in range(3):
                recovery = j + 1
                cell = ws.cell(2 + i, 2 + j)
                val = cell.value
                res.records.append({
                    "record_type": "error_combination",
                    "schema_version": SCHEMA_VERSION,
                    "source_refs": [_ref(ALGO_LOGIC_NAME, self.algo_sha,
                                         "异常组合", f"{cell.coordinate}")],
                    "detector_algorithm_number": detector,
                    "recovery_algorithm_number": recovery,
                    "combination_error_rate": val,
                })
        wb.close()

    # ---------- 路由传输（12 条 route_profile） ----------
    def _import_routes(self, res: ImportResult) -> None:
        wb = openpyxl.load_workbook(self.algo_path, data_only=True, read_only=True)
        ws = wb["路由传输"]
        # 行名 A2:A4 = 路由1..3；列名 B1:E1 = 类型1..4
        for i in range(3):
            route = i + 1
            for j in range(4):
                data_type = j + 1
                cell = ws.cell(2 + i, 2 + j)
                res.records.append({
                    "record_type": "route_profile",
                    "schema_version": SCHEMA_VERSION,
                    "source_refs": [_ref(ALGO_LOGIC_NAME, self.algo_sha,
                                         "路由传输", f"{cell.coordinate}")],
                    "route_algorithm_number": route,
                    "data_type": data_type,
                    "transmission_delay_s": cell.value,
                })
        wb.close()

    # ---------- 调度结果（4 条 strategy_record） ----------
    def _import_strategies(self, res: ImportResult) -> None:
        wb = openpyxl.load_workbook(self.algo_path, data_only=True, read_only=True)
        ws = wb["调度结果"]
        for r in range(2, 6):  # A2:R5
            v = [ws.cell(r, c).value for c in range(1, 19)]
            (data_type, sample_id, importance, max_delay, max_error, min_sec,
             enc, det, rec, dos, route, trans_delay, total_delay, comb_err,
             sel_sec, objective, constraint, combo_text) = v

            # #REF! 隔离：M 列总时延、Q 列约束
            formula_issues = []
            if isinstance(total_delay, str) and "#REF!" in total_delay:
                formula_issues.append("M%d" % r)
                total_delay = None
            if isinstance(constraint, str) and "#REF!" in constraint:
                formula_issues.append("Q%d" % r)
                constraint = "unknown"
            verification = "needs_review" if formula_issues else "imported"

            res.records.append({
                "record_type": "strategy_record",
                "schema_version": SCHEMA_VERSION,
                "source_refs": [_ref(ALGO_LOGIC_NAME, self.algo_sha,
                                     "调度结果", f"A{r}:R{r}")],
                "sample_id": sample_id,
                "data_type": data_type,
                "importance_score": importance,
                "max_delay_s": max_delay,
                "max_error_rate": max_error,
                "min_security_level": min_sec,
                "algorithm_selection": {
                    "encryption": enc,
                    "anomaly_detection": det,
                    "anomaly_recovery": rec,
                    "dos_detection": dos,
                    "routing": route,
                },
                "transmission_delay_s": trans_delay,
                "estimated_total_delay_s": total_delay,
                "combination_error_rate": comb_err,
                "selected_security_level": sel_sec,
                "objective_value": objective,
                "constraint_status": constraint,
                "verification_status": verification,
                "source_combination_text": combo_text,
                "formula_issues": formula_issues,
            })
        wb.close()

    # ---------- 灵敏度规则（3 条 sensitivity_rule） ----------
    def _add_sensitivity_rules(self, res: ImportResult) -> None:
        ref = {
            "source_kind": "screenshot",
            "source_name": "用户提供灵敏度分级截图",
        }
        for rule in SENSITIVITY_RULES:
            res.records.append({
                "record_type": "sensitivity_rule",
                "schema_version": SCHEMA_VERSION,
                "source_refs": [dict(ref)],
                "rule_id": rule["rule_id"],
                "band": rule["band"],
                "lower_bound": rule["lower_bound"],
                "upper_bound": rule["upper_bound"],
                "lower_inclusive": rule["lower_inclusive"],
                "upper_inclusive": rule["upper_inclusive"],
                "rule_status": "proposed",  # 端点归属待业务确认
                "policy_note": rule["policy_note"],
            })
