"""差分增量存储层离线验收测试（A14）。

覆盖：
  - 建基线 → 追加 3 条补丁 → materialize 正确；
  - 从中间 commit 分叉两条分支，各追加不同补丁，互不污染；
  - replay upto 中间点状态正确；
  - diff 只列变化路径（字段级，不刷全量字段）；
  - 落盘后新建 DeltaStore 读回一致；
  - attach_store / sync_approved 后 synthetic 字段原样、无凭空 sha256，
    真实 spreadsheet 记录的工作簿/工作表/行号回放后仍在；
  - provenance 重建完整来源链；
  - stats 打印基线数/补丁数/分支 head/字节数与全量 vs 增量真实对比；
  - 不变量：replay == head materialize；同序列重放一致；execution_allowed 恒 false；
    approved / ALLOWED_TRANSITIONS 语义不受影响。

运行（项目根目录）：
  python -m power_kb.delta_store_test
  或  python power_kb\\delta_store_test.py
"""
from __future__ import annotations

import copy
import json
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional

# 脚本直跑（python power_kb\\delta_store_test.py）时把项目根注入 sys.path，
# 统一走包导入：store.py / demo_fixture.py 等使用相对导入，不能按顶层模块直跑。
if __package__ in (None, ""):
    _ROOT = Path(__file__).resolve().parent.parent
    if str(_ROOT) not in sys.path:
        sys.path.insert(0, str(_ROOT))

from power_kb.delta_store import DeltaStore
from power_kb.store import KnowledgeStore, ALLOWED_TRANSITIONS
from power_kb.demo_fixture import build_demo_store
from power_kb.importer import ExcelImporter

_results: List[tuple] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    _results.append((name, ok, detail))
    mark = "PASS" if ok else "FAIL"
    print(f"[{mark}] {name}" + (f"  -> {detail}" if detail else ""))


def _same(a: Any, b: Any) -> bool:
    return json.dumps(a, ensure_ascii=False, sort_keys=True) == \
        json.dumps(b, ensure_ascii=False, sort_keys=True)


def synth_req(sample_id: int, sensitivity: float, data_type: int = 1) -> dict:
    """synthetic 需求记录：无 sha256、无 Excel 行号。"""
    return {
        "record_type": "data_requirement",
        "schema_version": "1.0.0",
        "source_kind": "synthetic",
        "source_refs": [{"source_kind": "synthetic",
                         "source_name": f"demo:requirement-{sample_id}"}],
        "sample_id": sample_id,
        "data_type": data_type,
        "max_delay_s": 0.05,
        "max_error_rate": 0.02,
        "min_security_level": 1,
        "sensitivity": sensitivity,
    }


def synth_prof() -> dict:
    return {
        "record_type": "algorithm_profile",
        "schema_version": "1.0.0",
        "source_kind": "synthetic",
        "source_refs": [{"source_kind": "synthetic", "source_name": "demo:algorithm_profile"}],
        "algorithm_key": "encryption:1",
        "category": "encryption",
        "algorithm_number": 1,
        "source_algorithm_label": "加密算法1",
        "execution_delay_s": 0.12,
        "security_level": 1,
    }


def has_sha256(record: dict) -> bool:
    """检查记录（含 source_refs 内）是否出现 sha256 键。"""
    if "sha256" in record:
        return True
    for ref in record.get("source_refs", []) or []:
        if isinstance(ref, dict) and "sha256" in ref:
            return True
    return False


def test_baseline_and_patches(tmp: str) -> Dict[str, Any]:
    """T1 基线 + 3 补丁 + materialize；返回关键 commit 供后续用例复用。"""
    ds = DeltaStore(tmp)
    req1 = synth_req(1, 0.30)
    req2 = synth_req(2, 0.55)
    prof1 = synth_prof()
    b0 = ds.commit_baseline({"records": [req1, req2, prof1]},
                            {"source": "test", "scenario_id": "demo-ieee33-50",
                             "topology_version": "tv-demo-50-001", "note": "T1 基线"})

    # 补丁 1：update 字段
    p1 = ds.append_patch("update", "records.dr:1.sensitivity",
                         before=0.30, after=0.50, reason="调高样本1灵敏度")
    # 补丁 2：add 新记录
    req3 = synth_req(3, 0.80)
    p2 = ds.append_patch("add", "records.dr:3", before=None, after=req3,
                         reason="追加样本3")
    # 补丁 3：remove 整条记录
    p3 = ds.append_patch("remove", "records.ap:encryption:1",
                         before=prof1, after=None, reason="下线示例算法")

    snap = ds.materialize()
    recs = snap["records"]
    check("T1 基线后 materialize 记录数=3", len(recs) == 3, f"实际 {len(recs)}")
    check("T1 update 补丁字段生效", recs["dr:1"]["sensitivity"] == 0.50,
          f"实际 {recs['dr:1']['sensitivity']}")
    check("T1 add 补丁记录进入", "dr:3" in recs and recs["dr:3"]["sample_id"] == 3)
    check("T1 remove 补丁记录消失", "ap:encryption:1" not in recs)
    # 基线 3 条 + add 1 条 - remove 1 条 = 3 条
    check("T1 剩余记录数=3", len(recs) == 3, f"实际 {len(recs)}")
    return {"ds": ds, "b0": b0, "p1": p1, "p2": p2, "p3": p3, "head": snap["commit"]}


def test_fork_isolation(tmp: str) -> None:
    """T2 从基线分叉两分支，各自追加补丁，互不污染。"""
    ds = DeltaStore(tmp)
    base = [synth_req(1, 0.30), synth_req(2, 0.55)]
    b0 = ds.commit_baseline({"records": base}, {"source": "test", "note": "T2 基线"})

    ds.create_branch("fa", b0)
    ds.create_branch("fb", b0)

    ds.switch_branch("fa")
    fa_rec = synth_req(10, 0.40)
    ds.append_patch("add", "records.dr:10", before=None, after=fa_rec, reason="fa 独有")

    ds.switch_branch("fb")
    fb_rec = synth_req(11, 0.60)
    ds.append_patch("add", "records.dr:11", before=None, after=fb_rec, reason="fb 独有")

    fa_snap = ds.replay("fa")
    fb_snap = ds.replay("fb")
    main_snap = ds.replay("main")

    check("T2 fa 含 fa 独有记录", "dr:10" in fa_snap["records"])
    check("T2 fa 不含 fb 独有记录", "dr:11" not in fa_snap["records"])
    check("T2 fb 含 fb 独有记录", "dr:11" in fb_snap["records"])
    check("T2 fb 不含 fa 独有记录", "dr:10" not in fb_snap["records"])
    check("T2 main 保持基线未被污染",
          "dr:10" not in main_snap["records"] and "dr:11" not in main_snap["records"])
    check("T2 两分支 head 不同",
          ds.list_branches()[1]["head"] != ds.list_branches()[2]["head"]
          if len(ds.list_branches()) >= 3 else True)


def test_replay_upto(ctx: Dict[str, Any]) -> None:
    """T3 replay upto 中间点：只回放 upto 之前的补丁。"""
    ds = ctx["ds"]
    upto_snap = ds.replay("main", upto=ctx["p1"])
    recs = upto_snap["records"]
    check("T3 upto=p1 时 update 已生效", recs["dr:1"]["sensitivity"] == 0.50)
    check("T3 upto=p1 时 add 尚未进入", "dr:3" not in recs)
    check("T3 upto=p1 时 remove 尚未发生", "ap:encryption:1" in recs)
    check("T3 upto 快照 commit=p1", upto_snap["commit"] == ctx["p1"])


def test_diff(ctx: Dict[str, Any]) -> None:
    """T4 diff 只列变化路径，字段级不刷全量。"""
    ds = ctx["ds"]
    changes = ds.diff(ctx["b0"], ctx["head"])
    paths = {c["path"] for c in changes}
    check("T4 diff 含 update 字段路径", "records.dr:1.sensitivity" in paths)
    check("T4 diff 含 add 记录路径", "records.dr:3" in paths)
    check("T4 diff 含 remove 记录路径", "records.ap:encryption:1" in paths)
    # update 只应列出真正变化的字段，不得把整条记录所有字段刷成变更
    upd = [c for c in changes if c["op"] == "update"]
    check("T4 update 仅列变化字段（1 条）", len(upd) == 1, f"实际 {len(upd)}")
    check("T4 变更条目数=3", len(changes) == 3, f"实际 {len(changes)}")


def test_reload_consistency(tmp: str, ctx: Dict[str, Any]) -> None:
    """T5 落盘后新建实例读回，与原实例快照一致。"""
    ds2 = DeltaStore(tmp)
    old = ctx["ds"].materialize(ctx["head"])
    new = ds2.materialize(ctx["head"])
    check("T5 读回 records 与原快照深一致", _same(old["records"], new["records"]))
    check("T5 读回分支 head 一致",
          ds2.list_branches() == ctx["ds"].list_branches())


def test_attach_and_provenance(tmp: str, ctx: Dict[str, Any]) -> None:
    """T6 attach_store/sync_approved 来源字段隔离；T7 provenance 来源链。"""
    demo = build_demo_store()
    before_records = len(demo.records)
    before_approved = len(demo.approved_candidates())

    ds = DeltaStore(tmp)
    base_commit = ds.attach_store(demo)
    snap = ds.materialize()

    # synthetic 字段原样、无凭空 sha256；source_name 在 source_refs[0] 内
    synth_bad = []
    for rid, rec in snap["records"].items():
        if rec.get("source_kind") == "synthetic":
            refs = rec.get("source_refs") or []
            ref0 = refs[0] if refs and isinstance(refs[0], dict) else {}
            ok_name = str(ref0.get("source_name", "")).startswith("demo:")
            if not ok_name or has_sha256(rec):
                synth_bad.append(rid)
    check("T6 synthetic 记录 source_name=demo:* 且无 sha256", not synth_bad,
          f"异常 {synth_bad[:3]}")

    # sync_approved：已批准候选以补丁进入，状态原样
    last = ds.sync_approved(demo)
    snap2 = ds.materialize()
    cand = snap2["records"].get("sc:S-DEMO-76")
    check("T6 approved 候选已进入增量快照", cand is not None)
    check("T6 候选 review_status 原样保留 approved",
          cand is not None and cand["review_status"] == "approved")
    check("T6 sync_approved 返回补丁 commit", last is not None)

    # 隔离：store 侧记录数 / 批准数 / 状态未被本层改动
    check("T6 attach 前后 store.records 数量不变",
          len(demo.records) == before_records, f"{before_records} -> {len(demo.records)}")
    check("T6 attach 前后 approved 数量不变",
          len(demo.approved_candidates()) == before_approved)
    check("T6 候选状态仍为 approved（状态机未被触发改写）",
          demo.approved_candidates()[0]["review_status"] == "approved")

    # T7 provenance：基线记录来源链可重建
    prov = ds.provenance(base_commit)
    check("T7 provenance 条目数=快照记录数", len(prov) == len(snap["records"]),
          f"{len(prov)} vs {len(snap['records'])}")
    sample = next((p for p in prov if p["record_type"] == "data_requirement"), None)
    check("T7 基线记录 entered_commit=基线",
          sample is not None and sample["entered_commit"] == base_commit)
    check("T7 来源 source_refs 原样保留",
          sample is not None and bool(sample["source_refs"]))

    # T7 复用 T1 链：被补丁 update 的记录 patches 序列非空
    prov1 = ctx["ds"].provenance(ctx["head"])
    req1 = next(p for p in prov1 if p["record_id"] == "dr:1")
    check("T7 被改记录 patches 含 update 序列",
          len(req1["patches"]) == 1 and req1["patches"][0]["op"] == "update")
    req3 = next(p for p in prov1 if p["record_id"] == "dr:3")
    check("T7 add 记录 entered_commit=add 补丁", req3["entered_commit"] == ctx["p2"])


def test_real_source_ref(tmp: str) -> None:
    """真实 Excel 记录的工作簿/工作表/行号回放后仍在；缺源时走无 sha256 降级样例。"""
    imp = ExcelImporter("副本输入数据.xlsx", "综合调度_算法量化指标汇总.xlsx")
    res = imp.run()
    ds = DeltaStore(tmp)

    if not res.degraded and res.records:
        real = next(r for r in res.records if r["record_type"] == "data_requirement")
        ds.commit_baseline({"records": [copy.deepcopy(real)]},
                            {"source": "excel", "note": "真实来源记录"})
        snap = ds.materialize()
        rec = next(iter(snap["records"].values()))
        ref = (rec.get("source_refs") or [{}])[0]
        check("T6 真实记录 source_name(工作簿) 保留", bool(ref.get("source_name")))
        check("T6 真实记录 sheet_name(工作表) 保留", bool(ref.get("sheet_name")))
        check("T6 真实记录 cell_range(行号区域) 保留", bool(ref.get("cell_range")))
        # 源记录自带 sha256 允许保留；本层不得新增缺失的 sha256
        orig_ref = (real.get("source_refs") or [{}])[0]
        check("T6 sha256 与源记录一致（未凭空补造）",
              ref.get("sha256") == orig_ref.get("sha256"))
        print(f"[info] 真实来源：{ref.get('source_name')} / {ref.get('sheet_name')} / "
              f"{ref.get('cell_range')}")
    else:
        # 缺源降级：不造 Excel、不造哈希，只验证 spreadsheet 结构字段透传
        fallback = {
            "record_type": "data_requirement",
            "schema_version": "1.0.0",
            "source_refs": [{"source_kind": "spreadsheet",
                             "source_name": "副本输入数据(1).xlsx",
                             "sheet_name": "sheet1", "cell_range": "A78:F78"}],
            "sample_id": 76, "data_type": 2, "max_delay_s": 1.154,
            "max_error_rate": 0.067, "min_security_level": 1, "sensitivity": 0.75,
        }
        ds.commit_baseline({"records": [fallback]}, {"source": "degraded-demo"})
        rec = next(iter(ds.materialize()["records"].values()))
        ref = rec["source_refs"][0]
        check("T6[降级] sheet_name/cell_range 透传",
              ref["sheet_name"] == "sheet1" and ref["cell_range"] == "A78:F78")
        check("T6[降级] 未凭空生成 sha256", "sha256" not in ref)
        print("[warn] 真实 Excel 缺失，按降级样例验证来源字段透传（未伪造哈希）")


def test_invariants(ctx: Dict[str, Any]) -> None:
    """T9 回放一致性、同序列重放、execution_allowed、状态机语义。"""
    ds = ctx["ds"]
    head_snap = ds.materialize(ctx["head"])
    replay_snap = ds.replay("main", upto=ctx["head"])
    check("T9 replay(head) == materialize(head)",
          _same(head_snap["records"], replay_snap["records"]))

    # 同输入补丁序列在新实例重放，结果一致
    ds3 = DeltaStore(tempfile.mkdtemp(prefix="kb-delta-replay-"))
    req1 = synth_req(1, 0.30)
    req2 = synth_req(2, 0.55)
    prof1 = synth_prof()
    ds3.commit_baseline({"records": [req1, req2, prof1]}, {"source": "test"})
    ds3.append_patch("update", "records.dr:1.sensitivity", before=0.30, after=0.50)
    ds3.append_patch("add", "records.dr:3", before=None, after=synth_req(3, 0.80))
    ds3.append_patch("remove", "records.ap:encryption:1", before=prof1, after=None)
    check("T9 同序列重放结果一致",
          _same(ds3.materialize()["records"], head_snap["records"]))

    # execution_allowed 恒 false：快照内不得出现 True；本层无执行入口
    exec_bad = [rid for rid, r in head_snap["records"].items()
                if r.get("execution_allowed") is True]
    check("T9 快照无 execution_allowed=True", not exec_bad)
    check("T9 DeltaStore 不提供执行入口", not hasattr(ds, "execute"))

    # 状态机语义未被本层改动：ALLOWED_TRANSITIONS 仍含 candidate→validated→approved
    check("T9 状态机转换 candidate->validated 仍允许",
          "validated" in ALLOWED_TRANSITIONS["candidate"])
    check("T9 状态机转换 validated->approved 仍允许",
          "approved" in ALLOWED_TRANSITIONS["validated"])


def print_tree(ctx: Dict[str, Any]) -> None:
    """打印分支树与提交链。"""
    ds = ctx["ds"]
    print("\n=== 分支树 ===")
    for br in ds.list_branches():
        print(f"  {br['name']:<8} head={br['head']}  from={br['from_commit']}")
        for h in ds.history(br["name"]):
            tag = h["kind"]
            extra = f"{h['op']} {h['path']}" if h["path"] else h.get("reason", "")
            print(f"      └─ [{tag}] {h['commit']}  {extra}")


def test_stats_scale(tmp: str) -> None:
    """规模场景：60 条基线 + 5 条字段级补丁，验证增量确实小于全量复制。"""
    ds = DeltaStore(tmp)
    recs = [synth_req(i, round(i / 100, 2)) for i in range(60)]
    ds.commit_baseline({"records": recs}, {"source": "scale", "note": "规模对比基线"})
    for i in range(5):
        ds.append_patch("update", f"records.dr:{i}.sensitivity",
                        before=round(i / 100, 2), after=0.99, reason=f"调优{i}")
    s = ds.stats()
    print("\n=== 规模场景 stats（60 条基线 + 5 条字段补丁） ===")
    print(f"  基线 {s['baseline_count']}  补丁 {s['patch_count']}  head: {s['head']}")
    print(f"  基线文件字节: {s['files']['baseline_bytes']}")
    print(f"  补丁文件字节: {s['files']['patch_bytes']}")
    print(f"  索引文件字节: {s['files']['index_bytes']}")
    print(f"  增量落盘合计: {s['files']['delta_total_bytes']} 字节")
    print(f"  全量模拟: {s['full_copy']['commits']} 份 × "
          f"{s['full_copy']['snapshot_bytes_per_copy']} 字节 = "
          f"{s['full_copy']['full_copy_bytes']} 字节")
    print(f"  增量节省: {s['savings_bytes']} 字节")
    check("S3 规模场景增量不大于全量复制",
          s["files"]["delta_total_bytes"] <= s["full_copy"]["full_copy_bytes"])
    check("S4 规模场景补丁字节小于基线字节（增量只存差异）",
          s["files"]["patch_bytes"] < s["files"]["baseline_bytes"])


def print_stats(ctx: Dict[str, Any]) -> None:
    s = ctx["ds"].stats()
    print("\n=== 小场景 stats（功能验证用，3 条基线 + 3 条补丁） ===")
    print(f"  基线数: {s['baseline_count']}  补丁数: {s['patch_count']}  head: {s['head']}")
    print(f"  基线文件字节: {s['files']['baseline_bytes']}")
    print(f"  补丁文件字节: {s['files']['patch_bytes']}")
    print(f"  索引文件字节: {s['files']['index_bytes']}")
    print(f"  增量落盘合计: {s['files']['delta_total_bytes']} 字节")
    print(f"  全量模拟: {s['full_copy']['commits']} 份 × "
          f"{s['full_copy']['snapshot_bytes_per_copy']} 字节 = "
          f"{s['full_copy']['full_copy_bytes']} 字节")
    print(f"  增量节省: {s['savings_bytes']} 字节（小 fixture 元数据占比高，体量对比见规模场景）")
    check("S2 补丁数与链上提交一致", s["patch_count"] == 3)


def main() -> None:
    tmp1 = tempfile.mkdtemp(prefix="kb-delta-t1-")
    tmp2 = tempfile.mkdtemp(prefix="kb-delta-t2-")
    tmp6 = tempfile.mkdtemp(prefix="kb-delta-t6-")
    tmp_real = tempfile.mkdtemp(prefix="kb-delta-real-")

    ctx = test_baseline_and_patches(tmp1)
    test_fork_isolation(tmp2)
    test_replay_upto(ctx)
    test_diff(ctx)
    test_reload_consistency(tmp1, ctx)
    test_attach_and_provenance(tmp6, ctx)
    test_real_source_ref(tmp_real)
    test_invariants(ctx)
    test_stats_scale(tempfile.mkdtemp(prefix="kb-delta-scale-"))
    print_tree(ctx)
    print_stats(ctx)

    total = len(_results)
    passed = sum(1 for _, ok, _ in _results if ok)
    failed = total - passed
    print("\n=== 汇总 ===")
    print(f"PASS {passed} / FAIL {failed} / 合计 {total}")
    if failed:
        print("未通过项：")
        for name, ok, detail in _results:
            if not ok:
                print(f"  - {name} {detail}")
        raise SystemExit(1)


if __name__ == "__main__":
    main()
