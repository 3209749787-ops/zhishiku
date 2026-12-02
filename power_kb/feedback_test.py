"""样本回流（差分增量自学习闭环）验收测试（任务 4）。

覆盖：
  1. 连续两次不同攻击 → 增 2 条样本、指纹不同、不重复；
  2. 同一次攻击重复上报 → 去重跳过，不追加；
  3. 样本字段至少含 strength / error_rate / 来源 / cosine_similarity / chain；
  4. 差分增量：写入走 DeltaStore 补丁链，不是全量覆盖；
  5. 落盘后重建 FeedbackStore 读回一致（持久化有效）；
  6. 样本标 source_kind=runtime，不写 sha256、不计入来源存量。

运行（项目根）：
  python -m power_kb.feedback_test
"""
from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Any, Dict, List

from power_kb.feedback import FeedbackStore, fingerprint
from power_kb.delta_store import DeltaStore

_results: List[tuple] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    _results.append((name, ok, detail))
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f"  -> {detail}" if detail else ""))


def _mk_sample(strength: str, target: str, enc: int, routing: int,
               error_rate: float, source: str = "attack-simulation") -> dict:
    """构造一条与前端 buildFeedbackSample 同口径的链路样本。"""
    return {
        "strength": strength,
        "attack_type": "dos",
        "target_node": target,
        "affected_count": 9,
        "detected_delay": 6,
        "routing": routing,
        "encryption": enc,
        "error_rate": error_rate,
        "cosine_similarity": 0.7032,
        "source": source,
        "result_state": "recovered",
        "chain": ["attack", "detect", "schedule", "recover"],
    }


def main() -> None:
    tmp = tempfile.mkdtemp(prefix="kb_feedback_")
    root = Path(tmp) / "state" / "delta"

    # ---------- 1) 连续两次不同攻击 → 2 条不重复 ----------
    fs = FeedbackStore(str(root))
    s1 = _mk_sample("强", "E3", enc=6, routing=3, error_rate=0.045872)
    s2 = _mk_sample("弱", "E5", enc=6, routing=2, error_rate=0.045872)

    r1 = fs.record_sample(s1)
    r2 = fs.record_sample(s2)
    check("F1 第一次攻击写入成功", r1["accepted"] and not r1["duplicate"],
          f"accepted={r1['accepted']} dup={r1['duplicate']}")
    check("F2 第二次攻击写入成功", r2["accepted"] and not r2["duplicate"],
          f"accepted={r2['accepted']} dup={r2['duplicate']}")
    check("F3 两次不同攻击指纹不同", r1["fingerprint"] != r2["fingerprint"],
          f"{r1['fingerprint']} vs {r2['fingerprint']}")
    check("F4 连续两次攻击 → 增 2 条", fs.count() == 2, f"count={fs.count()}")

    # ---------- 2) 重复攻击 → 去重不增 ----------
    r_dup = fs.record_sample(s1)  # 与 s1 完全相同
    check("F5 重复攻击去重跳过", r_dup["duplicate"] and not r_dup["accepted"],
          f"dup={r_dup['duplicate']} accepted={r_dup['accepted']}")
    check("F6 去重后仍为 2 条", fs.count() == 2, f"count={fs.count()}")

    # ---------- 3) 字段完整 ----------
    samples = fs.samples()
    s0 = samples[0]
    check("F7 样本含 strength", s0.get("strength") is not None)
    check("F8 样本含 error_rate", s0.get("error_rate") is not None)
    check("F9 样本含来源", bool(s0.get("source_refs")) or s0.get("source"))
    check("F10 样本含 cosine_similarity", "cosine_similarity" in s0)
    check("F11 样本含整条链路 chain", isinstance(s0.get("chain"), list)
          and len(s0.get("chain", [])) >= 4, f"chain={s0.get('chain')}")

    # ---------- 4) 差分增量（不是全量覆盖） ----------
    ds = DeltaStore(str(root))
    st = ds.stats()
    check("F12 走差分增量（有补丁）", st["patch_count"] >= 2,
          f"patch_count={st['patch_count']} baseline={st['baseline_count']}")
    # 样本记录不写 sha256、标 runtime
    check("F13 样本 source_kind=runtime 且无 sha256",
          all(s.get("source_kind") == "runtime" and not s.get("sha256")
              for s in samples))

    # ---------- 5) 持久化：重建读回一致 ----------
    fs2 = FeedbackStore(str(root))
    check("F14 重建后样本数一致", fs2.count() == 2, f"count={fs2.count()}")
    check("F15 重建后指纹一致",
          sorted(s["fingerprint"] for s in fs2.samples())
          == sorted(s["fingerprint"] for s in fs.samples()))

    # ---------- 6) 缺字段拒绝 ----------
    fs3 = FeedbackStore(str(Path(tmp) / "state2" / "delta"))
    bad = fs3.record_sample({"attack_type": "dos", "target_node": "E3"})
    check("F16 缺 strength 拒绝", not bad["accepted"] and "strength" in bad["reason"],
          f"reason={bad['reason']}")

    # ---------- 汇总 ----------
    passed = sum(1 for _, ok, _ in _results if ok)
    total = len(_results)
    print(f"\n样本回流验收：{passed}/{total} 通过" + ("" if passed == total else " 有未通过"))
    if passed != total:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
