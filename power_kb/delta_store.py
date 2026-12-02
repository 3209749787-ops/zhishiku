"""差分增量（增量分叉）存储：基线快照 + 补丁链 + 分支回放。

设计目标（对应验收 A14）：
  - 整份落库改为「一份基线快照 + 一串增量补丁」，每次改动可溯源到具体补丁；
  - 可从任一历史 commit 分叉新分支，两分支独立推进、互不污染；
  - 回放可重建到某分支某快照的完整来源链（source_refs 不丢、不改写）；
  - 本层是独立叠加层：只对 KnowledgeStore 做只读镜像，不回写其内部结构、
    不调用 transition / register_candidate / record_execution / release 等
    任何会改动状态机的方法。

与 Schema(1).jsonl 的字段对齐（10 类 record_type）：
  快照 records 的字段名原样沿用 Schema properties，本层不自造业务字段；
  补丁 path 只做定位（records.<record_id>.<field>），不改写记录结构。

  record_type            稳定主键（record_id 生成依据，对应 Schema required 字段）
  --------------------- ---------------------------------------------------------------
  data_requirement       sample_id
  algorithm_profile      algorithm_key (category:number)
  error_combination      detector_algorithm_number + recovery_algorithm_number
  route_profile          route_algorithm_number + data_type
  sensitivity_rule       rule_id
  strategy_record        record_id 优先；否则 sample_id + data_type（历史调度事实，不可当可执行候选）
  scenario_profile       scenario_id
  execution_history      run_id
  strategy_candidate     strategy_id
  strategy_release       release_id

来源口径红线（沿用 AGENTS.MD / 档案 L2-1、L0-6）：
  - synthetic 记录原样保留顶层 source_kind="synthetic" 与 source_name="demo:<用途>"，
    本层绝不补写 sha256、绝不写 Excel 行号；
  - 真实 spreadsheet 记录的 source_refs（source_name 工作簿 / sheet_name 工作表 /
    cell_range 行号区域 / sha256）深拷贝原样保留；
  - 本层产生的 b-/c-/pt- 前缀标识是内部版本号，不是来源完整性哈希，不得与
    source_refs.sha256 混用；
  - execution_allowed 恒为 false：本层不提供任何执行入口，不落可执行标记。
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

# 允许的补丁操作
PATCH_OPS = {"add", "update", "remove"}

# 默认分支名
DEFAULT_BRANCH = "main"

# 路径定位前缀：records.<record_id>.<field>.[<sub-field> ...]
RECORDS_PREFIX = "records"

_MISSING = object()


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _project_root() -> Path:
    """项目根目录（power_kb 的上一级），与 importer.project_base 口径一致。"""
    return Path(__file__).resolve().parent.parent


def _record_id(record: dict) -> str:
    """按 Schema 主键字段生成稳定 record_id；字段缺失时回退到显式 record_id 或 uuid。

    这里只做快照内定位标识，不回写记录本身、不改动 Schema 字段。
    """
    rt = record.get("record_type")
    if rt == "data_requirement":
        return f"dr:{record['sample_id']}"
    if rt == "algorithm_profile":
        return f"ap:{record['algorithm_key']}"
    if rt == "error_combination":
        return f"ec:{record['detector_algorithm_number']}:{record['recovery_algorithm_number']}"
    if rt == "route_profile":
        return f"rp:{record['route_algorithm_number']}:{record['data_type']}"
    if rt == "sensitivity_rule":
        return f"sr:{record['rule_id']}"
    if rt == "strategy_record":
        if record.get("record_id"):
            return f"str:{record['record_id']}"
        return f"str:{record.get('sample_id')}:{record.get('data_type')}"
    if rt == "scenario_profile":
        return f"sp:{record['scenario_id']}"
    if rt == "execution_history":
        return f"eh:{record['run_id']}"
    if rt == "strategy_candidate":
        return f"sc:{record['strategy_id']}"
    if rt == "strategy_release":
        return f"rel:{record['release_id']}"
    # 兜底：显式 record_id 字段优先，否则用随机内部标识（非来源哈希）
    if record.get("record_id"):
        return f"rec:{record['record_id']}"
    return f"rec:{uuid.uuid4().hex[:12]}"


def _split_path(path: str) -> List[str]:
    return [p for p in str(path).split(".") if p]


def _deep_equal(a: Any, b: Any) -> bool:
    """跨类型确定性深比较：以规范化 JSON 序列化结果为准。"""
    return json.dumps(a, ensure_ascii=False, sort_keys=True) == \
        json.dumps(b, ensure_ascii=False, sort_keys=True)


def _normalize_snapshot(snapshot: Any) -> Dict[str, Any]:
    """把入参快照规范化为 ``{"records": {rid: record}, "extra": {...}}``。

    兼容三种入参：记录列表、``{"records": [...]}``、``{"records": {rid: ...}}``；
    除 records 外的顶层键原样保留到 extra，不丢弃、不改写。
    """
    if isinstance(snapshot, list):
        records_list: Any = snapshot
        extra: Dict[str, Any] = {}
    else:
        records_list = snapshot.get("records", [])
        extra = {k: v for k, v in snapshot.items() if k != "records"}

    records: Dict[str, dict] = {}
    if isinstance(records_list, dict):
        for rid, rec in records_list.items():
            records[rid] = copy.deepcopy(rec)
    else:
        for rec in records_list:
            records[_record_id(rec)] = copy.deepcopy(rec)
    return {"records": records, "extra": extra}


def _get_path_value(records: Dict[str, dict], path: str) -> Any:
    """读取 path 对应的值；路径不存在返回 _MISSING。"""
    parts = _split_path(path)
    if len(parts) < 2 or parts[0] != RECORDS_PREFIX:
        return _MISSING
    cur: Any = {RECORDS_PREFIX: records}
    for p in parts:
        if isinstance(cur, dict) and p in cur:
            cur = cur[p]
        else:
            return _MISSING
    return cur


def _apply_patch(snap: Dict[str, Any], patch: Dict[str, Any]) -> None:
    """把单条补丁应用到快照（就地修改深拷贝后的快照）。

    path 语法：``records.<rid>``（整条记录）或 ``records.<rid>.<field>...``（字段/嵌套）。
    """
    op = patch["op"]
    path = patch["path"]
    parts = _split_path(path)
    if len(parts) < 2 or parts[0] != RECORDS_PREFIX:
        raise ValueError(f"补丁 path 非法（须以 records. 开头）: {path!r}")
    rid = parts[1]
    records = snap["records"]

    if op == "add":
        if rid in records:
            raise ValueError(f"add 补丁记录已存在: {rid}")
        records[rid] = copy.deepcopy(patch["after"])
    elif op == "remove":
        if rid not in records:
            raise ValueError(f"remove 补丁记录不存在: {rid}")
        del records[rid]
    elif op == "update":
        if rid not in records:
            raise ValueError(f"update 补丁记录不存在: {rid}")
        if len(parts) == 2:
            records[rid] = copy.deepcopy(patch["after"])
        else:
            target = records[rid]
            if not isinstance(target, dict):
                raise ValueError(f"update 字段路径指向非对象: {path!r}")
            cur: Any = target
            for p in parts[2:-1]:
                if not isinstance(cur, dict):
                    raise ValueError(f"update 嵌套路径中断: {path!r}")
                cur = cur.setdefault(p, {})
            cur[parts[-1]] = copy.deepcopy(patch["after"])
    else:
        raise ValueError(f"非法补丁操作: {op!r}")


class DeltaStore:
    """基线快照 + 补丁链 + 分支的差分增量存储（JSON 持久化，原子替换写盘）。

    持久化布局（root_dir，默认 ``<项目根>/state/delta/``）::

        index.json            当前分支、分支表、commit 图（baseline/patch 索引）
        baselines/<commit>.json   一份完整基线快照 + 元信息
        patches/<patch_id>.json    单条增量补丁（只存 before/after/path，不复制整条记录）
    """

    def __init__(self, root_dir: str | None = None) -> None:
        if root_dir is None:
            root_dir = str(_project_root() / "state" / "delta")
        self.root = Path(root_dir)
        self.root.mkdir(parents=True, exist_ok=True)
        self._index_path = self.root / "index.json"
        self._baseline_dir = self.root / "baselines"
        self._patch_dir = self.root / "patches"
        self._baseline_dir.mkdir(parents=True, exist_ok=True)
        self._patch_dir.mkdir(parents=True, exist_ok=True)

        self._index: Dict[str, Any] = {
            "current_branch": None,
            "branches": {},
            "commits": {},
        }
        self._baselines: Dict[str, dict] = {}
        self._patches: Dict[str, dict] = {}
        self._load()

    # ---------- 持久化 ----------

    @staticmethod
    def _atomic_write_json(path: Path, obj: Dict[str, Any]) -> None:
        """写临时文件 + os.replace 原子替换，避免半截 JSON 落盘。"""
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(f"{path.name}.tmp-{uuid.uuid4().hex[:8]}")
        tmp.write_text(
            json.dumps(obj, ensure_ascii=False, indent=2, sort_keys=True),
            encoding="utf-8",
        )
        os.replace(tmp, path)

    def _save_index(self) -> None:
        self._atomic_write_json(self._index_path, self._index)

    def _load(self) -> None:
        if self._index_path.is_file():
            self._index = json.loads(self._index_path.read_text(encoding="utf-8"))
        for f in self._baseline_dir.glob("*.json"):
            doc = json.loads(f.read_text(encoding="utf-8"))
            self._baselines[doc["commit_id"]] = doc
        for f in self._patch_dir.glob("*.json"):
            doc = json.loads(f.read_text(encoding="utf-8"))
            self._patches[doc["patch_id"]] = doc

    # ---------- 基线 ----------

    def commit_baseline(self, snapshot: dict, meta: dict) -> str:
        """写入一份完整基线快照，返回基线 commit_id。

        meta 字段：created_at、source、scenario_id、topology_version、note、commit_id。
        """
        norm = _normalize_snapshot(snapshot)
        meta = dict(meta or {})
        meta.setdefault("created_at", _now_iso())
        meta.setdefault("source", "manual")
        meta.setdefault("scenario_id", None)
        meta.setdefault("topology_version", None)
        meta.setdefault("note", "")

        payload = {"records": norm["records"], "extra": norm["extra"]}
        digest = hashlib.sha1(
            json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
        ).hexdigest()[:12]
        commit_id = f"b-{digest}"
        if commit_id in self._index["commits"]:
            commit_id = f"b-{digest}-{uuid.uuid4().hex[:6]}"
        meta["commit_id"] = commit_id

        baseline_doc = {"commit_id": commit_id, "meta": meta, "snapshot": payload}
        self._baselines[commit_id] = baseline_doc
        self._atomic_write_json(self._baseline_dir / f"{commit_id}.json", baseline_doc)
        self._index["commits"][commit_id] = {
            "kind": "baseline", "parent": None, "patch_id": None,
        }
        if not self._index["branches"]:
            self._index["branches"][DEFAULT_BRANCH] = {
                "name": DEFAULT_BRANCH,
                "from_commit": commit_id,
                "head": commit_id,
            }
            self._index["current_branch"] = DEFAULT_BRANCH
        self._save_index()
        return commit_id

    # ---------- 补丁 ----------

    def append_patch(self, op: str, path: str, before: Any, after: Any,
                     reason: str = "", source_ref: Any = None) -> str:
        """在当前分支 head 上追加一条增量补丁，返回补丁派生的新 commit_id。

        op ∈ add/update/remove；before 非 None 时会与当前快照值校验，不一致则拒绝；
        source_ref 记录本补丁的来源引用（不补造哈希）。
        """
        if op not in PATCH_OPS:
            raise ValueError(f"非法补丁操作: {op!r}")
        branch = self._index["current_branch"]
        if branch is None:
            raise ValueError("尚无基线，不能追加补丁")
        head = self._index["branches"][branch]["head"]
        current = self._materialize_commit(head)

        if before is not None:
            cur_val = _get_path_value(current["records"], path)
            if cur_val is _MISSING or not _deep_equal(cur_val, before):
                raise ValueError(f"补丁 before 与当前快照不一致: {path!r}")

        patch_id = f"pt-{uuid.uuid4().hex[:10]}"
        commit_id = f"c-{uuid.uuid4().hex[:10]}"
        patch: Dict[str, Any] = {
            "patch_id": patch_id,
            "commit_id": commit_id,
            "parent_commit": head,
            "branch": branch,
            "ts": _now_iso(),
            "op": op,
            "path": path,
            "before": copy.deepcopy(before),
            "after": copy.deepcopy(after),
            "reason": reason,
            "source_ref": copy.deepcopy(source_ref),
        }

        # 先在深拷贝上试回放，保证补丁可被重建；失败不落盘
        snap_copy = {
            "records": copy.deepcopy(current["records"]),
            "extra": copy.deepcopy(current.get("extra", {})),
        }
        _apply_patch(snap_copy, patch)

        self._patches[patch_id] = patch
        self._atomic_write_json(self._patch_dir / f"{patch_id}.json", patch)
        self._index["commits"][commit_id] = {
            "kind": "patch", "parent": head, "patch_id": patch_id,
        }
        self._index["branches"][branch]["head"] = commit_id
        self._save_index()
        return commit_id

    # ---------- 分支 ----------

    def create_branch(self, name: str, from_commit: str) -> str:
        """从指定历史 commit 分叉新分支，返回新分支 head（= from_commit）。"""
        if name in self._index["branches"]:
            raise ValueError(f"分支已存在: {name!r}")
        if from_commit not in self._index["commits"]:
            raise KeyError(f"分叉基点不存在: {from_commit!r}")
        self._index["branches"][name] = {
            "name": name, "from_commit": from_commit, "head": from_commit,
        }
        self._save_index()
        return from_commit

    def switch_branch(self, name: str) -> None:
        if name not in self._index["branches"]:
            raise KeyError(f"分支不存在: {name!r}")
        self._index["current_branch"] = name
        self._save_index()

    # ---------- 回放与物化 ----------

    def _chain(self, commit_id: str) -> List[str]:
        """从 commit 沿 parent 回溯到基线的 commit 列表（head → ... → baseline）。"""
        out: List[str] = []
        cur: Optional[str] = commit_id
        while cur is not None:
            out.append(cur)
            cur = self._index["commits"][cur]["parent"]
        return out

    def _materialize_commit(self, commit_id: str) -> Dict[str, Any]:
        """从基线正向回放补丁链，重建该 commit 的完整快照。"""
        if commit_id not in self._index["commits"]:
            raise KeyError(f"commit 不存在: {commit_id!r}")
        chain: List[str] = []
        cur = commit_id
        baseline_commit: Optional[str] = None
        while True:
            info = self._index["commits"][cur]
            if info["kind"] == "baseline":
                baseline_commit = cur
                break
            chain.append(info["patch_id"])
            cur = info["parent"]  # type: ignore[assignment]

        base = self._baselines[baseline_commit]  # type: ignore[index]
        snap: Dict[str, Any] = {
            "records": copy.deepcopy(base["snapshot"]["records"]),
            "extra": copy.deepcopy(base["snapshot"].get("extra", {})),
        }
        for patch_id in reversed(chain):
            _apply_patch(snap, self._patches[patch_id])
        return {
            "commit": commit_id,
            "meta": copy.deepcopy(base["meta"]),
            "records": snap["records"],
            "extra": snap["extra"],
        }

    def materialize(self, commit: Optional[str] = None) -> dict:
        """物化指定 commit；缺省取当前分支 head，返回完整快照。"""
        if commit is None:
            branch = self._index["current_branch"]
            if branch is None:
                raise ValueError("尚无基线/分支")
            commit = self._index["branches"][branch]["head"]
        return self._materialize_commit(commit)

    def replay(self, branch: str, upto: Optional[str] = None) -> dict:
        """按分支回放；upto 给定则停在该 commit（必须在分支祖先链上）。"""
        if branch not in self._index["branches"]:
            raise KeyError(f"分支不存在: {branch!r}")
        head = self._index["branches"][branch]["head"]
        target = upto or head
        if target not in self._chain(head):
            raise ValueError(f"{target!r} 不在分支 {branch!r} 的祖先链上")
        snap = self._materialize_commit(target)
        snap["branch"] = branch
        return snap

    # ---------- 对比 / 历史 / 溯源 ----------

    def diff(self, commit_a: str, commit_b: str) -> List[dict]:
        """对比两个快照，只列发生变化的路径（add/remove/update + 字段路径）。"""
        sa = self._materialize_commit(commit_a)
        sb = self._materialize_commit(commit_b)
        ra, rb = sa["records"], sb["records"]
        changes: List[dict] = []
        for rid in sorted(set(ra) | set(rb)):
            if rid not in rb:
                changes.append({
                    "op": "remove", "path": f"{RECORDS_PREFIX}.{rid}",
                    "record_id": rid, "field": None,
                    "before": ra[rid], "after": None,
                })
            elif rid not in ra:
                changes.append({
                    "op": "add", "path": f"{RECORDS_PREFIX}.{rid}",
                    "record_id": rid, "field": None,
                    "before": None, "after": rb[rid],
                })
            elif not _deep_equal(ra[rid], rb[rid]):
                for f in sorted(set(ra[rid]) | set(rb[rid])):
                    if not _deep_equal(ra[rid].get(f), rb[rid].get(f)):
                        changes.append({
                            "op": "update",
                            "path": f"{RECORDS_PREFIX}.{rid}.{f}",
                            "record_id": rid, "field": f,
                            "before": ra[rid].get(f), "after": rb[rid].get(f),
                        })
        return changes

    def list_branches(self) -> List[dict]:
        return [
            {"name": b["name"], "from_commit": b["from_commit"], "head": b["head"]}
            for b in self._index["branches"].values()
        ]

    def history(self, branch: str) -> List[dict]:
        """返回分支从 head 回溯到基线的提交序列（新 → 旧）。"""
        if branch not in self._index["branches"]:
            raise KeyError(f"分支不存在: {branch!r}")
        head = self._index["branches"][branch]["head"]
        out: List[dict] = []
        for cid in self._chain(head):
            info = self._index["commits"][cid]
            if info["kind"] == "baseline":
                meta = self._baselines[cid]["meta"]
                out.append({
                    "commit": cid, "kind": "baseline", "op": None, "path": None,
                    "ts": meta["created_at"], "reason": meta.get("note", ""),
                })
            else:
                p = self._patches[info["patch_id"]]
                out.append({
                    "commit": cid, "kind": "patch", "patch_id": p["patch_id"],
                    "op": p["op"], "path": p["path"], "ts": p["ts"],
                    "reason": p["reason"],
                })
        return out

    def provenance(self, commit: str) -> List[dict]:
        """重建该快照每条记录的完整来源链。

        每条输出：record_id、record_type、source_kind、source_name、source_refs 原样、
        entered_commit（首次进入的基线或 add 补丁）、patches（改动该记录的补丁序列）。
        """
        snap = self._materialize_commit(commit)
        chain_commits = list(reversed(self._chain(commit)))
        patch_seq: List[dict] = []
        for cid in chain_commits:
            info = self._index["commits"][cid]
            if info["kind"] == "patch":
                patch_seq.append(self._patches[info["patch_id"]])

        base_commit = chain_commits[0]
        base_records = self._baselines[base_commit]["snapshot"]["records"]
        out: List[dict] = []
        for rid, rec in sorted(snap["records"].items()):
            refs = rec.get("source_refs") or []
            src_kind = rec.get("source_kind")
            src_name: Optional[str] = None
            if refs:
                first = refs[0] if isinstance(refs[0], dict) else {}
                if not src_kind:
                    src_kind = first.get("source_kind")
                src_name = first.get("source_name")

            mods: List[dict] = []
            for p in patch_seq:
                parts = _split_path(p["path"])
                p_rid = parts[1] if len(parts) > 1 else None
                if p_rid == rid:
                    mods.append({
                        "commit": p["commit_id"], "patch_id": p["patch_id"],
                        "op": p["op"], "path": p["path"],
                        "reason": p["reason"], "source_ref": p["source_ref"],
                    })

            if rid in base_records:
                entered = base_commit
            elif mods and mods[0]["op"] == "add":
                entered = mods[0]["commit"]
            else:
                entered = None

            out.append({
                "record_id": rid,
                "record_type": rec.get("record_type"),
                "source_kind": src_kind,
                "source_name": src_name,
                "source_refs": copy.deepcopy(refs),
                "entered_commit": entered,
                "patches": mods,
            })
        return out

    # ---------- 只读镜像 KnowledgeStore（不触发状态机） ----------

    def _iter_mirror_records(self, store: Any) -> List[dict]:
        """只读抽取 store 公开可见记录：全量 records + 已 approved 候选。

        隔离手段：
          - 只访问公开属性 ``store.records`` 与公开方法 ``store.approved_candidates()``；
          - 不触碰 ``_candidates / _executions / _releases / _source_hashes`` 内部结构；
          - 不调用 transition / register_candidate / record_execution / release /
            load_records 等任何写方法；
          - 全部 deepcopy，快照与 store 内部 dict 无引用共享。
        """
        records: List[dict] = []
        seen: set = set()
        for r in list(getattr(store, "records", []) or []):
            rid = _record_id(r)
            if rid in seen:
                continue
            seen.add(rid)
            records.append(copy.deepcopy(r))
        for c in list(store.approved_candidates() or []):
            rid = _record_id(c)
            if rid in seen:
                continue
            seen.add(rid)
            records.append(copy.deepcopy(c))
        return records

    def attach_store(self, store: Any) -> str:
        """把 KnowledgeStore 只读镜像为一份基线快照，返回基线 commit_id。"""
        records = self._iter_mirror_records(store)
        meta = {
            "source": "attach_store",
            "scenario_id": None,
            "topology_version": None,
            "note": "只读镜像 KnowledgeStore；未回写 store 内部结构、未触发状态机",
        }
        return self.commit_baseline({"records": records}, meta)

    def sync_approved(self, store: Any) -> Optional[str]:
        """把 store 中已 approved 候选同步为增量补丁（已存在 update，否则 add）。

        同样只读：不写 store、不改其 review_status；返回最后一条补丁 commit_id。
        """
        last: Optional[str] = None
        for c in list(store.approved_candidates() or []):
            rid = _record_id(c)
            snap = self.materialize()
            after = copy.deepcopy(c)
            if rid in snap["records"]:
                last = self.append_patch(
                    "update", f"{RECORDS_PREFIX}.{rid}",
                    before=None, after=after,
                    reason="sync_approved", source_ref=c.get("source_refs"),
                )
            else:
                last = self.append_patch(
                    "add", f"{RECORDS_PREFIX}.{rid}",
                    before=None, after=after,
                    reason="sync_approved", source_ref=c.get("source_refs"),
                )
        return last

    # ---------- 体量统计 ----------

    @staticmethod
    def _dir_bytes(d: Path) -> int:
        if not d.is_dir():
            return 0
        return sum(f.stat().st_size for f in d.rglob("*") if f.is_file())

    def stats(self) -> Dict[str, Any]:
        """输出基线数、补丁数、分支 head、文件字节数，并给出全量 vs 增量对比。"""
        commits = self._index["commits"]
        baseline_count = sum(1 for i in commits.values() if i["kind"] == "baseline")
        patch_count = sum(1 for i in commits.values() if i["kind"] == "patch")

        baseline_bytes = self._dir_bytes(self._baseline_dir)
        patch_bytes = self._dir_bytes(self._patch_dir)
        index_bytes = self._index_path.stat().st_size if self._index_path.exists() else 0
        delta_total = baseline_bytes + patch_bytes + index_bytes

        snapshot_bytes = 0
        head: Optional[str] = None
        if self._index["branches"]:
            head = self._index["branches"][self._index["current_branch"]]["head"]
            snap = self._materialize_commit(head)
            # 全量模拟口径与落盘一致（indent=2、sort_keys），避免紧凑序列化低估全量体积
            snapshot_bytes = len(json.dumps(
                {"records": snap["records"], "extra": snap["extra"]},
                ensure_ascii=False, indent=2, sort_keys=True,
            ).encode("utf-8"))

        commits_total = baseline_count + patch_count
        full_copy_bytes = snapshot_bytes * commits_total
        return {
            "baseline_count": baseline_count,
            "patch_count": patch_count,
            "head": head,
            "branches": self.list_branches(),
            "files": {
                "baseline_bytes": baseline_bytes,
                "patch_bytes": patch_bytes,
                "index_bytes": index_bytes,
                "delta_total_bytes": delta_total,
            },
            "full_copy": {
                "commits": commits_total,
                "snapshot_bytes_per_copy": snapshot_bytes,
                "full_copy_bytes": full_copy_bytes,
            },
            "savings_bytes": full_copy_bytes - delta_total,
        }
