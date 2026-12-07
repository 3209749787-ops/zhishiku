"""对接层 HTTP 服务（标准库实现，仅本机回环，只读 + 审计上报）。

用途：让可视化平台 / 综合调度侧 / 路由器侧模块以真实 HTTP 调用知识库取数，
      验证"知识库 → 智能防护网络"这条链路在接口层是通的。

原型性质与安全边界：
  - 默认只绑 127.0.0.1，不对外暴露；无鉴权、无 TLS、无流控；
  - 全部接口只读（唯一写操作是 /kb/serve 里 module=audit 的审计落库，且只落内存）；
  - 生产部署必须替换为带鉴权、限流、mTLS 的网关，凭据只引用环境变量名，不硬编码；
  - --demo 会注册一条**演示用**已批准候选（审批号形如 APR-DEMO），仅用于跑通链路，
    不得用于现场；不加该参数时快库为空，综合调度会如实返回 no_candidate。

端点：
  GET  /kb/health      健康检查
  GET  /kb/modules     模块契约清单（对端据此了解能力边界）
  GET  /kb/inventory   合并后库归属与存量
  POST /kb/serve       {"module": "...", "request": {...}} → 统一响应壳
  POST /kb/schedule    综合调度适配层求解（solver=placeholder/external）
  POST /kb/feedback    样本回流（任务 4）：攻击链路样本差分增量去重写入
"""
from __future__ import annotations

import argparse
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Optional, Tuple
from urllib.parse import urlparse, parse_qs

from .docking import CANONICAL_LIBRARIES, DockingGateway
from .query import QueryService
from .store import FastStore, KnowledgeStore

MAX_BODY_BYTES = 1 << 20  # 1 MiB
DEFAULT_PORT = 8710


def _empty_gateway() -> DockingGateway:
    store = KnowledgeStore()
    fast = FastStore(store)
    query = QueryService(store, fast)
    gw = DockingGateway(store, query, fast)
    try:
        from .feedback import FeedbackStore
        gw.feedback = FeedbackStore()
    except Exception:  # noqa: BLE001 - 反馈层可选，装配失败不阻断
        gw.feedback = None
    return gw


def _bridge_source_hashes(res, store: KnowledgeStore) -> dict:
    """对齐来源哈希键名：记录引用按真实落盘文件名（可能含 (1) 后缀）登记，
    res.source_hashes 按规范逻辑名建键。两侧按同一 sha256 互为别名补齐；
    哈希值本身不改动，篡改/缺失仍会被 verify_sources 判出（F01 不放松）。
    """
    current = dict(res.source_hashes)
    sha_to_names: dict = {}
    for r in store.records:
        for ref in r.get("source_refs") or []:
            sha = ref.get("sha256")
            name = ref.get("source_name")
            if sha and name:
                sha_to_names.setdefault(sha, set()).add(name)
    for _logic, sha in res.source_hashes.items():
        for nm in sha_to_names.get(sha, ()):
            current[nm] = sha
    return current


def build_gateway(demo_candidate: bool = False) -> Tuple[DockingGateway, int]:
    """导入两份只读 Excel 并装配对接网关；返回 (网关, 记录数)。

    来源文件缺失时由 importer 给出 res.degraded，本层不抛异常栈：
    返回空库存网关并标 source_degraded，各端点如实降级；不伪造 Excel 记录与哈希。
    """
    from .importer import ExcelImporter

    imp = ExcelImporter("副本输入数据.xlsx", "综合调度_算法量化指标汇总.xlsx")
    res = imp.run()

    store = KnowledgeStore()
    if res.degraded:
        gw = _empty_gateway()
        gw.source_degraded = res.degraded
        return gw, 0

    store.load_records(res.records)

    if demo_candidate:
        store.register_candidate(
            "S-DEMO-76",
            {"encryption": 6, "anomaly_detection": 2, "anomaly_recovery": 3,
             "dos_detection": 2, "routing": 3},
            data_types=[2], bands=["high"], scenario_ids=[],
            evidence_ids=["EV-DEMO-1", "EV-DEMO-2"], fallback=None,
        )
        store.transition("S-DEMO-76", "validated", evidence_ids=["EV-DEMO-1", "EV-DEMO-2"])
        store.transition("S-DEMO-76", "approved", approval_ref="APR-DEMO")

    fast = FastStore(store)
    fast.sync()
    query = QueryService(store, fast)
    query.set_source_hashes(_bridge_source_hashes(res, store))
    gw = DockingGateway(store, query, fast)
    # 样本回流写入层（任务 4）：差分增量 + 去重；装配失败不影响主链路。
    try:
        from .feedback import FeedbackStore
        gw.feedback = FeedbackStore()
    except Exception:  # noqa: BLE001 - 反馈层可选，装配失败不阻断
        gw.feedback = None
    # 接入王博综合调度算法：绑定真实 ExternalDispatcher（替换占位求解器）。
    # 绑定失败（缺 pulp/numpy 等）时保持 placeholder，由 _solver_label 如实降级。
    try:
        from .wang_dispatcher import WangDispatcher
        gw.external_dispatcher = WangDispatcher(quiet=True)
    except Exception as e:  # noqa: BLE001 - 外部算法依赖缺失时回退占位，不阻断装配
        gw.external_dispatcher = None
        import sys as _sys
        print(f"[王博] 绑定综合调度算法失败：{type(e).__name__}: {e}", file=_sys.stderr, flush=True)
        print("[王博] 将回退为占位求解器；请在 启动知识库.bat 窗口查看上方缺失依赖提示。", file=_sys.stderr, flush=True)
    gw.source_paths = {name: str(p) for name, p in
                       (("副本输入数据.xlsx", imp.input_path),
                        ("综合调度_算法量化指标汇总.xlsx", imp.algo_path)) if p is not None}
    gw.source_degraded = None
    return gw, len(res.records)


def make_handler(gateway: DockingGateway):
    class Handler(BaseHTTPRequestHandler):
        server_version = "power_kb_docking/1.0"

        # CORS：允许浏览器从 file:// 或任意本机页面跨源访问（仅本机回环原型使用）
        def _cors_headers(self) -> None:
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type")

        def _send(self, code: int, obj: dict) -> None:
            body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self._cors_headers()
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_OPTIONS(self) -> None:  # noqa: N802
            # 浏览器跨源 POST 会先发预检请求，直接回 204 并带 CORS 头
            self.send_response(204)
            self._cors_headers()
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)
            if path == "/kb/health":
                self._send(200, {"status": "ok", "service": "power_kb.docking",
                                 "read_only": True, "modules": len(gateway.modules()),
                                 "libraries": CANONICAL_LIBRARIES,
                                 "source": gateway.source_degraded or "loaded"})
            elif path == "/kb/modules":
                self._send(200, {"modules": gateway.modules()})
            elif path == "/kb/inventory":
                inv = gateway.inventory()
                self._send(200, {"libraries": inv["libraries"],
                                 "deprecated_aliases": inv["deprecated_aliases"],
                                 "merged_total": inv["merged_total"],
                                 "reconciliation": inv["reconciliation"],
                                 "canonical_libraries": CANONICAL_LIBRARIES,
                                 "capabilities": gateway.capabilities()})
            elif path == "/kb/history/similar":
                sample_id, err = _qs_int(qs, "sample_id")
                if err:
                    self._send(400, {"status": "rejected", "reason": err})
                    return
                top_k, err = _qs_int(qs, "top_k", default=5)
                if err:
                    self._send(400, {"status": "rejected", "reason": err})
                    return
                self._send(200, gateway.similar_history(sample_id, top_k))
            elif path == "/kb/libraries/communication_scheduling":
                alias = gateway.inventory()["deprecated_aliases"].get("communication_scheduling")
                if alias is None:
                    self._send(404, {"status": "not_found", "reason": "别名库不存在"})
                    return
                self._send(200, {"deprecated": True,
                                  "superseded_by": "security_protection",
                                  "library": alias})
            else:
                self._send(404, {"status": "not_found", "reason": f"未知路径 {self.path}"})

        def _read_json_body(self):
            raw_len = self.headers.get("Content-Length")
            try:
                length = int(raw_len or 0)
            except ValueError:
                return None, (400, {"status": "rejected", "reason": "Content-Length 非法"})
            if length <= 0:
                return None, (400, {"status": "rejected", "reason": "请求体为空"})
            if length > MAX_BODY_BYTES:
                return None, (413, {"status": "rejected", "reason": "请求体超过 1MiB 上限"})
            try:
                payload = json.loads(self.rfile.read(length).decode("utf-8"))
            except (json.JSONDecodeError, UnicodeDecodeError) as e:
                return None, (400, {"status": "rejected",
                                    "reason": f"请求体不是合法 JSON: {e}"})
            if not isinstance(payload, dict):
                return None, (400, {"status": "rejected", "reason": "请求体必须是 JSON 对象"})
            return payload, None

        def do_POST(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            payload, err = self._read_json_body()
            if err is not None:
                code, obj = err
                self._send(code, obj)
                return
            if path == "/kb/serve":
                module = payload.get("module")
                if not isinstance(module, str) or not module:
                    self._send(400, {"status": "rejected", "reason": "缺少 module 字段"})
                    return
                request = payload.get("request") or {}
                if not isinstance(request, dict):
                    self._send(400, {"status": "rejected", "reason": "request 必须为 JSON 对象"})
                    return
                self._send(200, gateway.serve(module, request))
            elif path == "/kb/schedule":
                # 适配层编排；scheduler 未就绪时由网关返回结构化降级，不抛 500。
                self._send(200, gateway.schedule(payload))
            elif path == "/kb/recommend":
                # 历史样本推荐（任务一：四约束推荐 / 任务二：五元组方法推荐）。
                self._send(200, gateway.recommend(payload))
            elif path == "/kb/feedback":
                # 样本回流（任务 4）：前端攻击收敛后上报链路样本，差分增量去重写入。
                self._send(200, gateway.record_feedback(payload))
            else:
                self._send(404, {"status": "not_found", "reason": f"未知路径 {self.path}"})

        def log_message(self, fmt: str, *args) -> None:  # 静默，避免污染终端
            return

    return Handler


def _qs_int(qs: dict, key: str, default: Optional[int] = None) -> Tuple[Optional[int], Optional[str]]:
    vals = qs.get(key)
    if not vals or vals[0] == "":
        return default, None
    try:
        return int(vals[0]), None
    except ValueError:
        return None, f"参数 {key} 必须为整数，实际 {vals[0]!r}"


def create_server(gateway: DockingGateway, host: str = "127.0.0.1",
                  port: int = DEFAULT_PORT) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), make_handler(gateway))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="power_kb 对接层 HTTP 服务（原型）")
    ap.add_argument("--host", default="127.0.0.1", help="默认仅本机回环")
    ap.add_argument("--port", type=int, default=DEFAULT_PORT)
    ap.add_argument("--demo", action="store_true",
                    help="注册一条演示用已批准候选以跑通综合调度链路（不得用于现场）")
    args = ap.parse_args(argv)

    gateway, n = build_gateway(demo_candidate=args.demo)
    srv = create_server(gateway, args.host, args.port)
    if gateway.source_degraded:
        print(f"[docking] 来源降级：{gateway.source_degraded['detail']}（不抛栈，端点如实返回 degraded）")
    print(f"[docking] 已载入 {n} 条来源记录；模块 {len(gateway.modules())} 个；"
          f"顶层库 {len(CANONICAL_LIBRARIES)} 个")
    print(f"[docking] 监听 http://{args.host}:{srv.server_address[1]}  (Ctrl+C 退出)")
    print("[docking] 注意：无鉴权、无 TLS，仅限本机调试；演示候选" +
          ("已注册" if args.demo else "未注册，综合调度将返回 no_candidate"))
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n[docking] 已停止")
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
