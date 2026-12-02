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
  GET  /kb/inventory   三库归属与存量
  POST /kb/serve       {"module": "...", "request": {...}} → 统一响应壳
"""
from __future__ import annotations

import argparse
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Tuple

from .docking import DockingGateway
from .query import QueryService
from .store import FastStore, KnowledgeStore

MAX_BODY_BYTES = 1 << 20  # 1 MiB
DEFAULT_PORT = 8710


def build_gateway(demo_candidate: bool = False) -> Tuple[DockingGateway, int]:
    """从两份 Excel 只读导入并装配对接网关；返回 (网关, 记录数)。"""
    from .importer import ExcelImporter

    base = Path(__file__).resolve().parent.parent
    imp = ExcelImporter(str(base / "副本输入数据.xlsx"),
                        str(base / "综合调度_算法量化指标汇总.xlsx"))
    res = imp.run()

    store = KnowledgeStore()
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
    # 注入导入时计算好的来源哈希，使来源完整性校验（F01）在正常运行时通过
    query.set_source_hashes(res.source_hashes)
    return DockingGateway(store, query, fast), len(res.records)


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
            path = self.path.split("?")[0]
            if path == "/kb/health":
                self._send(200, {"status": "ok", "service": "power_kb.docking",
                                 "read_only": True, "modules": 10})
            elif path == "/kb/modules":
                self._send(200, {"modules": gateway.modules()})
            elif path == "/kb/inventory":
                self._send(200, {"libraries": gateway.inventory(),
                                 "capabilities": gateway.capabilities()})
            else:
                self._send(404, {"status": "not_found", "reason": f"未知路径 {self.path}"})

        def do_POST(self) -> None:  # noqa: N802
            if self.path.split("?")[0] != "/kb/serve":
                self._send(404, {"status": "not_found", "reason": f"未知路径 {self.path}"})
                return
            raw_len = self.headers.get("Content-Length")
            try:
                length = int(raw_len or 0)
            except ValueError:
                self._send(400, {"status": "rejected", "reason": "Content-Length 非法"})
                return
            if length <= 0:
                self._send(400, {"status": "rejected", "reason": "请求体为空"})
                return
            if length > MAX_BODY_BYTES:
                self._send(413, {"status": "rejected", "reason": "请求体超过 1MiB 上限"})
                return
            try:
                payload = json.loads(self.rfile.read(length).decode("utf-8"))
            except (json.JSONDecodeError, UnicodeDecodeError) as e:
                self._send(400, {"status": "rejected", "reason": f"请求体不是合法 JSON: {e}"})
                return
            if not isinstance(payload, dict):
                self._send(400, {"status": "rejected", "reason": "请求体必须是 JSON 对象"})
                return
            module = payload.get("module")
            if not isinstance(module, str) or not module:
                self._send(400, {"status": "rejected", "reason": "缺少 module 字段"})
                return
            request = payload.get("request") or {}
            if not isinstance(request, dict):
                self._send(400, {"status": "rejected", "reason": "request 必须为 JSON 对象"})
                return
            self._send(200, gateway.serve(module, request))

        def log_message(self, fmt: str, *args) -> None:  # 静默，避免污染终端
            return

    return Handler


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
    print(f"[docking] 已载入 {n} 条来源记录；模块 {len(gateway.modules())} 个")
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
