r"""知识库一键启动器（项目内自带依赖 + 单实例重启）。

两条硬要求：
  1) 依赖本地化：openpyxl / jsonschema 及其依赖树装进 `知识库\libs\`，
     启动时把该目录置于 sys.path 首位，因此不依赖目标机器上装了什么库；
     缺失时才就地 pip install --target libs（需要联网，失败给出可读原因）。
  2) 单实例：每次启动先结束上一个实例，再起新进程，保证改完代码双击即生效。

其它：单进程运行（服务在后台线程），关窗口或 Ctrl+C 即停服；
只绑 127.0.0.1；不改变任何业务语义与数据。

用法：
    python -m power_kb.launcher                # 结束旧实例 -> 起服务 -> 打开大屏
    python -m power_kb.launcher --no-browser   # 只起服务（自测用）
    python -m power_kb.launcher --no-restart   # 不杀旧实例（调试用）
    python -m power_kb.launcher --port 8711
    python -m power_kb.launcher --page 知识库交互台.html
    python -m power_kb.launcher --all-pages
    python -m power_kb.launcher --stop         # 停掉本服务
    python -m power_kb.launcher --deps         # 只检查/补齐本地依赖后退出
"""
from __future__ import annotations

import argparse
import importlib
import importlib.util
import json
import os
import socket
import subprocess
import sys
import threading
import time
import urllib.request
import webbrowser
from datetime import datetime, timezone
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent      # 知识库/ 根目录
PKG_DIR = Path(__file__).resolve().parent          # 知识库/power_kb/
VENDOR_DIR = BASE / "libs"                         # 项目内依赖目录（随文件夹走）
RUNTIME_FILE = BASE / ".kb_runtime.json"           # 单实例登记：pid / port
DEFAULT_PORT = 8710
DEFAULT_PAGE = "调度可视化.html"
REQUIRED_DEPS = ("openpyxl", "jsonschema", "numpy", "pulp")
SERVICE_TAG = "power_kb.docking"


# ---------------------------------------------------------------- 依赖本地化
def activate_vendor() -> None:
    """把项目内 libs 放到 sys.path 首位；存在即优先，覆盖机器上已装的版本。"""
    if VENDOR_DIR.is_dir():
        p = str(VENDOR_DIR)
        if p not in sys.path:
            sys.path.insert(0, p)
        importlib.invalidate_caches()


def vendor_ready() -> bool:
    """libs 目录里是否真的有这两个包（不看机器全局 site-packages）。"""
    return all((VENDOR_DIR / m).is_dir() for m in REQUIRED_DEPS)


def _pip_install(missing: list) -> tuple:
    """把缺的包装进 libs；返回 (是否成功, 说明)。"""
    cmd = [sys.executable, "-m", "pip", "install",
           "--target", str(VENDOR_DIR), "--upgrade", "--disable-pip-version-check",
           *missing]
    rc, out, err = _run(cmd, timeout=300)
    if rc == 0:
        return True, ""
    # pip 本身不存在时，尝试 ensurepip 后重试一次
    text = _decode(err) + _decode(out)
    if "No module named pip" in text:
        rc2, _, err2 = _run([sys.executable, "-m", "ensurepip", "--upgrade"], timeout=120)
        if rc2 == 0:
            rc, out, err = _run(cmd, timeout=300)
            if rc == 0:
                return True, ""
        else:
            return False, f"ensurepip 失败：{_decode(err2).strip()[:200]}"
    tail = (_decode(err) or _decode(out)).strip().splitlines()[-4:]
    return False, " / ".join(tail)


def _report_deps() -> bool:
    """导入一次并打印真实来源路径，防止「以为用了本地库、其实是全局库」。"""
    ok = True
    for m in REQUIRED_DEPS:
        try:
            mod = importlib.import_module(m)
        except ImportError as e:
            _say(f"[依赖] 导入 {m} 失败：{e}")
            return False
        src = str(getattr(mod, "__file__", "?"))
        if str(VENDOR_DIR) in src:
            _say(f"[依赖]   {m} <- {src}")
        else:
            _say(f"[依赖]   {m} <- {src}  [警告] 该项没走项目内 libs")
            ok = False
    return ok


def ensure_deps(verbose: bool = True) -> bool:
    VENDOR_DIR.mkdir(parents=True, exist_ok=True)
    activate_vendor()
    if vendor_ready():
        if verbose:
            _say(f"[依赖] 使用项目内依赖：{VENDOR_DIR}")
            _report_deps()
        return True

    missing = [m for m in REQUIRED_DEPS if not (VENDOR_DIR / m).is_dir()]
    if verbose:
        _say(f"[依赖] 项目内缺少：{', '.join(missing)}，正在安装到 {VENDOR_DIR} …")
    ok, why = _pip_install(missing)
    if not ok:
        if verbose:
            _say(f"[依赖] 安装失败：{why}")
            _say("[依赖] 可手动执行：")
            _say(f'    "{sys.executable}" -m pip install --target "{VENDOR_DIR}" {" ".join(missing)}')
            _say("[依赖] 或从另一台已装好的机器直接拷贝整个 libs 目录过来（离线可用）")
        return False

    activate_vendor()
    if not vendor_ready():
        if verbose:
            _say("[依赖] 安装命令返回成功，但 libs 里仍找不到包，请检查 pip 输出")
        return False
    if verbose:
        _say(f"[依赖] 安装完成：{VENDOR_DIR}")
    return True


def _say(msg: str) -> None:
    print(msg, flush=True)


# ---------------------------------------------------------------- 进程/端口
def port_open(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        return s.connect_ex(("127.0.0.1", port)) == 0


def health(port: int, timeout: float = 1.5):
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/kb/health", timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8"))
    except Exception:  # noqa: BLE001
        return None


def is_our_service(port: int) -> bool:
    h = health(port)
    return bool(h) and h.get("service") == SERVICE_TAG


def _run(cmd, timeout: int = 30):
    """跑外部命令，原始字节返回；不依赖控制台编码。"""
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=timeout)
        return r.returncode, (r.stdout or b""), (r.stderr or b"")
    except Exception:  # noqa: BLE001
        return 1, b"", b""


def _decode(raw: bytes) -> str:
    """netstat/tasklist 在中文 Windows 上是 GBK，逐级尝试避免解崩。

    教训：subprocess(text=True) 默认按 UTF-8 解，遇到 GBK 字节会抛异常并让
    stdout 变成 None，之前就是这里把「杀旧进程」整条链路带崩的。
    """
    for enc in ("utf-8", "oem", "gbk", "mbcs", "latin-1"):
        try:
            return raw.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
    return raw.decode("utf-8", "replace")


def _pids_on_port(port: int) -> list:
    """Windows: netstat 找 LISTENING 的 PID；其它平台返回空。"""
    if os.name != "nt":
        return []
    _, out_bytes, _ = _run(["netstat", "-ano", "-p", "TCP"], timeout=20)
    out = _decode(out_bytes)
    pids = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 5 and parts[1].endswith(f":{port}") and parts[3].upper() == "LISTENING":
            if parts[4] not in pids:
                pids.append(parts[4])
    return pids


def _pid_alive(pid: int) -> bool:
    if os.name == "nt":
        _, out, _ = _run(["tasklist", "/FI", f"PID eq {pid}", "/NH"], timeout=20)
        return str(pid) in _decode(out)
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def _kill(pid: int) -> bool:
    if os.name == "nt":
        rc, _, _ = _run(["taskkill", "/PID", str(pid), "/F"], timeout=30)
        return rc == 0
    try:
        os.kill(pid, 15)
        return True
    except OSError:
        return False


def read_runtime() -> dict:
    try:
        return json.loads(RUNTIME_FILE.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return {}


def write_runtime(port: int) -> None:
    RUNTIME_FILE.write_text(json.dumps({
        "pid": os.getpid(),
        "port": port,
        "service": SERVICE_TAG,
        "python": sys.executable,
        "libs": str(VENDOR_DIR),
        "started_at": datetime.now(timezone.utc).isoformat(),
    }, ensure_ascii=False, indent=2), encoding="utf-8")


def clear_runtime() -> None:
    try:
        RUNTIME_FILE.unlink()
    except OSError:
        pass


def stop_previous(port: int, verbose: bool = True) -> int:
    """结束上一个实例；只在确认是本服务时才动手，绝不误杀其它程序。

    返回：0 正常（含本来就没在跑）；1 端口被非本服务占用；2 杀不掉。
    """
    killed = []

    # (a) 端口上的监听进程
    if port_open(port):
        if not is_our_service(port):
            if verbose:
                _say(f"[单实例] 端口 {port} 被其它程序占用（不是本知识库服务），不结束它；"
                     f"请换端口：--port {port + 1}")
            return 1
        for pid in _pids_on_port(port):
            if int(pid) == os.getpid():
                continue
            if _kill(int(pid)):
                killed.append(pid)
                if verbose:
                    _say(f"[单实例] 已结束旧实例 PID {pid}")

    # (b) 登记文件里的 pid（覆盖换了端口、端口已释放但进程还在的情况）
    rt = read_runtime()
    old = rt.get("pid")
    if isinstance(old, int) and old != os.getpid() and _pid_alive(old):
        if _kill(old):
            killed.append(str(old))
            if verbose:
                _say(f"[单实例] 已结束旧实例 PID {old}（来自 {RUNTIME_FILE.name}）")

    # 等端口真正释放
    t0 = time.time()
    while port_open(port) and time.time() - t0 < 10:
        time.sleep(0.2)
    if port_open(port):
        if verbose:
            _say(f"[单实例] 端口 {port} 仍被占用，结束失败")
        return 2
    if verbose and not killed:
        _say(f"[单实例] 没有正在运行的旧实例")
    return 0


def stop_server(port: int) -> int:
    rc = stop_previous(port)
    clear_runtime()
    if rc == 0:
        _say(f"[停止] 端口 {port} 已空闲")
    return rc


# ---------------------------------------------------------------- 页面
def resolve_page(name: str) -> Path:
    for cand in (BASE / name, PKG_DIR / name):
        if cand.exists():
            return cand
    raise FileNotFoundError(f"找不到页面文件：{name}（已查 {BASE} 与 {PKG_DIR}）")


def open_page(name: str) -> None:
    path = resolve_page(name)
    _say(f"[启动] 打开页面：{path}")
    try:
        if os.name == "nt":
            os.startfile(str(path))          # noqa: S606 - 用系统默认浏览器打开本地 HTML
        else:
            webbrowser.open(path.as_uri())
    except Exception as e:  # noqa: BLE001
        _say(f"[启动] 自动打开浏览器失败（{e}），请手动打开：{path}")


# ---------------------------------------------------------------- 服务
def serve(port: int):
    from .docking_server import build_gateway, create_server

    gateway, n = build_gateway(demo_candidate=True)
    if getattr(gateway, "source_degraded", None):
        _say(f"[启动] 来源降级：{gateway.source_degraded.get('detail')}"
             "（端点如实返回 degraded，不伪造来源）")
    srv = create_server(gateway, "127.0.0.1", port)

    th = threading.Thread(target=srv.serve_forever, name="kb-docking", daemon=True)
    th.start()
    _say(f"[启动] 已载入 {n} 条来源记录；模块 {len(gateway.modules())} 个")
    _say(f"[启动] 服务地址：http://127.0.0.1:{port}  （仅本机，无鉴权，原型用途）")
    return srv


def wait_ready(port: int, limit_s: float = 30.0) -> bool:
    t0 = time.time()
    while time.time() - t0 < limit_s:
        if is_our_service(port):
            return True
        time.sleep(0.3)
    return False


# ---------------------------------------------------------------- 入口
def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="知识库一键启动（本地原型）")
    ap.add_argument("--port", type=int, default=DEFAULT_PORT)
    ap.add_argument("--no-browser", action="store_true", help="只起服务，不打开浏览器")
    ap.add_argument("--all-pages", action="store_true", help="两个页面都打开")
    ap.add_argument("--page", default=DEFAULT_PAGE, help="要打开的页面文件名")
    ap.add_argument("--stop", action="store_true", help="停止本服务")
    ap.add_argument("--deps", action="store_true", help="只检查/补齐本地依赖后退出")
    ap.add_argument("--no-restart", action="store_true", help="不结束旧实例（调试用）")
    ap.add_argument("--wait", type=float, default=30.0, help="等待服务就绪的秒数")
    ap.add_argument("--skip-deps", action="store_true", help="跳过依赖检查（排障用）")
    args = ap.parse_args(argv)

    activate_vendor()

    if args.stop:
        return stop_server(args.port)

    if args.deps:
        return 0 if ensure_deps() else 3

    if args.no_restart:
        if port_open(args.port):
            if is_our_service(args.port):
                _say(f"[启动] 端口 {args.port} 已有本服务在跑（--no-restart，直接复用）")
                if not args.no_browser:
                    open_page(args.page)
                    if args.all_pages:
                        open_page("知识库交互台.html")
                return 0
            _say(f"[启动] 端口 {args.port} 被其它程序占用，请换端口")
            return 2
    else:
        rc = stop_previous(args.port)
        if rc != 0:
            return rc

    if not args.skip_deps and not ensure_deps():
        return 3

    try:
        srv = serve(args.port)
    except OSError as e:
        _say(f"[启动] 起服务失败：{e}")
        return 2

    if not wait_ready(args.port, args.wait):
        _say("[启动] 服务未在预期时间内就绪，请查看上方日志")
        srv.shutdown()
        return 4

    write_runtime(args.port)
    _say("[启动] 服务就绪")
    if args.port != DEFAULT_PORT and not args.no_browser:
        _say(f"[启动] 注意：页面内写死的接口地址是 {DEFAULT_PORT} 端口，"
             f"换端口后页面会连不上；改用页面内的离线快照，或改回 {DEFAULT_PORT}")
    if not args.no_browser:
        open_page(args.page)
        if args.all_pages:
            open_page("知识库交互台.html")

    _say("[启动] 保持本窗口不关即可继续使用；再次双击会自动结束本实例并重启")
    _say("[启动] 按 Ctrl+C 或直接关窗口即停止服务")
    try:
        while True:
            time.sleep(0.5)
    except KeyboardInterrupt:
        _say("\n[启动] 正在停止服务…")
    finally:
        srv.shutdown()
        srv.server_close()
        clear_runtime()
    return 0


if __name__ == "__main__":
    sys.exit(main())
