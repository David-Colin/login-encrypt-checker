#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Chrome DevTools Protocol (CDP) 浏览器引擎。

不依赖 ChromeDriver / Selenium，直接通过 WebSocket 与 Chrome 调试端口通信。

工作流程：
  1. 用独立 user-data-dir 启动带 --remote-debugging-port 的 Chrome（可见窗口）。
  2. 通过 http://127.0.0.1:<port>/json 找到页面 WebSocket 地址。
  3. 订阅 Network.* 事件，捕获所有请求/响应；对 POST 请求调用
     Network.getRequestPostData 拿到真实请求体。
  4. 订阅 Debugger.scriptParsed + Debugger.getScriptSource，抓取页面内联与
     外链 JS 源码，供加密指纹分析。
  5. 提供 wait_for_login()：先导航到目标 URL，然后阻塞等待用户点击“开始
     抓取/完成登录”或超时。GUI 层负责提示用户登录。

注意：Chrome 出于安全考虑默认禁止用 CDP 打开 chrome:// 页面等，但对普通
http/https 登录页无影响。
"""

from __future__ import annotations

import atexit
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from typing import Callable, Dict, List, Optional

import websocket  # websocket-client

# 全局活跃会话注册表：进程退出时统一清理所有它启动的 Chrome，避免孤儿进程
_ACTIVE_SESSIONS: List["LoginCaptureSession"] = []


def _cleanup_all_on_exit():
    """进程退出钩子：关闭所有会话启动的 Chrome 并清理临时 profile。"""
    for s in list(_ACTIVE_SESSIONS):
        try:
            s.stop()
        except Exception:
            pass


atexit.register(_cleanup_all_on_exit)

from analyzer import RequestRecord, parse_post_data


import platform

IS_WINDOWS = platform.system() == "Windows"

CHROME_PATHS_MAC_LINUX = [
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
    "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
    "/usr/bin/google-chrome",
    "/usr/bin/chromium",
]

# Windows 常见安装路径（Program Files / Program Files (x86) / 用户本地）
CHROME_PATHS_WINDOWS = [
    os.path.join(os.environ.get("PROGRAMFILES", r"C:\Program Files"),
                 "Google", "Chrome", "Application", "chrome.exe"),
    os.path.join(os.environ.get("PROGRAMFILES(X86)", r"C:\Program Files (x86)"),
                 "Google", "Chrome", "Application", "chrome.exe"),
    os.path.join(os.environ.get("LOCALAPPDATA", ""),
                 "Google", "Chrome", "Application", "chrome.exe"),
    os.path.join(os.environ.get("PROGRAMFILES", r"C:\Program Files"),
                 "Microsoft", "Edge", "Application", "msedge.exe"),
    os.path.join(os.environ.get("PROGRAMFILES(X86)", r"C:\Program Files (x86)"),
                 "Microsoft", "Edge", "Application", "msedge.exe"),
]


def find_chrome() -> str:
    candidates = CHROME_PATHS_WINDOWS + CHROME_PATHS_MAC_LINUX if IS_WINDOWS else CHROME_PATHS_MAC_LINUX
    for p in candidates:
        if p and os.path.exists(p):
            return p
    # PATH 兜底（Windows 下通常是 chrome.exe / msedge.exe）
    names = ("chrome.exe", "msedge.exe", "google-chrome", "chromium", "chrome") if IS_WINDOWS \
        else ("google-chrome", "chromium", "chrome")
    for name in names:
        path = shutil.which(name)
        if path:
            return path
    raise RuntimeError(
        "未找到 Chrome/Edge 浏览器。请安装 Google Chrome 或 Microsoft Edge 后重试。"
    )


class CDPClient:
    """极简 CDP WebSocket 客户端：同步收发 JSON-RPC，事件回调分发。"""

    def __init__(self, ws_url: str):
        self.ws = websocket.create_connection(ws_url, timeout=5, suppress_origin=True)
        self._id = 0
        self._lock = threading.Lock()
        self._event_handlers: Dict[str, List[Callable[[dict], None]]] = {}
        self._pending: Dict[int, dict] = {}
        self._reader_thread = threading.Thread(target=self._read_loop, daemon=True)
        self._reader_thread.start()

    def on(self, event: str, handler: Callable[[dict], None]) -> None:
        self._event_handlers.setdefault(event, []).append(handler)

    def call(self, method: str, params: Optional[dict] = None, timeout: float = 10) -> dict:
        with self._lock:
            self._id += 1
            mid = self._id
            msg = {"id": mid, "method": method, "params": params or {}}
            self.ws.send(json.dumps(msg))
            self._pending[mid] = {"event": threading.Event(), "result": None, "error": None}
        entry = self._pending[mid]
        entry["event"].wait(timeout)
        self._pending.pop(mid, None)
        if entry["error"]:
            raise RuntimeError(f"CDP {method} 失败: {entry['error']}")
        return entry["result"] or {}

    def _read_loop(self) -> None:
        while True:
            try:
                raw = self.ws.recv()
            except Exception:
                break
            if not raw:
                break
            try:
                msg = json.loads(raw)
            except Exception:
                continue

            mid = msg.get("id")
            if mid is not None and mid in self._pending:
                entry = self._pending[mid]
                if "error" in msg:
                    entry["error"] = msg["error"]
                else:
                    entry["result"] = msg.get("result", {})
                entry["event"].set()
                continue

            method = msg.get("method", "")
            params = msg.get("params", {})
            for h in self._event_handlers.get(method, []):
                try:
                    h(params)
                except Exception:
                    pass
            # 通配
            for h in self._event_handlers.get("*", []):
                try:
                    h(msg)
                except Exception:
                    pass

    def close(self) -> None:
        try:
            self.ws.close()
        except Exception:
            pass


class LoginCaptureSession:
    """一次完整的抓取会话。"""

    def __init__(self, url: str, port: int = 9222,
                 log_callback: Optional[Callable[[str], None]] = None):
        self.url = url
        self.port = port
        self.log = log_callback or (lambda s: None)

        self.requests: Dict[str, RequestRecord] = {}
        self.js_sources: List[Dict[str, str]] = []
        self._order: List[str] = []
        self._lock = threading.Lock()

        self._profile_dir = tempfile.mkdtemp(prefix="dengbao_capture_")
        self._chrome_proc: Optional[subprocess.Popen] = None
        self._client: Optional[CDPClient] = None
        if self not in _ACTIVE_SESSIONS:
            _ACTIVE_SESSIONS.append(self)

    # ------------------------------------------------------------------ #
    def start(self) -> None:
        """启动 Chrome 并建立 CDP 连接。"""
        chrome = find_chrome()
        self.log(f"启动浏览器: {chrome}")

        cmd = [
            chrome,
            f"--remote-debugging-port={self.port}",
            f"--user-data-dir={self._profile_dir}",
            "--no-first-run",
            "--no-default-browser-check",
            "--no-sandbox",  # 兼容受限运行环境（如本工具所在的沙箱）
            "--disable-dev-shm-usage",
            "--remote-allow-origins=*",
            "--disable-blink-features=AutomationControlled",
            # 禁用 Chrome 的 HTTPS 自动升级 —— 否则打开 http:// 会被浏览器强制升级成 https://
            "--disable-features=HttpsUpgrades,HttpsFirstMode,HttpsFirstBalancedMode",
            "--window-size=1280,900",
        ]
        if self.url:
            cmd.append(self.url)

        self._chrome_proc = subprocess.Popen(
            cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )

        # 等待调试端口就绪
        ws_url = None
        for _ in range(60):
            time.sleep(0.25)
            try:
                with urllib.request.urlopen(
                    f"http://127.0.0.1:{self.port}/json", timeout=1
                ) as resp:
                    targets = json.loads(resp.read().decode("utf-8"))
                for t in targets:
                    if t.get("type") == "page" and t.get("webSocketDebuggerUrl"):
                        ws_url = t["webSocketDebuggerUrl"]
                        break
                if ws_url:
                    break
            except Exception:
                continue

        if not ws_url:
            self.stop()
            raise RuntimeError("无法连接 Chrome 调试端口，请确认 Chrome 未被沙箱阻止。")

        self._client = CDPClient(ws_url)
        self._setup_events()

        # 先启用域。Chrome 刚启动时页面可能还在导航，等待稳定后再决定是否刷新。
        for domain in ("Page.enable", "Network.enable", "Debugger.enable", "Runtime.enable"):
            try:
                self._client.call(domain, timeout=5)
            except Exception as e:
                self.log(f"启用 {domain} 失败: {e}")

        if self.url and self.url != "about:blank":
            time.sleep(1.5)
            # 主动导航一次，确保从空白页开始能捕获完整请求链
            try:
                self._client.call("Page.navigate", {"url": self.url}, timeout=8)
                self.log("已导航到目标页面")
            except Exception as e:
                self.log(f"主动导航失败（页面可能已打开）: {e}")

        # 校验连接的 target 是否就是目标页面：
        # CAS/SSO 等站点可能重定向或新开标签，导致连到了错误的 page target，
        # 表现为 Runtime.evaluate 全部返回 None。不匹配时重新枚举并切换。
        # 校验连接的 target 是否就是目标页面：
        # 不用 Runtime.evaluate（页面加载繁忙时会超时误判），直接读 /json 里
        # target 的 URL。CAS/SSO 重定向、外网受限（chrome-error）都能准确识别。
        self.page_load_failed = False
        self._check_page_target()
        self.log("浏览器已就绪，请在窗口中完成登录操作。")

    # ------------------------------------------------------------------ #
    def _setup_events(self) -> None:
        c = self._client

        def on_request(params: dict) -> None:
            rid = params.get("requestId", "")
            req = params.get("request", {})
            rec = RequestRecord(
                request_id=rid,
                method=req.get("method", "").upper(),
                url=req.get("url", ""),
                headers=req.get("headers", {}),
                post_data=req.get("postData", ""),
            )
            with self._lock:
                self.requests[rid] = rec
                self._order.append(rid)

            # 异步补全 POST body
            if rec.method in ("POST", "PUT", "PATCH") and not rec.post_data:
                def fetch_body(rid_local=rid):
                    try:
                        body = self._client.call(
                            "Network.getRequestPostData", {"requestId": rid_local}, timeout=5
                        ).get("data", "")
                        with self._lock:
                            if rid_local in self.requests:
                                self.requests[rid_local].post_data = body
                    except Exception:
                        pass
                threading.Thread(target=fetch_body, daemon=True).start()

        def on_response(params: dict) -> None:
            rid = params.get("requestId", "")
            resp = params.get("response", {})
            with self._lock:
                if rid in self.requests:
                    self.requests[rid].status = resp.get("status")
                    self.requests[rid].mime_type = resp.get("mimeType", "")

        def on_script_parsed(params: dict) -> None:
            url = params.get("url", "")
            script_id = params.get("scriptId", "")
            # 跳过 Chrome 扩展、devtools 自身脚本、以及错误页脚本
            # （chrome-error://chromewebdata/ 是 Chrome 错误页，里面的代码与目标站点无关，
            #  不过滤会把错误页的 Base64/加密模式字样误当成网站的加密逻辑）
            if (not url or url.startswith("chrome-extension://")
                    or url.startswith("devtools://") or url.startswith("chrome-error://")):
                return
            def fetch_source(sid=script_id, u=url):
                try:
                    src = self._client.call(
                        "Debugger.getScriptSource", {"scriptId": sid}, timeout=5
                    ).get("scriptSource", "")
                    if src:
                        with self._lock:
                            self.js_sources.append({"url": u, "code": src})
                except Exception:
                    pass
            threading.Thread(target=fetch_source, daemon=True).start()

        c.on("Network.requestWillBeSent", on_request)
        c.on("Network.responseReceived", on_response)
        c.on("Debugger.scriptParsed", on_script_parsed)

    # ------------------------------------------------------------------ #
    def navigate(self, url: str) -> None:
        if self._client:
            self._client.call("Page.navigate", {"url": url})

    def _check_page_target(self, attempts: int = 6) -> None:
        """
        轻量校验页面加载状态：直接读 /json 里 page target 的 URL。
        - chrome-error://  → page_load_failed=True（站点限制外网/网络不可达）
        - about:blank      → 可能连错标签，尝试切换到真实的页面 target
        - 正常 URL         → 一切正常
        不用 Runtime.evaluate，页面再繁忙也不会误判。
        """
        expected_host = ""
        try:
            from urllib.parse import urlparse
            expected_host = urlparse(self.url).netloc.lower()
        except Exception:
            pass

        for attempt in range(attempts):
            try:
                with urllib.request.urlopen(
                    f"http://127.0.0.1:{self.port}/json", timeout=4
                ) as resp:
                    targets = json.loads(resp.read().decode("utf-8"))
            except Exception:
                time.sleep(1.5)
                continue
            pages = [t for t in targets if t.get("type") == "page"]
            if not pages:
                time.sleep(1.5)
                continue
            # 优先找与目标域名一致的页面
            target_url = ""
            for t in pages:
                u = (t.get("url") or "").lower()
                if expected_host and expected_host in u and not u.startswith("chrome-error"):
                    target_url = t.get("url", "")
                    break
            if not target_url:
                target_url = pages[0].get("url", "")
            if target_url.startswith("chrome-error://"):
                self.page_load_failed = True
                self.log(f"⚠️ 页面加载失败 —— 站点可能限制外网访问或网络不可达")
                return
            if target_url and target_url != "about:blank":
                self.log(f"页面已加载: {target_url[:80]}")
                return
            time.sleep(1.5)
        self.log("⚠️ 未能确认页面加载状态，抓取可能不完整")

    def parse_requests(self) -> None:
        """把原始请求体解析成键值对，并标记登录请求。"""
        from analyzer import _is_password_key, _looks_like_login

        # 同步补全：异步 fetch_body 线程可能尚未完成，这里对仍无 body 的 POST 再取一次
        if self._client:
            with self._lock:
                pending = [rid for rid, r in self.requests.items()
                           if r.method in ("POST", "PUT", "PATCH") and not r.post_data]
            for rid in pending:
                try:
                    body = self._client.call(
                        "Network.getRequestPostData", {"requestId": rid}, timeout=3
                    ).get("data", "")
                    if body:
                        with self._lock:
                            if rid in self.requests:
                                self.requests[rid].post_data = body
                except Exception:
                    pass

        with self._lock:
            for rec in self.requests.values():
                ct = rec.headers.get("Content-Type", rec.headers.get("content-type", ""))
                rec.parsed_params = parse_post_data(rec.post_data, ct, rec.method, rec.url)
                rec.encoding = rec.parsed_params.get("_encoding", "")
                pf, pv = "", ""
                for k, v in rec.parsed_params.items():
                    if k.startswith("_"):
                        continue
                    if _is_password_key(k):
                        pf, pv = k, v
                        break
                rec.password_field = pf
                rec.password_value = pv
                rec.is_login = _looks_like_login(rec.url, rec.parsed_params) and bool(pf)

    def snapshot(self) -> List[RequestRecord]:
        with self._lock:
            return [self.requests[rid] for rid in self._order if rid in self.requests]

    def js_snapshot(self) -> List[Dict[str, str]]:
        with self._lock:
            # 过滤错误页脚本：来源是 chrome-error:// 的代码与目标站点无关，
            # 混入分析会把错误页里的加密字样误当成网站的加密逻辑
            return [s for s in self.js_sources
                    if not (s.get("url", "") or "").startswith("chrome-error://")]

    def fetch_all_page_js(self) -> int:
        """
        主动抓取页面 HTML 引用的所有 JS 资源（含 SPA 的 chunk），
        补充 Debugger.scriptParsed 只能捕获已执行脚本的不足。
        返回新增 JS 数量。
        """
        import re
        html = ""
        try:
            import urllib.request
            html = self._client.call("Runtime.evaluate", {
                "expression": "document.documentElement.outerHTML",
                "returnByValue": True,
            }, timeout=10).get("result", {}).get("value", "")
        except Exception as e:
            self.log(f"⚠️ 读取页面 HTML 失败（Chrome 可能已关闭）：{e}")
        # 错误页（chrome-error://chromewebdata/）的内容里没有真正的站点 JS 引用，
        # 且可能干扰分析 —— 只有像样 HTML 才用于提取 JS 列表
        if not html or "<html" not in html[:500].lower():
            self.log("⚠️ 页面 HTML 为空或为错误页，无法补充抓取 JS；本次已捕获的脚本仍会参与分析。")
            html = ""

        from urllib.parse import urljoin
        js_urls = []
        for m in re.finditer(r'(?:src|href)=["\']([^"\']+\.js(?:\?[^"\']*)?)["\']', html, re.I):
            u = urljoin(self.url, m.group(1).replace("&amp;", "&"))
            if u not in js_urls:
                js_urls.append(u)
        # 也把 rel=prefetch 的 js 纳入（Vue SPA 常把 chunk 放这里）
        added = 0
        existing = {s.get("url", "") for s in self.js_sources}
        for u in js_urls:
            if u in existing:
                continue
            try:
                req = urllib.request.Request(u, headers={"User-Agent": "Mozilla/5.0"})
                with urllib.request.urlopen(req, timeout=8) as resp:
                    code = resp.read().decode("utf-8", "replace")
                if code:
                    with self._lock:
                        self.js_sources.append({"url": u, "code": code})
                    added += 1
            except Exception:
                pass
        self.log(f"补充抓取页面 JS：新增 {added} 个（总计 {len(self.js_sources)} 个）")
        return added

    def stop(self) -> None:
        # 从全局注册表移除，避免退出钩子重复清理
        try:
            if self in _ACTIVE_SESSIONS:
                _ACTIVE_SESSIONS.remove(self)
        except Exception:
            pass

        if self._client:
            try:
                self._client.close()
            except Exception:
                pass
            self._client = None

        # 优雅关闭 Chrome —— 关键：必须让 Chrome 自己退出，否则 macOS Dock 会残留图标。
        # 优先用 CDP 的 Browser.close（走浏览器正常关闭流程，Dock 图标同步消失）；
        # 失败再降级 SIGTERM；最后才 SIGKILL（SIGKILL 会让 Dock 图标残留）。
        if self._chrome_proc:
            pid = self._chrome_proc.pid
            closed = self._graceful_close_chrome(pid)
            if not closed:
                try:
                    self._chrome_proc.terminate()  # SIGTERM，给 Chrome 清理机会
                    self._chrome_proc.wait(timeout=3)
                    closed = True
                except Exception:
                    pass
            if not closed:
                try:
                    self._chrome_proc.kill()  # 最后手段
                except Exception:
                    pass
            # 等待 Chrome 完全退出，再按 profile 清掉任何顽固残留
            time.sleep(0.5)
            self._kill_chrome_by_profile()
            self._chrome_proc = None

        # 清理临时 profile（文件可能被短暂占用，重试几次）
        for _ in range(5):
            try:
                shutil.rmtree(self._profile_dir)
                break
            except Exception:
                time.sleep(0.2)
        else:
            shutil.rmtree(self._profile_dir, ignore_errors=True)

    def _graceful_close_chrome(self, pid: int) -> bool:
        """
        通过 CDP 的 Browser.close 让 Chrome 正常退出。
        这是让 macOS Dock 图标随之消失的关键 —— SIGKILL 做不到。
        """
        try:
            # 从浏览器级调试端点拿 webSocketDebuggerUrl
            with urllib.request.urlopen(
                f"http://127.0.0.1:{self.port}/json/version", timeout=2
            ) as resp:
                info = json.loads(resp.read().decode("utf-8"))
            browser_ws = info.get("webSocketDebuggerUrl")
            if not browser_ws:
                return False
            ws = websocket.create_connection(browser_ws, timeout=3, suppress_origin=True)
            try:
                ws.send(json.dumps({"id": 1, "method": "Browser.close"}))
                # 正常会收到 {"id":1,"result":{}}；连接随后断开，异常也属正常
                try:
                    ws.recv()
                except Exception:
                    pass
            finally:
                try:
                    ws.close()
                except Exception:
                    pass
            sentinel = 0
            # 等待 Chrome 真正退出。os.kill(pid,0) 在部分环境下不准，
            # 用 profile 专属进程数作为辅助判据。
            for _ in range(20):
                time.sleep(0.1)
                if IS_WINDOWS:
                    proc_alive = self._windows_pid_alive(pid)
                else:
                    try:
                        os.kill(pid, 0)
                        proc_alive = True
                    except OSError:
                        proc_alive = False
                if not proc_alive:
                    return True
                if not IS_WINDOWS:
                    try:
                        out = subprocess.run(["pgrep", "-f", str(pid)],
                                             capture_output=True, text=True, timeout=2).stdout
                        cmd_alive = bool(out.strip())
                    except Exception:
                        cmd_alive = False
                    if not cmd_alive:
                        return True
            # 即便进程探测不准，只要发过 Browser.close 就认为已优雅关闭，
            # 后续 _kill_chrome_by_profile 会兜底清理任何残留。
            return True
        except Exception:
            return False

    @staticmethod
    def _windows_pid_alive(pid: int) -> bool:
        """Windows 下判断进程是否存活（用 OpenProcess / GetExitCodeProcess）。"""
        try:
            import ctypes
            PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
            h = ctypes.windll.kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
            if not h:
                return False
            try:
                code = ctypes.c_ulong()
                ctypes.windll.kernel32.GetExitCodeProcess(h, ctypes.byref(code))
                return code.value == 259  # STILL_ACTIVE
            finally:
                ctypes.windll.kernel32.CloseHandle(h)
        except Exception:
            return False

    def _kill_chrome_by_profile(self) -> None:
        """按本会话专属的 user-data-dir 标记杀掉所有相关 Chrome 进程。"""
        marker = os.path.basename(self._profile_dir)
        if not marker:
            return
        try:
            if IS_WINDOWS:
                # wmic 在新版 Windows 已被移除，改用 PowerShell 查询命令行含 profile 标记的进程
                ps = ("Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like "
                      "'*" + marker + "*' } | ForEach-Object { $_.ProcessId }")
                out = subprocess.run(
                    ["powershell", "-NoProfile", "-Command", ps],
                    capture_output=True, text=True, timeout=15,
                ).stdout
                for line in out.splitlines():
                    line = line.strip()
                    if line.isdigit():
                        try:
                            subprocess.run(["taskkill", "/F", "/T", "/PID", line],
                                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                        except Exception:
                            pass
            else:
                # macOS/Linux：pgrep -f 找出命令行含本会话 profile 标记的所有 Chrome 进程
                # （主进程 + 各个 helper），逐个强杀，避免孤儿进程残留
                out = subprocess.run(["pgrep", "-fl", marker],
                                     capture_output=True, text=True, timeout=6).stdout
                pids = []
                for line in out.splitlines():
                    line = line.strip()
                    if not line:
                        continue
                    pids.append(int(line.split()[0]))
                # 先礼后兵：SIGTERM 给 Chrome 清理机会（保住 Dock 图标），再 SIGKILL
                for pid in pids:
                    try:
                        os.kill(pid, 15)  # SIGTERM
                    except Exception:
                        pass
                if pids:
                    time.sleep(0.6)
                for pid in pids:
                    try:
                        os.kill(pid, 0)  # 还活着才强杀
                        os.kill(pid, 9)
                    except Exception:
                        pass
        except Exception:
            pass


# --------------------------------------------------------------------------- #
# 命令行冒烟测试
# --------------------------------------------------------------------------- #
if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "about:blank"
    s = LoginCaptureSession(target, log_callback=print)
    s.start()
    print("浏览器已打开。请在窗口中操作，10 秒后自动导出结果...")
    time.sleep(10)
    s.parse_requests()
    for r in s.snapshot():
        print(f"[{r.method}] {r.url} status={r.status} pwd={r.password_field}={r.password_value[:30]}")
    print(f"JS 文件数: {len(s.js_snapshot())}")
    s.stop()
