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

import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from typing import Callable, Dict, List, Optional

import websocket  # websocket-client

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
            # 跳过 Chrome 扩展与 devtools 自身脚本
            if not url or url.startswith("chrome-extension://") or url.startswith("devtools://"):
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

    def refresh(self) -> None:
        if self._client:
            self._client.call("Page.reload", {"ignoreCache": True})

    def parse_requests(self) -> None:
        """把原始请求体解析成键值对，并标记登录请求。"""
        from analyzer import _is_password_key, _looks_like_login
        with self._lock:
            for rec in self.requests.values():
                ct = rec.headers.get("Content-Type", rec.headers.get("content-type", ""))
                rec.parsed_params = parse_post_data(rec.post_data, ct, rec.method, rec.url)
                pf, pv = "", ""
                for k, v in rec.parsed_params.items():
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
            return list(self.js_sources)

    def stop(self) -> None:
        if self._client:
            self._client.close()
            self._client = None
        if self._chrome_proc:
            pid = self._chrome_proc.pid
            try:
                self._chrome_proc.terminate()
                self._chrome_proc.wait(timeout=3)
            except Exception:
                if IS_WINDOWS:
                    # Windows 下 Chrome 子进程较多，用 taskkill 连同子进程一起结束
                    try:
                        subprocess.run(
                            ["taskkill", "/F", "/T", "/PID", str(pid)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5,
                        )
                    except Exception:
                        pass
                else:
                    try:
                        self._chrome_proc.kill()
                    except Exception:
                        pass
            self._chrome_proc = None
        # 清理临时 profile（Windows 上文件可能被短暂占用，重试几次）
        for _ in range(5):
            try:
                shutil.rmtree(self._profile_dir)
                break
            except Exception:
                time.sleep(0.2)
        else:
            shutil.rmtree(self._profile_dir, ignore_errors=True)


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
