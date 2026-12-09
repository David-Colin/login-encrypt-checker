#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
跨平台本地抓包代理（纯 Python 标准库，Windows / Linux / 国产系统通用）。

设计目标（按用户需求）：
  - HTTP 明文：记录完整请求（URL / 请求体 / 密码字段），用于识别加密算法。
  - HTTPS：记录 CONNECT 的目标域名，**不解密**，直接标注 "HTTPS 传输"。
  - 不修改、不阻断客户端流量：纯透明转发，只旁路记录。

工作模式：
  1. 代理模式（默认）：客户端设置 HTTP 代理为本机 127.0.0.1:端口。
     绝大多数 CS 客户端会读取系统代理设置，无需改客户端。
  2. 少数客户端写死直连、不走系统代理 —— 这种情况代理看不到流量，
     需要用 tcpdump/Wireshark 网卡抓包（本工具会在报告里提示）。

注意：本工具不解密 HTTPS，因此不能看到 HTTPS 内部的密码字段。
这是用户明确要求：HTTPS 直接出结果，不尝试中间人解密。
"""

from __future__ import annotations

import socket
import ssl
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple


@dataclass
class CapturedRequest:
    """一条被代理观察到的请求。"""
    seq: int
    timestamp: str
    method: str
    url: str
    host: str
    headers: Dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    is_https: bool = False           # HTTPS（CONNECT 隧道）
    is_connect: bool = False         # 本身就是 CONNECT 方法
    password_field: str = ""
    password_value: str = ""
    algorithm: str = ""
    confidence: str = ""
    note: str = ""                   # 备注（如 HTTPS 不解密）

    def summary(self) -> str:
        if self.is_connect:
            return f"CONNECT {self.host}  → HTTPS 隧道（不解密）"
        return f"{self.method} {self.url}"


class ProxyServer:
    """一个多线程的本地 HTTP 代理。"""

    def __init__(self, host: str = "127.0.0.1", port: int = 8888,
                 on_capture: Optional[Callable[[CapturedRequest], None]] = None,
                 log: Optional[Callable[[str], None]] = None):
        self.host = host
        self.port = port
        self.on_capture = on_capture or (lambda r: None)
        self.log = log or (lambda s: None)

        self.captured: List[CapturedRequest] = []
        self._seq = 0
        self._lock = threading.Lock()
        self._sock: Optional[socket.socket] = None
        self._running = False
        self._threads: List[threading.Thread] = []

    # ------------------------------------------------------------------ #
    def start(self) -> None:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            self._sock.bind((self.host, self.port))
        except OSError as e:
            raise RuntimeError(f"无法绑定代理端口 {self.host}:{self.port} —— {e}（端口被占用？）")
        self._sock.listen(64)
        self._sock.settimeout(1.0)
        self._running = True
        threading.Thread(target=self._accept_loop, daemon=True).start()
        self.log(f"本地代理已启动: http://{self.host}:{self.port}")

    def stop(self) -> None:
        self._running = False
        if self._sock:
            try:
                self._sock.close()
            except Exception:
                pass
            self._sock = None
        self.log("代理已停止")

    # ------------------------------------------------------------------ #
    def _accept_loop(self) -> None:
        while self._running:
            try:
                client, addr = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._handle_client, args=(client, addr), daemon=True)
            self._threads.append(t)
            t.start()

    def _recv_request(self, conn: socket.socket) -> Tuple[bytes, int]:
        """接收完整的客户端请求（直到 \r\n\r\n 及 Content-Length 指定长度）。"""
        data = b""
        conn.settimeout(10)
        while b"\r\n\r\n" not in data:
            chunk = conn.recv(4096)
            if not chunk:
                break
            data += chunk
            if len(data) > 10 * 1024 * 1024:
                break

        header_end = data.find(b"\r\n\r\n")
        if header_end == -1:
            return data, 0

        header = data[:header_end].decode("utf-8", "replace")
        content_length = 0
        for line in header.split("\r\n"):
            if line.lower().startswith("content-length:"):
                try:
                    content_length = int(line.split(":", 1)[1].strip())
                except ValueError:
                    content_length = 0
                break

        body = data[header_end + 4:]
        while len(body) < content_length:
            chunk = conn.recv(4096)
            if not chunk:
                break
            body += chunk
        return header.encode("utf-8") + b"\r\n\r\n" + body, content_length

    def _handle_client(self, client: socket.socket, addr) -> None:
        try:
            raw, content_length = self._recv_request(client)
            if not raw:
                client.close()
                return
            header_end = raw.find(b"\r\n\r\n")
            head = raw[:header_end].decode("utf-8", "replace")
            body = raw[header_end + 4:]
            lines = head.split("\r\n")
            request_line = lines[0] if lines else ""
            parts = request_line.split(" ")
            if len(parts) < 2:
                client.close()
                return
            method, target = parts[0].upper(), parts[1]

            headers: Dict[str, str] = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip()] = v.strip()

            if method == "CONNECT":
                self._handle_connect(client, target, headers)
            else:
                self._handle_http(client, method, target, headers, body)
        except Exception as e:
            self.log(f"处理请求出错: {e}")
        finally:
            try:
                client.close()
            except Exception:
                pass

    # ------------------------------------------------------------------ #
    def _next_seq(self) -> int:
        with self._lock:
            self._seq += 1
            return self._seq

    def _handle_connect(self, client: socket.socket, target: str, headers: Dict[str, str]) -> None:
        """HTTPS：记录域名，然后建立 TCP 隧道透传（不解密）。"""
        host, _, port_str = target.partition(":")
        port = int(port_str) if port_str else 443

        rec = CapturedRequest(
            seq=self._next_seq(),
            timestamp=time.strftime("%H:%M:%S"),
            method="CONNECT",
            url=f"https://{target}/",
            host=target,
            headers=headers,
            is_https=True,
            is_connect=True,
            algorithm="HTTPS 加密传输",
            confidence="high",
            note="HTTPS 流量未解密，内层密码算法从网络层不可见。",
        )
        self._emit(rec)

        # 建立到目标服务器的隧道
        try:
            upstream = socket.create_connection((host, port), timeout=15)
            client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        except Exception as e:
            try:
                client.sendall(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
            except Exception:
                pass
            self.log(f"CONNECT {target} 失败: {e}")
            return

        # 双向透传（纯转发，不解密）
        self._tunnel(client, upstream)

    def _tunnel(self, a: socket.socket, b: socket.socket) -> None:
        def pump(src: socket.socket, dst: socket.socket):
            try:
                while True:
                    data = src.recv(16384)
                    if not data:
                        break
                    dst.sendall(data)
            except Exception:
                pass
            finally:
                try:
                    dst.shutdown(socket.SHUT_WR)
                except Exception:
                    pass

        t1 = threading.Thread(target=pump, args=(a, b), daemon=True)
        t2 = threading.Thread(target=pump, args=(b, a), daemon=True)
        t1.start(); t2.start()
        t1.join(timeout=300); t2.join(timeout=300)
        try:
            b.close()
        except Exception:
            pass

    # ------------------------------------------------------------------ #
    def _handle_http(self, client: socket.socket, method: str, target: str,
                     headers: Dict[str, str], body: bytes) -> None:
        """普通 HTTP：解析请求、记录、原样转发。"""
        host = headers.get("Host", headers.get("host", ""))
        if not host and target.startswith("http"):
            host = urllib.parse.urlparse(target).netloc

        # 完整 URL
        if target.startswith("http://") or target.startswith("https://"):
            url = target
        else:
            scheme = "http"
            url = f"{scheme}://{host}{target}"

        rec = CapturedRequest(
            seq=self._next_seq(),
            timestamp=time.strftime("%H:%M:%S"),
            method=method,
            url=url,
            host=host,
            headers=headers,
            body=body,
            is_https=url.startswith("https"),
        )

        # 识别密码字段（复用 analyzer 的逻辑）
        try:
            from analyzer import parse_post_data, _is_password_key, classify_value
            text_body = body.decode("utf-8", "replace")
            ct = headers.get("Content-Type", headers.get("content-type", ""))
            params = parse_post_data(text_body, ct, method, url)
            wrapper = params.get("_encoding", "")
            for k, v in params.items():
                if k.startswith("_"):
                    continue
                if _is_password_key(k):
                    rec.password_field = k
                    rec.password_value = v
                    name, conf, _ = classify_value(v, k)
                    if wrapper:
                        rec.algorithm = f"{wrapper} → 内层 {name}"
                        rec.note = f"整个请求体被 {wrapper}；解码后密码字段为 {name}。"
                    else:
                        rec.algorithm = name
                    rec.confidence = conf
                    break
            if not rec.password_field:
                rec.note = "未发现明显密码字段（可能字段名特殊或请求非登录动作）。"
        except Exception as e:
            rec.note = f"解析失败: {e}"

        self._emit(rec)

        # 转发到真实服务器
        try:
            parsed = urllib.parse.urlparse(url)
            dest_host = parsed.hostname or host.split(":")[0]
            dest_port = parsed.port or 80
            upstream = socket.create_connection((dest_host, dest_port), timeout=15)

            # 重建请求（保持原始 body 与关键头）
            path = parsed.path or "/"
            if parsed.query:
                path += "?" + parsed.query
            req_lines = [f"{method} {path} HTTP/1.1"]
            for k, v in headers.items():
                if k.lower() in ("proxy-connection", "connection", "keep-alive"):
                    continue
                req_lines.append(f"{k}: {v}")
            req_lines.append(f"Host: {host}")
            req_lines.append("Connection: close")
            req_bytes = "\r\n".join(req_lines).encode("utf-8") + b"\r\n\r\n" + body
            upstream.sendall(req_bytes)

            # 把响应原样回传给客户端
            while True:
                data = upstream.recv(16384)
                if not data:
                    break
                client.sendall(data)
            upstream.close()
        except Exception as e:
            self.log(f"转发 {url} 失败: {e}")
            try:
                client.sendall(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
            except Exception:
                pass

    def _emit(self, rec: CapturedRequest) -> None:
        with self._lock:
            self.captured.append(rec)
        self.on_capture(rec)

    def snapshot(self) -> List[CapturedRequest]:
        with self._lock:
            return list(self.captured)

    def clear(self) -> None:
        with self._lock:
            self.captured.clear()


# --------------------------------------------------------------------------- #
# 命令行冒烟测试
# --------------------------------------------------------------------------- #
if __name__ == "__main__":
    p = ProxyServer(port=8899, log=print,
                    on_capture=lambda r: print(f"[CAP] {r.summary()} | {r.algorithm}"))
    p.start()
    print("代理运行中，Ctrl+C 停止...")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        p.stop()
