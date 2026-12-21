#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
实时网卡抓包 + 在线分析（免 Wireshark）。

用 scapy 直接抓网卡流量，实时重组 TCP 流、解析 HTTP、识别登录密码算法。
抓完停止即可出结果，也可保存为 pcapng 供后续分析。

⚠️ 权限要求：
  - macOS/Linux：需要 root（sudo）才能打开 BPF/raw socket
  - Windows：需要管理员权限 + Npcap 驱动（Wireshark 安装时会装，或用 Npcap 独立安装包）
  若权限不足，会给出明确提示，并建议改用「CS 客户端代理模式」（无需提权）。

说明：本模块不需要安装 Wireshark 软件本身，但 Windows 需要 Npcap 驱动
（这是底层抓包驱动，Wireshark 也依赖它；可单独安装 Npcap，不必装 Wireshark）。
"""

from __future__ import annotations

import os
import platform
import threading
import time
from collections import OrderedDict
from typing import Callable, Dict, List, Optional

from analyzer import parse_post_data, _is_password_key, _looks_like_login, classify_value
from pcap_analyzer import parse_http_requests, analyze_request, PcapRequest

IS_WINDOWS = platform.system() == "Windows"


class LiveCapture:
    """实时抓包器。"""

    def __init__(self, iface: Optional[str] = None,
                 on_result: Optional[Callable[[PcapRequest], None]] = None,
                 log: Optional[Callable[[str], None]] = None):
        self.iface = iface
        self.on_result = on_result or (lambda r: None)
        self.log = log or (lambda s: None)

        self.streams: Dict[tuple, bytes] = {}
        self.results: List[PcapRequest] = []
        self._seen_ids = set()
        self._lock = threading.Lock()
        self._running = False
        self._sniff_thread: Optional[threading.Thread] = None

    def start(self) -> None:
        """启动实时抓包。权限不足会抛出明确异常。"""
        try:
            from scapy.all import IP, TCP, Raw, sniff
        except ImportError:
            raise RuntimeError("缺少 scapy 库，请先安装：pip install scapy")

        def on_packet(pkt):
            if not self._running:
                return
            if IP not in pkt or TCP not in pkt or Raw not in pkt:
                return
            payload = bytes(pkt[Raw].load)
            if not payload:
                return
            sport, dport = int(pkt[TCP].sport), int(pkt[TCP].dport)
            # 只关心 HTTP 常见端口（避免解析无关流量）
            http_ports = (80, 8080, 8888, 8000, 3000, 5000, 7001, 9000, 8008, 8081)
            if sport not in http_ports and dport not in http_ports:
                return
            key = (pkt[IP].src, sport, pkt[IP].dst, dport)
            with self._lock:
                self.streams[key] = self.streams.get(key, b"") + payload
                # 尝试从该流中解析出完整请求
                self._parse_stream(key, self.streams[key])

        self._running = True
        kwargs = {"prn": on_packet, "store": False}
        if self.iface:
            kwargs["iface"] = self.iface

        def run():
            try:
                sniff(**kwargs)
            except Exception as e:
                if self._running:
                    self.log(f"抓包出错: {e}")
                    self._running = False

        self._sniff_thread = threading.Thread(target=run, daemon=True)
        self._sniff_thread.start()
        # 等一小段时间确认 sniff 真的启动了（权限错误会立刻抛出）
        time.sleep(0.6)
        if not self._sniff_thread.is_alive():
            raise RuntimeError("抓包线程启动失败（通常是权限不足，请提权运行）")
        self.log("实时抓包已启动，请在客户端执行登录操作")

    def _parse_stream(self, key: tuple, data: bytes) -> None:
        """从流数据中解析 HTTP 请求并识别（增量、去重）。"""
        src, sport, dst, dport = key
        reqs = parse_http_requests(data, src, dst, dport)
        for r in reqs:
            rid = (r.method, r.url, r.body[:50])
            if rid in self._seen_ids:
                continue
            self._seen_ids.add(rid)
            analyze_request(r)
            if r.is_login or r.password_field or r.wrapper:
                r.seq = len(self.results) + 1
                self.results.append(r)
                self.on_result(r)

    def stop(self) -> List[PcapRequest]:
        self._running = False
        self.log("抓包已停止")
        with self._lock:
            return list(self.results)

    def snapshot(self) -> List[PcapRequest]:
        with self._lock:
            return list(self.results)


def check_permission() -> tuple:
    """检查当前是否有抓包权限。返回 (是否可用, 提示信息)。"""
    from scapy.all import sniff
    try:
        sniff(count=0, timeout=0.5, store=False)
        return True, "抓包权限正常"
    except Exception as e:
        msg = str(e)
        if IS_WINDOWS:
            hint = ("权限或驱动不足。Windows 需要：① 以管理员身份运行本程序；"
                    "② 安装 Npcap 驱动（https://npcap.com/）。无需安装 Wireshark 软件本身。")
        elif platform.system() == "Darwin":
            hint = "权限不足。macOS 需要用 sudo 运行：sudo python3 main.py（或用提权启动脚本）。"
        else:
            hint = "权限不足。Linux 需要用 sudo 运行：sudo python3 main.py。"
        return False, f"{msg}\n{hint}"


if __name__ == "__main__":
    ok, info = check_permission()
    print("抓包权限:", ok, info)
