#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
交换机端口镜像监听模式（方案2）。

场景：A=客户端主机，B=服务器，C=运行本工具的电脑。
在交换机上把 A（或 A 与 B 之间的链路）镜像到 C 所连端口后，
本模块在 C 的网卡上被动收包，只保留 A↔B 之间的流量，重组 HTTP、
识别登录密码加密算法。

特点：
  - 完全不修改 A、B 主机（零侵入）
  - 只读监听，不发包、不干扰通信
  - 支持按 IP 对过滤（A→B / B→A 双向）
  - 支持任意端口（不限于 80/8080，便于覆盖自定义业务端口）
  - 需要管理员/root 权限（抓包固有要求）

⚠️ 前提：交换机侧已配置端口镜像（SPAN），C 的网卡能看到 A 的流量。
   若镜像未生效，本模块收不到包，会给出提示。
"""

from __future__ import annotations

import os
import platform
import threading
import time
from collections import Counter
from typing import Callable, Dict, List, Optional, Tuple

from pcap_analyzer import parse_http_requests, analyze_request, PcapRequest

IS_WINDOWS = platform.system() == "Windows"


class MirrorCapture:
    """
    镜像流量监听器。

    ip_filter: [(ip_a, ip_b), ...] 允许的 IP 对；为空表示不过滤（抓全部）
    """

    def __init__(self,
                 iface: Optional[str] = None,
                 host_a: str = "",
                 host_b: str = "",
                 on_result: Optional[Callable[[PcapRequest], None]] = None,
                 log: Optional[Callable[[str], None]] = None,
                 on_stats: Optional[Callable[[dict], None]] = None):
        self.iface = iface
        self.host_a = (host_a or "").strip()
        self.host_b = (host_b or "").strip()
        self.on_result = on_result or (lambda r: None)
        self.log = log or (lambda s: None)
        self.on_stats = on_stats or (lambda s: None)

        self.streams: Dict[tuple, bytes] = {}
        self.results: List[PcapRequest] = []
        self._seen = set()
        self._lock = threading.Lock()
        self._running = False
        self._thread: Optional[threading.Thread] = None

        # 统计
        self.total_pkts = 0
        self.matched_pkts = 0
        self.http_pkts = 0
        self.tcp_ports: Counter = Counter()

    # ------------------------------------------------------------------ #
    def _ip_allowed(self, src: str, dst: str) -> bool:
        """是否属于关注的 A↔B 流量。未填 IP 则全部放行。"""
        a, b = self.host_a, self.host_b
        if not a and not b:
            return True
        if a and b:
            return (src == a and dst == b) or (src == b and dst == a)
        # 只填了一个：任一端匹配即可
        one = a or b
        return src == one or dst == one

    def start(self) -> None:
        try:
            from scapy.all import IP, TCP, Raw, sniff
        except ImportError:
            raise RuntimeError("缺少 scapy 库，请先安装：pip install scapy")

        def on_packet(pkt):
            if not self._running:
                return
            if IP not in pkt:
                return
            with self._lock:
                self.total_pkts += 1
            src, dst = pkt[IP].src, pkt[IP].dst
            if not self._ip_allowed(src, dst):
                return
            with self._lock:
                self.matched_pkts += 1
            if TCP not in pkt:
                return
            sport, dport = int(pkt[TCP].sport), int(pkt[TCP].dport)
            with self._lock:
                self.tcp_ports[dport] += 1
            if Raw not in pkt:
                return
            payload = bytes(pkt[Raw].load)
            if not payload:
                return
            with self._lock:
                self.http_pkts += 1
            key = (src, sport, dst, dport)
            with self._lock:
                self.streams[key] = self.streams.get(key, b"") + payload
                data = self.streams[key]
            self._parse(key, data)

        self._running = True
        kwargs = {"prn": on_packet, "store": False}
        if self.iface:
            kwargs["iface"] = self.iface

        def run():
            try:
                sniff(**kwargs)
            except Exception as e:
                if self._running:
                    self.log(f"监听出错: {e}")
                    self._running = False

        self._thread = threading.Thread(target=run, daemon=True)
        self._thread.start()
        time.sleep(0.6)
        if not self._thread.is_alive():
            raise RuntimeError("监听线程启动失败（通常是权限不足，请提权运行）")
        self.log("镜像监听已启动，等待 A↔B 流量...")

        # 后台统计上报
        threading.Thread(target=self._stats_loop, daemon=True).start()

    def _stats_loop(self) -> None:
        while self._running:
            time.sleep(1.5)
            with self._lock:
                self.on_stats({
                    "total": self.total_pkts,
                    "matched": self.matched_pkts,
                    "http": self.http_pkts,
                    "results": len(self.results),
                    "ports": self.tcp_ports.most_common(5),
                })

    def _parse(self, key: tuple, data: bytes) -> None:
        src, sport, dst, dport = key
        try:
            reqs = parse_http_requests(data, src, dst, dport)
        except Exception:
            return
        for r in reqs:
            rid = (r.method, r.url, r.body[:60])
            if rid in self._seen:
                continue
            self._seen.add(rid)
            try:
                analyze_request(r)
            except Exception:
                continue
            # 只上报登录相关或带密码字段的
            if r.is_login or r.password_field or r.wrapper:
                r.seq = len(self.results) + 1
                with self._lock:
                    self.results.append(r)
                self.on_result(r)

    def stop(self) -> List[PcapRequest]:
        self._running = False
        self.log("镜像监听已停止")
        with self._lock:
            return list(self.results)

    def snapshot(self) -> List[PcapRequest]:
        with self._lock:
            return list(self.results)


def list_interfaces() -> List[str]:
    """列出可用网卡名（供界面下拉选择）。"""
    try:
        from scapy.all import get_if_list
        return list(get_if_list())
    except Exception:
        return []


def check_permission() -> Tuple[bool, str]:
    """检查抓包权限。"""
    try:
        from scapy.all import sniff
        sniff(count=0, timeout=0.5, store=False)
        return True, "抓包权限正常"
    except Exception as e:
        if IS_WINDOWS:
            hint = "Windows 需要：① 以管理员身份运行；② 安装 Npcap 驱动（https://npcap.com/）。"
        elif platform.system() == "Darwin":
            hint = "macOS 需要 sudo 权限运行本程序。"
        else:
            hint = "Linux 需要 sudo 权限运行本程序。"
        return False, f"{str(e)}\n{hint}"


if __name__ == "__main__":
    ok, info = check_permission()
    print("权限:", ok, info)
    print("网卡:", list_interfaces())
