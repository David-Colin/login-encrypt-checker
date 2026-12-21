#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
pcapng 离线分析器：直接读取 Wireshark/tcpdump 抓的包，重组 HTTP 流，
提取登录请求并识别密码加密算法。

为什么需要它：很多 CS 客户端写死直连、不走系统代理，只能用 Wireshark
抓网卡包。第一版"网页工具"走 CDP、第二版"代理工具"走系统代理，
都看不到这种离线 pcapng。本模块补上这一环。

支持：
  - pcap / pcapng（scapy）
  - TCP 流重组（按 4 元组拼接 payload）
  - HTTP 请求解析（请求行 + 头 + body）
  - 登录请求识别（URL 含 login/auth，或 body 含密码字段）
  - 密码值算法识别（复用 analyzer.py）
  - Base64(JSON) 整体编码解码
  - HTTPS（TLS）识别：只标注域名，不解密
"""

from __future__ import annotations

import base64
import json
import os
import re
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from analyzer import (
    parse_post_data, _is_password_key, _looks_like_login, classify_value,
)


@dataclass
class PcapRequest:
    """从 pcapng 中还原的一条 HTTP 请求。"""
    seq: int
    src: str
    dst: str
    method: str
    url: str
    path: str
    headers: Dict[str, str] = field(default_factory=dict)
    body: str = ""
    password_field: str = ""
    password_value: str = ""
    algorithm: str = ""
    confidence: str = ""
    wrapper: str = ""           # 如 "Base64(JSON 整体编码)"
    is_login: bool = False
    is_https: bool = False      # TLS/CONNECT
    note: str = ""
    raw: str = ""               # 完整原始 HTTP 请求（用于无法识别时保存）

    def summary(self) -> str:
        if self.is_https:
            return f"HTTPS/TLS  {self.dst}"
        return f"{self.method} {self.url}"


# --------------------------------------------------------------------------- #
# TCP 流重组
# --------------------------------------------------------------------------- #

def reassemble_tcp(packets) -> Dict[tuple, bytes]:
    """按 (src,sport,dst,dport) 把 TCP payload 拼起来（简化：不处理乱序/重传）。"""
    from scapy.all import IP, TCP, Raw
    streams: Dict[tuple, bytes] = {}
    for p in packets:
        if IP not in p or TCP not in p or Raw not in p:
            continue
        payload = bytes(p[Raw].load)
        if not payload:
            continue
        key = (p[IP].src, int(p[TCP].sport), p[IP].dst, int(p[TCP].dport))
        streams[key] = streams.get(key, b"") + payload
    return streams


# --------------------------------------------------------------------------- #
# HTTP 请求解析（从重组后的字节流中切分）
# --------------------------------------------------------------------------- #

def parse_http_requests(data: bytes, src: str, dst: str, port: int) -> List[PcapRequest]:
    """从一段（可能含多个请求的）TCP 流里切出 HTTP 请求。"""
    text = data.decode("utf-8", "replace")
    results: List[PcapRequest] = []

    # 用请求行起点切分：METHOD path HTTP/1.x
    pattern = re.compile(r"(GET|POST|PUT|DELETE|HEAD|OPTIONS)\s+(\S+)\s+HTTP/1\.[01]")
    matches = list(pattern.finditer(text))

    for i, m in enumerate(matches):
        start = m.start()
        end = matches[i + 1].start() if i + 1 < len(matches) else len(text)
        chunk = text[start:end]

        # 请求头 / body 分界
        sep = chunk.find("\r\n\r\n")
        if sep == -1:
            continue
        head = chunk[:sep]
        body = chunk[sep + 4:]

        lines = head.split("\r\n")
        parts = lines[0].split(" ")
        if len(parts) < 2:
            continue
        method, path = parts[0].upper(), parts[1]

        # 去掉 body 里可能混入的下一条非 HTTP 数据（如 TLS 记录）
        # 用 Content-Length 截断
        headers: Dict[str, str] = {}
        content_length = 0
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip()] = v.strip()
                if k.strip().lower() == "content-length":
                    try:
                        content_length = int(v.strip())
                    except ValueError:
                        content_length = 0
        if content_length > 0:
            body = body[:content_length]

        host = headers.get("Host", headers.get("host", dst))
        url = path if path.startswith("http") else f"http://{host}{path}"
        results.append(PcapRequest(
            seq=0, src=src, dst=dst, method=method, url=url, path=path,
            headers=headers, body=body,
            raw=chunk,  # 保存完整原始请求（请求头+body），供无法识别时导出
        ))
    return results


# --------------------------------------------------------------------------- #
# 登录请求识别 + 算法分析
# --------------------------------------------------------------------------- #

def analyze_request(req: PcapRequest) -> PcapRequest:
    """对一条 HTTP 请求做密码字段提取与算法识别。"""
    ct = req.headers.get("Content-Type", req.headers.get("content-type", ""))
    params = parse_post_data(req.body, ct, req.method, req.url)
    wrapper = params.get("_encoding", "")
    req.wrapper = wrapper

    # 提取密码
    pf, pv = "", ""
    for k, v in params.items():
        if k.startswith("_"):
            continue
        if _is_password_key(k):
            pf, pv = k, v
            break

    req.password_field = pf
    req.password_value = pv
    req.is_login = _looks_like_login(req.url, params) or bool(pf)

    if pv:
        name, conf, _ = classify_value(pv, pf)
        if wrapper:
            req.algorithm = f"{wrapper} → 内层 {name}"
            req.note = f"整个请求体被 {wrapper}；解码后密码字段 {pf} 为 {name}。"
        else:
            req.algorithm = name
        req.confidence = conf
    elif wrapper:
        req.algorithm = wrapper
        req.confidence = "high"
        req.note = f"请求体为 {wrapper}（可能含密码字段但字段名无法识别）。"
    return req


# --------------------------------------------------------------------------- #
# 主入口
# --------------------------------------------------------------------------- #

def analyze_pcap(filepath: str) -> Tuple[List[PcapRequest], Dict]:
    """
    分析 pcapng 文件，返回 (登录请求列表, 统计信息)。
    登录请求列表只包含被判定为登录动作、或含密码字段的请求。
    """
    from scapy.all import rdpcap, IP, TCP

    packets = rdpcap(filepath)
    stats = {"total_packets": len(packets), "tcp_streams": 0, "http_requests": 0}

    streams = reassemble_tcp(packets)
    stats["tcp_streams"] = len(streams)

    all_requests: List[PcapRequest] = []
    https_hosts = set()

    for (src, sport, dst, dport), data in streams.items():
        if dport == 443 or sport == 443:
            # TLS 流量：不解密，只记录
            https_hosts.add(dst)
            continue
        if dport not in (80, 8080, 8888, 8000, 3000, 5000, 7001, 9000) and sport not in (80, 8080, 8888, 8000, 3000, 5000, 7001, 9000):
            # 非 HTTP 常见端口：跳过（避免把自定义 TCP 协议误当 HTTP）
            continue
        reqs = parse_http_requests(data, src, dst, dport)
        for r in reqs:
            r.seq = len(all_requests) + 1
            all_requests.append(r)

    stats["http_requests"] = len(all_requests)
    stats["https_hosts"] = sorted(https_hosts)

    # 分析并筛选登录相关
    login_reqs = []
    for r in all_requests:
        analyze_request(r)
        if r.is_login or r.password_field or r.wrapper:
            login_reqs.append(r)

    return login_reqs, stats


def format_report(login_reqs: List[PcapRequest], stats: Dict, filepath: str) -> str:
    """生成可读报告。"""
    lines = []
    lines.append("=" * 70)
    lines.append("pcapng 抓包登录加密分析")
    lines.append("=" * 70)
    lines.append(f"文件: {filepath}")
    lines.append(f"总包数: {stats['total_packets']} | TCP 流: {stats['tcp_streams']} | HTTP 请求: {stats['http_requests']}")
    if stats.get("https_hosts"):
        lines.append(f"HTTPS/TLS 目标（不解密）: {', '.join(stats['https_hosts'])}")
    lines.append("")
    lines.append(f"【登录相关请求】共 {len(login_reqs)} 条")
    for r in login_reqs:
        lines.append("")
        lines.append(f"  [{r.seq}] {r.summary()}")
        lines.append(f"       来源: {r.src} → {r.dst}")
        if r.password_field:
            val = r.password_value
            if len(val) > 80:
                val = val[:80] + "..."
            lines.append(f"       密码字段: {r.password_field} = {val}")
        lines.append(f"       识别算法: {r.algorithm or '未识别'} (置信度: {r.confidence or '-'})")
        if r.note:
            lines.append(f"       备注: {r.note}")
    lines.append("")
    lines.append("=" * 70)
    return "\n".join(lines)


if __name__ == "__main__":
    import sys
    if len(sys.argv) < 2:
        print("用法: python pcap_analyzer.py <pcapng文件>")
        sys.exit(1)
    reqs, stats = analyze_pcap(sys.argv[1])
    print(format_report(reqs, stats, sys.argv[1]))
