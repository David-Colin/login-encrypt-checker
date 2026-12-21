#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
无法识别加密算法时，把抓到的原始数据包保存下来，避免重复抓包。

保存内容：
  - 完整原始 HTTP 请求（请求行 + 请求头 + body）
  - 已解析的字段与识别结果（便于人工分析）
  - 每条一个 .txt 文件，另外生成一个汇总目录
"""

from __future__ import annotations

import os
import re
import time
from typing import List

from pcap_analyzer import PcapRequest

def _default_save_dir() -> str:
    """默认保存目录：Windows 用 用户目录下的 Documents/数据包，其他用原路径。"""
    import platform
    if platform.system() == "Windows":
        docs = os.path.join(os.path.expanduser("~"), "Documents")
        if not os.path.isdir(docs):
            docs = os.path.expanduser("~")
        return os.path.join(docs, "数据包")
    return "/Users/david-colin/Documents/临时文件/数据包"


DEFAULT_SAVE_DIR = _default_save_dir()


def is_unidentified(r: PcapRequest) -> bool:
    """判断这条请求是否属于"抓到了但无法识别算法"。"""
    if r.is_https:
        return False  # HTTPS 是已知情况，不算失败
    if not (r.is_login or r.wrapper):
        return False
    # 有密码字段但没识别出算法 → 无法识别
    if r.password_field and not r.algorithm:
        return True
    # 有 wrapper 但没识别出内层算法
    if r.wrapper and ("未识别" in r.algorithm or not r.algorithm):
        return True
    return False


def safe_filename(s: str, maxlen: int = 60) -> str:
    s = re.sub(r"[^A-Za-z0-9.\-_]", "_", s)
    return s[:maxlen] or "packet"


def save_unidentified(reqs: List[PcapRequest], save_dir: str = DEFAULT_SAVE_DIR) -> tuple:
    """
    把所有无法识别的请求保存到 save_dir 下的子目录，返回 (目录路径, 保存条数)。
    """
    targets = [r for r in reqs if is_unidentified(r)]
    if not targets:
        return "", 0

    try:
        os.makedirs(save_dir, exist_ok=True)
        probe = os.path.join(save_dir, ".write_test")
        with open(probe, "w") as _f:
            _f.write("")
        os.remove(probe)
    except Exception:
        # 指定目录不可写时，回退到工作区目录
        save_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "未识别数据包保存")
        os.makedirs(save_dir, exist_ok=True)
    session = time.strftime("%Y%m%d_%H%M%S")
    out_dir = os.path.join(save_dir, f"未识别数据包_{session}")
    os.makedirs(out_dir, exist_ok=True)

    for r in targets:
        name = f"{r.seq:03d}_{safe_filename(r.method)}_{safe_filename(r.path.split('?')[0].strip('/'))}.txt"
        path = os.path.join(out_dir, name)
        with open(path, "w", encoding="utf-8") as f:
            f.write("=" * 60 + "\n")
            f.write("无法识别加密算法的登录数据包（原始报文）\n")
            f.write("=" * 60 + "\n")
            f.write(f"序号: {r.seq}\n")
            f.write(f"时间: {r.timestamp if hasattr(r, 'timestamp') else ''}\n")
            f.write(f"来源: {r.src} → {r.dst}\n")
            f.write(f"方法: {r.method}\n")
            f.write(f"URL: {r.url}\n")
            f.write(f"密码字段: {r.password_field or '（未识别）'}\n")
            f.write(f"识别算法: {r.algorithm or '（无法识别）'}\n")
            f.write(f"备注: {r.note}\n")
            f.write("\n----- 完整原始 HTTP 请求 -----\n")
            f.write(r.raw or f"{r.method} {r.path}\n" + "\n".join(f"{k}: {v}" for k, v in r.headers.items()) + f"\n\n{r.body}")
            f.write("\n")

    # 汇总索引
    index = os.path.join(out_dir, "索引.txt")
    with open(index, "w", encoding="utf-8") as f:
        f.write(f"保存时间: {time.strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(f"共 {len(targets)} 条无法识别的数据包\n\n")
        for r in targets:
            f.write(f"[{r.seq}] {r.method} {r.url}\n")
            f.write(f"     密码字段: {r.password_field or '未识别'} = {r.password_value[:60]}\n")
            f.write(f"     识别算法: {r.algorithm or '无法识别'}\n\n")
    return out_dir, len(targets)


def save_all(reqs: List[PcapRequest], save_dir: str = DEFAULT_SAVE_DIR) -> tuple:
    """保存所有登录相关数据包（不区分能否识别）。"""
    targets = [r for r in reqs if r.is_login or r.wrapper]
    if not targets:
        return "", 0
    os.makedirs(save_dir, exist_ok=True)
    session = time.strftime("%Y%m%d_%H%M%S")
    out_dir = os.path.join(save_dir, f"全部登录数据包_{session}")
    os.makedirs(out_dir, exist_ok=True)
    for r in targets:
        name = f"{r.seq:03d}_{safe_filename(r.method)}_{safe_filename(r.path.split('?')[0].strip('/'))}.txt"
        with open(os.path.join(out_dir, name), "w", encoding="utf-8") as f:
            f.write(f"序号: {r.seq}\n来源: {r.src} → {r.dst}\n方法: {r.method}\nURL: {r.url}\n")
            f.write(f"密码字段: {r.password_field}\n密码值: {r.password_value}\n")
            f.write(f"识别算法: {r.algorithm}\n置信度: {r.confidence}\n备注: {r.note}\n")
            f.write("\n----- 完整原始 HTTP 请求 -----\n")
            f.write(r.raw or "")
    return out_dir, len(targets)
