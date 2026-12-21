#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
通用抓包保存：把代理/实时抓包模式下抓到的请求保存为文件，
尤其是"抓到了但识别不出算法"的数据包，避免重复抓包。

保存格式：每条请求一个 .txt，含完整请求头/请求体 + 分析结果；
并生成一个汇总索引。默认目录可由用户指定。
"""

from __future__ import annotations

import os
import re
import time
from typing import List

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


def _safe(s: str, n: int = 50) -> str:
    return (re.sub(r"[^A-Za-z0-9.\-_]", "_", s) or "packet")[:n]


def _need_save(r) -> bool:
    """代理/实时抓包抓到的请求：登录相关且未识别出算法。"""
    if getattr(r, "is_connect", False):
        return False
    algo = getattr(r, "algorithm", "")
    field = getattr(r, "password_field", "")
    # 有登录特征或密码字段，但没识别算法
    if field and not algo:
        return True
    if "未识别" in algo or "无法确定" in algo or not algo:
        url = getattr(r, "url", "")
        if any(x in url.lower() for x in ("login", "auth", "signin", "logon")):
            return True
    return False


def save_requests(reqs: List, save_dir: str = DEFAULT_SAVE_DIR,
                  only_unidentified: bool = True) -> tuple:
    """
    保存请求列表。返回 (目录, 保存条数)。
    only_unidentified=True 时只保存无法识别算法的登录包。
    """
    targets = [r for r in reqs if (_need_save(r) if only_unidentified
                                   else (getattr(r, "password_field", "") or
                                         getattr(r, "is_connect", False)))]
    if not targets:
        return "", 0
    try:
        os.makedirs(save_dir, exist_ok=True)
        probe = os.path.join(save_dir, ".write_test")
        with open(probe, "w") as _f:
            _f.write("")
        os.remove(probe)
    except Exception:
        save_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "未识别数据包保存")
        os.makedirs(save_dir, exist_ok=True)
    tag = "未识别数据包" if only_unidentified else "全部登录数据包"
    out_dir = os.path.join(save_dir, f"{tag}_{time.strftime('%Y%m%d_%H%M%S')}")
    os.makedirs(out_dir, exist_ok=True)

    for r in targets:
        method = getattr(r, "method", "GET")
        url = getattr(r, "url", "")
        name = f"{getattr(r, 'seq', 0):03d}_{_safe(method)}_{_safe(url.split('?')[0][-40:])}.txt"
        with open(os.path.join(out_dir, name), "w", encoding="utf-8") as f:
            f.write("=" * 60 + "\n登录请求抓包记录\n" + "=" * 60 + "\n")
            f.write(f"时间: {getattr(r, 'timestamp', '')}\n")
            f.write(f"方法: {method}\nURL: {url}\n")
            f.write(f"密码字段: {getattr(r, 'password_field', '')}\n")
            f.write(f"密码值: {getattr(r, 'password_value', '')}\n")
            f.write(f"识别算法: {getattr(r, 'algorithm', '') or '（无法识别）'}\n")
            f.write(f"置信度: {getattr(r, 'confidence', '')}\n")
            f.write(f"备注: {getattr(r, 'note', '')}\n")
            f.write("\n----- 请求头 -----\n")
            for k, v in getattr(r, "headers", {}).items():
                f.write(f"{k}: {v}\n")
            f.write("\n----- 请求体（原始字节）-----\n")
            body = getattr(r, "body", b"")
            if isinstance(body, bytes):
                f.write(body.decode("utf-8", "replace"))
            else:
                f.write(str(body))
            f.write("\n")

    with open(os.path.join(out_dir, "索引.txt"), "w", encoding="utf-8") as f:
        f.write(f"保存时间: {time.strftime('%Y-%m-%d %H:%M:%S')}\n共 {len(targets)} 条\n\n")
        for r in targets:
            f.write(f"[{getattr(r,'seq',0)}] {getattr(r,'method','')} {getattr(r,'url','')}\n")
            f.write(f"    密码字段: {getattr(r,'password_field','')} = {getattr(r,'password_value','')[:60]}\n")
            f.write(f"    识别算法: {getattr(r,'algorithm','') or '无法识别'}\n\n")
    return out_dir, len(targets)
