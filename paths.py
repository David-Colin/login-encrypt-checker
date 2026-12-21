#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""跨平台路径工具。"""
import os
import platform


def default_save_dir() -> str:
    """默认的抓包保存目录。Windows 用 文档\\数据包，macOS 沿用原路径。"""
    if platform.system() == "Windows":
        docs = os.path.join(os.path.expanduser("~"), "Documents")
        if not os.path.isdir(docs):
            docs = os.path.expanduser("~")
        return os.path.join(docs, "数据包")
    return "/Users/david-colin/Documents/临时文件/数据包"
