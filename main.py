#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
统一入口：启动时让用户选择检测模式（网页 / CS 客户端），再加载对应工具界面。
两个工具各自独立目录（web/ 与 cs/），互不干扰。
"""

import os
import sys
import tkinter as tk
from tkinter import ttk

BASE = os.path.dirname(os.path.abspath(__file__))

MODES = [
    ("web", "网页登录检测", "输入网址 → 自动打开 Chrome → 登录后抓取数据包并识别加密算法"),
    ("cs", "CS 客户端检测（代理）", "启动本地代理 → 客户端走代理并登录 → 实时识别加密算法（不解密 HTTPS）"),
    ("pcap", "抓包文件分析（pcapng）", "导入 Wireshark/tcpdump 抓的包 → 离线识别登录加密算法（客户端不走代理时用）"),
]


def launch(mode: str):
    root = tk.Tk()
    root.withdraw()  # 隐藏选择窗口，交给子工具
    if mode == "web":
        sys.path.insert(0, os.path.join(BASE, "web"))
        import gui as web_gui
        web_gui.main()
    elif mode == "cs":
        sys.path.insert(0, os.path.join(BASE, "cs"))
        import gui as cs_gui
        cs_gui.main()
    else:  # pcap
        sys.path.insert(0, os.path.join(BASE, "cs"))
        import pcap_gui
        pcap_gui.main()
    root.destroy()


def show_selector():
    root = tk.Tk()
    root.title("加密检测工具")
    root.geometry("560x420")
    root.resizable(False, False)

    ttk.Label(root, text="请选择检测模式", font=("Microsoft YaHei UI", 16, "bold")).pack(pady=20)
    ttk.Label(root, text="根据被测对象选择对应工具", font=("Microsoft YaHei UI", 10)).pack()

    choice = tk.StringVar(value="")

    def choose(m):
        choice.set(m)
        root.quit()

    for key, title, desc in MODES:
        frame = ttk.LabelFrame(root, text=f"  {title}  ", padding=12)
        frame.pack(fill=tk.X, padx=30, pady=8)
        ttk.Label(frame, text=desc, wraplength=420, justify=tk.LEFT,
                  font=("Microsoft YaHei UI", 9)).pack(anchor=tk.W)
        ttk.Button(frame, text="选择此模式", command=lambda m=key: choose(m)).pack(anchor=tk.E, pady=(6, 0))

    root.mainloop()
    root.destroy()
    return choice.get()


def main():
    mode = show_selector()
    if mode:
        launch(mode)


if __name__ == "__main__":
    main()
