#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
pcapng 离线分析图形界面：拖入 Wireshark 抓的包，直接识别登录加密算法。
用于客户端不走代理、只能用 Wireshark 抓包的场景。
"""

import os
import platform
import queue
import threading
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

from pcap_analyzer import analyze_pcap, format_report, PcapRequest

IS_WINDOWS = platform.system() == "Windows"
UI_FONT = ("Microsoft YaHei UI", "Microsoft YaHei", "PingFang SC", "SimHei") if IS_WINDOWS \
    else ("PingFang SC", "Microsoft YaHei UI", "Helvetica")
MONO_FONT = ("Consolas", "Menlo", "Courier New") if IS_WINDOWS \
    else ("Menlo", "Consolas", "Courier New")


def _font(size, bold=False, mono=False):
    base = MONO_FONT if mono else UI_FONT
    return (base, size, "bold") if bold else (base, size)


class PcapApp:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("pcapng 抓包分析 - 登录加密识别")
        self.root.geometry("1000x720")
        self.root.minsize(860, 600)
        self.msg_queue = queue.Queue()
        self.rows: list[PcapRequest] = []
        self.report = ""
        self.filepath = ""
        self._build_ui()
        self.root.after(120, self._drain)

    def _build_ui(self):
        main = ttk.Frame(self.root, padding=14)
        main.pack(fill=tk.BOTH, expand=True)

        ttk.Label(main, text="pcapng 抓包分析", font=_font(16, bold=True)).pack(anchor=tk.W)
        ttk.Label(main, text="直接读取 Wireshark/tcpdump 抓的包，识别登录密码加密算法（不解密 HTTPS）",
                  font=_font(10), foreground="#555").pack(anchor=tk.W, pady=(2, 8))

        ctrl = ttk.LabelFrame(main, text=" ① 选择抓包文件 ", padding=10)
        ctrl.pack(fill=tk.X)
        row = ttk.Frame(ctrl)
        row.pack(fill=tk.X)
        self.file_var = tk.StringVar(value="")
        ttk.Entry(row, textvariable=self.file_var, font=_font(10)).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 8))
        ttk.Button(row, text="选择文件...", command=self.on_pick).pack(side=tk.LEFT)
        self.btn_analyze = ttk.Button(row, text="开始分析", command=self.on_analyze)
        self.btn_analyze.pack(side=tk.LEFT, padx=(6, 0))
        self.status = tk.StringVar(value="就绪")
        ttk.Label(ctrl, textvariable=self.status, font=_font(11, bold=True),
                  foreground="#1a6fb5").pack(anchor=tk.W, pady=(6, 0))

        result = ttk.LabelFrame(main, text=" ② 识别结果 ", padding=10)
        result.pack(fill=tk.BOTH, expand=True, pady=(10, 0))
        cols = ("seq", "method", "url", "field", "value", "algo", "conf")
        self.tree = ttk.Treeview(result, columns=cols, show="headings", height=14)
        heads = {"seq": ("#", 45), "method": ("方法", 65), "url": ("地址", 280),
                 "field": ("密码字段", 100), "value": ("密码值", 150),
                 "algo": ("识别算法", 260), "conf": ("置信度", 70)}
        for c in cols:
            t, w = heads[c]
            self.tree.heading(c, text=t)
            self.tree.column(c, width=w, anchor=tk.W)
        self.tree.pack(fill=tk.BOTH, expand=True, side=tk.LEFT)
        sb = ttk.Scrollbar(result, command=self.tree.yview)
        sb.pack(side=tk.RIGHT, fill=tk.Y)
        self.tree.configure(yscrollcommand=sb.set)

        detail = ttk.LabelFrame(main, text=" ③ 详情 / 报告 ", padding=8)
        detail.pack(fill=tk.BOTH, pady=(8, 0))
        self.detail = tk.Text(detail, height=8, wrap=tk.WORD, font=_font(10, mono=True), bg="#fafafa")
        self.detail.pack(fill=tk.BOTH, expand=True)

        bar = ttk.Frame(main)
        bar.pack(fill=tk.X, pady=(8, 0))
        ttk.Button(bar, text="导出报告 (.txt)", command=self.on_export).pack(side=tk.LEFT)
        ttk.Button(bar, text="复制结论", command=self.on_copy).pack(side=tk.LEFT, padx=(6, 0))
        self.count = tk.StringVar(value="共 0 条")
        ttk.Label(bar, textvariable=self.count, font=_font(10), foreground="#555").pack(side=tk.RIGHT)

    def _drain(self):
        try:
            while True:
                kind, payload = self.msg_queue.get_nowait()
                if kind == "status":
                    self.status.set(payload)
                elif kind == "done":
                    self._show(payload)
        except queue.Empty:
            pass
        self.root.after(120, self._drain)

    def on_pick(self):
        p = filedialog.askopenfilename(title="选择抓包文件",
                                       filetypes=[("抓包文件", "*.pcapng *.pcap *.cap"), ("所有文件", "*.*")])
        if p:
            self.file_var.set(p)
            self.filepath = p

    def on_analyze(self):
        path = self.file_var.get().strip() or self.filepath
        if not path or not os.path.exists(path):
            messagebox.showwarning("提示", "请先选择存在的抓包文件。")
            return
        self.status.set("正在分析...")
        self.btn_analyze.config(state=tk.DISABLED)

        def worker():
            try:
                reqs, stats = analyze_pcap(path)
                report = format_report(reqs, stats, path)
                self.msg_queue.put(("done", (reqs, stats, report)))
                self.msg_queue.put(("status", f"分析完成：{len(reqs)} 条登录相关请求"))
            except Exception as e:
                self.msg_queue.put(("status", f"分析失败: {e}"))
            finally:
                self.btn_analyze.config(state=tk.NORMAL)

        threading.Thread(target=worker, daemon=True).start()

    def _show(self, payload):
        reqs, stats, report = payload
        self.rows = reqs
        self.report = report
        for item in self.tree.get_children():
            self.tree.delete(item)
        for r in reqs:
            val = r.password_value
            if len(val) > 30:
                val = val[:30] + "..."
            self.tree.insert("", tk.END, iid=str(r.seq), values=(
                r.seq, r.method, r.url, r.password_field, val, r.algorithm, r.confidence))
        self.count.set(f"共 {len(reqs)} 条 | 总包 {stats['total_packets']}")
        self.detail.delete("1.0", tk.END)
        self.detail.insert(tk.END, report)

    def on_export(self):
        if not self.report:
            messagebox.showinfo("提示", "还没有分析结果。")
            return
        p = filedialog.asksaveasfilename(title="导出报告", defaultextension=".txt",
                                         filetypes=[("文本文件", "*.txt")], initialfilename="抓包分析.txt")
        if p:
            with open(p, "w", encoding="utf-8") as f:
                f.write(self.report)
            self.status.set(f"已导出: {p}")

    def on_copy(self):
        if not self.report:
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(self.report)
        self.status.set("报告已复制到剪贴板")


def main():
    root = tk.Tk()
    PcapApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
