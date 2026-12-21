#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
pcapng 离线分析图形界面：拖入 Wireshark 抓的包，直接识别登录加密算法。
用于客户端不走代理、只能用 Wireshark 抓包的场景。
"""

import os
import platform
from paths import default_save_dir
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
        # 按屏幕自适应，避免底部按钮被裁切
        self.root.update_idletasks()
        sw, sh = self.root.winfo_screenwidth(), self.root.winfo_screenheight()
        w = min(1180, max(900, int(sw * 0.72)))
        h = min(940, max(680, int(sh * 0.80)))
        self.root.geometry(f"{w}x{h}")
        self.root.minsize(880, 620)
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
        self.tree = ttk.Treeview(result, columns=cols, show="headings", height=8)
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

        # --- 底部按钮行：先 pack 到底部，保证永远可见（不被上方 expand 区块挤出）---
        bar = ttk.Frame(main)
        bar.pack(side=tk.BOTTOM, fill=tk.X, pady=(8, 0))
        ttk.Button(bar, text="导出报告 (.txt)", command=self.on_export).pack(side=tk.LEFT)
        ttk.Button(bar, text="复制结论", command=self.on_copy).pack(side=tk.LEFT, padx=(6, 0))
        ttk.Button(bar, text="保存未识别数据包", command=self.on_save_unidentified).pack(side=tk.LEFT, padx=(6, 0))
        ttk.Button(bar, text="保存全部数据包", command=self.on_save_all).pack(side=tk.LEFT, padx=(6, 0))
        self.save_dir_var = tk.StringVar(value=default_save_dir())
        ttk.Entry(bar, textvariable=self.save_dir_var, width=26).pack(side=tk.LEFT, padx=(6, 0))
        self.count = tk.StringVar(value="共 0 条")
        ttk.Label(bar, textvariable=self.count, font=_font(10), foreground="#555").pack(side=tk.RIGHT)

        detail = ttk.LabelFrame(main, text=" ③ 详情 / 报告 ", padding=8)
        detail.pack(fill=tk.X, pady=(8, 0))
        self.detail = tk.Text(detail, height=4, wrap=tk.WORD, font=_font(10, mono=True), bg="#fafafa")
        _dsb = ttk.Scrollbar(detail, orient=tk.VERTICAL, command=self.detail.yview)
        _dsb.pack(side=tk.RIGHT, fill=tk.Y)
        self.detail.configure(yscrollcommand=_dsb.set)
        self.detail.pack(side=tk.LEFT, fill=tk.X, expand=True)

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

    def _get_save_dir(self) -> str:
        d = self.save_dir_var.get().strip()
        if not d or not os.path.isdir(d):
            d = filedialog.askdirectory(title="选择保存目录") or ""
            if d:
                self.save_dir_var.set(d)
        return d

    def on_save_unidentified(self):
        from pcap_save import save_unidentified
        if not self.rows:
            messagebox.showinfo("提示", "还没有分析结果。")
            return
        d = self._get_save_dir()
        if not d:
            return
        out, n = save_unidentified(self.rows, d)
        if n == 0:
            messagebox.showinfo("提示", "没有需要保存的未识别数据包（所有登录包都已识别或为 HTTPS）。")
        else:
            messagebox.showinfo("已保存", f"已保存 {n} 条未识别数据包到:\n{out}\n\n下次可直接导入这些文件分析，无需重新抓包。")
            self.status.set(f"已保存 {n} 条未识别数据包")

    def on_save_all(self):
        from pcap_save import save_all
        if not self.rows:
            messagebox.showinfo("提示", "还没有分析结果。")
            return
        d = self._get_save_dir()
        if not d:
            return
        out, n = save_all(self.rows, d)
        if n == 0:
            messagebox.showinfo("提示", "没有可保存的登录数据包。")
        else:
            messagebox.showinfo("已保存", f"已保存 {n} 条登录数据包到:\n{out}")
            self.status.set(f"已保存 {n} 条登录数据包")


def main():
    root = tk.Tk()
    PcapApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
