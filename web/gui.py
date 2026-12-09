#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
登录密码加密检测工具 —— 图形界面。

使用流程：
  1. 输入登录页面地址（支持 http / https）。
  2. 点击【开始抓取】→ 自动打开 Chrome 并加载页面。
  3. 在打开的 Chrome 窗口中输入测试账号和密码，点击登录。
  4. 回到本工具点击【完成并分析】→ 自动分析数据包与页面 JS，输出报告。
  5. 可【导出报告】保存为 txt，方便贴入等保测评记录。
"""

from __future__ import annotations

import os
import platform
import queue
import threading
import time
import tkinter as tk
from tkinter import messagebox, ttk, filedialog
from typing import Optional

from analyzer import analyze, format_report
from browser import LoginCaptureSession

IS_WINDOWS = platform.system() == "Windows"

# 跨平台字体：Windows 用微软雅黑 / Consolas，macOS 用苹方 / Menlo，
# Tkinter 字体元组可写多个候选，系统会选第一个可用的。
UI_FONT = ("Microsoft YaHei UI", "Microsoft YaHei", "PingFang SC", "SimHei") if IS_WINDOWS \
    else ("PingFang SC", "Microsoft YaHei UI", "Helvetica")
MONO_FONT = ("Consolas", "Menlo", "Courier New") if IS_WINDOWS \
    else ("Menlo", "Consolas", "Courier New")


def _font(size: int, bold: bool = False, mono: bool = False) -> tuple:
    """统一构造字体元组。"""
    base = MONO_FONT if mono else UI_FONT
    return (base, size, "bold") if bold else (base, size)


class App:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("登录密码加密检测工具 - 等保测评辅助")
        self.root.geometry("960x720")
        self.root.minsize(820, 620)

        self.session: Optional[LoginCaptureSession] = None
        self.msg_queue: queue.Queue = queue.Queue()
        self.analysis_result = None
        self.report_text = ""

        self._build_ui()
        self.root.after(100, self._drain_queue)

    # ------------------------------------------------------------------ #
    def _build_ui(self) -> None:
        style = ttk.Style()
        style.configure("Title.TLabel", font=_font(16, bold=True))
        style.configure("Sub.TLabel", font=_font(10), foreground="#555")

        main = ttk.Frame(self.root, padding=14)
        main.pack(fill=tk.BOTH, expand=True)

        ttk.Label(main, text="登录密码加密检测工具", style="Title.TLabel").pack(anchor=tk.W)
        ttk.Label(main, text="等保测评辅助 · 抓取真实登录数据包并识别密码加密方式",
                  style="Sub.TLabel").pack(anchor=tk.W, pady=(2, 10))

        # --- 输入区 ---
        input_frame = ttk.LabelFrame(main, text=" ① 目标页面 ", padding=10)
        input_frame.pack(fill=tk.X)

        ttk.Label(input_frame, text="登录页面地址:").pack(anchor=tk.W)
        url_row = ttk.Frame(input_frame)
        url_row.pack(fill=tk.X, pady=(4, 0))
        self.url_var = tk.StringVar()
        self.url_entry = ttk.Entry(url_row, textvariable=self.url_var, font=_font(11))
        self.url_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 8))
        self.btn_start = ttk.Button(url_row, text="开始抓取", command=self.on_start)
        self.btn_start.pack(side=tk.LEFT)
        self.btn_done = ttk.Button(url_row, text="完成并分析", command=self.on_done, state=tk.DISABLED)
        self.btn_done.pack(side=tk.LEFT, padx=(6, 0))
        self.btn_stop = ttk.Button(url_row, text="停止", command=self.on_stop, state=tk.DISABLED)
        self.btn_stop.pack(side=tk.LEFT, padx=(6, 0))

        hint = ("使用方法：输入地址 → 点击【开始抓取】→ 在弹出的 Chrome 窗口中输入测试账号密码并登录 "
                "→ 回到此窗口点击【完成并分析】。请使用测试账号，勿用生产密码。")
        ttk.Label(input_frame, text=hint, style="Sub.TLabel", wraplength=900,
                  justify=tk.LEFT).pack(anchor=tk.W, pady=(8, 0))

        # --- 状态区 ---
        status_frame = ttk.LabelFrame(main, text=" ② 运行状态 ", padding=10)
        status_frame.pack(fill=tk.X, pady=(10, 0))
        self.status_var = tk.StringVar(value="就绪")
        ttk.Label(status_frame, textvariable=self.status_var,
                  font=_font(11, bold=True), foreground="#1a6fb5").pack(anchor=tk.W)
        self.progress = ttk.Progressbar(status_frame, mode="indeterminate", length=200)

        self.log_text = tk.Text(status_frame, height=5, wrap=tk.WORD, font=_font(10, mono=True),
                                bg="#f5f5f5", relief=tk.FLAT)
        self.log_text.pack(fill=tk.X, pady=(6, 0))

        # --- 结果区 ---
        result_frame = ttk.LabelFrame(main, text=" ③ 分析结果 ", padding=10)
        result_frame.pack(fill=tk.BOTH, expand=True, pady=(10, 0))

        # 结论摘要卡片
        self.summary = tk.Text(result_frame, height=6, wrap=tk.WORD, font=_font(11),
                               bg="#fffdf0", relief=tk.FLAT)
        self.summary.pack(fill=tk.X)
        self.summary.configure(state=tk.DISABLED)

        btn_row = ttk.Frame(result_frame)
        btn_row.pack(fill=tk.X, pady=(8, 4))
        ttk.Button(btn_row, text="导出报告 (.txt)", command=self.on_export).pack(side=tk.LEFT)
        ttk.Button(btn_row, text="清空", command=self.on_clear).pack(side=tk.LEFT, padx=(6, 0))
        self.count_var = tk.StringVar(value="")
        ttk.Label(btn_row, textvariable=self.count_var, style="Sub.TLabel").pack(side=tk.RIGHT)

        # 详细报告
        self.result_text = tk.Text(result_frame, wrap=tk.WORD, font=_font(10, mono=True),
                                   bg="#fafafa", relief=tk.FLAT)
        self.result_text.pack(fill=tk.BOTH, expand=True)
        scrollbar = ttk.Scrollbar(self.result_text, command=self.result_text.yview)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        self.result_text.configure(yscrollcommand=scrollbar.set)

    # ------------------------------------------------------------------ #
    def _log(self, msg: str) -> None:
        self.msg_queue.put(("log", msg))

    def _drain_queue(self) -> None:
        try:
            while True:
                kind, payload = self.msg_queue.get_nowait()
                if kind == "log":
                    ts = time.strftime("%H:%M:%S")
                    self.log_text.insert(tk.END, f"[{ts}] {payload}\n")
                    self.log_text.see(tk.END)
                elif kind == "status":
                    self.status_var.set(payload)
                elif kind == "done":
                    self._show_result(payload)
                elif kind == "reset":
                    self.btn_start.configure(state=tk.NORMAL)
                    self.btn_done.configure(state=tk.DISABLED)
                    self.btn_stop.configure(state=tk.DISABLED)
        except queue.Empty:
            pass
        self.root.after(100, self._drain_queue)

    # ------------------------------------------------------------------ #
    def on_start(self) -> None:
        url = self.url_var.get().strip()
        if not url:
            messagebox.showwarning("提示", "请先输入登录页面地址。")
            return
        if not url.startswith(("http://", "https://")):
            url = "http://" + url
            self.url_var.set(url)

        if self.session is not None:
            messagebox.showinfo("提示", "已有抓取会话在运行，请先点击【停止】。")
            return

        self.btn_start.configure(state=tk.DISABLED)
        self.btn_done.configure(state=tk.NORMAL)
        self.btn_stop.configure(state=tk.NORMAL)
        self.log_text.delete("1.0", tk.END)
        self.summary.configure(state=tk.NORMAL)
        self.summary.delete("1.0", tk.END)
        self.summary.configure(state=tk.DISABLED)
        self.result_text.delete("1.0", tk.END)
        self.count_var.set("")
        self.status_var.set("正在启动浏览器...")

        def worker():
            try:
                s = LoginCaptureSession(url, log_callback=self._log)
                s.start()
                self.session = s
                self.msg_queue.put(("status", "浏览器已打开，请在 Chrome 窗口中登录，完成后点击【完成并分析】"))
            except Exception as e:
                self.msg_queue.put(("status", f"启动失败: {e}"))
                self._log(f"错误: {e}")
                self.session = None
                self.msg_queue.put(("reset", ""))

        threading.Thread(target=worker, daemon=True).start()

    def on_done(self) -> None:
        if self.session is None:
            messagebox.showwarning("提示", "请先点击【开始抓取】打开登录页面。")
            return
        self.status_var.set("正在分析数据与页面代码...")
        self._log("抓取结束，开始分析...")

        def worker():
            try:
                s = self.session
                s.parse_requests()
                reqs = s.snapshot()
                jss = s.js_snapshot()
                self._log(f"共捕获 {len(reqs)} 个请求，{len(jss)} 个 JS 脚本")
                result = analyze(reqs, jss, s.url)
                report = format_report(result, s.url)
                self.msg_queue.put(("done", (result, report, len(reqs), len(jss))))
                self.msg_queue.put(("status", "分析完成"))
            except Exception as e:
                self._log(f"分析出错: {e}")
                self.msg_queue.put(("status", f"分析失败: {e}"))

        threading.Thread(target=worker, daemon=True).start()

    def _show_result(self, payload) -> None:
        result, report, nreq, njs = payload
        self.analysis_result = result
        self.report_text = report

        # 摘要卡片
        color = {"高": "#c0392b", "中高": "#d35400", "中": "#d68910", "低": "#27ae60", "未知": "#7f8c8d"}.get(
            result.risk_level, "#333")
        summary = (
            f"结论：{result.verdict}\n"
            f"风险等级：{result.risk_level}\n"
            f"传输方式：{result.transport_security}\n"
            f"风险说明：{result.risk_detail}\n"
        )
        self.summary.configure(state=tk.NORMAL)
        self.summary.delete("1.0", tk.END)
        self.summary.insert(tk.END, summary)
        self.summary.tag_add("risk", "2.5", "2.5+6")
        self.summary.tag_config("risk", foreground=color, font=_font(11, bold=True))
        self.summary.configure(state=tk.DISABLED)

        self.result_text.delete("1.0", tk.END)
        self.result_text.insert(tk.END, report)
        self.count_var.set(f"捕获请求 {nreq} 条 · JS 脚本 {njs} 个")

    def on_stop(self) -> None:
        if self.session:
            self.session.stop()
            self.session = None
            self._log("已停止并关闭浏览器")
        self.btn_start.configure(state=tk.NORMAL)
        self.btn_done.configure(state=tk.DISABLED)
        self.btn_stop.configure(state=tk.DISABLED)
        self.status_var.set("已停止")

    def on_export(self) -> None:
        if not self.report_text:
            messagebox.showinfo("提示", "还没有分析结果可导出。")
            return
        path = filedialog.asksaveasfilename(
            title="导出检测报告",
            defaultextension=".txt",
            filetypes=[("文本文件", "*.txt"), ("所有文件", "*.*")],
            initialfilename="登录密码加密检测报告.txt",
        )
        if path:
            with open(path, "w", encoding="utf-8") as f:
                f.write(self.report_text)
            self._log(f"报告已导出: {path}")

    def on_clear(self) -> None:
        self.summary.configure(state=tk.NORMAL)
        self.summary.delete("1.0", tk.END)
        self.summary.configure(state=tk.DISABLED)
        self.result_text.delete("1.0", tk.END)
        self.report_text = ""
        self.analysis_result = None
        self.count_var.set("")


def main() -> None:
    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
