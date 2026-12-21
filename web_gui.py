#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
登录密码加密检测工具 —— 图形界面。

使用流程：
  1. 输入登录页面地址（支持 http / https）。
  2. 点击【开始抓取】→ 自动打开 Chrome 并加载页面。
  3. 在打开的 Chrome 窗口中输入测试账号和密码，点击登录。
  4. 回到本工具点击【完成并分析】→ 自动分析数据包与页面 JS，输出报告。
  5. 可【导出报告】保存为 txt。
"""

from __future__ import annotations

import os
import platform
import queue
import threading
import time
import urllib.error
import urllib.request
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
        self.root.title("传输协议检测工具 - 网页登录检测")
        self.root.geometry("960x720")
        self.root.minsize(820, 620)

        self.session: Optional[LoginCaptureSession] = None
        self.msg_queue: queue.Queue = queue.Queue()
        self.analysis_result = None
        self.report_text = ""
        self._http_check_url = ""
        self._captured_requests = []
        self._is_http_mode = False   # 是否为点击「检测 HTTP 协议」触发的抓取

        self._build_ui()
        # 监听 URL 输入，输入 https 地址时自动检测 http 是否开启
        self.url_var.trace_add("write", self._on_url_changed)
        self.root.after(100, self._drain_queue)

    # ------------------------------------------------------------------ #
    def _build_ui(self) -> None:
        style = ttk.Style()
        style.configure("Title.TLabel", font=_font(16, bold=True))
        style.configure("Sub.TLabel", font=_font(10), foreground="#555")

        main = ttk.Frame(self.root, padding=14)
        main.pack(fill=tk.BOTH, expand=True)

        ttk.Label(main, text="登录密码加密检测工具", style="Title.TLabel").pack(anchor=tk.W)
        ttk.Label(main, text="抓取真实登录数据包并识别密码加密方式",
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
        # HTTPS 页面的 HTTP 开启检测结果
        self.http_check_var = tk.StringVar(value="")
        self.http_check_label = ttk.Label(input_frame, textvariable=self.http_check_var,
                                          style="Sub.TLabel", wraplength=900, justify=tk.LEFT,
                                          foreground="#c0392b")
        self.http_check_label.pack(anchor=tk.W, pady=(4, 0))
        # 检测到 HTTP 开放时显示的按钮：点击后用 http:// 协议重新抓取并分析
        self.btn_http_grab = ttk.Button(
            input_frame, text="🔍 检测 HTTP 协议下的登录加密",
            command=self.on_http_grab, state=tk.DISABLED)
        self.btn_http_grab.pack(anchor=tk.W, pady=(6, 0))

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
        while True:
            try:
                kind, payload = self.msg_queue.get_nowait()
            except queue.Empty:
                break
            try:
                if kind == "log":
                    ts = time.strftime("%H:%M:%S")
                    self.log_text.insert(tk.END, f"[{ts}] {payload}\n")
                    self.log_text.see(tk.END)
                elif kind == "status":
                    self.status_var.set(payload)
                elif kind == "http_check":
                    self.http_check_var.set(payload)
                    # 只要 HTTP 80 端口开放，就启用下方按钮，可用 http:// 协议重新抓取
                    if "80 端口开放" in payload and "正在检测" not in payload:
                        self.btn_http_grab.configure(state=tk.NORMAL)
                    elif "正在检测" in payload:
                        self.btn_http_grab.configure(state=tk.DISABLED)
                elif kind == "done":
                    self._show_result(payload)
                elif kind == "reset":
                    self.btn_start.configure(state=tk.NORMAL)
                    self.btn_done.configure(state=tk.DISABLED)
                    self.btn_stop.configure(state=tk.DISABLED)
                elif kind == "session_closed":
                    # 分析完成自动关闭浏览器后，恢复按钮状态
                    self.btn_start.configure(state=tk.NORMAL)
                    self.btn_done.configure(state=tk.DISABLED)
                    self.btn_stop.configure(state=tk.DISABLED)
            except Exception as e:
                # 单条消息处理失败不能拖垮整个队列循环
                try:
                    self.log_text.insert(tk.END, f"[错误] 界面更新失败: {e}\n")
                except Exception:
                    pass
        self.root.after(100, self._drain_queue)

    # ------------------------------------------------------------------ #
    def _on_url_changed(self, *args) -> None:
        """输入 https 地址时，自动后台检测同域名的 http 是否开启。"""
        raw = self.url_var.get().strip()
        if not raw.startswith("https://"):
            self.http_check_var.set("")
            self._http_check_url = ""
            if hasattr(self, "btn_http_grab"):
                self.btn_http_grab.configure(state=tk.DISABLED)
            return
        # 防抖：地址变化后延迟 0.8 秒再检测，避免每敲一个字符都请求
        self._http_check_url = raw
        if hasattr(self, "_http_check_job") and self._http_check_job:
            try:
                self.root.after_cancel(self._http_check_job)
            except Exception:
                pass
        self._http_check_job = self.root.after(800, lambda: threading.Thread(
            target=self._check_http_open, args=(raw,), daemon=True).start())

    def _check_http_open(self, https_url: str) -> None:
        """检测 https 页面对应的 http 端口是否可访问（不解密，只看通道是否开启）。"""
        import ssl
        import socket
        from urllib.parse import urlparse

        def set_msg(text):
            # 跨线程更新 UI 必须通过队列，由 _drain_queue 在主线程处理
            self.msg_queue.put(("http_check", text))

        try:
            p = urlparse(https_url)
            host = p.hostname
            if not host:
                return
            set_msg("🔍 正在检测该域名 HTTP 通道是否开启...")
            result = []

            # 尝试 http://host:80
            try:
                s = socket.create_connection((host, 80), timeout=3)
                s.close()
                result.append("✅ HTTP 80 端口开放")
            except Exception:
                result.append("❌ HTTP 80 端口未开放/不可达")

            # 用 HTTP 协议访问根路径，看是否返回响应或跳转
            try:
                import urllib.request
                class NoRedirect(urllib.request.HTTPRedirectHandler):
                    def redirect_request(self, req, fp, code, msg, headers, newurl):
                        return None
                opener = urllib.request.build_opener(NoRedirect)
                req = urllib.request.Request(f"http://{host}/", headers={"User-Agent": "Mozilla/5.0"})
                try:
                    resp = opener.open(req, timeout=4)
                    status = resp.status
                    loc = resp.headers.get("Location", "")
                    if status in (301, 302, 303, 307, 308):
                        result.append(f"↪️ HTTP 可访问，但自动跳转到 HTTPS（{status} → {loc[:40]}），属于常见安全配置")
                    else:
                        result.append(f"⚠️ HTTP 直接可访问（HTTP {status}），未强制 HTTPS —— 建议关注")
                except urllib.error.HTTPError as he:
                    if he.code in (301, 302, 303, 307, 308):
                        result.append(f"↪️ HTTP 跳转到 HTTPS（{he.code}），配置正常")
                    else:
                        result.append(f"⚠️ HTTP 可访问（HTTP {he.code}），未强制 HTTPS")
            except Exception as e:
                result.append(f"ℹ️ HTTP 访问检测: {str(e)[:50]}")

            msg = "  |  ".join(result)
            if "未强制" in msg or "80 端口开放" in msg:
                msg += "  ⚠️ 建议：全站强制 HTTPS，关闭 HTTP 明文通道"
            set_msg(msg)
        except Exception as e:
            set_msg(f"HTTP 检测失败: {e}")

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

        self._is_http_mode = False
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
                # 主动补充抓取页面所有 JS（含 SPA 的懒加载 chunk），确保加密逻辑不被遗漏
                try:
                    s.fetch_all_page_js()
                except Exception as e:
                    self._log(f"补充抓取JS失败（不影响主分析）: {e}")
                reqs = s.snapshot()
                jss = s.js_snapshot()
                self._captured_requests = reqs
                # 统计抓到的 HTTP（非 HTTPS）请求数量
                http_count = sum(1 for r in reqs if getattr(r, "url", "").startswith("http://"))
                self._http_count = http_count
                self._log(f"共捕获 {len(reqs)} 个请求，{len(jss)} 个 JS 脚本，其中 HTTP 明文请求 {http_count} 个")
                result = analyze(reqs, jss, s.url)
                report = format_report(result, s.url)
                if getattr(s, "page_load_failed", False):
                    warn = ("⚠️⚠️⚠️ 页面加载失败 ⚠️⚠️⚠️\n"
                            "目标站点未能正常加载（可能限制外网访问/需要内网/网络不可达），\n"
                            "以下结论基于错误页的少量请求，不可作为测评依据。\n"
                            + "=" * 70 + "\n\n")
                    report = warn + report
                if getattr(self, "_is_http_mode", False):
                    # HTTP 协议专项模式：给报告加 HTTP 通道分析头部
                    header = (
                        "=" * 70 + "\n"
                        "HTTP 协议登录加密分析报告\n"
                        "=" * 70 + "\n"
                        f"分析页面: {s.url}\n"
                        "通道说明: 本次通过 http:// 明文协议抓取，登录数据未经 TLS 保护。\n"
                        + "=" * 70 + "\n\n"
                    )
                    report = header + report
                    self.msg_queue.put(("status", "HTTP 协议分析完成"))
                else:
                    self.msg_queue.put(("status", "分析完成"))
                self.msg_queue.put(("done", (result, report, len(reqs), len(jss))))
                # 分析完成后自动关闭抓包浏览器 —— Dock 图标随之消失，无需手动移除
                try:
                    s.stop()
                    self.session = None
                    self.msg_queue.put(("log", "已自动关闭抓包浏览器"))
                    self.msg_queue.put(("session_closed", ""))
                except Exception:
                    pass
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
        # 动态定位"风险等级"所在行再高亮（结论可能多行，行号不固定）
        risk_line = None
        for i, line in enumerate(summary.split("\n"), start=1):
            if line.startswith("风险等级"):
                risk_line = i
                break
        if risk_line:
            self.summary.tag_add("risk", f"{risk_line}.0", f"{risk_line}.end")
            self.summary.tag_config("risk", foreground=color, font=_font(11, bold=True))
        self.summary.configure(state=tk.DISABLED)

        self.result_text.delete("1.0", tk.END)
        self.result_text.insert(tk.END, report)
        http_count = getattr(self, "_http_count", 0)
        self.count_var.set(f"捕获请求 {nreq} 条 · JS 脚本 {njs} 个 · HTTP 明文 {http_count} 条")


    def on_stop(self) -> None:
        if self.session:
            self.session.stop()
            self.session = None
            self._log("已停止并关闭浏览器")
        self.btn_start.configure(state=tk.NORMAL)
        self.btn_done.configure(state=tk.DISABLED)
        self.btn_stop.configure(state=tk.DISABLED)
        self.status_var.set("已停止")

    def on_http_grab(self) -> None:
        """点击后：用 http:// 协议重新打开页面抓取，生成 HTTP 协议分析报告。"""
        raw = self.url_var.get().strip()
        if not raw:
            messagebox.showwarning("提示", "请先输入登录页面地址。")
            return
        # 构造 http:// 地址
        from urllib.parse import urlparse, urlunparse
        p = urlparse(raw)
        http_url = urlunparse(("http", p.netloc or raw, p.path, p.params, p.query, ""))

        # 停掉可能存在的旧会话
        if self.session is not None:
            try:
                self.session.stop()
            except Exception:
                pass
            self.session = None

        self._is_http_mode = True
        self.url_var.set(http_url)
        self.status_var.set("正在用 HTTP 协议重新打开页面...")
        self.log_text.delete("1.0", tk.END)
        self._log(f"切换到 HTTP 协议抓取: {http_url}")
        self.result_text.delete("1.0", tk.END)
        self.summary.configure(state=tk.NORMAL)
        self.summary.delete("1.0", tk.END)
        self.summary.configure(state=tk.DISABLED)

        def worker():
            try:
                s = LoginCaptureSession(http_url, log_callback=self._log)
                s.start()
                self.session = s
                self.msg_queue.put(("status", "HTTP 页面已打开，请在 Chrome 中登录，完成后点【完成并分析】"))
                self.btn_start.configure(state=tk.DISABLED)
                self.btn_done.configure(state=tk.NORMAL)
                self.btn_stop.configure(state=tk.NORMAL)
            except Exception as e:
                self._log(f"HTTP 抓取启动失败: {e}")
                self.msg_queue.put(("status", f"启动失败: {e}"))

        threading.Thread(target=worker, daemon=True).start()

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
