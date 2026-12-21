#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
CS 客户端加密检测工具 —— 图形界面（跨平台）。

使用流程：
  1. 设置端口（默认 8888），点【启动代理】。
  2. 让 CS 客户端走这个代理：
     - Windows：设置 → 网络和 Internet → 代理 → 手动设置 → 127.0.0.1:8888
     - Linux/国产系统：环境变量 http_proxy=http://127.0.0.1:8888，或系统网络设置里填代理
     - 客户端自己的设置里若有「代理服务器」选项，直接填 127.0.0.1:8888
  3. 在客户端里执行一次登录操作。
  4. 本工具实时列出每条请求及识别出的加密算法。
  5. 可导出结果 (.txt) 或只导出登录相关请求。

不解密 HTTPS：CONNECT 请求只记录域名并标注「HTTPS 加密传输」。
"""

from __future__ import annotations

import os
import platform
from paths import default_save_dir
import queue
import threading
import time
import tkinter as tk
from tkinter import messagebox, ttk, filedialog
from typing import Optional

from proxy import ProxyServer, CapturedRequest

IS_WINDOWS = platform.system() == "Windows"
UI_FONT = ("Microsoft YaHei UI", "Microsoft YaHei", "PingFang SC", "SimHei") if IS_WINDOWS \
    else ("PingFang SC", "Microsoft YaHei UI", "Helvetica")
MONO_FONT = ("Consolas", "Menlo", "Courier New") if IS_WINDOWS \
    else ("Menlo", "Consolas", "Courier New")


def _font(size: int, bold: bool = False, mono: bool = False) -> tuple:
    base = MONO_FONT if mono else UI_FONT
    return (base, size, "bold") if bold else (base, size)


class App:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("传输协议检测工具 - CS 客户端")
        # 按屏幕大小自适应，避免内容超出屏幕导致底部按钮被裁切
        self.root.update_idletasks()
        sw, sh = self.root.winfo_screenwidth(), self.root.winfo_screenheight()
        w = min(1180, max(900, int(sw * 0.72)))
        h = min(940, max(680, int(sh * 0.80)))
        self.root.geometry(f"{w}x{h}")
        self.root.minsize(880, 620)

        self.server: Optional[ProxyServer] = None
        self.msg_queue: queue.Queue = queue.Queue()
        self.rows: list[CapturedRequest] = []

        self._build_ui()
        self.root.after(120, self._drain_queue)

    # ------------------------------------------------------------------ #
    def _build_ui(self) -> None:
        style = ttk.Style()
        style.configure("Title.TLabel", font=_font(16, bold=True))
        style.configure("Sub.TLabel", font=_font(10), foreground="#555")

        main = ttk.Frame(self.root, padding=14)
        main.pack(fill=tk.BOTH, expand=True)

        ttk.Label(main, text="CS 客户端加密检测工具", style="Title.TLabel").pack(anchor=tk.W)
        ttk.Label(main, text="跨平台抓包 · 识别密码加密算法 · 不解密 HTTPS",
                  style="Sub.TLabel").pack(anchor=tk.W, pady=(2, 8))

        # --- 控制区 ---
        ctrl = ttk.LabelFrame(main, text=" ① 代理控制 ", padding=10)
        ctrl.pack(fill=tk.X)

        row = ttk.Frame(ctrl)
        row.pack(fill=tk.X)
        ttk.Label(row, text="监听地址:").pack(side=tk.LEFT)
        self.host_var = tk.StringVar(value="0.0.0.0")
        ttk.Entry(row, textvariable=self.host_var, width=14).pack(side=tk.LEFT, padx=(4, 12))
        ttk.Label(row, text="端口:").pack(side=tk.LEFT)
        self.port_var = tk.StringVar(value="8888")
        ttk.Entry(row, textvariable=self.port_var, width=8).pack(side=tk.LEFT, padx=(4, 12))

        self.btn_ip = ttk.Button(row, text="显示本机IP", command=self.on_show_ip)
        self.btn_ip.pack(side=tk.LEFT, padx=(6, 0))
        self.btn_start = ttk.Button(row, text="启动代理", command=self.on_start)
        self.btn_start.pack(side=tk.LEFT, padx=(6, 0))
        self.btn_stop = ttk.Button(row, text="停止代理", command=self.on_stop, state=tk.DISABLED)
        self.btn_stop.pack(side=tk.LEFT, padx=(6, 0))
        self.btn_clear = ttk.Button(row, text="清空记录", command=self.on_clear)
        self.btn_clear.pack(side=tk.LEFT, padx=(6, 0))

        self.status_var = tk.StringVar(value="就绪（代理未启动）")
        ttk.Label(ctrl, textvariable=self.status_var, font=_font(11, bold=True),
                  foreground="#1a6fb5").pack(anchor=tk.W, pady=(8, 0))

        hint = ("【客户端在同机】代理填 127.0.0.1:8888。\n"
                "【客户端在另一台主机】监听地址保持 0.0.0.0，点【显示本机IP】拿到本机地址，"
                "在目标主机的客户端/系统代理里填「本机IP:8888」（切勿填 127.0.0.1，那指向客户端自己）。"
                "确保两台机器网络互通、防火墙放行 8888 端口。HTTPS 只记录域名不解密。")
        ttk.Label(ctrl, text=hint, style="Sub.TLabel", wraplength=980,
                  justify=tk.LEFT).pack(anchor=tk.W, pady=(6, 0))

        # --- 底部按钮行（先 pack 到底部，保证永远可见，不被上方 expand 区块挤出）---
        btn_row = ttk.Frame(main)
        btn_row.pack(side=tk.BOTTOM, fill=tk.X, pady=(8, 0))
        ttk.Button(btn_row, text="导出全部结果 (.txt)", command=lambda: self.on_export(False)).pack(side=tk.LEFT)
        ttk.Button(btn_row, text="仅导出登录相关 (.txt)", command=lambda: self.on_export(True)).pack(side=tk.LEFT, padx=(6, 0))
        ttk.Button(btn_row, text="保存未识别数据包", command=lambda: self.on_save(True)).pack(side=tk.LEFT, padx=(6, 0))
        ttk.Button(btn_row, text="保存全部数据包", command=lambda: self.on_save(False)).pack(side=tk.LEFT, padx=(6, 0))
        self.save_dir_var = tk.StringVar(value=default_save_dir())
        ttk.Entry(btn_row, textvariable=self.save_dir_var, width=26).pack(side=tk.LEFT, padx=(6, 0))
        self.count_var = tk.StringVar(value="共 0 条")
        ttk.Label(btn_row, textvariable=self.count_var, style="Sub.TLabel").pack(side=tk.RIGHT)
        # --- 结果表 ---
        result = ttk.LabelFrame(main, text=" ② 实时抓取结果 ", padding=10)
        result.pack(fill=tk.BOTH, expand=True, pady=(10, 0))

        columns = ("time", "method", "target", "field", "value", "algo", "conf")
        self.tree = ttk.Treeview(result, columns=columns, show="headings", height=8)
        headings = {
            "time": ("时间", 70), "method": ("方法", 70), "target": ("地址 / 域名", 320),
            "field": ("密码字段", 110), "value": ("密码值(截断)", 180),
            "algo": ("识别算法", 200), "conf": ("置信度", 70),
        }
        for col in columns:
            text, width = headings[col]
            self.tree.heading(col, text=text)
            self.tree.column(col, width=width, anchor=tk.W)
        self.tree.pack(fill=tk.BOTH, expand=True, side=tk.LEFT)

        sb = ttk.Scrollbar(result, orient=tk.VERTICAL, command=self.tree.yview)
        sb.pack(side=tk.RIGHT, fill=tk.Y)
        self.tree.configure(yscrollcommand=sb.set)

        # 详情区
        detail_frame = ttk.LabelFrame(main, text=" ③ 选中请求详情 ", padding=8)
        detail_frame.pack(fill=tk.X, pady=(8, 0))
        self.detail = tk.Text(detail_frame, height=4, wrap=tk.WORD, font=_font(10, mono=True),
                              bg="#fafafa", relief=tk.FLAT)
        _dsb = ttk.Scrollbar(detail_frame, orient=tk.VERTICAL, command=self.detail.yview)
        _dsb.pack(side=tk.RIGHT, fill=tk.Y)
        self.detail.configure(yscrollcommand=_dsb.set)
        self.detail.pack(side=tk.LEFT, fill=tk.X, expand=True)
        self.tree.bind("<<TreeviewSelect>>", self.on_select)


    # ------------------------------------------------------------------ #
    def _log_queue(self, msg: str) -> None:
        self.msg_queue.put(("log", msg))

    def _on_capture(self, rec: CapturedRequest) -> None:
        self.msg_queue.put(("capture", rec))

    def _drain_queue(self) -> None:
        try:
            while True:
                kind, payload = self.msg_queue.get_nowait()
                if kind == "capture":
                    self._add_row(payload)
                elif kind == "status":
                    self.status_var.set(payload)
                elif kind == "log":
                    self.status_var.set(payload)
        except queue.Empty:
            pass
        self.root.after(120, self._drain_queue)

    def _add_row(self, rec: CapturedRequest) -> None:
        self.rows.append(rec)
        val = rec.password_value
        if len(val) > 24:
            val = val[:24] + "..."
        self.tree.insert("", tk.END, iid=str(rec.seq), values=(
            rec.timestamp,
            rec.method,
            rec.url if not rec.is_connect else rec.host,
            rec.password_field,
            val,
            rec.algorithm,
            rec.confidence,
        ))
        self.count_var.set(f"共 {len(self.rows)} 条")

    def on_select(self, event) -> None:
        sel = self.tree.selection()
        if not sel:
            return
        seq = int(sel[0])
        rec = next((r for r in self.rows if r.seq == seq), None)
        if not rec:
            return
        lines = [
            f"时间: {rec.timestamp}",
            f"方法: {rec.method}",
            f"地址: {rec.url}",
            f"主机: {rec.host}",
            f"HTTPS: {'是（不解密）' if rec.is_https else '否'}",
            f"密码字段: {rec.password_field or '（无）'}",
            f"密码值: {rec.password_value or '（无）'}",
            f"识别算法: {rec.algorithm or '（未知）'}",
            f"置信度: {rec.confidence or '（无）'}",
            f"备注: {rec.note or '（无）'}",
            "请求头:",
        ]
        for k, v in rec.headers.items():
            lines.append(f"  {k}: {v}")
        self.detail.delete("1.0", tk.END)
        self.detail.insert(tk.END, "\n".join(lines))

    # ------------------------------------------------------------------ #
    def on_show_ip(self) -> None:
        """显示本机所有网卡 IP，便于在目标主机上填写代理地址。"""
        import socket
        ips = []
        try:
            hostname = socket.gethostname()
            # 方法1：getaddrinfo
            for info in socket.getaddrinfo(hostname, None, socket.AF_INET):
                ip = info[4][0]
                if ip not in ips and not ip.startswith("127."):
                    ips.append(ip)
        except Exception:
            pass
        try:
            # 方法2：UDP 连外部地址获取出口 IP（不真正发包）
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            out_ip = s.getsockname()[0]
            s.close()
            if out_ip not in ips:
                ips.insert(0, out_ip)
        except Exception:
            pass
        if not ips:
            messagebox.showinfo("本机 IP", "未自动获取到 IP，请手动执行 ipconfig / ifconfig 查看。")
            return
        port = self.port_var.get().strip() or "8888"
        text = "本机 IP 地址（在目标主机的客户端代理里填这些地址 + 端口）：\n\n"
        for ip in ips:
            text += f"  http://{ip}:{port}\n"
        text += "\n提示：客户端和本工具需网络互通，且防火墙放行该端口。"
        messagebox.showinfo("本机 IP", text)

    def on_start(self) -> None:
        if self.server is not None:
            messagebox.showinfo("提示", "代理已在运行。")
            return
        host = self.host_var.get().strip() or "127.0.0.1"
        try:
            port = int(self.port_var.get().strip())
        except ValueError:
            messagebox.showwarning("提示", "端口必须是数字。")
            return

        def worker():
            try:
                s = ProxyServer(host=host, port=port,
                                on_capture=self._on_capture, log=self._log_queue)
                s.start()
                self.server = s
                self.btn_start.configure(state=tk.DISABLED)
                self.btn_stop.configure(state=tk.NORMAL)
                self.msg_queue.put(("status", f"代理运行中: {host}:{port} —— 请在客户端执行一次登录"))
            except Exception as e:
                self.msg_queue.put(("status", f"启动失败: {e}"))

        threading.Thread(target=worker, daemon=True).start()

    def on_stop(self) -> None:
        if self.server:
            self.server.stop()
            self.server = None
            self.btn_start.configure(state=tk.NORMAL)
            self.btn_stop.configure(state=tk.DISABLED)
            self.status_var.set("代理已停止")

    def on_clear(self) -> None:
        self.rows.clear()
        for item in self.tree.get_children():
            self.tree.delete(item)
        self.detail.delete("1.0", tk.END)
        self.count_var.set("共 0 条")
        if self.server:
            self.server.clear()

    def on_export(self, login_only: bool) -> None:
        rows = [r for r in self.rows if (r.password_field or r.is_connect)] if login_only else self.rows
        if not rows:
            messagebox.showinfo("提示", "没有可导出的记录。")
            return
        path = filedialog.asksaveasfilename(
            title="导出抓取结果", defaultextension=".txt",
            filetypes=[("文本文件", "*.txt"), ("所有文件", "*.*")],
            initialfilename="CS客户端加密检测.txt")
        if not path:
            return
        lines = ["CS 客户端加密检测结果", "=" * 60, ""]
        for r in rows:
            lines.append(f"[{r.seq}] {r.timestamp} {r.summary()}")
            lines.append(f"    识别算法: {r.algorithm} (置信度: {r.confidence})")
            if r.password_field:
                lines.append(f"    密码字段: {r.password_field} = {r.password_value}")
            if r.note:
                lines.append(f"    备注: {r.note}")
            lines.append("")
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))
        self.status_var.set(f"已导出: {path}")

    def on_save(self, only_unidentified: bool) -> None:
        """保存原始数据包到指定目录，避免无法识别时重复抓包。"""
        from capture_save import save_requests
        if not self.rows:
            messagebox.showinfo("提示", "还没有抓到任何数据。")
            return
        import os
        d = self.save_dir_var.get().strip()
        if not d or not os.path.isdir(d):
            d = filedialog.askdirectory(title="选择保存目录") or ""
            if d:
                self.save_dir_var.set(d)
        if not d:
            return
        out, n = save_requests(self.rows, d, only_unidentified=only_unidentified)
        if n == 0:
            messagebox.showinfo("提示", "没有符合条件的数据包需要保存。")
        else:
            label = "未识别" if only_unidentified else "全部"
            messagebox.showinfo("已保存", f"已保存 {n} 条{label}数据包到:\n{out}")
            self.status_var.set(f"已保存 {n} 条数据包到 {out}")


def main() -> None:
    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
