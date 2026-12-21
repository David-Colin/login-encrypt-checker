#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
交换机端口镜像监听 GUI（方案2）。

在交换机上把 A 主机（客户端）的流量镜像到 C（本机）所连端口后，
选择网卡、填入 A/B 的 IP，即可被动抓取并识别登录加密算法。
完全不修改 A、B 主机。
"""

import platform
from paths import default_save_dir
import queue
import threading
import tkinter as tk
from tkinter import ttk, messagebox, filedialog

from mirror_capture import MirrorCapture, list_interfaces, check_permission
from pcap_analyzer import format_report

IS_WINDOWS = platform.system() == "Windows"
UI_FONT = ("Microsoft YaHei UI", "Microsoft YaHei", "PingFang SC", "SimHei") if IS_WINDOWS \
    else ("PingFang SC", "Microsoft YaHei UI", "Helvetica")
MONO_FONT = ("Consolas", "Menlo", "Courier New") if IS_WINDOWS \
    else ("Menlo", "Consolas", "Courier New")


def _font(size, bold=False, mono=False):
    base = MONO_FONT if mono else UI_FONT
    return (base, size, "bold") if bold else (base, size)


class MirrorApp:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("端口镜像监听 - A↔B 流量分析")
        self.root.update_idletasks()
        sw, sh = self.root.winfo_screenwidth(), self.root.winfo_screenheight()
        w = min(1180, max(900, int(sw * 0.72)))
        h = min(940, max(680, int(sh * 0.80)))
        self.root.geometry(f"{w}x{h}")
        self.root.minsize(880, 620)

        self.capture: MirrorCapture = None
        self.msg_queue = queue.Queue()
        self.rows = []
        self._build_ui()
        self.root.after(120, self._drain)
        threading.Thread(target=self._check_perm, daemon=True).start()

    def _build_ui(self):
        main = ttk.Frame(self.root, padding=14)
        main.pack(fill=tk.BOTH, expand=True)

        ttk.Label(main, text="交换机端口镜像监听", font=_font(16, bold=True)).pack(anchor=tk.W)
        ttk.Label(main, text="A=客户端主机  B=服务器  C=本机。在交换机上把 A 的流量镜像到 C 的端口后，"
                             "本工具被动收包分析，不修改 A/B。",
                  font=_font(10), foreground="#555", wraplength=1000).pack(anchor=tk.W, pady=(2, 8))

        ctrl = ttk.LabelFrame(main, text=" ① 镜像监听控制 ", padding=10)
        ctrl.pack(fill=tk.X)

        # 第一行：网卡 + A/B IP
        r1 = ttk.Frame(ctrl)
        r1.pack(fill=tk.X)
        ttk.Label(r1, text="监听网卡:").pack(side=tk.LEFT)
        self.iface_var = tk.StringVar(value="")
        self.iface_combo = ttk.Combobox(r1, textvariable=self.iface_var, width=18,
                                        values=list_interfaces())
        self.iface_combo.pack(side=tk.LEFT, padx=(4, 12))
        ttk.Label(r1, text="A(客户端)IP:").pack(side=tk.LEFT)
        self.ip_a = tk.StringVar(value="")
        ttk.Entry(r1, textvariable=self.ip_a, width=16).pack(side=tk.LEFT, padx=(4, 12))
        ttk.Label(r1, text="B(服务器)IP:").pack(side=tk.LEFT)
        self.ip_b = tk.StringVar(value="")
        ttk.Entry(r1, textvariable=self.ip_b, width=16).pack(side=tk.LEFT, padx=(4, 12))

        # 第二行：按钮
        r2 = ttk.Frame(ctrl)
        r2.pack(fill=tk.X, pady=(8, 0))
        self.btn_start = ttk.Button(r2, text="开始监听", command=self.on_start)
        self.btn_start.pack(side=tk.LEFT)
        self.btn_stop = ttk.Button(r2, text="停止并出结果", command=self.on_stop, state=tk.DISABLED)
        self.btn_stop.pack(side=tk.LEFT, padx=(6, 0))
        self.btn_elevate = ttk.Button(r2, text="⬆ 以管理员权限重启", command=self.on_elevate)
        self.btn_elevate.pack(side=tk.LEFT, padx=(6, 0))
        ttk.Button(r2, text="刷新网卡", command=self._refresh_ifaces).pack(side=tk.LEFT, padx=(6, 0))

        self.status = tk.StringVar(value="正在检查抓包权限...")
        ttk.Label(ctrl, textvariable=self.status, font=_font(11, bold=True),
                  foreground="#1a6fb5").pack(anchor=tk.W, pady=(6, 0))

        self.stats = tk.StringVar(value="")
        ttk.Label(ctrl, textvariable=self.stats, font=_font(9), foreground="#666").pack(anchor=tk.W, pady=(2, 0))

        hint = ("使用前提：① 交换机已配置端口镜像（SPAN），把 A 的进出流量复制到 C 所连端口；"
                "② 本程序需管理员/root 权限；③ 只读监听，不发包不干扰。"
                "IP 可只填一个（任一端匹配），也可都留空抓全部流量。")
        ttk.Label(ctrl, text=hint, font=_font(9), foreground="#888",
                  wraplength=1050, justify=tk.LEFT).pack(anchor=tk.W, pady=(4, 0))

        # --- 底部按钮行（先 pack 到底部保证可见）---
        bar = ttk.Frame(main)
        bar.pack(side=tk.BOTTOM, fill=tk.X, pady=(8, 0))
        ttk.Button(bar, text="导出报告 (.txt)", command=self.on_export).pack(side=tk.LEFT)
        ttk.Button(bar, text="保存未识别数据包", command=lambda: self.on_save(True)).pack(side=tk.LEFT, padx=(6, 0))
        ttk.Button(bar, text="保存全部数据包", command=lambda: self.on_save(False)).pack(side=tk.LEFT, padx=(6, 0))
        self.save_dir_var = tk.StringVar(value=default_save_dir())
        ttk.Entry(bar, textvariable=self.save_dir_var, width=24).pack(side=tk.LEFT, padx=(6, 0))
        self.count = tk.StringVar(value="共 0 条")
        ttk.Label(bar, textvariable=self.count, font=_font(10), foreground="#555").pack(side=tk.RIGHT)

        # --- 结果表 ---
        result = ttk.LabelFrame(main, text=" ② 识别结果 ", padding=10)
        result.pack(fill=tk.BOTH, expand=True, pady=(10, 0))
        cols = ("seq", "method", "url", "field", "value", "algo")
        self.tree = ttk.Treeview(result, columns=cols, show="headings", height=8)
        heads = {"seq": ("#", 40), "method": ("方法", 60), "url": ("地址", 300),
                 "field": ("密码字段", 100), "value": ("密码值(截断)", 150),
                 "algo": ("识别算法", 280)}
        for c in cols:
            t, w = heads[c]
            self.tree.heading(c, text=t)
            self.tree.column(c, width=w, anchor=tk.W)
        self.tree.pack(fill=tk.BOTH, expand=True, side=tk.LEFT)
        sb = ttk.Scrollbar(result, command=self.tree.yview)
        sb.pack(side=tk.RIGHT, fill=tk.Y)
        self.tree.configure(yscrollcommand=sb.set)

        # --- 报告 ---
        detail = ttk.LabelFrame(main, text=" ③ 报告 ", padding=8)
        detail.pack(fill=tk.X, pady=(8, 0))
        self.detail = tk.Text(detail, height=4, wrap=tk.WORD, font=_font(10, mono=True), bg="#fafafa")
        dsb = ttk.Scrollbar(detail, orient=tk.VERTICAL, command=self.detail.yview)
        dsb.pack(side=tk.RIGHT, fill=tk.Y)
        self.detail.configure(yscrollcommand=dsb.set)
        self.detail.pack(side=tk.LEFT, fill=tk.X, expand=True)

    def _refresh_ifaces(self):
        vals = list_interfaces()
        self.iface_combo.configure(values=vals)
        self.msg_queue.put(("status", f"已刷新网卡列表（{len(vals)} 个）"))

    def _check_perm(self):
        from elevate import is_admin
        ok, info = check_permission()
        if is_admin():
            self.msg_queue.put(("status", "已具备管理员权限，可开始监听"))
        else:
            self.msg_queue.put(("status", "权限不足（点【以管理员权限重启】）"))

    def _drain(self):
        try:
            while True:
                kind, payload = self.msg_queue.get_nowait()
                if kind == "status":
                    self.status.set(payload)
                elif kind == "result":
                    self._add_row(payload)
                elif kind == "stats":
                    self.stats.set(
                        f"收包 {payload['total']} | 匹配 {payload['matched']} | "
                        f"含数据 {payload['http']} | 识别出 {payload['results']} 条 | "
                        f"热点端口 {payload['ports']}")
                elif kind == "log":
                    self.status.set(payload)
                elif kind == "done":
                    self.detail.delete("1.0", tk.END)
                    self.detail.insert(tk.END, payload)
        except queue.Empty:
            pass
        self.root.after(120, self._drain)

    def _add_row(self, r):
        self.rows.append(r)
        val = r.password_value
        if len(val) > 28:
            val = val[:28] + "..."
        self.tree.insert("", tk.END, iid=str(r.seq), values=(
            r.seq, r.method, r.url, r.password_field, val, r.algorithm))
        self.count.set(f"共 {len(self.rows)} 条")

    def on_start(self):
        if self.capture:
            messagebox.showinfo("提示", "监听已在进行中。")
            return
        iface = self.iface_var.get().strip() or None
        cap = MirrorCapture(
            iface=iface,
            host_a=self.ip_a.get().strip(),
            host_b=self.ip_b.get().strip(),
            on_result=lambda r: self.msg_queue.put(("result", r)),
            log=lambda m: self.msg_queue.put(("log", m)),
            on_stats=lambda s: self.msg_queue.put(("stats", s)),
        )
        try:
            cap.start()
            self.capture = cap
            self.btn_start.config(state=tk.DISABLED)
            self.btn_stop.config(state=tk.NORMAL)
            self.msg_queue.put(("status", "监听中 —— 请在 A 主机上执行登录操作"))
        except Exception as e:
            messagebox.showerror("启动失败", str(e))
            self.msg_queue.put(("status", f"启动失败: {e}"))

    def on_stop(self):
        if not self.capture:
            return
        results = self.capture.stop()
        self.capture = None
        self.btn_start.config(state=tk.NORMAL)
        self.btn_stop.config(state=tk.DISABLED)
        stats = {"total_packets": getattr(self, "_total", 0), "tcp_streams": 0,
                 "http_requests": len(results), "https_hosts": []}
        report = format_report(results, stats, "端口镜像监听")
        self.msg_queue.put(("done", report))
        self.msg_queue.put(("status", f"已停止，共识别 {len(results)} 条"))

    def on_elevate(self):
        import elevate
        if elevate.is_admin():
            messagebox.showinfo("提示", "当前已是管理员权限。")
            return
        if not messagebox.askyesno("提权重启",
                                   "将关闭当前程序并以管理员/root 权限重启，直接进入镜像监听模式。继续？"):
            return
        if elevate.elevate_and_restart("mirror"):
            self.root.after(800, self._quit_app)
        else:
            messagebox.showerror("失败", "自动提权失败，请手动以管理员身份运行。")

    def _quit_app(self):
        try:
            if self.capture:
                self.capture.stop()
        except Exception:
            pass
        try:
            self.root.destroy()
        except Exception:
            pass

    def on_export(self):
        text = self.detail.get("1.0", tk.END)
        if not text.strip():
            messagebox.showinfo("提示", "先停止监听生成报告后再导出。")
            return
        p = filedialog.asksaveasfilename(title="导出报告", defaultextension=".txt",
                                         filetypes=[("文本文件", "*.txt")])
        if p:
            with open(p, "w", encoding="utf-8") as f:
                f.write(text)
            self.status.set(f"已导出: {p}")

    def on_save(self, only_unidentified: bool):
        from pcap_save import save_unidentified, save_all
        if not self.rows:
            messagebox.showinfo("提示", "还没有识别到数据。")
            return
        d = self.save_dir_var.get().strip()
        import os
        if not d or not os.path.isdir(d):
            d = filedialog.askdirectory(title="选择保存目录") or ""
            if d:
                self.save_dir_var.set(d)
        if not d:
            return
        fn = save_unidentified if only_unidentified else save_all
        out, n = fn(self.rows, d)
        if n == 0:
            messagebox.showinfo("提示", "没有符合条件的数据包。")
        else:
            messagebox.showinfo("已保存", f"已保存 {n} 条到:\n{out}")


def main():
    root = tk.Tk()
    MirrorApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
