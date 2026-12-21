#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""实时网卡抓包图形界面（免 Wireshark）。"""

import platform
from paths import default_save_dir
import queue
import threading
import tkinter as tk
from tkinter import ttk, messagebox, filedialog

from live_capture import LiveCapture, check_permission
from pcap_analyzer import format_report

IS_WINDOWS = platform.system() == "Windows"
UI_FONT = ("Microsoft YaHei UI", "Microsoft YaHei", "PingFang SC", "SimHei") if IS_WINDOWS \
    else ("PingFang SC", "Microsoft YaHei UI", "Helvetica")
MONO_FONT = ("Consolas", "Menlo", "Courier New") if IS_WINDOWS \
    else ("Menlo", "Consolas", "Courier New")


def _font(size, bold=False, mono=False):
    base = MONO_FONT if mono else UI_FONT
    return (base, size, "bold") if bold else (base, size)


class LiveApp:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("实时网卡抓包 - 登录加密识别（免 Wireshark）")
        self.root.geometry("1080x860")
        self.root.minsize(900, 720)
        self.msg_queue = queue.Queue()
        self.capture: LiveCapture = None
        self.rows = []
        self._build_ui()
        self.root.after(120, self._drain)
        # 启动时后台检查权限
        threading.Thread(target=self._check_perm, daemon=True).start()

    def _build_ui(self):
        main = ttk.Frame(self.root, padding=14)
        main.pack(fill=tk.BOTH, expand=True)

        ttk.Label(main, text="实时网卡抓包", font=_font(16, bold=True)).pack(anchor=tk.W)
        ttk.Label(main, text="直接抓本机网卡并实时识别登录加密算法，无需 Wireshark",
                  font=_font(10), foreground="#555").pack(anchor=tk.W, pady=(2, 8))

        ctrl = ttk.LabelFrame(main, text=" ① 抓包控制 ", padding=10)
        ctrl.pack(fill=tk.X)
        row = ttk.Frame(ctrl)
        row.pack(fill=tk.X)
        ttk.Label(row, text="网卡(可选):").pack(side=tk.LEFT)
        self.iface_var = tk.StringVar(value="")
        ttk.Entry(row, textvariable=self.iface_var, width=22).pack(side=tk.LEFT, padx=(4, 12))
        self.btn_start = ttk.Button(row, text="开始抓包", command=self.on_start)
        self.btn_start.pack(side=tk.LEFT)
        self.btn_stop = ttk.Button(row, text="停止并出结果", command=self.on_stop, state=tk.DISABLED)
        self.btn_stop.pack(side=tk.LEFT, padx=(6, 0))
        self.btn_elevate = ttk.Button(row, text="⬆ 以管理员权限重启", command=self.on_elevate)
        self.btn_elevate.pack(side=tk.LEFT, padx=(6, 0))

        self.status = tk.StringVar(value="正在检查抓包权限...")
        ttk.Label(ctrl, textvariable=self.status, font=_font(11, bold=True),
                  foreground="#1a6fb5").pack(anchor=tk.W, pady=(6, 0))

        perm_hint = ("权限说明：macOS/Linux 需 sudo 运行；Windows 需管理员身份 + Npcap 驱动。"
                     "若无法提权，请改用「CS 客户端检测（代理）」模式，无需权限。")
        ttk.Label(ctrl, text=perm_hint, font=_font(9), foreground="#888", wraplength=950).pack(anchor=tk.W, pady=(4, 0))

        result = ttk.LabelFrame(main, text=" ② 实时识别结果 ", padding=10)
        result.pack(fill=tk.BOTH, expand=True, pady=(10, 0))
        cols = ("seq", "method", "url", "field", "value", "algo")
        self.tree = ttk.Treeview(result, columns=cols, show="headings", height=9)
        heads = {"seq": ("#", 40), "method": ("方法", 60), "url": ("地址", 280),
                 "field": ("密码字段", 95), "value": ("密码值", 140), "algo": ("识别算法", 300)}
        for c in cols:
            t, w = heads[c]
            self.tree.heading(c, text=t)
            self.tree.column(c, width=w, anchor=tk.W)
        self.tree.pack(fill=tk.BOTH, expand=True, side=tk.LEFT)
        sb = ttk.Scrollbar(result, command=self.tree.yview)
        sb.pack(side=tk.RIGHT, fill=tk.Y)
        self.tree.configure(yscrollcommand=sb.set)

        detail = ttk.LabelFrame(main, text=" ③ 报告 ", padding=8)
        detail.pack(fill=tk.X, pady=(8, 0))
        self.detail = tk.Text(detail, height=5, wrap=tk.WORD, font=_font(10, mono=True), bg="#fafafa")
        self.detail.pack(fill=tk.X)

        bar = ttk.Frame(main)
        bar.pack(fill=tk.X, pady=(8, 0))
        ttk.Button(bar, text="导出报告 (.txt)", command=self.on_export).pack(side=tk.LEFT)
        ttk.Button(bar, text="保存未识别数据包", command=lambda: self.on_save(True)).pack(side=tk.LEFT, padx=(6, 0))
        ttk.Button(bar, text="保存全部数据包", command=lambda: self.on_save(False)).pack(side=tk.LEFT, padx=(6, 0))
        self.save_dir_var = tk.StringVar(value=default_save_dir())
        ttk.Entry(bar, textvariable=self.save_dir_var, width=26).pack(side=tk.LEFT, padx=(6, 0))
        self.count = tk.StringVar(value="共 0 条")
        ttk.Label(bar, textvariable=self.count, font=_font(10), foreground="#555").pack(side=tk.RIGHT)

    def _drain(self):
        try:
            while True:
                kind, payload = self.msg_queue.get_nowait()
                if kind == "status":
                    self.status.set(payload)
                elif kind == "capture":
                    self._add_row(payload)
                elif kind == "log":
                    self.status.set(payload)
                elif kind == "done":
                    self.detail.delete("1.0", tk.END)
                    self.detail.insert(tk.END, payload)
        except queue.Empty:
            pass
        self.root.after(120, self._drain)

    def _check_perm(self):
        from elevate import is_admin
        ok, info = check_permission()
        if is_admin():
            self.msg_queue.put(("status", "已具备管理员权限，可开始抓包"))
            self.msg_queue.put(("admin_ok", ""))
        else:
            self.msg_queue.put(("status", "权限不足：" + info.split("\n")[0] + "（可点【以管理员权限重启】）"))

    def on_elevate(self):
        """关闭当前 app，以管理员/root 权限重新启动并直接进入本模式。"""
        import elevate
        if elevate.is_admin():
            messagebox.showinfo("提示", "当前已是管理员权限，无需重启。")
            return
        ans = messagebox.askyesno(
            "提权重启",
            "将关闭当前程序，并以管理员/root 权限重新启动后直接进入实时抓包模式。\n"
            "macOS 会弹出系统密码框，Windows 会弹出 UAC 确认。是否继续？")
        if not ans:
            return
        ok = elevate.elevate_and_restart()
        if ok:
            self.msg_queue.put(("status", "正在以管理员权限重启..."))
            # 延迟关闭当前 app，给新进程启动时间
            self.root.after(800, self._quit_app)
        else:
            messagebox.showerror("失败", "自动提权失败。请手动以管理员身份运行本程序。")

    def _quit_app(self):
        """退出当前 app（清理抓包浏览器后）。"""
        try:
            if self.capture:
                self.capture.stop()
        except Exception:
            pass
        try:
            import browser
            browser._cleanup_all_on_exit()
        except Exception:
            pass
        try:
            self.root.destroy()
        except Exception:
            pass

    def _add_row(self, r):
        self.rows.append(r)
        val = r.password_value
        if len(val) > 26:
            val = val[:26] + "..."
        self.tree.insert("", tk.END, iid=str(r.seq), values=(
            r.seq, r.method, r.url, r.password_field, val, r.algorithm))
        self.count.set(f"共 {len(self.rows)} 条")

    def on_start(self):
        if self.capture:
            messagebox.showinfo("提示", "抓包已在进行中。")
            return
        iface = self.iface_var.get().strip() or None
        cap = LiveCapture(iface=iface,
                          on_result=lambda r: self.msg_queue.put(("capture", r)),
                          log=lambda m: self.msg_queue.put(("log", m)))
        try:
            cap.start()
            self.capture = cap
            self.btn_start.config(state=tk.DISABLED)
            self.btn_stop.config(state=tk.NORMAL)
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
        stats = {"total_packets": 0, "tcp_streams": 0, "http_requests": len(results),
                 "https_hosts": []}
        report = format_report(results, stats, "实时网卡抓包")
        self.msg_queue.put(("done", report))
        self.msg_queue.put(("status", f"抓包已停止，共识别 {len(results)} 条"))

    def on_export(self):
        text = self.detail.get("1.0", tk.END)
        if not text.strip():
            messagebox.showinfo("提示", "先停止抓包生成报告后再导出。")
            return
        p = filedialog.asksaveasfilename(title="导出报告", defaultextension=".txt",
                                         filetypes=[("文本文件", "*.txt")])
        if p:
            with open(p, "w", encoding="utf-8") as f:
                f.write(text)

    def on_save(self, only_unidentified: bool) -> None:
        from capture_save import save_requests
        import os
        if not self.rows:
            messagebox.showinfo("提示", "还没有抓到数据。")
            return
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


def main():
    root = tk.Tk()
    LiveApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
