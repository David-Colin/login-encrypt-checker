#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
加密检测工具 - 统一入口（静态导入版）

特点：
  - 所有子模块静态导入，PyInstaller 100% 可靠打包（无动态 import）
  - 全程单一 Tk 根窗口，选模式原地切换，不闪退
  - 现代化卡片式 UI
"""

import tkinter as tk
from tkinter import ttk, font

# 静态导入（PyInstaller 可静态分析到，全部会被打包）
import web_gui
import cs_gui
import pcap_gui
import live_gui
import mirror_gui
import elevate

# 配色
BG        = "#F4F6FA"
CARD_BG   = "#FFFFFF"
PRIMARY   = "#2563EB"
PRIMARY_H = "#1D4ED8"
TEXT      = "#1F2937"
SUBTEXT   = "#6B7280"
ACCENTS   = ["#2563EB", "#0891B2", "#7C3AED", "#059669", "#D97706"]

MODES = [
    ("web",  "🌐", "网页登录检测",
     "输入网址 → 自动打开 Chrome → 登录后抓取数据包，识别密码加密算法并分析页面 JS。"),
    ("cs",   "🖥️", "CS 客户端检测（代理）",
     "启动本地代理 → 客户端走代理并登录 → 实时识别加密算法（不解密 HTTPS）。"),
    ("pcap", "📁", "抓包文件分析（pcapng / cap）",
     "导入 Wireshark / tcpdump 抓的包，离线识别登录密码算法，支持 Windows netsh 抓包。"),
    ("live", "📡", "实时网卡抓包（免 Wireshark）",
     "直接抓本机网卡并实时识别算法（需管理员/root 权限，无法提权请用代理模式）。"),
    ("mirror", "🔀", "端口镜像监听（A↔B 零侵入）",
     "交换机端口镜像到本机后，被动分析 A(客户端)↔B(服务器) 流量，完全不修改 A/B。"),
]

APP_MAP = {
    "web":  web_gui.App,
    "cs":   cs_gui.App,
    "pcap": pcap_gui.PcapApp,
    "live": live_gui.LiveApp,
    "mirror": mirror_gui.MirrorApp,
}


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("传输协议检测工具")
        # 按屏幕自适应：5 个模式卡片需要足够高度，避免底部文字被裁切
        self.update_idletasks()
        sw, sh = self.winfo_screenwidth(), self.winfo_screenheight()
        w = min(820, max(720, int(sw * 0.55)))
        h = min(960, max(780, int(sh * 0.90)))
        self.geometry(f"{w}x{h}")
        self.minsize(720, 740)
        self.configure(bg=BG)
        # macOS 菜单栏名称：默认取进程名（打包后是 python），强制改成中文应用名
        self._setup_mac_menu()
        # 窗口关闭 / Cmd+Q 时，确保清理所有子工具启动的 Chrome，避免孤儿进程
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        # macOS Cmd+Q 走系统 "quit" 命令，绑定它确保也能触发清理
        try:
            self.createcommand("tk::mac::Quit", self._on_close)
        except Exception:
            pass
        self._center()
        self.show_selector()

    def _setup_mac_menu(self):
        """设置 macOS 菜单栏应用名并构建中文菜单栏。"""
        import platform
        if platform.system() != "Darwin":
            return
        try:
            # 菜单栏左上角的应用名（原为 python）
            self.tk.call("tk", "appname", "传输协议检测工具")
        except Exception:
            pass
        try:
            self.createcommand("tk::mac::ShowAbout", lambda: self._show_about())
        except Exception:
            pass
        try:
            self.createcommand("tk::mac::Quit", self._on_close)
        except Exception:
            pass

        # 自建中文菜单栏，替换 Tk 默认的英文 File/Edit/Window/Help
        try:
            menubar = tk.Menu(self)

            # macOS 会自动在最左侧生成「应用名」菜单（含 关于/隐藏/退出），
            # 这里不再重复添加，避免出现两个同名菜单。

            # ---- 文件 ----
            file_menu = tk.Menu(menubar, tearoff=0)
            file_menu.add_command(label="返回模式选择", command=self.show_selector)
            file_menu.add_separator()
            file_menu.add_command(label="关于本工具", command=self._show_about)
            file_menu.add_separator()
            file_menu.add_command(label="退出", accelerator="⌘Q", command=self._on_close)
            menubar.add_cascade(label="文件", menu=file_menu)

            # ---- 编辑 ----
            edit_menu = tk.Menu(menubar, tearoff=0)
            edit_menu.add_command(label="撤销", accelerator="⌘Z",
                                  command=lambda: self._send_key("<<Undo>>"))
            edit_menu.add_command(label="重做", accelerator="⇧⌘Z",
                                  command=lambda: self._send_key("<<Redo>>"))
            edit_menu.add_separator()
            edit_menu.add_command(label="剪切", accelerator="⌘X",
                                  command=lambda: self._send_key("<<Cut>>"))
            edit_menu.add_command(label="复制", accelerator="⌘C",
                                  command=lambda: self._send_key("<<Copy>>"))
            edit_menu.add_command(label="粘贴", accelerator="⌘V",
                                  command=lambda: self._send_key("<<Paste>>"))
            edit_menu.add_command(label="全选", accelerator="⌘A",
                                  command=lambda: self._send_key("<<SelectAll>>"))
            menubar.add_cascade(label="编辑", menu=edit_menu)

            # ---- 窗口 ----
            win_menu = tk.Menu(menubar, tearoff=0)
            win_menu.add_command(label="最小化", accelerator="⌘M",
                                 command=lambda: self.tk.call("tk::mac::Miniaturize", ""))
            win_menu.add_command(label="缩放", command=lambda: self.tk.call("tk::mac::Zoom", ""))
            win_menu.add_separator()
            win_menu.add_command(label="前置全部窗口",
                                 command=lambda: self.tk.call("tk::mac::RaiseAll"))
            menubar.add_cascade(label="窗口", menu=win_menu)

            # ---- 帮助 ----
            help_menu = tk.Menu(menubar, tearoff=0)
            help_menu.add_command(label="使用说明", command=self._show_help)
            menubar.add_cascade(label="帮助", menu=help_menu)

            self._menubar = menubar  # 必须持有引用，否则被 GC 回收导致菜单消失
            self.configure(menu=menubar)
        except Exception:
            pass

    def _send_key(self, event: str):
        """把编辑菜单命令转发给当前获得焦点的控件。"""
        try:
            w = self.focus_get()
            if w:
                w.event_generate(event)
        except Exception:
            pass

    def _show_help(self):
        from tkinter import messagebox
        messagebox.showinfo(
            "使用说明",
            "五种检测模式：\n\n"
            "1. 网页登录检测 —— 输入网址，自动开 Chrome 抓登录包\n"
            "2. CS 客户端检测（代理）—— 客户端走本机代理\n"
            "3. 抓包文件分析 —— 导入 pcapng/cap 文件\n"
            "4. 实时网卡抓包 —— 直接抓本机网卡（需管理员权限）\n"
            "5. 端口镜像监听 —— 交换机镜像到本机，零侵入分析 A↔B\n\n"
            "所有分析均在本机完成，不上传数据。")

    def _show_about(self):
        from tkinter import messagebox
        messagebox.showinfo(
            "关于 传输协议检测工具",
            "传输协议检测工具\n\n"
            "登录密码加密算法识别 · 支持五种检测模式\n"
            "· 网页登录检测\n"
            "· CS 客户端检测（代理）\n"
            "· 抓包文件分析（pcapng/cap）\n"
            "· 实时网卡抓包\n"
            "· 端口镜像监听（A↔B 零侵入）\n\n"
            "所有分析均在本机完成，不上传任何数据。")

    def _on_close(self):
        """优雅退出：清理抓包浏览器后再销毁窗口。"""
        try:
            import browser
            browser._cleanup_all_on_exit()
        except Exception:
            pass
        try:
            self.destroy()
        except Exception:
            pass

    def _center(self):
        self.update_idletasks()
        w, h = self.winfo_width(), self.winfo_height()
        if w < 100: w, h = 820, 860
        x = (self.winfo_screenwidth() - w) // 2
        y = (self.winfo_screenheight() - h) // 2
        self.geometry(f"{w}x{h}+{x}+{y}")

    def _clear(self):
        # 注意：菜单栏也是 root 的子控件，销毁会导致菜单消失，必须跳过
        for w in self.winfo_children():
            if isinstance(w, tk.Menu):
                continue
            w.destroy()

    def _bind_card_hover(self, card, accent, widgets):
        """整张卡片悬停变色 + 整张卡片可点击。widgets: [(控件, 原背景色), ...]"""
        hover_bg = "#EEF4FF"
        state = {"on": False}

        def apply(on):
            if state["on"] == on:
                return
            state["on"] = on
            for w, normal_bg in widgets:
                try:
                    w.configure(bg=hover_bg if on else normal_bg)
                except Exception:
                    pass
            try:
                card.configure(highlightbackground=accent if on else "#E5E7EB",
                               highlightthickness=2 if on else 1)
            except Exception:
                pass

        def on_enter(e):
            apply(True)

        def on_leave(e):
            # 指针进入子控件时也会触发 leave，需判断指针是否仍在卡片内
            try:
                w = card.winfo_containing(e.x_root, e.y_root)
                if w is not None and str(w).startswith(str(card)):
                    return
            except Exception:
                pass
            apply(False)

        for w, _ in widgets:
            w.bind("<Enter>", on_enter, add="+")
            w.bind("<Leave>", on_leave, add="+")

    def show_selector(self):
        self._clear()
        self.title("传输协议检测工具")
        self.configure(bg=BG)

        # 顶部标题区
        header = tk.Frame(self, bg=BG)
        header.pack(fill=tk.X, padx=32, pady=(28, 6))
        tk.Label(header, text="🔐  传输协议检测工具", font=("Microsoft YaHei UI", 24, "bold"),
                 bg=BG, fg=TEXT).pack(anchor=tk.W)
        tk.Label(header, text="登录密码加密算法识别 · 请选择检测模式",
                 font=("Microsoft YaHei UI", 11), bg=BG, fg=SUBTEXT).pack(anchor=tk.W, pady=(6, 0))

        # 卡片区
        card_frame = tk.Frame(self, bg=BG)
        card_frame.pack(fill=tk.BOTH, expand=True, padx=32, pady=18)

        for i, (key, icon, title, desc) in enumerate(MODES):
            accent = ACCENTS[i % len(ACCENTS)]
            card = tk.Frame(card_frame, bg=CARD_BG, highlightbackground="#E5E7EB",
                            highlightthickness=1, cursor="hand2")
            card.pack(fill=tk.X, pady=7)
            card.bind("<Button-1>", lambda e, m=key: self.launch(m))

            widgets = [(card, CARD_BG)]   # (控件, 原始背景色)

            # 左侧色条
            bar = tk.Frame(card, bg=accent, width=6, cursor="hand2")
            bar.pack(side=tk.LEFT, fill=tk.Y)
            widgets.append((bar, accent))

            inner = tk.Frame(card, bg=CARD_BG, cursor="hand2")
            inner.pack(fill=tk.BOTH, expand=True, padx=16, pady=12)
            widgets.append((inner, CARD_BG))

            title_row = tk.Frame(inner, bg=CARD_BG, cursor="hand2")
            title_row.pack(fill=tk.X)
            widgets.append((title_row, CARD_BG))

            t_lbl = tk.Label(title_row, text=f"{icon}  {title}", font=("Microsoft YaHei UI", 14, "bold"),
                             bg=CARD_BG, fg=TEXT, cursor="hand2")
            t_lbl.pack(side=tk.LEFT)
            widgets.append((t_lbl, CARD_BG))

            btn = tk.Label(title_row, text="选择 →", font=("Microsoft YaHei UI", 10, "bold"),
                           bg=CARD_BG, fg=accent, cursor="hand2")
            btn.pack(side=tk.RIGHT)
            widgets.append((btn, CARD_BG))

            d_lbl = tk.Label(inner, text=desc, font=("Microsoft YaHei UI", 9), bg=CARD_BG,
                             fg=SUBTEXT, wraplength=620, justify=tk.LEFT, cursor="hand2")
            d_lbl.pack(anchor=tk.W, pady=(6, 0))
            widgets.append((d_lbl, CARD_BG))

            # 整张卡片（含所有子控件）都可点击
            for w, _ in widgets:
                w.bind("<Button-1>", lambda e, m=key: self.launch(m), add="+")

            self._bind_card_hover(card, accent, widgets)

        # 底部说明
        tk.Label(self, text="💡 所有分析均在本机完成，不上传任何数据  ·  HTTPS 不解密",
                 font=("Microsoft YaHei UI", 9), bg=BG, fg=SUBTEXT).pack(side=tk.BOTTOM, pady=14)

    def launch(self, mode: str):
        title = next(t for k, _, t, _ in MODES if k == mode)
        self._clear()
        self.title(f"传输协议检测工具 - {title}")
        self.configure(bg=BG)
        try:
            AppClass = APP_MAP[mode]
            AppClass(self)   # 复用同一个 root，原地构建工具界面
            # 右上角浮一个"返回模式选择"按钮，覆盖所有模式（不干扰子工具布局）
            back = tk.Button(self, text="← 返回", command=self.show_selector,
                             font=("Microsoft YaHei UI", 9), bg="#E5E7EB",
                             activebackground="#D1D5DB", relief=tk.FLAT, padx=8)
            back.place(relx=1.0, rely=0.0, anchor="ne", x=-10, y=8)
            back.lift()
        except Exception as e:
            # 出错时显示错误信息而不是空白窗口
            tk.Label(self, text=f"加载失败：{e}", font=("Microsoft YaHei UI", 12),
                     bg=BG, fg="#DC2626").pack(pady=40)
            tk.Button(self, text="返回模式选择", command=self.show_selector,
                      font=("Microsoft YaHei UI", 10)).pack()


def main():
    app = App()
    # 提权重启后直接进入实时抓包模式
    try:
        mode = elevate.consume_elevated_flag()
        if mode in APP_MAP:
            app.launch(mode)
    except Exception:
        pass
    app.mainloop()


if __name__ == "__main__":
    main()
