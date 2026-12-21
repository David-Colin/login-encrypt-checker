#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
提权重启工具：关闭当前 app，以管理员/root 权限重新启动，并直接进入实时抓包模式。

跨平台：
  - macOS: osascript "do shell script ... with administrator privileges"（弹系统密码框）
  - Windows: PowerShell Start-Process -Verb RunAs（弹 UAC）
  - Linux: pkexec / gksu / sudo（弹图形密码框）

实现方式：写一个标记文件记录"提权重启后直接进入 live 模式"，然后启动新进程并退出当前进程。
"""

from __future__ import annotations

import os
import platform
import subprocess
import sys
import tempfile

IS_WINDOWS = platform.system() == "Windows"
IS_MAC = platform.system() == "Darwin"

# 标记文件：提权重启后主程序读取，直接进入 live 模式
FLAG_FILE = os.path.join(tempfile.gettempdir(), "transport_checker_elevated_live.flag")


def set_elevated_flag(mode: str = "live"):
    """写入标记：记录提权重启后应直接进入哪个模式（live / mirror）。"""
    try:
        with open(FLAG_FILE, "w", encoding="utf-8") as f:
            f.write(mode or "live")
    except Exception:
        pass


def consume_elevated_flag() -> str:
    """读取并清除标记，返回应直接进入的模式名（无标记返回空串）。"""
    try:
        if os.path.exists(FLAG_FILE):
            with open(FLAG_FILE, encoding="utf-8") as f:
                m = f.read().strip() or "live"
            os.remove(FLAG_FILE)
            return m
    except Exception:
        pass
    return ""


def is_admin() -> bool:
    """判断当前是否已具备管理员权限。"""
    try:
        if IS_WINDOWS:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except Exception:
        return False


def get_exe_command() -> tuple:
    """
    返回 (可执行路径, 参数列表)。
    PyInstaller 打包后 sys.executable 就是 .app 内的可执行文件或 exe。
    """
    exe = sys.executable
    # 开发环境下 sys.executable 是 python，需要带上 main.py
    args = []
    if not getattr(sys, "frozen", False):
        main_py = os.path.join(os.path.dirname(os.path.abspath(__file__)), "main.py")
        args = [main_py]
    return exe, args


def get_app_bundle() -> str:
    """macOS: 从 .app 内的可执行文件反推出 .app 包路径。"""
    exe = sys.executable
    # .../XXX.app/Contents/MacOS/XXX  →  .../XXX.app
    parts = exe.split(os.sep)
    if "Contents" in parts:
        idx = parts.index("Contents")
        # parts[:idx] 形如 ['', '...', '传输协议检测工具.app']
        app_path = os.sep.join(parts[:idx])
        if app_path.endswith(".app"):
            return app_path
    return ""


def elevate_and_restart(mode: str = "live") -> bool:
    """
    提权重启。成功发起返回 True（调用方应随后退出当前 app），失败返回 False。
    mode: 重启后直接进入的模式名（"live" 或 "mirror"）
    """
    set_elevated_flag(mode)
    exe, args = get_exe_command()

    # 把所有参数用引号包好
    def q(s):
        return f'"{s}"' if " " in s or not IS_WINDOWS else s

    cmd_str = " ".join([q(exe)] + [q(a) for a in args])

    try:
        if IS_MAC:
            # macOS: TCC(隐私与安全) 会拦截从 Documents/Desktop/Downloads 启动的 app。
            # 若 app 在这些受保护目录，先复制到 /tmp 再提权启动，绕过拦截。
            app_bundle = get_app_bundle()
            launch_exe, launch_args = exe, args
            if app_bundle and os.path.exists(app_bundle):
                protected = any(p in app_bundle for p in ("/Documents/", "/Desktop/", "/Downloads/"))
                if protected:
                    import shutil
                    tmp_app = os.path.join(tempfile.gettempdir(), os.path.basename(app_bundle))
                    try:
                        if os.path.exists(tmp_app):
                            shutil.rmtree(tmp_app)
                        shutil.copytree(app_bundle, tmp_app, symlinks=True)
                        # 用 /tmp 副本内的可执行文件启动
                        rel = os.path.relpath(exe, app_bundle)
                        launch_exe = os.path.join(tmp_app, rel)
                    except Exception:
                        launch_exe = exe
            lc = " ".join([q(launch_exe)] + [q(a) for a in launch_args])
            script = (f'do shell script "nohup {lc} >/tmp/transport_elevated.log 2>&1 &" '
                      f'with administrator privileges')
            subprocess.Popen(["osascript", "-e", script],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return True

        if IS_WINDOWS:
            # Windows: ShellExecuteW "runas" 弹 UAC（最可靠，不依赖 PowerShell 引号规则）
            import ctypes
            params = " ".join(f'"{a}"' if " " in a else a for a in args)
            ret = ctypes.windll.shell32.ShellExecuteW(
                None, "runas", exe, params or None, None, 1)
            return int(ret) > 32   # >32 表示成功

        # Linux: 优先 pkexec（图形密码框），其次 gksu，最后 sudo
        for launcher in ("pkexec", "gksu", "sudo"):
            if subprocess.run(["which", launcher], capture_output=True).returncode == 0:
                subprocess.Popen([launcher, exe] + args,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                return True
    except Exception:
        pass
    return False
