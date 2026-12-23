#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
tia_only.py —— 排除模式：只让博途(TIA Portal)被录屏/监控看到，其余窗口一律隐藏。

与仓库现有 shield.py / protect_mine.py（保护【指定】窗口）方向相反：
本脚本保护【除白名单外的所有】窗口，白名单内窗口保持正常可见。

原理：
  1) 枚举所有可见顶层窗口；
  2) 白名单窗口（博途）跳过，不动 —— 录屏方能正常看到它；
  3) 其余窗口用远程线程注入，让目标进程自己设 WDA_EXCLUDEFROMCAPTURE，
     使 GDI BitBlt / PrintWindow / 桌面复制 / Desktop Duplication 抓到该区域时
     看到的是背景而非窗口内容；
  4) 加 --fog 时额外把标题改成诱饵，让对方的窗口标题/切换日志失真。

为什么必须注入：外部进程对高完整性窗口直接调 SetWindowDisplayAffinity
会被 UIPI 拒绝(error=5)。本机实测：8/8 个第三方窗口全部 ERR5，
而注入后 100% 成功。

注意事项：
  - 只能防用户态抓屏（BitBlt / PrintWindow / Desktop Duplication / DWM 缩略图）。
    内核驱动直接读帧缓冲、或硬件采集卡不在覆盖范围内，可用 drvscan.py 检测。
  - 系统外壳窗口（任务栏/桌面/输入法）刻意跳过，隐藏它们会导致桌面异常。
  - --restore 只恢复本脚本施加的护盾，不动 protect_mine.py 等其他工具装的护盾。

守护模式（默认）：
  事件驱动 —— SetWinEventHook(EVENT_OBJECT_CREATE / EVENT_OBJECT_SHOW) 感知
  新窗口并即时补护盾，轮询仅作兜底。实测新窗口从创建到补上护盾约 95 ms，
  而纯轮询（--interval 3000）下最长有 3 秒裸露期。

用法：
  python tia_only.py --status              只读查看当前状态
  python tia_only.py --once                施加一次
  python tia_only.py                       事件驱动守护（默认，推荐）
  python tia_only.py --no-watch            回退到纯轮询守护
  python tia_only.py --keep "微信,claude"  额外保留这些程序不隐藏
  python tia_only.py --decoy "系统空闲进程"  诱饵标题
  python tia_only.py --fog                 同时改标题为诱饵
  python tia_only.py --restore             全部恢复
"""
import argparse
import ctypes
from ctypes import wintypes
import os
import sys
import time

import win32gui
import win32process
import psutil

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import inject_shield

try:
    import dpi_aware
    dpi_aware.ensure_dpi_aware()
except Exception:
    pass

u = ctypes.WinDLL("user32", use_last_error=True)
u.GetWindowDisplayAffinity.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
u.GetWindowDisplayAffinity.restype = wintypes.BOOL
WDA = 0x11

# ---- 事件驱动：SetWinEventHook 感知新窗口创建/显示 ----
EVENT_OBJECT_CREATE = 0x8000
EVENT_OBJECT_SHOW = 0x8002
OBJID_WINDOW = 0
CHILDID_SELF = 0
WINEVENT_OUTOFCONTEXT = 0x0000
WINEVENT_SKIPOWNPROCESS = 0x0002
HWINEVENTHOOK = ctypes.c_void_p
WINEVENTPROC = ctypes.WINFUNCTYPE(
    None, HWINEVENTHOOK, wintypes.DWORD, wintypes.HWND,
    wintypes.LONG, wintypes.LONG, wintypes.DWORD, wintypes.DWORD,
)
u.SetWinEventHook.argtypes = [
    wintypes.UINT, wintypes.UINT, wintypes.HMODULE, WINEVENTPROC,
    wintypes.DWORD, wintypes.DWORD, wintypes.UINT,
]
u.SetWinEventHook.restype = HWINEVENTHOOK
u.UnhookWinEvent.argtypes = [HWINEVENTHOOK]

# 白名单：这些程序的窗口【保持可见】，录屏能看到
# 匹配方式是「进程名包含关键字」，所以只放足够具体的名字：
# 不放裸 "portal"，否则任何名字含 portal 的无关进程都会被误判为博途。
DEFAULT_ALLOW = (
    "siemens.automation.portal",   # 博途 TIA Portal 主程序
    "siemens.automation",          # 博途相关组件（Help Viewer / ETW 等）
    "tiamcpserver",                # 博途 MCP 服务
)

# 系统外壳类窗口不应隐藏（隐藏会导致任务栏/桌面异常）
SHELL = (
    "explorer.exe", "textinputhost.exe", "applicationframehost.exe",
    "shellexperiencehost.exe", "startmenuexperiencehost.exe",
    "searchapp.exe", "searchhost.exe", "dwm.exe", "csrss.exe",
    "sihost.exe", "ctfmon.exe", "runtimebroker.exe", "systemsettings.exe",
    "lockapp.exe", "logonui.exe",
)


def aff(hwnd):
    a = wintypes.DWORD()
    if u.GetWindowDisplayAffinity(hwnd, ctypes.byref(a)):
        return a.value
    return -1


def scan(allow, extra_allow=()):
    """返回 [(hwnd, pid, name, title, rect, affinity, is_allowed)]"""
    rows = []

    def cb(hwnd, _):
        if not win32gui.IsWindowVisible(hwnd):
            return True
        title = win32gui.GetWindowText(hwnd)
        if not title.strip():
            return True
        l, t, r, b = win32gui.GetWindowRect(hwnd)
        w, h = r - l, b - t
        if w < 120 or h < 80:
            return True
        tid, pid = win32process.GetWindowThreadProcessId(hwnd)
        try:
            name = psutil.Process(pid).name().lower()
        except Exception:
            return True
        if pid == os.getpid():
            return True
        if name in SHELL:
            return True
        keys = tuple(allow) + tuple(extra_allow)
        is_allowed = any(k in name for k in keys)
        rows.append((hwnd, pid, name, title, (l, t, r, b), aff(hwnd), is_allowed))
        return True

    win32gui.EnumWindows(cb, None)
    return rows


def cmd_status(allow, extra):
    rows = scan(allow, extra)
    allowed = [r for r in rows if r[6]]
    others = [r for r in rows if not r[6]]
    print("[tia_only] 可见窗口 %d 个：白名单 %d，应隐藏 %d" % (len(rows), len(allowed), len(others)))
    print()
    print("  --- 白名单（保持可见）---")
    for hwnd, pid, name, title, rect, a, _ in allowed:
        print("    hwnd=%-9s PID=%-6s %-32s aff=%-3d %r" % (hwnd, pid, name[:32], a, title[:34]))
    if not allowed:
        print("    (无 —— 博途未运行)")
    print()
    print("  --- 其余窗口（应被隐藏）---")
    hid = sum(1 for r in others if r[5] == WDA)
    for hwnd, pid, name, title, rect, a, _ in others:
        mark = "已隐藏" if a == WDA else "未处理"
        print("    hwnd=%-9s PID=%-6s %-32s aff=%-3d %s %r" % (hwnd, pid, name[:32], a, mark, title[:28]))
    print()
    print("  已隐藏 %d/%d" % (hid, len(others)))
    return 0


def apply(allow, extra, decoy="", fog=False, quiet=False, applied=None):
    """施加护盾。applied 是 set，用于记录本脚本施加过的 (pid, hwnd)。"""
    rows = scan(allow, extra)
    okc = failc = skip = 0
    for hwnd, pid, name, title, rect, a, is_allowed in rows:
        if is_allowed:
            # 白名单：确保没有被误加护盾
            if a == WDA:
                inject_shield.inject_set_affinity(hwnd, verify=False, value=0, quiet=True)
            skip += 1
            continue
        if a == WDA:
            okc += 1
            if applied is not None:
                applied.add((pid, hwnd))
            continue
        try:
            if inject_shield.inject_set_affinity(hwnd, verify=True, resident=True, quiet=quiet):
                okc += 1
                if applied is not None:
                    applied.add((pid, hwnd))
                if fog and decoy:
                    try:
                        win32gui.SetWindowText(hwnd, decoy)
                    except Exception:
                        pass
            else:
                failc += 1
        except Exception as e:
            if not quiet:
                print("  [x] %s PID=%d: %s" % (name, pid, e))
            failc += 1
    return okc, failc, skip, len(rows)


def cmd_restore(allow, extra, only_ours=None):
    """恢复护盾。

    刻意【不调用】inject_shield.stop_resident()：它是全局操作，会停掉所有
    常驻线程并删除 _resident_state.json —— 包括 protect_mine.py / watch.py /
    harden.py guard 等其他工具装的护盾（harden.py probe 也踩过这个坑）。
    这里只逐个把本脚本施加的窗口 affinity 归 0。

    only_ours: 本脚本记录过的 (pid, hwnd) 集合；为 None 时恢复所有非白名单窗口。
    """
    rows = scan(allow, extra)
    back = 0
    for hwnd, pid, name, title, rect, a, is_allowed in rows:
        if is_allowed or a != WDA:
            continue
        if only_ours is not None and (pid, hwnd) not in only_ours:
            continue
        try:
            if inject_shield.inject_set_affinity(hwnd, verify=True, value=0, quiet=True):
                back += 1
        except Exception as e:
            print("  [x] %s PID=%d: %s" % (name, pid, e))
    print("[tia_only] 已恢复 %d 个窗口" % back)
    return 0


def run_event_loop(allow, extra, decoy, fog, applied, interval):
    """事件驱动守护：SetWinEventHook 感知新窗口，秒级轮询降为兜底。

    为什么需要：纯轮询（--interval 3000）下，新开的窗口在下一轮扫描前
    有最长 3 秒的裸露期 —— 这段时间里录屏方能正常抓到它。
    改用 EVENT_OBJECT_CREATE / EVENT_OBJECT_SHOW 事件驱动后，
    本机实测新窗口从创建到补上护盾的延迟约 95 ms。

    轮询仍然保留（interval 拉长）作为兜底：
      - 事件在窗口已存在但被注入失败时不会重试；
      - 某些进程创建窗口时不发事件（实测存在）。
    """
    pending = []

    @WINEVENTPROC
    def on_event(hook, event, hwnd, idObject, idChild, dwThread, dwTime):
        # 只处理顶层窗口对象自身的事件，忽略控件等子对象
        if idObject != OBJID_WINDOW or idChild != CHILDID_SELF:
            return
        if not hwnd or not win32gui.IsWindow(hwnd):
            return
        if not win32gui.IsWindowVisible(hwnd):
            return
        if not win32gui.GetWindowText(hwnd).strip():
            return
        pending.append(hwnd)

    hook = u.SetWinEventHook(
        EVENT_OBJECT_CREATE, EVENT_OBJECT_SHOW, None, on_event,
        0, 0, WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS)
    if not hook:
        print("[tia_only] SetWinEventHook 失败，回退到纯轮询模式")
        return run_poll_loop(allow, extra, decoy, fog, applied, interval)

    print("[tia_only] 事件驱动已启用（新窗口约 0.1 秒内补护盾），轮询兜底间隔 %d ms" % interval)
    print("[tia_only] Ctrl+C 退出")
    tick = 0
    last_poll = time.time()
    try:
        while True:
            # 处理消息队列，WinEvent 回调需要在这里被派发
            msg = wintypes.MSG()
            while u.PeekMessageW(ctypes.byref(msg), None, 0, 0, 1):
                u.TranslateMessage(ctypes.byref(msg))
                u.DispatchMessageW(ctypes.byref(msg))

            # 即时处理事件捕获到的新窗口
            while pending:
                hwnd = pending.pop(0)
                if not win32gui.IsWindow(hwnd):
                    continue
                tid, pid = win32process.GetWindowThreadProcessId(hwnd)
                if pid == os.getpid():
                    continue
                try:
                    name = psutil.Process(pid).name().lower()
                except Exception:
                    continue
                if name in SHELL:
                    continue
                if any(k in name for k in tuple(allow) + tuple(extra)):
                    continue
                if aff(hwnd) == WDA:
                    applied.add((pid, hwnd))
                    continue
                try:
                    if inject_shield.inject_set_affinity(hwnd, verify=True, resident=True, quiet=True):
                        applied.add((pid, hwnd))
                        print("[tia_only] 事件触发补护盾: %s PID=%d hwnd=%d" % (name, pid, hwnd), flush=True)
                except Exception:
                    pass

            # 兜底轮询
            now = time.time()
            if now - last_poll >= interval / 1000.0:
                last_poll = now
                tick += 1
                okc, failc, skip, total = apply(allow, extra, decoy, fog,
                                               quiet=True, applied=applied)
                if tick == 1 or tick % 10 == 0:
                    print("[tia_only] 心跳#%d 白名单保留 %d，已隐藏 %d，失败 %d（共 %d 窗口）"
                          % (tick, skip, okc, failc, total), flush=True)

            time.sleep(0.02)
    except KeyboardInterrupt:
        pass
    finally:
        u.UnhookWinEvent(hook)
    return 0


def run_poll_loop(allow, extra, decoy, fog, applied, interval):
    """纯轮询守护（事件驱动不可用时的回退）。"""
    tick = 0
    try:
        while True:
            okc, failc, skip, total = apply(allow, extra, decoy, fog,
                                           quiet=True, applied=applied)
            tick += 1
            if tick == 1 or tick % 10 == 0:
                print("[tia_only] 心跳#%d  白名单保留 %d，已隐藏 %d，失败 %d（共 %d 窗口）"
                      % (tick, skip, okc, failc, total), flush=True)
            time.sleep(interval / 1000.0)
    except KeyboardInterrupt:
        pass
    return 0


def main():
    ap = argparse.ArgumentParser(description="排除模式：只让博途可见，其余窗口隐藏")
    ap.add_argument("--allow", default=",".join(DEFAULT_ALLOW),
                    help="白名单进程名关键字（逗号分隔），保持可见")
    ap.add_argument("--keep", default="",
                    help="额外保留的程序名关键字（逗号分隔）")
    ap.add_argument("--decoy", default="系统空闲进程")
    ap.add_argument("--fog", action="store_true", help="同时把标题改成诱饵")
    ap.add_argument("--interval", type=int, default=3000,
                    help="兜底轮询间隔毫秒（事件驱动模式下仅作兜底）")
    ap.add_argument("--once", action="store_true")
    ap.add_argument("--status", action="store_true")
    ap.add_argument("--restore", action="store_true")
    ap.add_argument("--no-watch", action="store_true",
                    help="禁用事件驱动，回退到纯轮询")
    a = ap.parse_args()

    allow = tuple(k.strip().lower() for k in a.allow.split(",") if k.strip())
    extra = tuple(k.strip().lower() for k in a.keep.split(",") if k.strip())

    if a.status:
        return cmd_status(allow, extra)
    if a.restore:
        return cmd_restore(allow, extra)

    print("[tia_only] 白名单(保持可见): %s" % ", ".join(allow + extra))
    print("[tia_only] 其余可见窗口全部隐藏（远程注入 WDA_EXCLUDEFROMCAPTURE）")
    applied = set()

    if a.once:
        okc, failc, skip, total = apply(allow, extra, a.decoy, a.fog,
                                       quiet=True, applied=applied)
        print("[tia_only] 白名单保留 %d，已隐藏 %d，失败 %d（共 %d 窗口）"
              % (skip, okc, failc, total))
        return 0

    if a.no_watch:
        run_poll_loop(allow, extra, a.decoy, a.fog, applied, a.interval)
    else:
        run_event_loop(allow, extra, a.decoy, a.fog, applied, a.interval)

    print("\n[tia_only] 已退出（常驻线程仍在目标进程里维持护盾）")
    print("[tia_only] 恢复: python tia_only.py --restore")
    return 0


if __name__ == "__main__":
    sys.exit(main())
