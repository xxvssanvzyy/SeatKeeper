# -*- coding: utf-8 -*-
"""创建桌面、开始菜单和登录启动快捷方式。

用 ctypes 直接调 IShellLink，不依赖 PowerShell / WScript，避免被杀软或策略拦截。
"""
import ctypes
import os
import sys
from ctypes import POINTER, byref, c_void_p, wintypes
from functools import lru_cache

APP_NAME = "萨卡兹哨兵"

ole32 = ctypes.WinDLL("ole32")
shell32 = ctypes.WinDLL("shell32")


class GUID(ctypes.Structure):
    _fields_ = [("Data1", ctypes.c_ulong), ("Data2", ctypes.c_ushort),
                ("Data3", ctypes.c_ushort), ("Data4", ctypes.c_ubyte * 8)]


def guid(d1, d2, d3, tail):
    return GUID(d1, d2, d3, (ctypes.c_ubyte * 8)(*tail))


CLSID_ShellLink = guid(0x00021401, 0, 0, (0xC0, 0, 0, 0, 0, 0, 0, 0x46))
IID_IShellLinkW = guid(0x000214F9, 0, 0, (0xC0, 0, 0, 0, 0, 0, 0, 0x46))
IID_IPersistFile = guid(0x0000010b, 0, 0, (0xC0, 0, 0, 0, 0, 0, 0, 0x46))

CLSCTX_INPROC_SERVER = 1
CSIDL_DESKTOPDIRECTORY = 0x0010
CSIDL_PROGRAMS = 0x0002
CSIDL_STARTUP = 0x0007


def _vcall(obj, idx, argtypes, *args):
    ptr = obj if isinstance(obj, c_void_p) else c_void_p(obj)
    table = ctypes.cast(ptr, POINTER(POINTER(c_void_p)))[0]
    proto = ctypes.WINFUNCTYPE(ctypes.c_long, c_void_p, *argtypes)
    return proto(table[idx])(ptr, *args)


@lru_cache(maxsize=None)
def folder(csidl):
    buf = ctypes.create_unicode_buffer(260)
    if shell32.SHGetFolderPathW(None, csidl, None, 0, buf) != 0:
        return ""
    return buf.value


def make_lnk(lnk_path, target, args, workdir, icon):
    initialized = ole32.CoInitializeEx(None, 0x2)
    if initialized < 0 and initialized != -2147417850:  # RPC_E_CHANGED_MODE
        return False
    p = c_void_p()
    pf = c_void_p()
    try:
        hr = ole32.CoCreateInstance(byref(CLSID_ShellLink), None, CLSCTX_INPROC_SERVER,
                                    byref(IID_IShellLinkW), byref(p))
        if hr != 0 or not p:
            return False
        for slot, value in ((20, target), (11, args), (9, workdir), (7, APP_NAME)):
            if _vcall(p, slot, (wintypes.LPCWSTR,), value) < 0:
                return False
        _vcall(p, 17, (wintypes.LPCWSTR, ctypes.c_int), icon, 0)
        hr = _vcall(p, 0, (POINTER(GUID), POINTER(c_void_p)),
                    byref(IID_IPersistFile), byref(pf))
        if hr != 0 or not pf:
            return False
        return _vcall(pf, 6, (wintypes.LPCWSTR, wintypes.BOOL), lnk_path, True) >= 0
    finally:
        if pf:
            _vcall(pf, 2, ())
        if p:
            _vcall(p, 2, ())
        if initialized >= 0:
            ole32.CoUninitialize()


def startup_paths():
    appdata = os.environ.get("APPDATA") or os.path.expanduser("~")
    legacy = os.path.join(appdata, "Microsoft", "Windows", "Start Menu", "Programs",
                          "Startup", "PhoneSentinel.bat")
    startup = folder(CSIDL_STARTUP) or os.path.dirname(legacy)
    return os.path.join(startup, "PhoneSentinel.lnk"), legacy


def set_startup_link(enable, target, base):
    link, legacy = startup_paths()
    if enable:
        os.makedirs(os.path.dirname(link), exist_ok=True)
        args = '-B "%s" tray' % os.path.join(base, "sentinel.py")
        if not make_lnk(link, target, args, base, os.path.join(base, "icon.ico")):
            raise OSError("无法创建开机启动快捷方式")
    for path in ((legacy,) if enable else (link, legacy)):
        try:
            os.remove(path)
        except FileNotFoundError:
            pass
    return link


def main():
    base = os.path.dirname(os.path.abspath(__file__))
    pyw = os.path.join(base, "runtime", "pythonw.exe")
    script = os.path.join(base, "sentinel.py")
    icon = os.path.join(base, "icon.ico")
    if not os.path.exists(pyw):
        print("找不到 runtime\\pythonw.exe")
        return 1

    args = '-B "%s" tray --open' % script
    made = []

    desk = folder(CSIDL_DESKTOPDIRECTORY)
    if desk:
        lnk = os.path.join(desk, APP_NAME + ".lnk")
        try:
            if make_lnk(lnk, pyw, args, base, icon):
                made.append(lnk)
        except OSError as exc:
            print("桌面快捷方式创建失败:", exc)

    prog = folder(CSIDL_PROGRAMS)
    if prog:
        sub = os.path.join(prog, APP_NAME)
        try:
            os.makedirs(sub, exist_ok=True)
            lnk = os.path.join(sub, APP_NAME + ".lnk")
            if make_lnk(lnk, pyw, args, base, icon):
                made.append(lnk)
        except OSError as exc:
            print("开始菜单快捷方式创建失败:", exc)

    for m in made:
        print("已创建快捷方式:", m)
    if "--migrate-startup" in sys.argv[1:] and any(map(os.path.isfile, startup_paths())):
        try:
            print("已更新开机启动快捷方式:", set_startup_link(True, pyw, base))
        except OSError as exc:
            print("开机启动快捷方式更新失败:", exc)
            return 1
    return 0 if made else 1


if __name__ == "__main__":
    sys.exit(main())
