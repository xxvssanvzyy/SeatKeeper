#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
萨卡兹哨兵 PhoneSentinel
=====================
当随身手机离开当前办公网络（同一 Wi-Fi / 局域网）超过设定时间，
自动点击电脑版微信的「锁定」按钮，把微信锁上。

核心思路
--------
1. 存在性检测：从手机所在网卡核对 ICMP、TCP、mDNS 和主动 ARP 的应答。
2. 安全闸门：复核同一网卡的网络和手机身份，电脑断网或换网时暂停判定。
3. 动作：回放用户自己录制的点击路径（微信 4.x 的锁按钮可能在二级菜单里，
   录制回放比写死坐标更抗版本变化）。

命令
----
  python sentinel.py            启动本地面板（推荐，双击「启动萨卡兹哨兵.bat」同名效果）
  python sentinel.py learn      命令行选择手机
  python sentinel.py calibrate  命令行录制锁定动作
  python sentinel.py run        命令行后台监控（无界面）
  python sentinel.py probe      打印环境探测结果（排查用）
  python sentinel.py selfcheck  一键自检报告（托盘里也有同样的菜单项）
  python sentinel.py test-lock  立即测试一次锁定动作
"""

import argparse
import collections
import ctypes
import json
import os
import re
import socket
import struct
import subprocess
import sys
import threading
import time
from ctypes import wintypes
from datetime import date, datetime, timedelta
from lan_presence import directed_response, fresh_neighbor_mac, reachable_neighbor, route_for, search_hosts
from local_pairing import interfaces as lan_interfaces

APP_NAME = "萨卡兹哨兵"
APP_VERSION = "1.10"
LOCK_LABELS = {"compatible": "锁定微信", "desktop": "锁定电脑桌面"}
SCHEDULE_TIME = re.compile(r"(?:[01][0-9]|2[0-3]):[0-5][0-9]")
SCHEDULE_ID = re.compile(r"[A-Za-z0-9_-]{1,64}")
MAX_SCHEDULES = 10
ACTION_LOCK = threading.Lock()
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.path.join(BASE_DIR, "config.json")
LOG_PATH = os.path.join(BASE_DIR, "sentinel.log")

CREATE_NO_WINDOW = 0x08000000

# ---------------------------------------------------------------- 默认配置

DEFAULTS = {
    "phone": {
        "label": "我的手机",
        "name": "",
        "ip": "",
        "mac": "",
        "history": [],
        "names": {},          # 自定义设备名：{MAC 或 IP: 名字}
    },
    "network": {
        # 只在指定的 Wi-Fi 下才做判定；为空 = 不限
        "ssid": "",
        "bind_ssid": True,
    },
    "detect": {
        "interval": 10,          # 每轮探测间隔（秒）
        "away_seconds": 30,
        "unlock_cooldown": 300,   # 你刚解锁回来后，多少秒内不再自动锁（防手机信号抖动反复锁）      # 手机消失多久后锁定（秒）★ 用户可调
        "ping_timeout_ms": 700,  # 单次 ping 超时
        "rediscover": True,      # 手机换了 IP 时自动重新发现
    },
    "lock": {
        "strategy": "compatible", # compatible / desktop
        "mode": "wechat",        # wechat = 只锁微信；session = 锁 Windows 桌面
        "use_uia": True,         # 优先用 UI Automation 直接调用控件（不模拟鼠标）
        "clicks": [],            # [[dx, dy], ...] 相对微信窗口左下角的偏移（物理像素）
        "cal_dpi": 96,           # 校准时的 DPI
        "wechat_exe": ["weixin.exe", "wechat.exe"],
        "retry": 2,              # 动作失败重试次数
        "retry_interval": 6,
    },
    "maintenance": {"auto_clean": True},
    "schedules": [],
    "action": {
        "pre_lock_delay": 5,     # 锁定前的可取消倒计时（秒），0 = 立即
        "beep": True,
        "muted": False,
    },
}

PHONE_ICON = {True: "●", False: "○"}
PHONE_PROBE_STATUS = {True: "在线", False: "离线", None: "待确认"}


# ---------------------------------------------------------------- 配置读写

def _deep_merge(base, override):
    out = dict(base)
    for k, v in (override or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = v
    return out


def load_config():
    cfg = json.loads(json.dumps(DEFAULTS))
    if os.path.exists(CONFIG_PATH):
        try:
            with open(CONFIG_PATH, "r", encoding="utf-8") as f:
                saved = json.load(f)
                cfg = _deep_merge(cfg, saved)
            cfg["schedules"] = load_schedule_rules(saved)
            cfg.pop("schedule", None)
        except Exception as exc:
            # 以前只 print——pythonw 下没人看得见，紧接着任何一次保存就把
            # 手机绑定彻底覆盖掉。现在留一份坏文件，并在日志里写清楚。
            bad = CONFIG_PATH + ".bad"
            try:
                os.replace(CONFIG_PATH, bad)
                log(f"配置文件读不出来，原件已保留为 {os.path.basename(bad)}，"
                    f"本次先用默认配置（可在里面手动找回绑定）：{exc}", "error")
            except Exception:
                log(f"配置文件读取失败，本次使用默认配置：{exc}", "error")
    old_ui = cfg.get('ui')
    if isinstance(old_ui, dict):
        old_ui.pop('hide_taskbar', None)
        if not old_ui:
            cfg.pop('ui')
    if cfg['lock'].get('strategy') == 'background':
        cfg['lock']['strategy'] = 'desktop'
    elif cfg['lock'].get('mode') == 'session':
        cfg['lock']['strategy'] = 'desktop'
    cfg['lock']['mode'] = 'session' if cfg['lock']['strategy'] == 'desktop' else 'wechat'
    return cfg


CONFIG_WRITE_LOCK = threading.RLock()


def _cfg_lock():
    """改配置时用的互斥锁；HUB 还没建好（命令行早期、单元测试）就用一次性锁。"""
    return HUB.lock if HUB is not None else threading.Lock()
_SETTINGS_LOCK = threading.Lock()
_WEB_SAVE_REVISIONS = collections.OrderedDict()

def save_config(cfg):
    with CONFIG_WRITE_LOCK:
        tmp = CONFIG_PATH + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(cfg, f, ensure_ascii=False, indent=2)
        os.replace(tmp, CONFIG_PATH)


# ---------------------------------------------------------------- 日志 / 状态中心

class Hub:
    def __init__(self, cfg):
        self.cfg = cfg
        self.lock = threading.RLock()
        self.lines = collections.deque(maxlen=400)
        self.status = {
            "phase": "INIT",        # INIT/PRESENT/LEAVING/AWAY/LOCKING/LOCKED/PAUSED/NET_DOWN/WRONG_NET
            "phone": None,          # True/False/None
            "away": 0.0,            # 已离开秒数
            "threshold": cfg["detect"]["away_seconds"],
            "ssid": "",
            "local_ip": "",
            "phone_ip": cfg["phone"]["ip"],
            "wechat": None,
            "countdown": 0,
            "last_lock": 0,
            "paused": False,
            "signal": "",
            "error": "",
            "last_result": "",
            "background_check": None,
        }
        self.stop = threading.Event()
        self.cancel_countdown = threading.Event()
        self.paused = threading.Event()
        self.schedule_preview = {}


HUB = None


def log(msg, level="info"):
    ts = time.strftime("%H:%M:%S")
    line = f"{ts}  {msg}"
    if HUB is not None:
        with HUB.lock:
            HUB.lines.append((level, line))
    try:
        from maintenance import append_log
        append_log(LOG_PATH, time.strftime("%Y-%m-%d ") + line + "\n")
    except Exception:
        pass
    if sys.stdout and not getattr(sys, "frozen", False):
        try:
            print(line, flush=True)
        except Exception:
            pass


def set_status(**kw):
    if HUB is None:
        return
    if 'phase' in kw and kw['phase'] != 'LEAVING':kw.setdefault('away_deadline', 0)
    with HUB.lock:
        HUB.status.update(kw)


def get_status():
    """当前状态快照。HUB 还没建好时返回空字典，让调用方按「未知」处理，
    而不是把只读探测（自检、命令行）连带打死。"""
    if HUB is None:
        return {}
    with HUB.lock:
        return dict(HUB.status)


# ---------------------------------------------------------------- 网络探测

def _console_codec():
    try:
        cp = kernel32.GetConsoleOutputCP()
    except Exception:
        return "gbk"
    if not cp:
        return "gbk"
    return "utf-8" if cp == 65001 else f"cp{cp}"


def _run(cmd, timeout=8):
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=timeout,
                           creationflags=CREATE_NO_WINDOW)
        raw = p.stdout or p.stderr or b""
        # 英文系统的 netsh 输出是 cp1252，硬按 gbk 解会得到乱码 SSID，
        # 于是「绑定 Wi-Fi」永远对不上，保护被悄悄停掉。
        for enc in (_console_codec(), "gbk", "utf-8", "latin-1"):
            try:
                return raw.decode(enc)
            except Exception:
                continue
        return raw.decode("utf-8", "ignore")
    except Exception:
        return ""


def local_ipv4_list():
    from local_pairing import interfaces
    try:
        return list(dict.fromkeys(r['ip'] for r in interfaces()))
    except Exception:
        pass
    ips = []
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if ip not in ips and not ip.startswith("127."):
                ips.append(ip)
    except Exception:
        pass
    return ips


def ping_ok(ip, timeout_ms=700, source=None):
    """ICMP 探测；系统 API 不可用时退回 ping.exe。"""
    try:
        ok, _ttl = icmp_echo(ip, timeout_ms, source)
        return ok
    except Exception:
        pass
    cmd = ["ping", "-4", "-n", "1", "-w", str(int(timeout_ms))]
    if source:
        cmd += ["-S", source]
    try:
        p = subprocess.run(
            [*cmd, ip],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            creationflags=CREATE_NO_WINDOW,
            timeout=max(3.0, timeout_ms / 1000.0 + 2.5),
        )
        return p.returncode == 0 and b'ttl=' in p.stdout.lower()
    except Exception:
        return False


_iphlpapi = ctypes.WinDLL("iphlpapi", use_last_error=True)
_iphlpapi.SendARP.argtypes = (wintypes.ULONG, wintypes.ULONG, ctypes.c_void_p,
                              ctypes.POINTER(wintypes.ULONG))
_iphlpapi.SendARP.restype = wintypes.DWORD


def send_arp(ip, source=None):
    """强制做一次 ARP 解析；返回 MAC（aa-bb-...）或 None。
    设备在线即使不响应 ICMP，ARP 一般也会被网卡回应。"""
    try:
        dest = struct.unpack("<L", socket.inet_aton(ip))[0]
    except Exception:
        return None
    buf = (ctypes.c_ubyte * 8)()
    size = wintypes.ULONG(8)
    try:
        src = struct.unpack("<L", socket.inet_aton(source))[0] if source else 0
        ret = _iphlpapi.SendARP(dest, src, buf, ctypes.byref(size))
    except Exception:
        return None
    if ret != 0 or size.value != 6:
        return None
    return "-".join(f"{buf[i]:02x}" for i in range(6))


# ---------------- 快速探测：系统 ICMP API（不起进程） ----------------

class IP_OPTION_INFORMATION(ctypes.Structure):
    _fields_ = [("Ttl", ctypes.c_ubyte), ("Tos", ctypes.c_ubyte),
                ("Flags", ctypes.c_ubyte), ("OptionsSize", ctypes.c_ubyte),
                ("OptionsData", ctypes.c_uint32)]


class ICMP_ECHO_REPLY(ctypes.Structure):
    _fields_ = [("Address", wintypes.ULONG), ("Status", wintypes.ULONG),
                ("RoundTripTime", wintypes.ULONG), ("DataSize", wintypes.USHORT),
                ("Reserved", wintypes.USHORT), ("Data", ctypes.c_uint32),
                ("Options", IP_OPTION_INFORMATION)]


_icmp = ctypes.WinDLL("icmp.dll", use_last_error=True)
_icmp.IcmpCreateFile.restype = wintypes.HANDLE
_icmp.IcmpCloseHandle.argtypes = (wintypes.HANDLE,)
_icmp.IcmpSendEcho.argtypes = (wintypes.HANDLE, wintypes.ULONG, ctypes.c_void_p,
                               wintypes.WORD, ctypes.POINTER(IP_OPTION_INFORMATION),
                               ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD)
_icmp.IcmpSendEcho.restype = wintypes.DWORD
_iphlpapi.IcmpSendEcho2Ex.argtypes = (wintypes.HANDLE, wintypes.HANDLE, ctypes.c_void_p,
    ctypes.c_void_p, wintypes.ULONG, wintypes.ULONG, ctypes.c_void_p, wintypes.WORD,
    ctypes.POINTER(IP_OPTION_INFORMATION), ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD)
_iphlpapi.IcmpSendEcho2Ex.restype = wintypes.DWORD

def icmp_echo(ip, timeout_ms=400, source=None):
    """返回 (是否通, 应答 TTL)。比 ping.exe 快一个数量级（不起进程、无解析开销）。"""
    try:
        dest = struct.unpack("<L", socket.inet_aton(ip))[0]
        src = struct.unpack("<L", socket.inet_aton(source))[0] if source else 0
    except Exception:
        return False, None
    h = _icmp.IcmpCreateFile()
    if not h or h == wintypes.HANDLE(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    opt = IP_OPTION_INFORMATION()
    opt.Ttl = 128
    reply = ctypes.create_string_buffer(ctypes.sizeof(ICMP_ECHO_REPLY) + 160)
    try:
        args = (b"phone-sentinel", 14, ctypes.byref(opt), reply, ctypes.sizeof(reply), int(timeout_ms))
        if source:
            n = _iphlpapi.IcmpSendEcho2Ex(h, None, None, None, src, dest, *args)
        else:
            n = _icmp.IcmpSendEcho(h, dest, *args)
    finally:
        _icmp.IcmpCloseHandle(h)
    if n == 0:
        return False, None
    r = ctypes.cast(reply, ctypes.POINTER(ICMP_ECHO_REPLY)).contents
    if r.Status != 0:            # 0 = IP_SUCCESS
        return False, None
    return True, int(r.Options.Ttl) or None


class MIB_IPNETROW(ctypes.Structure):
    _fields_ = [("dwIndex", wintypes.DWORD), ("dwPhysAddrLen", wintypes.DWORD),
                ("bPhysAddr", ctypes.c_ubyte * 8), ("dwAddr", wintypes.DWORD),
                ("dwType", wintypes.DWORD)]


_iphlpapi.GetIpNetTable.argtypes = (ctypes.c_void_p, ctypes.POINTER(wintypes.ULONG),
                                    wintypes.BOOL)
_iphlpapi.GetIpNetTable.restype = wintypes.DWORD


def neighbor_table(index=None):
    """直读本机邻居（ARP）缓存，毫秒级返回，不需要 ping。"""
    size = wintypes.ULONG(0)
    _iphlpapi.GetIpNetTable(None, ctypes.byref(size), False)
    if size.value < 8:
        return {}
    buf = ctypes.create_string_buffer(size.value)
    if _iphlpapi.GetIpNetTable(buf, ctypes.byref(size), False) != 0:
        return {}
    count = ctypes.cast(buf, ctypes.POINTER(wintypes.DWORD))[0]
    rows = ctypes.cast(ctypes.addressof(buf) + 4, ctypes.POINTER(MIB_IPNETROW))
    out = {}
    for i in range(count):
        r = rows[i]
        if r.dwPhysAddrLen != 6 or r.dwType == 2 or (index is not None and r.dwIndex != index):
            continue
        mac = "-".join(f"{r.bPhysAddr[j]:02x}" for j in range(6))
        ip = socket.inet_ntoa(struct.pack("<L", r.dwAddr))
        out[ip] = mac
    return out


ARP_RE = re.compile(
    r"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})",
    re.M)


def arp_table():
    out = _run(["arp", "-a"], timeout=6)
    table = {}
    for ip, mac in ARP_RE.findall(out):
        table[ip] = mac.lower()
    return table


try:
    _wlanapi = ctypes.WinDLL("wlanapi", use_last_error=True)
    _wlanapi.WlanOpenHandle.argtypes = (wintypes.DWORD, ctypes.c_void_p,
                                        ctypes.POINTER(wintypes.DWORD),
                                        ctypes.POINTER(wintypes.HANDLE))
    _wlanapi.WlanEnumInterfaces.argtypes = (wintypes.HANDLE, ctypes.c_void_p,
                                            ctypes.POINTER(ctypes.c_void_p))
    _wlanapi.WlanFreeMemory.argtypes = (ctypes.c_void_p,)
    _wlanapi.WlanCloseHandle.argtypes = (wintypes.HANDLE, ctypes.c_void_p)
except OSError:          # 老系统没有 wlanapi.dll，按「问不出来」处理
    _wlanapi = None

_WLAN_CACHE = {"count": None, "at": 0.0}
_WLAN_CACHE_LOCK = threading.Lock()


def get_ssid():
    out = _run(["netsh", "wlan", "show", "interfaces"], timeout=8)
    if not out:
        return None
    m = re.search(r"^\s*SSID\s*:\s*(.+?)\s*$", out, re.M)
    if m:
        return m.group(1).strip()
    return None


def wifi_adapter_count():
    """本机 Wi-Fi 适配器数量：0 = 纯有线机器，None = 问不出来（按未知处理）。

    用 wlanapi 而不是 netsh：netsh 被安全软件拦下、输出被改码页时，
    我们只想知道「有没有无线网卡」，不该因此把保护停掉。"""
    if _wlanapi is None:
        return None
    now = time.monotonic()
    with _WLAN_CACHE_LOCK:
        if _WLAN_CACHE["count"] is not None and now - _WLAN_CACHE["at"] < 300:
            return _WLAN_CACHE["count"]
    count = None
    handle = wintypes.HANDLE()
    version = wintypes.DWORD()
    try:
        if _wlanapi.WlanOpenHandle(2, None, ctypes.byref(version),
                                   ctypes.byref(handle)) == 0:
            try:
                listed = ctypes.c_void_p()
                if _wlanapi.WlanEnumInterfaces(handle, None,
                                               ctypes.byref(listed)) == 0 and listed:
                    try:
                        # WLAN_INTERFACE_INFO_LIST 第一个字段就是 dwNumberOfItems
                        count = int(ctypes.cast(listed,
                                                ctypes.POINTER(wintypes.DWORD))[0])
                    finally:
                        _wlanapi.WlanFreeMemory(listed)
            finally:
                _wlanapi.WlanCloseHandle(handle, None)
    except Exception:
        count = None
    with _WLAN_CACHE_LOCK:
        _WLAN_CACHE["count"] = count
        _WLAN_CACHE["at"] = now
    return count


def default_gateway():
    out = _run(["route", "print", "-4"], timeout=8)
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[0] == "0.0.0.0" and parts[1] == "0.0.0.0":
            if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", parts[2]):
                return parts[2]
    return None


def same_subnet_ip(local_ips, target_ip):
    if not target_ip:
        return local_ips[0] if local_ips else None
    for ip in local_ips:
        if ip.rsplit(".", 1)[0] == target_ip.rsplit(".", 1)[0]:
            return ip
    return local_ips[0] if local_ips else None


def sweep(prefix, timeout_ms=240, workers=128):
    """扫一个网段，顺便把 TTL 收好（TTL 用来区分 Windows 和手机，省掉单独一轮探测）。

    返回 (邻居表, {ip: ttl})。"""
    ips = [f"{prefix}.{i}" for i in range(1, 255)]
    return sweep_hosts(ips, timeout_ms, workers)


def sweep_hosts(ips, timeout_ms=240, workers=96, source=None):
    from concurrent.futures import ThreadPoolExecutor
    ttls = {}

    def one(ip):
        ok, ttl = icmp_echo(ip, timeout_ms, source)
        if ok and ttl:
            ttls[ip] = ttl

    try:
        with ThreadPoolExecutor(max_workers=workers) as ex:
            list(ex.map(one, ips))
    except Exception:
        pass
    return neighbor_table(), ttls


# ---------------------------------------------------------------- Win32 窗口

user32 = ctypes.WinDLL("user32", use_last_error=True)
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

user32.GetAsyncKeyState.argtypes = (ctypes.c_int,)
user32.GetAsyncKeyState.restype = ctypes.c_short
user32.GetCursorPos.argtypes = (ctypes.POINTER(wintypes.POINT),)
user32.SetCursorPos.argtypes = (ctypes.c_int, ctypes.c_int)
user32.SetForegroundWindow.argtypes = (wintypes.HWND,)
user32.ShowWindow.argtypes = (wintypes.HWND, ctypes.c_int)
user32.IsIconic.argtypes = (wintypes.HWND,)
user32.IsWindowVisible.argtypes = (wintypes.HWND,)
user32.GetWindowRect.argtypes = (wintypes.HWND, ctypes.POINTER(wintypes.RECT))
user32.GetWindowThreadProcessId.argtypes = (wintypes.HWND, ctypes.POINTER(wintypes.DWORD))
user32.GetForegroundWindow.restype = wintypes.HWND
user32.GetWindowTextW.argtypes = (wintypes.HWND, wintypes.LPWSTR, ctypes.c_int)
user32.GetWindowTextLengthW.argtypes = (wintypes.HWND,)
user32.mouse_event.argtypes = (wintypes.DWORD, wintypes.DWORD, wintypes.DWORD,
                               wintypes.DWORD, ctypes.c_size_t)

kernel32.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
kernel32.OpenProcess.restype = wintypes.HANDLE
kernel32.CloseHandle.argtypes = (wintypes.HANDLE,)
kernel32.QueryFullProcessImageNameW.argtypes = (
    wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD))

advapi32.OpenProcessToken.argtypes = (wintypes.HANDLE, wintypes.DWORD,
                                      ctypes.POINTER(wintypes.HANDLE))
advapi32.GetTokenInformation.argtypes = (wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p,
                                         wintypes.DWORD, ctypes.POINTER(wintypes.DWORD))
advapi32.GetSidSubAuthorityCount.argtypes = (ctypes.c_void_p,)
advapi32.GetSidSubAuthorityCount.restype = ctypes.POINTER(ctypes.c_ubyte)
advapi32.GetSidSubAuthority.argtypes = (ctypes.c_void_p, wintypes.DWORD)
advapi32.GetSidSubAuthority.restype = ctypes.POINTER(wintypes.DWORD)

kernel32.GlobalAlloc.argtypes = (wintypes.UINT, ctypes.c_size_t)
kernel32.GlobalAlloc.restype = wintypes.HANDLE
kernel32.GlobalLock.argtypes = (wintypes.HANDLE,)
kernel32.GlobalLock.restype = ctypes.c_void_p
kernel32.GlobalUnlock.argtypes = (wintypes.HANDLE,)
kernel32.GlobalFree.argtypes = (wintypes.HANDLE,)
user32.OpenClipboard.argtypes = (wintypes.HWND,)
user32.EmptyClipboard.restype = wintypes.BOOL
user32.SetClipboardData.argtypes = (wintypes.UINT, wintypes.HANDLE)
user32.SetClipboardData.restype = wintypes.HANDLE
user32.MessageBoxW.argtypes = (wintypes.HWND, wintypes.LPCWSTR, wintypes.LPCWSTR,
                               wintypes.UINT)

WNDENUMPROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)


def enable_dpi_awareness():
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)  # system DPI aware
    except Exception:
        try:
            user32.SetProcessDPIAware()
        except Exception:
            pass


def win_text(hwnd):
    n = user32.GetWindowTextLengthW(hwnd)
    if n <= 0:
        return ""
    buf = ctypes.create_unicode_buffer(n + 2)
    user32.GetWindowTextW(hwnd, buf, n + 2)
    return buf.value


_EXE_CACHE = {}
_EXE_CACHE_LOCK = threading.Lock()
_EXE_TTL = 120.0
_EXE_MISS_TTL = 30.0


def _mono():
    return time.monotonic()


def process_image(pid):
    """pid → 进程完整路径。

    必须会过期：Windows 会复用 pid，缓存一辈子就可能把别人的进程当成微信；
    查不到的也记一笔，否则每轮都要对这些 pid 重新 OpenProcess。"""
    now = _mono()
    with _EXE_CACHE_LOCK:
        hit = _EXE_CACHE.get(pid)
        if hit and hit[1] > now:
            return hit[0]
    path = ""
    h = kernel32.OpenProcess(0x1000, False, pid)  # QUERY_LIMITED_INFORMATION
    if h:
        try:
            buf = ctypes.create_unicode_buffer(1024)
            n = wintypes.DWORD(1024)
            if kernel32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(n)):
                path = buf.value
        finally:
            kernel32.CloseHandle(h)
    with _EXE_CACHE_LOCK:
        if len(_EXE_CACHE) > 800:
            _EXE_CACHE.clear()
        _EXE_CACHE[pid] = (path, now + (_EXE_TTL if path else _EXE_MISS_TTL))
    return path


def list_windows():
    res = []

    def _cb(hwnd, _lparam):
        try:
            r = wintypes.RECT()
            if not user32.GetWindowRect(hwnd, ctypes.byref(r)):
                return True
            pid = wintypes.DWORD()
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            cls = ctypes.create_unicode_buffer(256)
            user32.GetClassNameW(hwnd, cls, 256)
            res.append({
                "hwnd": hwnd,
                "pid": pid.value,
                "rect": (r.left, r.top, r.right, r.bottom),
                "visible": bool(user32.IsWindowVisible(hwnd)),
                "iconic": bool(user32.IsIconic(hwnd)),
                "title": win_text(hwnd),
                "class": cls.value,
            })
        except Exception:
            pass
        return True

    user32.EnumWindows(WNDENUMPROC(_cb), 0)
    return res


# 微信主窗口的判据。只靠「进程名 + 窗口尺寸」在别的电脑上会漏，常见三种情况：
#   1. 微信 3.x 用的是自己的类名 WeChatMainWndForPC，不含 QWindowIcon；
#   2. 主窗口收进托盘/最小化时当前矩形只剩 160x28，被尺寸判据刷掉；
#   3. 读不到进程路径（微信以管理员运行、被安全软件保护），进程名判据直接失效。
LEGACY_MAIN_CLASS = "WeChatMainWndForPC"           # 微信 3.x
QT_MAIN_CLASS = re.compile(r"^Qt\d+QWindowIcon$")  # 微信 4.0，类名带 Qt 版本号
WECHAT_TITLES = {"微信", "wechat", "weixin"}
NON_MAIN_CLASS_MARKS = ("trayicon", "messagewindow", "powermessage", "popup",
                        "tooltip", "dropshadow", "savebits", "titleicon")


def wechat_exe_names(cfg):
    names = set(DEFAULTS["lock"]["wechat_exe"])
    names.update(cfg["lock"].get("wechat_exe") or [])
    return {str(n).strip().lower() for n in names if str(n).strip()}


def _window_exe(w):
    if not w.get("pid"):
        return ""
    return os.path.basename(process_image(w["pid"]) or "").lower()


def _is_wechat_main_class(cls):
    return cls == LEGACY_MAIN_CLASS or bool(QT_MAIN_CLASS.match(cls))


def classify_wechat_window(w, exes):
    """是微信主窗口吗？返回 (判据, 类名可信)；不是则 (None, False)。"""
    cls = w.get("class") or ""
    low = cls.lower()
    exe = _window_exe(w)
    if exe not in exes and not _is_wechat_main_class(cls):
        return None, False
    if any(mark in low for mark in NON_MAIN_CLASS_MARKS):
        return None, False
    if cls == LEGACY_MAIN_CLASS:
        return "legacy", True
    if QT_MAIN_CLASS.match(cls):
        # 其他 Qt 程序也用同样的类名，所以还要进程名或标题对得上
        if exe in exes or (w.get("title") or "").strip().lower() in WECHAT_TITLES:
            return "qt", True
        return None, False
    return "exe", False


def find_wechat_window(cfg):
    exes = wechat_exe_names(cfg)
    best = None
    for w in list_windows():
        kind, trusted = classify_wechat_window(w, exes)
        if kind is None:
            continue
        l, t, r, b = w["rect"]
        wd, ht = r - l, b - t
        normal = _normal_rect(w["hwnd"]) or (0, 0, wd, ht)
        if not trusted and max(wd, normal[2]) < 240 and max(ht, normal[3]) < 180:
            continue          # 类名认不出来，尺寸也不像主界面
        live = bool(w["visible"]) and not bool(w["iconic"])
        area = wd * ht if live else 0
        # Qt 程序的所有顶层窗口共用同一个类名，所以标题写着「微信」的才像主界面
        named = (w.get("title") or "").strip().lower() in WECHAT_TITLES
        rank = (2 if live else (1 if w["iconic"] else 0), named, area)
        if best is None or rank > best["rank"]:
            best = dict(w, kind=kind, rank=rank, score=area, size=(wd, ht),
                        normal_size=(normal[2], normal[3]))
    return best


def process_integrity(pid):
    """进程的完整性级别 RID（0x3000=普通，0x4000=管理员）；读不到返回 None。"""
    h = kernel32.OpenProcess(0x1000, False, pid)
    if not h:
        return None
    try:
        token = wintypes.HANDLE()
        if not advapi32.OpenProcessToken(h, 0x0008, ctypes.byref(token)):  # TOKEN_QUERY
            return None
        try:
            size = wintypes.DWORD()
            advapi32.GetTokenInformation(token, 25, None, 0, ctypes.byref(size))
            if not size.value:
                return None
            buf = ctypes.create_string_buffer(size.value)
            if not advapi32.GetTokenInformation(token, 25, buf, size,
                                                ctypes.byref(size)):
                return None
            sid = ctypes.cast(buf, ctypes.POINTER(ctypes.c_void_p)).contents
            if not sid:
                return None
            count = advapi32.GetSidSubAuthorityCount(sid)
            if not count or not count[0]:
                return None
            rid = advapi32.GetSidSubAuthority(sid, count[0] - 1)
            return rid[0] if rid else None
        finally:
            kernel32.CloseHandle(token)
    finally:
        kernel32.CloseHandle(h)


def wechat_diag(cfg=None):
    """把「微信到底在不在、为什么没认出来」一次算清，出问题时日志里能直接看到。"""
    cfg = cfg if cfg is not None else (HUB.cfg if HUB else DEFAULTS)
    exes = wechat_exe_names(cfg)
    win = find_wechat_window(cfg)
    if win:
        mine, theirs = process_integrity(os.getpid()), process_integrity(win["pid"])
        l, t, r, b = win["rect"]
        return {"running": True, "window": True, "kind": win["kind"],
                "pid": win["pid"], "class": win["class"],
                "visible": bool(win["visible"]), "iconic": bool(win["iconic"]),
                "offscreen": _rect_is_offscreen((l, t, r - l, b - t)),
                "elevated": bool(theirs and mine is not None and theirs > mine),
                "windows": []}
    windows, running = [], False
    for w in list_windows():
        exe = _window_exe(w)
        named = (w.get("title") or "").strip().lower() in WECHAT_TITLES
        if exe not in exes and not (named and _is_wechat_main_class(w.get("class") or "")):
            continue
        running = True
        if len(windows) < 6:
            l, t, r, b = w["rect"]
            windows.append(f"{(w.get('class') or '(无类名)')[:28]}"
                           f" {r - l}x{b - t}{'·可见' if w['visible'] else '·隐藏'}")
    return {"running": running, "window": False, "kind": "", "pid": 0,
            "class": "", "visible": False, "iconic": False, "offscreen": False,
            "elevated": False, "windows": windows}


def wechat_missing_message(diag):
    if not diag.get("running"):
        return "未检测到微信进程，请先启动并登录微信。"
    seen = "、".join(diag.get("windows") or []) or "无"
    return f"微信正在运行，但没找到主窗口（现有关联窗口：{seen}）。请从托盘打开一次微信主界面。"


def wechat_diag_line(diag):
    """一行说清微信认没认出来、按什么认的——别人电脑出问题时先看这行。"""
    if diag.get("window"):
        if diag["iconic"] or diag["offscreen"]:
            state = "收在托盘"
        elif diag["visible"]:
            state = "可见"
        else:
            state = "隐藏"
        tail = "，注意它是管理员权限运行" if diag["elevated"] else ""
        return (f"微信自检：已找到主窗口（判据 {diag['kind']}，"
                f"类名 {diag['class'] or '(读不到)'}，{state}{tail}）")
    if diag.get("running"):
        seen = "、".join(diag.get("windows") or []) or "无"
        return f"微信自检：微信正在运行，但没有主窗口（关联窗口：{seen}）"
    return "微信自检：未检测到微信进程"


def current_dpi(hwnd):
    try:
        return float(user32.GetDpiForWindow(hwnd) or 96)
    except Exception:
        try:
            dc = user32.GetDC(0)
            dpi = ctypes.windll.gdi32.GetDeviceCaps(dc, 88)
            user32.ReleaseDC(0, dc)
            return float(dpi or 96)
        except Exception:
            return 96.0


def click_at(x, y):
    user32.SetCursorPos(int(x), int(y))
    time.sleep(0.05)
    user32.mouse_event(0x0002, 0, 0, 0, 0)  # LEFTDOWN
    time.sleep(0.03)
    user32.mouse_event(0x0004, 0, 0, 0, 0)  # LEFTUP


def ensure_visible(hwnd):
    if user32.IsIconic(hwnd) or not user32.IsWindowVisible(hwnd):
        user32.ShowWindow(hwnd, 9)  # SW_RESTORE
        time.sleep(0.7)
        return True
    return False


def key_down(vk):
    return bool(user32.GetAsyncKeyState(vk) & 0x8000)


# ---------------------------------------------------------------- 手机探测

def mac_key(value):
    return (value or '').strip().lower().replace(':', '-')


def phone_link(ip, local_ips):
    if not ip:
        return None
    rows = lan_interfaces()
    if local_ips is not None:
        rows = [row for row in rows if row['ip'] in local_ips]
    return route_for(ip, rows)


def learn_phone_mac(cfg, ip, mac):
    """绑定缺 MAC 时补记本次已确认在线设备的 MAC。没有 MAC 就没有
    「Windows 仍确认可达」兜底，手机换 IP 也找不回来。"""
    mac = mac_key(mac)
    if not mac:
        return
    with _cfg_lock():
        if cfg['phone'].get('ip') == ip and not mac_key(cfg['phone'].get('mac')):
            cfg['phone']['mac'] = mac
            remember_phone(cfg, cfg['phone'].get('name') or ip, ip, mac)
            save_config(cfg)
            log(f'已补记绑定手机的 MAC：{mac}')


def probe_phone(cfg, local_ips=None, *, link=None):
    ip = (cfg['phone'].get('ip') or '').strip()
    if not ip:
        return None, '未设置手机'
    link = link or phone_link(ip, local_ips)
    if not link:
        return None, '无法确认绑定手机所在网段'
    want = mac_key(cfg['phone'].get('mac'))
    timeout = int(cfg['detect'].get('ping_timeout_ms', 700))
    index, source = link.get('index'), link['ip']
    reply = 'ICMP 应答' if ping_ok(ip, timeout, source=source) else ''
    if not reply and reachable_neighbor(ip, index, want):
        return True, 'Windows 仍确认绑定设备可达'
    reply = reply or directed_response(ip, source)
    if reply:
        seen = mac_key(neighbor_table(index).get(ip))
        if not want or seen == want:
            if not want:
                learn_phone_mac(cfg, ip, seen)
            return True, reply
    actual = fresh_neighbor_mac(ip, index, source)
    if actual:
        if want and actual != want:
            return False, '主动 ARP 核实原 IP 已由其他设备应答'
        if not want:
            learn_phone_mac(cfg, ip, actual)
        return True, '主动 ARP 应答'
    if reply or actual is None:
        return None, '暂时无法核实手机身份，已暂停离开判定'
    if not want:
        return None, '手机暂未应答且缺少绑定 MAC，已暂停离开判定'
    return False, 'ICMP、ARP、TCP 和 mDNS 均未收到可确认应答'


def recover_phone_ip(cfg, local_ips, scan=False, *, link=None):
    """Use cached addresses as leads; require a fresh matching ARP reply before binding."""
    original = cfg['phone'].get('ip')
    want = mac_key(cfg['phone'].get('mac'))
    if not original or not want or not cfg['detect'].get('rediscover'):
        return False
    link = link or phone_link(original, local_ips)
    if not link:
        return False
    for attempt in range(2 if scan else 1):
        if attempt:
            sweep_hosts(search_hosts(link['network'], original), source=link['ip'])
        for ip, mac in neighbor_table(link.get('index')).items():
            if ip == original or mac_key(mac) != want or not route_for(ip, [link]):
                continue
            if fresh_neighbor_mac(ip, link.get('index'), link['ip']) != want:
                continue
            with HUB.lock:
                if cfg['phone'].get('ip') != original or mac_key(cfg['phone'].get('mac')) != want:
                    return False
                cfg['phone']['ip'] = ip
                remember_phone(cfg, cfg['phone'].get('name') or ip, ip, want)
                save_config(cfg)
            set_status(phone_ip=ip)
            log(f'已按绑定 MAC 确认手机新地址：{original} → {ip}')
            return True
    return False


def binding_context(cfg):
    return (cfg['phone'].get('ip'), mac_key(cfg['phone'].get('mac')),
            cfg['network'].get('bind_ssid'), cfg['network'].get('ssid'),
            cfg['detect'].get('away_seconds'), cfg['lock'].get('strategy'))


def phone_link_context(link):
    return (link['index'], link['ip'], link['network'], link.get('gateway')) if link else None


def network_state(link):
    """Check connectivity on the same interface used for the phone."""
    if not link:
        return False, "无法确认绑定手机所在网段"
    gw = link.get('gateway')
    if not gw or gw == '0.0.0.0':
        return True, "手机所在网卡已连接（无默认网关）"
    if ping_ok(gw, 900, source=link['ip']):
        return True, f"网关 {gw} 正常"
    if fresh_neighbor_mac(gw, link.get('index'), link['ip']):
        return True, f"网关 {gw} ARP 可达"
    return False, "手机所在网卡无法连接网关"


def check_ssid(cfg):
    """绑定 Wi-Fi 的闸门。"""
    if not cfg["network"].get("bind_ssid"):
        return True, get_ssid() or ""
    ssid = get_ssid()
    want = (cfg["network"].get("ssid") or "").strip()
    if not ssid:
        # 插网线的机器、或 netsh 被安全软件拦住时，SSID 本来就永远读不到。
        # 没有 Wi-Fi 适配器的话，「不在绑定 Wi-Fi」这条暂停理由没有意义，
        # 继续按手机在不在判定；确实有适配器的机器保持保守——
        # 认不出当前网络时宁可不锁，也不要在别人 network 上误锁。
        if not want or wifi_adapter_count() == 0:
            return True, ""
        return False, ""
    if not want:
        return True, ssid
    return ssid == want, ssid


# ---------------------------------------------------------------- 锁定动作

def _post_click(hwnd, screen_x, screen_y, settle=0.1):
    """给目标窗口「发」一次鼠标点击，不移动真实指针、不抢焦点、不动键盘。

    微信是 Qt 自绘界面，菜单项既不给 UIA 的 Invoke 也不给 MSAA 的默认动作，
    但窗口过程仍然正常处理 WM_LBUTTONDOWN/UP——所以直接投递消息就行。
    位置来自无障碍树算出来的坐标，不是录制的固定坐标。"""
    class POINT(ctypes.Structure):
        _fields_ = [("x", ctypes.c_long), ("y", ctypes.c_long)]

    pt = POINT(int(screen_x), int(screen_y))
    if not user32.ScreenToClient(hwnd, ctypes.byref(pt)):
        return False
    lp = ((pt.y & 0xFFFF) << 16) | (pt.x & 0xFFFF)
    user32.PostMessageW(hwnd, 0x0200, 0, lp)          # WM_MOUSEMOVE
    time.sleep(settle)
    user32.PostMessageW(hwnd, 0x0201, 1, lp)          # WM_LBUTTONDOWN
    time.sleep(settle)
    user32.PostMessageW(hwnd, 0x0202, 0, lp)          # WM_LBUTTONUP
    time.sleep(0.05)
    # 收尾：把虚拟鼠标移开并清掉可能残留的捕获状态，
    # 否则微信可能以为自己还被按着，之后手动点击会没反应。
    user32.PostMessageW(hwnd, 0x0200, 0, 0)           # WM_MOUSEMOVE (0,0)
    user32.PostMessageW(hwnd, 0x001F, 0, 0)           # WM_CANCELMODE
    return True


def _post_escape(hwnd):
    """给窗口发 ESC，用消息而不是键盘事件，避免影响你正在输入的东西。"""
    try:
        user32.PostMessageW(hwnd, 0x0100, 0x1B, 1)    # WM_KEYDOWN
        user32.PostMessageW(hwnd, 0x0101, 0x1B, 1)    # WM_KEYUP
    except Exception:
        pass


def _wechat_menu_window(pid):
    """「更多」弹出的菜单是独立顶层窗口：标题 Weixin，类名含 ToolSaveBits。"""
    import uia
    best = None
    for w in uia.enum_windows(pid=pid):
        if not w["visible"]:
            continue
        if "ToolSaveBits" not in w["class"] and "PopupSaveBits" not in w["class"]:
            continue
        if w["rect"][2] < 80 or w["rect"][3] < 80:
            continue
        best = w
    return best


def _tree_texts(app, hwnd, limit=40):
    root = app.from_hwnd(hwnd)
    if not root:
        return []
    return [app.name(e) for e in app.descendants(root) if app.name(e)][:limit]


def _looks_locked(app, pid):
    """必须有明确锁定提示和解锁入口，缺少主界面不代表已锁定。"""
    import uia
    for w in uia.enum_windows(pid=pid):
        if not w["visible"] or not w["class"].startswith("Qt5"):
            continue
        if _wechat_locked(app, w["hwnd"]):
            return True
    return False


def _wechat_locked(app, hwnd):
    from wechat_state import confirmed_locked
    import uia
    root = app.from_hwnd(hwnd)
    if not root:
        return False
    elems = []
    try:
        elems = app.descendants(root)
        rows = [{"name": app.name(e), "aid": app.automation_id(e),
                 "type": app.control_type(e)} for e in [root] + elems]
        return confirmed_locked(rows)
    finally:
        for e in elems:
            uia._release(e)
        uia._release(root)


def _win_rect(hwnd):
    r = wintypes.RECT()
    if not user32.GetWindowRect(hwnd, ctypes.byref(r)):
        return None
    return (r.left, r.top, r.right - r.left, r.bottom - r.top)


def _rect_is_offscreen(rect):
    """微信收进托盘时窗口被挪到 -32000，尺寸也会变成 199x34。"""
    if not rect:
        return True
    left, top, w, h = rect
    return left <= -10000 or top <= -10000 or w < 300 or h < 200


class _POINTL(ctypes.Structure):
    _fields_ = [("x", ctypes.c_long), ("y", ctypes.c_long)]


class _RECTL(ctypes.Structure):
    _fields_ = [("left", ctypes.c_long), ("top", ctypes.c_long),
                ("right", ctypes.c_long), ("bottom", ctypes.c_long)]


class _WINDOWPLACEMENT(ctypes.Structure):
    _fields_ = [("length", wintypes.UINT), ("flags", wintypes.UINT),
                ("showCmd", wintypes.UINT), ("ptMinPosition", _POINTL),
                ("ptMaxPosition", _POINTL), ("rcNormalPosition", _RECTL)]


def _normal_rect(hwnd):
    """窗口「正常状态」下的位置：最小化/收托盘时它仍是有效值，用来原样恢复。"""
    wp = _WINDOWPLACEMENT()
    wp.length = ctypes.sizeof(_WINDOWPLACEMENT)
    if not user32.GetWindowPlacement(hwnd, ctypes.byref(wp)):
        return None
    r = wp.rcNormalPosition
    return (r.left, r.top, r.right - r.left, r.bottom - r.top)


def _restore_window(hwnd):
    """把微信窗口恢复成「真的显示在屏幕上」，并保持你原来的大小和位置。

    踩过的坑：托盘隐藏的窗口坐标停在 -32000，只调 ShowWindow 会让微信
    以为自己已经显示（屏幕上却什么都没有），之后你点托盘图标就被当成
    「隐藏」，表现就是怎么点都没反应。所以必须先把窗口挪回屏幕内。"""
    rect = _win_rect(hwnd)
    if _rect_is_offscreen(rect):
        target = _normal_rect(hwnd)
        if _rect_is_offscreen(target):
            sw = user32.GetSystemMetrics(0)
            sh = user32.GetSystemMetrics(1)
            w, h = min(1000, sw - 200), min(700, sh - 200)
            target = (max(40, (sw - w) // 2), max(40, (sh - h) // 2), w, h)
        wp = _WINDOWPLACEMENT()
        wp.length = ctypes.sizeof(_WINDOWPLACEMENT)
        if user32.GetWindowPlacement(hwnd, ctypes.byref(wp)):
            wp.showCmd = 1                       # SW_SHOWNORMAL
            wp.rcNormalPosition.left = target[0]
            wp.rcNormalPosition.top = target[1]
            wp.rcNormalPosition.right = target[0] + target[2]
            wp.rcNormalPosition.bottom = target[1] + target[3]
            user32.SetWindowPlacement(hwnd, ctypes.byref(wp))
        else:
            user32.SetWindowPos(hwnd, None, target[0], target[1],
                                target[2], target[3], 0x0004 | 0x0010)
    if user32.IsIconic(hwnd):
        user32.ShowWindow(hwnd, 9)               # SW_RESTORE
    else:
        user32.ShowWindow(hwnd, 1)               # SW_SHOWNORMAL
    time.sleep(0.5)
    return _win_rect(hwnd)


def _window_usable(hwnd):
    """窗口是不是真的摆在屏幕上（最小化 / 收在托盘时都不算）。"""
    if user32.IsIconic(hwnd):
        return False
    if not user32.IsWindowVisible(hwnd):
        return False
    return not _rect_is_offscreen(_win_rect(hwnd))


def _capture_state(hwnd):
    """记下窗口当前的状态（位置、正常尺寸、是否最小化/隐藏），操作完还原。"""
    wp = _WINDOWPLACEMENT()
    wp.length = ctypes.sizeof(_WINDOWPLACEMENT)
    user32.GetWindowPlacement(hwnd, ctypes.byref(wp))
    keep = _WINDOWPLACEMENT()
    ctypes.memmove(ctypes.byref(keep), ctypes.byref(wp),
                   ctypes.sizeof(_WINDOWPLACEMENT))
    return {"wp": keep, "visible": bool(user32.IsWindowVisible(hwnd)),
            "iconic": bool(user32.IsIconic(hwnd)), "rect": _win_rect(hwnd)}


def _apply_state(hwnd, st):
    """还原成操作前的样子（该最小化就最小化，该隐藏就隐藏）。"""
    try:
        user32.SetWindowPlacement(hwnd, ctypes.byref(st["wp"]))
        if not st["visible"]:
            user32.ShowWindow(hwnd, 0)
    except Exception:
        pass


def _find_main_window(app, pid):
    """找微信主界面（控件树里有左侧导航栏的那个）。找不到就摆到屏幕外再读。"""
    import uia
    cands = [w for w in uia.enum_windows(pid=pid)
             if w["class"].endswith("QWindowIcon")]
    cands.sort(key=lambda w: -(w["rect"][2] * w["rect"][3]))
    for w in cands:
        root = app.from_hwnd(w["hwnd"])
        if root and app.find(root, aid="MainView.main_tabbar"):
            return w["hwnd"], root

    for w in cands:
        # 不能用当前 rect 判断：收在托盘时它只有 199x34，
        # 真正的尺寸在 WINDOWPLACEMENT.rcNormalPosition 里
        if _rect_is_offscreen(_normal_rect(w["hwnd"])):
            continue
        _restore_window(w["hwnd"])
        user32.ShowWindow(w["hwnd"], 5)          # SW_SHOW，确保真的显示
        # 微信被唤起后要过一会儿才把界面建出来，立刻读控件树会是空的
        for _ in range(12):
            time.sleep(0.2)
            root = app.from_hwnd(w["hwnd"])
            if root and app.find(root, aid="MainView.main_tabbar"):
                return w["hwnd"], root
    return None, None


def _ensure_main_window(app, pid):
    """兼容旧调用：保证窗口在屏幕内可用。"""
    hwnd, root = _find_main_window(app, pid)
    if hwnd and not _window_usable(hwnd):
        _restore_window(hwnd)
    return hwnd, root


def _open_more_menu(app, hwnd, pid):
    """点开左下角「更多」，返回菜单窗口；失败返回 None。"""
    root = app.from_hwnd(hwnd)
    if not root:
        return None
    more = app.find(root, aid="MainView.main_tabbar.tabbar_setting") \
        or app.find_by_name(root, "更多")
    if not more:
        return None
    r = app.rect(more)
    if not r:
        return None
    cx, cy = r[0] + r[2] // 2, r[1] + r[3] // 2

    _post_click(hwnd, cx, cy)
    for i in range(18):                          # 最多等约 2.7 秒
        time.sleep(0.15)
        menu = _wechat_menu_window(pid)
        if menu is not None:
            return menu
        if i == 5:                               # 第一次可能只是激活窗口，补一次
            _post_click(hwnd, cx, cy)
    return None


def _find_menu_item(app, menu_hwnd, text="锁定"):
    root = app.from_hwnd(menu_hwnd)
    if not root:
        return None
    for e in app.descendants(root):
        if app.name(e).strip() in (text, text + "微信"):
            return e
    return None


def _try_lock(app, hwnd, pid, dry_run):
    """打开「更多」并点「锁定」。返回 (ok, msg)。"""
    menu = _wechat_menu_window(pid) or _open_more_menu(app, hwnd, pid)
    if menu is None:
        return False, "「更多」菜单打不开"
    item = _find_menu_item(app, menu["hwnd"], "锁定")
    if item is None:
        names = _tree_texts(app, menu["hwnd"], 12)
        _post_escape(menu["hwnd"])
        return False, f"菜单里没有「锁定」项（读到：{names}）"
    r = app.rect(item)
    if not r:
        _post_escape(menu["hwnd"])
        return False, "读不到「锁定」项的位置"
    if dry_run:
        _post_escape(menu["hwnd"])
        return True, f"[演练] 菜单已打开，已定位「锁定」项 {r}"
    _post_click(menu["hwnd"], r[0] + r[2] // 2, r[1] + r[3] // 2)
    for _ in range(12):
        time.sleep(0.2)
        if _wechat_locked(app, hwnd):
            return True, "已锁定微信"
    return False, "点了「锁定」但微信没有反应"


def wechat_lock_uia(cfg, dry_run=False):
    # Native menu only: no keyboard shortcut or input into the chat editor.
    answer = wechat_request(cfg, probe=dry_run)
    return bool(answer.get("ok")), answer.get("msg") or "子进程没有给出结果"


def snapshot_config(cfg):
    """取一份配置快照再传给子进程：cfg 正被面板/监控线程同时改，
    直接 json.dumps 活字典会抛「dictionary changed size during iteration」。"""
    if HUB is not None and cfg is HUB.cfg:
        with HUB.lock:
            return json.loads(json.dumps(cfg))
    return json.loads(json.dumps(cfg))


def wechat_request(cfg, probe=False):
    """隔离 UIA 调用，避免微信无响应时卡住监控线程。"""
    exe = sys.executable
    if exe.lower().endswith("pythonw.exe"):
        exe = exe[:-11] + "python.exe"
    # 别人电脑上冷启动 + 安全软件逐个扫新进程，光解释器起来就要好几秒，
    # 6 秒的余量会把「其实能锁」误报成「微信操作超时」。
    limit = 25 if probe else 20
    payload = json.dumps({"config": snapshot_config(cfg), "probe": probe})
    proc = None
    try:
        proc = subprocess.run(
            # -X utf8：否则子进程用本机 ANSI 码页读我们 UTF-8 写过去的 stdin，
            # 英文系统的中文 SSID/手机名会变乱码，json 直接解析失败，
            # 明明锁上了却报「后台操作未完成」。
            [exe, "-X", "utf8", os.path.join(BASE_DIR, "menu_lock.py")],
            input=payload,
            capture_output=True, text=True, encoding="utf-8", timeout=limit,
            creationflags=CREATE_NO_WINDOW)
        answer = json.loads(proc.stdout)
        if not isinstance(answer, dict) or not isinstance(answer.get("ok"), bool):
            raise ValueError("后台响应格式错误")
    except subprocess.TimeoutExpired:
        answer = {"ok": False, "code": "timeout",
                  "msg": f"微信操作超过 {limit} 秒，无法确认锁定结果。"}
    except Exception as exc:
        tail = ((proc.stderr or "").strip().splitlines() or [""])[-1] if proc else ""
        answer = {"ok": False, "code": "error",
                  "msg": f"后台操作未完成：{exc}" + (f"（{tail}）" if tail else "")}
    if probe:
        set_status(background_check=dict(answer, checked_at=time.time()))
    return answer


def wechat_lock(cfg, dry_run=False, *, wait_for_action=0):
    if not ACTION_LOCK.acquire(timeout=wait_for_action):
        return False, "已有锁定或检测任务正在执行，请稍后再试。"
    try:
        # Freeze the selected strategy for the entire operation.
        snapshot = snapshot_config(cfg)
        ok, msg = _wechat_lock_impl(snapshot, dry_run)
        if not dry_run:
            set_status(last_result=msg, error="" if ok else msg)
            if ok:
                set_status(last_lock=time.time())
        return ok, msg
    finally:
        ACTION_LOCK.release()


def _wechat_lock_impl(cfg, dry_run=False):
    """按选择操作微信原生菜单，或直接锁定 Windows 桌面。"""
    if cfg["lock"].get("strategy") == "desktop":
        from desktop_lock import execute
        answer = execute(probe=dry_run)
        return answer['ok'], answer['msg']

    return wechat_lock_uia(cfg, dry_run=dry_run)


def do_lock(cfg, dry_run=False, before_retry=None, *, wait_for_action=0):
    ok, msg = False, ""
    retry = max(1, int(cfg["lock"].get("retry", 1)))
    if cfg["lock"].get("strategy") == "desktop":
        retry = 1
    for i in range(retry):
        if i and before_retry is not None and not before_retry():
            return None, "复核条件已变化，取消重试"
        ok, msg = wechat_lock(cfg, dry_run=dry_run, wait_for_action=wait_for_action)
        if ok:
            break
        if i < retry - 1:
            log(f"锁定动作失败：{msg}，{cfg['lock'].get('retry_interval', 5)} 秒后重试")
            time.sleep(int(cfg["lock"].get("retry_interval", 5)))
    return ok, msg


def beep(cfg, times=2):
    try:
        import winsound
        for _ in range(times):
            if cfg["action"].get("muted", False) or not cfg["action"].get("beep", True):
                break
            winsound.Beep(880, 120)
            time.sleep(0.08)
    except Exception:
        pass


# ---------------------------------------------------------------- 录制 / 校准

def record_clicks(cfg, should_stop=None, on_event=None, idle_stop=10.0):
    """录制用户在微信窗口内的点击路径。返回 (clicks, message)。
    Enter 结束；Backspace 撤销上一步；Esc 取消。"""
    def emit(t):
        if on_event:
            on_event(t)

    w = find_wechat_window(cfg)
    if not w:
        return None, wechat_missing_message(wechat_diag(cfg))
    ensure_visible(w["hwnd"])
    w = find_wechat_window(cfg) or w
    left, top, right, bottom = w["rect"]
    dpi = current_dpi(w["hwnd"])

    clicks = []
    prev_btn = key_down(0x01)
    prev_enter = key_down(0x0D)
    prev_back = key_down(0x08)
    time.sleep(0.45)
    last_click = time.time()
    emit("录制中：点击微信左下角的锁定按钮（可多点几步），按 Enter 结束")

    while True:
        if should_stop and should_stop():
            return (clicks or None), "已停止录制"
        if key_down(0x1B):
            return None, "已取消"

        now_enter = key_down(0x0D)
        if now_enter and not prev_enter:
            break
        prev_enter = now_enter

        now_back = key_down(0x08)
        if now_back and not prev_back and clicks:
            clicks.pop()
            emit(f"已撤销一步，剩余 {len(clicks)} 步")
        prev_back = now_back

        now_btn = key_down(0x01)
        if now_btn and not prev_btn:
            pt = wintypes.POINT()
            user32.GetCursorPos(ctypes.byref(pt))
            dx, dy = pt.x - left, bottom - pt.y
            clicks.append([int(dx), int(dy)])
            last_click = time.time()
            emit(f"记录第 {len(clicks)} 步：偏移 ({dx}, {dy})")
        prev_btn = now_btn

        if clicks and time.time() - last_click > idle_stop:
            emit("10 秒无操作，自动结束录制")
            break
        time.sleep(0.02)

    if not clicks:
        return None, "没有录到任何点击"
    cfg["lock"]["clicks"] = clicks
    cfg["lock"]["cal_dpi"] = dpi
    save_config(cfg)
    return clicks, f"已保存 {len(clicks)} 步点击路径（DPI {int(dpi)}）"


# ---------------------------------------------------------------- 监控主循环

def monitor_thread(cfg, dry_run=False):
    """常驻监控。cfg 为共享字典，可被设置面板实时修改。"""
    state = {"away_since": None, "fail_streak": 0, "armed": True,
             "last_scan": None, "locked": False, "last_try": 0.0,
             "unknown_net": False}
    previous_context = None
    last_sample = None
    log("监控启动" + ("（演练模式：不会真正锁定）" if dry_run else ""))
    log(wechat_diag_line(wechat_diag(cfg)))

    while not HUB.stop.is_set():
        try:
            interval = max(3, int(cfg["detect"].get("interval", 10)))
            threshold = max(3, int(cfg["detect"].get("away_seconds", 30)))

            if HUB.paused.is_set():
                state.update(away_since=None,fail_streak=0)
                set_status(phase="PAUSED", phone=None, away=0, paused=True)
                HUB.stop.wait(1.0)
                continue

            ok_ssid, ssid = check_ssid(cfg)
            local_ips = local_ipv4_list()
            route = phone_link(cfg['phone'].get('ip'), local_ips)
            local_ip = route['ip'] if route else next(iter(local_ips), '')
            set_status(ssid=ssid or "", local_ip=local_ip,
                       threshold=threshold, paused=False)

            context = (binding_context(cfg), ssid, phone_link_context(route))
            if context != previous_context:
                state.update(away_since=None, fail_streak=0, last_scan=None)
                previous_context = context
            if not ok_ssid:
                state.update(away_since=None, fail_streak=0, last_scan=None)
                set_status(phase="WRONG_NET", phone=None, away=0, signal="",
                           error=f"当前 Wi-Fi「{ssid}」不是绑定的办公网络" if ssid else "暂时无法核实指定 Wi-Fi，已暂停离开判定")
                HUB.stop.wait(2.0)
                continue

            # 有线机器上 SSID 永远读不到，这件事要说一次，别让日志看起来像没工作
            unknown_net = bool((cfg["network"].get("ssid") or "").strip()) and not ssid
            if unknown_net != state["unknown_net"]:
                state["unknown_net"] = unknown_net
                if unknown_net:
                    log("这台电脑没有 Wi-Fi 适配器（或读不到网络名），"
                        "已改按手机在不在判定，不再因网络名暂停保护")
                else:
                    log("已能读到 Wi-Fi 名称，恢复按绑定网络暂停")

            if not (cfg["phone"].get("ip") or "").strip():
                set_status(phase="NO_PHONE", phone=None, away=0,
                           error="还没选择手机")
                HUB.stop.wait(2.0)
                continue

            net_ok, net_reason = network_state(route)
            if not net_ok:
                state.update(away_since=None, fail_streak=0, last_scan=None)
                set_status(phase="NET_DOWN", phone=None, away=0,
                           signal=net_reason, error=f"{net_reason}，已暂停离开判定")
                HUB.stop.wait(min(3.0, interval))
                continue

            present, signal = probe_phone(cfg, local_ips, link=route)

            sampled = time.monotonic()
            if last_sample is not None and sampled-last_sample > max(20,interval*2+5):
                state.update(away_since=None, fail_streak=0, last_scan=None)
            if present is not True and cfg['detect'].get('rediscover'):
                scan = ((present is None or state['fail_streak'] >= 1) and
                        (state['last_scan'] is None or sampled-state['last_scan'] >= 60))
                if recover_phone_ip(cfg, local_ips, scan=scan, link=route):
                    present, signal = True, '新 IP 与绑定 MAC 已核实'
                if scan:
                    state['last_scan'] = time.monotonic()
            now = time.monotonic()
            last_sample = now
            if present is not True and now-sampled > max(20,interval*2+5):
                state.update(away_since=None, fail_streak=0)

            if present:
                was_away = state["away_since"] is not None
                state["away_since"] = None
                state["fail_streak"] = 0
                if state["locked"]:
                    state["locked"] = False
                    state["armed"] = True
                    state["last_unlock_ts"] = now
                    cd = int(cfg["detect"].get("unlock_cooldown", 300))
                    log(f"手机已回到网络，监控重新待命；{cd} 秒内手机再掉线不会立刻锁（防抖）")
                elif was_away:
                    log(f"重新确认手机在线（{signal}），已取消离开判定")
                set_status(phase="PRESENT", phone=True, away=0, signal=signal, error="")
                HUB.stop.wait(interval)
                continue

            if present is None:
                state.update(away_since=None,fail_streak=0)
                set_status(phase="VERIFYING", phone=None, away=0, signal=signal, error=signal)
                HUB.stop.wait(interval)
                continue

            # 手机不可达
            state["fail_streak"] += 1
            if state["fail_streak"] < 2:
                set_status(phase="VERIFYING", phone=None, away=0, signal=signal, error="")
                HUB.stop.wait(min(3, interval, threshold))
                continue
            if state["away_since"] is None:
                state["away_since"] = now

            away = max(0, now - state["away_since"])
            deadline = time.time() + max(0, threshold - away)
            if state["fail_streak"] == 2 and state["armed"]:
                log(f"连续两轮未确认手机在线（{signal}），开始计算 {threshold} 秒失联时间")
            if not state["armed"]:
                set_status(phase="AWAY", phone=False, away=away, signal=signal)
                HUB.stop.wait(interval)
                continue

            if away < threshold:
                set_status(phase="LEAVING", phone=False, away=away, away_deadline=deadline, signal=signal,
                           error="")
                HUB.stop.wait(min(3.0, remaining(away, threshold)))
                continue

            cd = int(cfg["detect"].get("unlock_cooldown", 300))
            since_unlock = now - state.get("last_unlock_ts", 0)
            if state.get("last_unlock_ts") and since_unlock < cd:
                left = int(cd - since_unlock)
                set_status(phase="LEAVING", phone=False, away=away, away_deadline=time.time()+cd-since_unlock, signal=signal,
                           error=f"刚解锁回来，{left} 秒内不自动锁（防手机信号抖动）")
                HUB.stop.wait(min(10.0, left))
                continue

            # 到点：进入锁定流程
            state["armed"] = False
            set_status(phase="VERIFYING", phone=None, away=away, signal=signal)
            log(f"持续 {int(away)} 秒未确认手机在线（阈值 {threshold} 秒），开始锁前复核")
            result = run_lock_sequence(cfg, away, dry_run=dry_run, expected_context=context)
            state["last_try"] = time.time()
            if result == "ok":
                state["locked"] = True
                set_status(phase="LOCKED", last_lock=time.time(), countdown=0)
            elif result == "aborted":
                state.update(armed=True, away_since=None, fail_streak=0)
                set_status(phase="INIT", countdown=0, away=0)
                HUB.stop.wait(1)
                continue
            elif result == "cancelled":
                state["armed"] = True
                set_status(phase="AWAY", countdown=0,
                           error="已取消本次锁定，2 分钟内不再重复判定")
                log("本次锁定已取消，120 秒后再重新判断")
                HUB.stop.wait(120)
                continue
            else:
                state["armed"] = True   # 失败则允许重试，但放慢节奏避免刷屏
                set_status(phase="FAILED", error=get_status().get("last_result") or "锁定失败，无法确认保护状态")
                log("锁定未成功，60 秒后重试；请查看锁定方式页的检测结果")
                HUB.stop.wait(60)
                continue
            HUB.stop.wait(max(5, interval))

        except Exception as exc:
            state.update(away_since=None,fail_streak=0)
            log(f"监控循环异常：{exc!r}", "error")
            set_status(phase="ERROR", error=f"监控这一轮判定出错：{exc!r}")
            HUB.stop.wait(3.0)

    log("监控已停止")


_MONITOR_RESTART_WAIT = 10.0


# ---------------------------------------------------------------- 定时锁定

def schedule_time_on(value, day):
    hour, minute = map(int, value.split(":"))
    return datetime(day.year, day.month, day.day, hour, minute)


def schedule_rule(value, now):
    """Validate an editable rule. Trigger history is owned by the worker."""
    if not isinstance(value, dict):
        raise ValueError("定时规则格式无效")
    rule_id = value.get("id")
    if not isinstance(rule_id, str) or not SCHEDULE_ID.fullmatch(rule_id):
        raise ValueError("定时规则标识无效")
    enabled = value.get("enabled")
    if not isinstance(enabled, bool):
        raise ValueError("定时锁定开关需要布尔值")
    clock = value.get("time")
    if not isinstance(clock, str) or not SCHEDULE_TIME.fullmatch(clock):
        raise ValueError("定时时间请用 24 小时制 HH:MM，例如 12:00")
    strategy = value.get("strategy")
    if strategy not in ("current", "compatible", "desktop"):
        raise ValueError("无效的定时锁定目标")
    repeat = value.get("repeat")
    if repeat not in ("once", "daily", "weekly"):
        raise ValueError("无效的定时重复方式")
    weekdays = []
    if repeat == "weekly":
        days = value.get("weekdays")
        if not isinstance(days, list) or not days or not all(type(day) is int and 1 <= day <= 7 for day in days):
            raise ValueError("自定义重复至少选择一个有效的星期")
        weekdays = sorted(set(days))
    run_date = ""
    if repeat == "once":
        run_date = value.get("date")
        if run_date in (None, ""):
            today = now.date()
            run_date = (today if schedule_time_on(clock, today) > now else today + timedelta(days=1)).isoformat()
        else:
            try:
                if run_date != date.fromisoformat(run_date).isoformat():
                    raise ValueError
            except (TypeError, ValueError):
                raise ValueError("仅执行一次的日期请用 YYYY-MM-DD") from None
    return {"id": rule_id, "enabled": enabled, "time": clock, "strategy": strategy,
            "repeat": repeat, "weekdays": weekdays, "date": run_date}


def schedule_fire_history(value):
    try:
        fired = datetime.fromisoformat(value)
        if fired.tzinfo is None:
            return fired.replace(second=0, microsecond=0)
    except (TypeError, ValueError):
        pass
    return None


def load_schedule_rules(saved):
    values = saved.get("schedules")
    old = saved.get("schedule")
    if "schedules" not in saved and isinstance(old, dict):
        values = [{"id": "legacy", "enabled": bool(old.get("enabled")), "time": old.get("time", "12:00"),
                   "strategy": old.get("strategy", "current" if old.get("enabled") else "compatible"),
                   "repeat": "daily", "last_fire": old.get("last_fire")}]
    if not isinstance(values, list):
        return []
    rules = {}
    now = datetime.now()
    for value in values[:MAX_SCHEDULES]:
        try:
            rule = schedule_rule(value, now)
        except ValueError:
            continue
        history = schedule_fire_history(value.get("last_fire"))
        if history and "schedules" not in saved:
            history = schedule_time_on(rule["time"], history.date())
        rule["last_fire"] = history.isoformat(timespec="minutes") if history else ""
        rules.setdefault(rule["id"], rule)
    return list(rules.values())


def next_schedule_fire(rule, now=None):
    """Find the next local occurrence, including the current minute if unclaimed."""
    clock = rule.get("time")
    if not rule.get("enabled") or not isinstance(clock, str) or not SCHEDULE_TIME.fullmatch(clock):
        return None
    earliest = (now or datetime.now()).replace(second=0, microsecond=0)
    previous = schedule_fire_history(rule.get("last_fire"))
    if previous and previous >= earliest:
        earliest = previous + timedelta(minutes=1)
    if rule["repeat"] == "once":
        target = schedule_time_on(clock, date.fromisoformat(rule["date"]))
        return target if target >= earliest else None
    target = schedule_time_on(clock, earliest.date())
    if target < earliest:
        target += timedelta(days=1)
    if rule["repeat"] == "weekly":
        target += timedelta(days=min((day - target.isoweekday()) % 7 for day in rule["weekdays"]))
    return target


def claim_scheduled_locks(now, dry_run=False):
    """Persist due occurrences before dispatching, so restart cannot replay them."""
    cfg = HUB.cfg
    minute = now.replace(second=0, microsecond=0)
    with HUB.lock:
        rules = cfg["schedules"]
        claimed = set()
        updated = []
        if dry_run:
            HUB.schedule_preview = {rule["id"]: HUB.schedule_preview[rule["id"]] for rule in rules
                                    if rule["id"] in HUB.schedule_preview}
        for rule in rules:
            fire = next_schedule_fire(rule, now)
            once = rule["repeat"] == "once"
            if fire == minute:
                if dry_run:
                    previous = HUB.schedule_preview.get(rule["id"])
                    if previous and fire <= previous:
                        continue
                    HUB.schedule_preview[rule["id"]] = fire
                target = rule["strategy"]
                claimed.add(cfg["lock"]["strategy"] if target == "current" else target)
                rule = dict(rule, enabled=not once, last_fire=fire.isoformat(timespec="minutes"))
            elif once and rule["enabled"] and fire is None:
                rule = dict(rule, enabled=False)
            updated.append(rule)
        if not dry_run and updated != rules:
            save_config(dict(cfg, schedules=updated))
            cfg["schedules"] = updated
        if not claimed:
            return []
        snapshot = snapshot_config(cfg)
    return [(minute, dict(snapshot, lock=dict(snapshot["lock"], strategy=target,
                mode="session" if target == "desktop" else "wechat")))
            for target in LOCK_LABELS if target in claimed]


def run_scheduled_lock(cfg, fire, dry_run=False):
    label = fire.strftime("%H:%M")
    target = LOCK_LABELS[cfg["lock"]["strategy"]]
    log(f"定时锁定：已到 {label}，准备{target}")
    if not dry_run and cfg["action"].get("beep", True) and not cfg["action"].get("muted", False):
        threading.Thread(target=beep, args=(cfg,), daemon=True).start()
    ok, msg = do_lock(cfg, dry_run=dry_run, wait_for_action=60)
    if ok:
        log(f"定时锁定{'演练' if dry_run else '成功'}：{msg}", "ok")
    else:
        log(f"定时锁定失败：{msg}", "error")


def schedule_thread(dry_run=False):
    """定时锁定独立于离座保护。"""
    from queue import Empty, Queue

    pending = Queue()

    def dispatch():
        while not HUB.stop.is_set():
            try:
                fire, cfg = pending.get(timeout=1)
            except Empty:
                continue
            if HUB.stop.is_set():
                return
            try:
                run_scheduled_lock(cfg, fire, dry_run)
            except Exception as exc:
                log(f"执行定时锁定出错：{exc!r}", "error")

    threading.Thread(target=dispatch, daemon=True).start()
    while not HUB.stop.is_set():
        try:
            for job in claim_scheduled_locks(datetime.now(), dry_run):
                pending.put(job)
        except Exception as exc:
            log(f"定时锁定线程出错：{exc!r}", "error")
        HUB.stop.wait(1.0)


def start_monitor(cfg, dry_run=False):
    """监控线程一死，界面还会继续显示「手机在线 · 监控中」，最坏的就是这种假活。
    所以崩了就写错误、隔 10 秒重建，绝不静默退出。"""
    threading.Thread(target=maintenance_thread, daemon=True).start()
    threading.Thread(target=schedule_thread, args=(dry_run,), daemon=True).start()

    def guard():
        while not HUB.stop.is_set():
            try:
                monitor_thread(cfg, dry_run)
                return                      # 正常收尾（用户点了退出）
            except Exception as exc:
                log(f"监控线程崩溃，{_MONITOR_RESTART_WAIT:.0f} 秒后自动重启：{exc!r}",
                    "error")
                set_status(phase="ERROR",
                           error="监控线程异常退出，正在自动重启；这段时间不会自动锁定")
                HUB.stop.wait(_MONITOR_RESTART_WAIT)

    t = threading.Thread(target=guard, daemon=True)
    t.start()
    return t


def on_error(net_ok, reason):
    return not net_ok


def remaining(away, threshold):
    return max(0.5, min(3.0, threshold - away))


def run_lock_sequence(cfg, away, dry_run=False, expected_context=None):
    """返回 ok / cancelled（用户取消）/ aborted（环境改变）/ failed。"""
    expected = expected_context[0] if expected_context else binding_context(cfg)
    link = expected_context[1:] if expected_context else None

    def still_absent():
        nonlocal link
        if HUB.stop.is_set() or HUB.paused.is_set() or binding_context(cfg) != expected:
            return False
        ips = local_ipv4_list()
        ok_ssid, ssid = check_ssid(cfg)
        route = phone_link(cfg['phone'].get('ip'), ips)
        current_link = (ssid, phone_link_context(route))
        if link is None:
            link = current_link
        if not ok_ssid or current_link != link or not network_state(route)[0]:
            return False
        presence, signal = probe_phone(cfg, ips, link=route)
        if presence is not False:
            log('取消自动锁定：' + signal)
            return False
        if recover_phone_ip(cfg, ips, link=route):
            return False
        return (binding_context(cfg) == expected
                and not HUB.stop.is_set() and not HUB.paused.is_set())

    delay = int(cfg["action"].get("pre_lock_delay", 0) or 0)
    if delay > 0:
        HUB.cancel_countdown.clear()
        log(f"{delay} 秒后执行锁定（可在面板上取消）")
        for left in range(delay, 0, -1):
            if HUB.stop.is_set() or HUB.paused.is_set():
                set_status(countdown=0)
                return "aborted"
            if left == delay or left % 2 == 0:
                if not still_absent():
                    log("网络状态改变或手机返回，取消本次锁定")
                    set_status(countdown=0)
                    return "aborted"
            set_status(phase="LOCKING", countdown=left)
            for _ in range(10):
                if HUB.cancel_countdown.is_set():
                    break
                time.sleep(0.1)
            if HUB.cancel_countdown.is_set():
                log("已取消本次锁定（手机还在附近？）")
                set_status(phase="LEAVING", countdown=0, away=0)
                return "cancelled"
        set_status(countdown=0)
    if HUB.stop.is_set() or HUB.paused.is_set():
        return "aborted"
    set_status(phase="VERIFYING", countdown=0)
    verification_start = time.monotonic()
    if (not still_absent() or HUB.stop.wait(0.8) or not still_absent()
            or time.monotonic()-verification_start > 20):
        return "aborted"
    if not dry_run and cfg["action"].get("beep", True) and not cfg["action"].get("muted", False):
        threading.Thread(target=beep, args=(cfg,), daemon=True).start()
    ok, msg = do_lock(cfg, dry_run=dry_run, before_retry=still_absent)
    if ok is None:
        log(msg)
        return "aborted"
    log(("锁定成功：" if ok else "锁定失败：") + str(msg), "ok" if ok else "error")
    return "ok" if ok else "failed"


# ---------------------------------------------------------------- 设备选择

def remember_phone(cfg, name, ip, mac=""):
    """更新完全相同的绑定；其他手机、旧 IP 和历史只由用户手动清除。"""
    ip = (ip or "").strip()
    mac = (mac or "").strip().lower()
    if not ip and not mac:
        return
    hist = [h for h in (cfg["phone"].get("history") or [])
            if not ((h.get("mac") or "").lower() == mac and h.get("ip") == ip)]
    hist.insert(0, {"name": name or ip, "ip": ip, "mac": mac,
                    "ts": int(time.time())})
    cfg["phone"]["history"] = hist


def resolve_names(ips):
    """批量反查主机名：很多路由器会为手机提供 DHCP-DNS，能直接拿到手机名。"""
    from concurrent.futures import ThreadPoolExecutor
    old = socket.getdefaulttimeout()
    socket.setdefaulttimeout(0.9)

    def one(ip):
        try:
            return ip, socket.gethostbyaddr(ip)[0]
        except Exception:
            return ip, ""

    try:
        with ThreadPoolExecutor(max_workers=24) as ex:
            return dict(ex.map(one, ips))
    finally:
        socket.setdefaulttimeout(old)


def _mdns_read_name(data, off):
    labels, jumped, end, hops = [], False, off, 0
    while hops < 20:
        hops += 1
        if off >= len(data):
            break
        ln = data[off]
        if ln == 0:
            off += 1
            if not jumped:
                end = off
            break
        if ln & 0xC0 == 0xC0:
            ptr = ((ln & 0x3F) << 8) | data[off + 1]
            if not jumped:
                end = off + 2
            jumped = True
            off = ptr
            continue
        labels.append(data[off + 1:off + 1 + ln].decode("utf-8", "ignore"))
        off += 1 + ln
        if not jumped:
            end = off
    return ".".join(labels), end


def _mdns_parse(data):
    out = []
    if len(data) < 12:
        return out
    _i, _f, qd, an, ns, ar = struct.unpack(">HHHHHH", data[:12])
    off = 12
    for _ in range(qd):
        _n, off = _mdns_read_name(data, off)
        off += 4
    for _ in range(an + ar):
        name, off = _mdns_read_name(data, off)
        if off + 10 > len(data):
            break
        rtype, _cls, _ttl, rdlen = struct.unpack(">HHIH", data[off:off + 10])
        off += 10
        if rtype == 12:
            target, _ = _mdns_read_name(data, off)
            out.append((name, target))
        off += rdlen
    return out


def mdns_reverse(ips, timeout=1.2):
    """用 mDNS 反查名称：Mac / iPhone / 打印机这类 Bonjour 设备能问出来，
    安卓默认不回应（这是安卓的现状，不是没做）。"""
    result = {}
    if not ips:
        return result
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.settimeout(0.15)
    except Exception:
        return result
    try:
        for ip in ips:
            rev = ".".join(reversed(ip.split("."))) + ".in-addr.arpa"
            q = b""
            for label in rev.split("."):
                q += bytes([len(label)]) + label.encode()
            pkt = struct.pack(">HHHHHH", 0, 0, 1, 0, 0, 0) + q + b"\x00" + \
                  struct.pack(">HH", 12, 0x8001)
            try:
                sock.sendto(pkt, ("224.0.0.251", 5353))
            except Exception:
                pass
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except Exception:
                break
            for qname, target in _mdns_parse(data):
                if "in-addr.arpa" in qname and target:
                    name = target.split(".")[0]
                    if name and name.lower() != "local":
                        result[addr[0]] = name
    finally:
        try:
            sock.close()
        except Exception:
            pass
    return result


def bt_devices():
    try:
        import bt_names
        return bt_names.known_devices()
    except Exception as exc:
        log(f"蓝牙读取失败：{exc}")
        return []


def bt_match(dev, bt_list, lan_names):
    """给局域网设备找蓝牙里的对应名字。
    判据从强到弱：① 蓝牙/Wi-Fi MAC 前 5 字节相同、末字节差 ≤2（同一颗芯片，安卓常见）
    ② 同厂商前缀 ③ 名称相似。"""
    lmac = dev["mac"].replace("-", "").replace(":", "").lower()
    for b in bt_list:
        bmac = b["mac"].replace(":", "").replace("-", "").lower()
        if len(lmac) == 12 and len(bmac) == 12 and lmac[:10] == bmac[:10]:
            try:
                if abs(int(lmac[10:], 16) - int(bmac[10:], 16)) <= 2:
                    return b["name"], "同一芯片（蓝牙/WiFi MAC 相邻）"
            except ValueError:
                pass
    if not is_random_mac(dev["mac"]):
        for b in bt_list:
            if lmac[:6] == b["mac"].replace(":", "").lower()[:6]:
                return b["name"], "同厂商 MAC 前缀"
    def norm(x):
        return "".join(ch for ch in (x or "").lower() if ch.isalnum())
    dn = norm(dev.get("name"))
    if dn and len(dn) >= 4:
        for b in bt_list:
            bn = norm(b["name"])
            if bn and (bn == dn or (len(bn) >= 5 and (bn in dn or dn in bn))):
                return b["name"], "名称相近"
    return "", ""


def is_random_mac(mac):
    """手机默认开启随机 MAC，第一个字节的本地管理位为 1。"""
    try:
        return bool(int(mac.split("-")[0], 16) & 0x02)
    except Exception:
        return False


def host_ttl(ip, timeout_ms=500):
    """读 TTL：Windows 多为 128，安卓/苹果/Linux 多为 64。"""
    try:
        ok, ttl = icmp_echo(ip, timeout_ms)
        return ttl if ok else None
    except Exception:
        return None


_name_cache = {}
_name_pool = None
_name_pool_lock = threading.Lock()


def _name_pool_get():
    global _name_pool
    with _name_pool_lock:
        if _name_pool is None:
            from concurrent.futures import ThreadPoolExecutor
            _name_pool = ThreadPoolExecutor(max_workers=32,
                                            thread_name_prefix="dns")
        return _name_pool


def _one_name(ip):
    old = socket.getdefaulttimeout()
    try:
        socket.setdefaulttimeout(0.35)
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return ""
    finally:
        try:
            socket.setdefaulttimeout(old)
        except Exception:
            pass


def resolve_names_cached(ips, budget=1.0, ttl=1800):
    """反查主机名：带缓存 + 硬超时。

    Windows 对没有 PTR 记录的 IP 会走 NetBIOS 兜底，单条能卡几秒——
    这就是之前"扫描要 20 秒"的主因。这里最多等 budget 秒，剩下的
    交给后台线程继续跑，下次扫描直接用缓存，所以越用越快。
    """
    now = time.time()
    out, todo = {}, []
    for ip in ips:
        hit = _name_cache.get(ip)
        if hit and (now - hit[1]) < ttl:
            if hit[0]:
                out[ip] = hit[0]
        else:
            todo.append(ip)
    if not todo:
        return out

    from concurrent.futures import wait
    pool = _name_pool_get()
    futs = {ip: pool.submit(_one_name, ip) for ip in todo}
    done, _pending = wait(list(futs.values()), timeout=budget)
    for ip, fut in futs.items():
        if fut in done:
            try:
                name = fut.result() or ""
            except Exception:
                name = ""
            _name_cache[ip] = (name, now)
            if name:
                out[ip] = name
    return out


def _safe_resolve(ips):
    try:
        return resolve_names(ips)
    except Exception:
        return {}


def _safe_mdns(ips):
    try:
        return mdns_reverse(ips, timeout=0.7)
    except Exception:
        return {}


def scan_devices(local_ip, history=None, custom_names=None):
    """扫描局域网里的设备。

    速度优先：先用系统 ICMP 一次性把整段扫完（顺手拿到 TTL），
    名字解析（DNS + mDNS）两路并行、总预算不到 1 秒。
    绑定过/用过的手机无论如何都会出现在最前面——手机进省电后
    会从 ARP 表里消失，之前"找不到手机"就是因为它压根不在列表里。
    """
    history = history or []
    custom_names = custom_names or {}
    if not local_ip:
        return []
    prefix = local_ip.rsplit(".", 1)[0]

    table, ttls = sweep(prefix)

    skip = {"255", "0"}
    items = []
    for ip, mac in table.items():
        if not ip.startswith(prefix + "."):
            continue
        if ip.rsplit(".", 1)[1] in skip:
            continue
        if mac in ("ff-ff-ff-ff-ff-ff", "00-00-00-00-00-00") or mac.startswith("01-00-5e"):
            continue
        if ip == local_ip:                 # 跳过本机
            continue
        items.append({"ip": ip, "mac": mac, "ttl": ttls.get(ip), "missing": False})

    # 名字：DNS 反查与 mDNS 并行，最多等 1 秒
    unnamed = [d["ip"] for d in items]
    names = {}
    if unnamed:
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=2) as ex:
            f_dns = ex.submit(resolve_names_cached, unnamed, 1.0)
            f_mdns = ex.submit(_safe_mdns, unnamed)
            mdns_names = f_mdns.result() or {}
            dns_names = f_dns.result() or {}
        names = dict(mdns_names)
        names.update({k: v for k, v in dns_names.items() if v})

    bt_list = bt_devices()
    for d in items:
        d["name"] = names.get(d["ip"], "")
        d["custom"] = (custom_names.get(d["mac"].lower())
                       or custom_names.get(d["ip"]) or "")
        bt_name, how = bt_match(d, bt_list, names)
        d["bt_name"] = bt_name
        d["bt_how"] = how

    # 绑定过 / 用过的设备（MAC 优先，其次 IP）
    by_mac = {h["mac"].lower(): h for h in history if h.get("mac")}
    by_ip = {h["ip"]: h for h in history if h.get("ip")}
    for d in items:
        h = by_mac.get(d["mac"].lower()) or by_ip.get(d["ip"])
        d["remembered"] = (h or {}).get("name", "")
        d["remembered_ts"] = (h or {}).get("ts", 0)

    for d in items:
        ttl = d.get("ttl")
        random_mac = is_random_mac(d["mac"])
        if ttl is not None and ttl <= 64 and random_mac:
            d["phone_score"] = 2
        elif ttl is not None and ttl <= 64:
            d["phone_score"] = 1
        else:
            d["phone_score"] = 0
        d["maybe_phone"] = (not d["name"]) and d["phone_score"] > 0

    # 手机没扫到也要列出来，否则用户会以为"找不到手机"
    found_macs = {d["mac"].lower() for d in items}
    found_ips = {d["ip"] for d in items}
    for h in history:
        if (h.get("mac") or "").lower() in found_macs or h.get("ip") in found_ips:
            continue
        items.append({"ip": h.get("ip", ""), "mac": h.get("mac", ""),
                      "name": "", "bt_name": "", "bt_how": "", "ttl": None,
                      "custom": (custom_names.get((h.get("mac") or "").lower())
                                 or custom_names.get(h.get("ip") or "") or ""),
                      "phone_score": 0, "maybe_phone": False,
                      "remembered": h.get("name") or h.get("ip") or "",
                      "remembered_ts": h.get("ts", 0), "missing": True})

    def rank(d):
        if d.get("remembered"):
            return -1
        if d.get("custom"):
            return -1
        if d.get("bt_name"):
            return 0
        if d["phone_score"] >= 2 and not d["name"]:
            return 1
        if d["name"]:
            return 2
        if d["phone_score"] == 1:
            return 3
        return 4

    def ipnum(d):
        try:
            return int((d["ip"] or "0.0.0.0").rsplit(".", 1)[1])
        except Exception:
            return 999

    items.sort(key=lambda d: (rank(d), ipnum(d)))
    return items


def choose_phone_cli(cfg):
    local_ips = local_ipv4_list()
    print("正在扫描局域网（约 5 秒）...")
    devs = scan_devices(local_ips[0] if local_ips else "")
    if not devs:
        print("没扫到设备，检查一下是否连着 Wi-Fi。")
        return False
    print("\n  #   设备名称                 IP 地址          MAC 地址")
    for i, d in enumerate(devs, 1):
        print(f" {i:>2}   {(d['name'] or '(未命名)'):<22} {d['ip']:<15} {d['mac']}")
    print("\n输入手机对应的序号（也可直接输入 IP），回车确认：")
    ans = input("> ").strip()
    if not ans:
        return False
    if ans.isdigit() and 1 <= int(ans) <= len(devs):
        d = devs[int(ans) - 1]
        ip, mac = d["ip"], d["mac"]
        cfg["phone"]["name"] = d["name"] or "我的手机"
    else:
        ip = ans
        mac = arp_table().get(ip) or send_arp(ip) or ""
        if not mac:
            print("这个 IP 当前不可达，换成序号选吧。")
            return False
    cfg["phone"]["ip"] = ip
    cfg["phone"]["mac"] = mac
    cfg["phone"]["name"] = cfg["phone"].get("name") or "我的手机"
    remember_phone(cfg, cfg["phone"]["name"], ip, mac)
    save_config(cfg)
    print(f"已保存手机：{cfg['phone']['name']}（{ip} / {mac}）")
    return True


# ---------------------------------------------------------------- 命令行

def cmd_probe(cfg):
    local_ips = local_ipv4_list()
    gw = default_gateway()
    ssid = get_ssid()
    print(f"Wi-Fi          : {ssid or '(未连接无线)'}")
    print(f"本机 IPv4      : {', '.join(local_ips) or '(无)'}")
    print(f"默认网关       : {gw or '(无)'}  "
          f"{'可达' if gw and ping_ok(gw, 900) else '不可达'}")
    print("联网方式      : 纯局域网，无需互联网")
    phone = cfg["phone"].get("ip") or ""
    print(f"绑定手机       : {phone or '(未设置)'} / {cfg['phone'].get('mac') or '-'}")
    if phone:
        p_ok, sig = probe_phone(cfg)
        print(f"手机探测       : {PHONE_PROBE_STATUS[p_ok]} (信号: {sig})")
    print(f"绑定 SSID      : {cfg['network'].get('ssid') or '(不限)'}"
          f"  仅在绑定网络生效: {cfg['network'].get('bind_ssid')}")
    print(f"离开阈值       : {cfg['detect'].get('away_seconds')} 秒")
    diag = wechat_diag(cfg)
    print(wechat_diag_line(diag))
    if diag["window"]:
        w = find_wechat_window(cfg)
        l, t, r, b = w["rect"]
        print(f"微信窗口       : hwnd={w['hwnd']} 位置=({l},{t})-({r},{b}) "
              f"可见={w['visible']} DPI={int(current_dpi(w['hwnd']))}")
    clicks = cfg["lock"].get("clicks") or []
    print(f"锁定动作       : {cfg['lock'].get('mode')}，已录制 {len(clicks)} 步 "
          f"{clicks if clicks else '(未校准)'}")


# ---------------------------------------------------------------- 一键自检
# 目标：对方什么都不用懂——托盘点一下，结果自己进剪贴板，粘贴发回来就行。

def _line(label, value):
    # 中文按两列宽算，否则标签长短不一会把冒号挤得七歪八扭
    width = sum(2 if ord(ch) > 0x2E80 else 1 for ch in str(label))
    return f"{label}{' ' * max(1, 13 - width)}: {value}"


def windows_name():
    v = sys.getwindowsversion()
    bits = ctypes.sizeof(ctypes.c_void_p) * 8
    return f"Windows {v.major}.{v.minor}.{v.build} ({bits} 位)"


def clipboard_copy(text):
    """放进剪贴板；别的程序正占着就重试几次。"""
    data = (text + "\0").encode("utf-16-le")
    for _ in range(10):
        if user32.OpenClipboard(None):
            break
        time.sleep(0.1)
    else:
        return False
    handle = None
    handed_over = False
    try:
        user32.EmptyClipboard()
        handle = kernel32.GlobalAlloc(0x0002, len(data))  # GMEM_MOVEABLE
        ptr = kernel32.GlobalLock(handle)
        if not ptr:
            return False
        try:
            ctypes.memmove(ptr, data, len(data))
        finally:
            kernel32.GlobalUnlock(handle)
        handed_over = bool(user32.SetClipboardData(13, handle))  # CF_UNICODETEXT
        return handed_over      # 成功后这块内存归系统，不能再释放
    except Exception:
        return False
    finally:
        if handle and not handed_over:
            try:
                kernel32.GlobalFree(handle)
            except Exception:
                pass
        user32.CloseClipboard()


def selfcheck_summary(cfg=None, diag=None):
    """一句话结论，决定弹窗上那行字怎么写。"""
    cfg = cfg if cfg is not None else (HUB.cfg if HUB else DEFAULTS)
    diag = diag if diag is not None else wechat_diag(cfg)
    if not diag["running"]:
        return "没检测到微信进程：请先打开并登录微信。"
    if not diag["window"]:
        return "微信开着，但主界面还没建出来：从托盘把微信点开一次。"
    if diag["kind"] == "legacy":
        return "这台是微信 3.x，没有原生锁定菜单：请改用「锁定电脑桌面」。"
    if diag["elevated"]:
        return "微信以管理员身份运行，普通权限点不到它：请普通启动微信。"
    return "微信已识别，可以正常锁定。"


def selfcheck_report(cfg=None, diag=None):
    cfg = cfg if cfg is not None else (HUB.cfg if HUB else DEFAULTS)
    diag = diag if diag is not None else wechat_diag(cfg)
    st = get_status()
    phone = cfg["phone"].get("ip") or ""
    out = [f"{APP_NAME} 自检报告 v{APP_VERSION}  {time.strftime('%Y-%m-%d %H:%M:%S')}",
           "结论：" + selfcheck_summary(cfg, diag), ""]
    out += ["—— 运行环境 ——",
            _line("系统", windows_name()),
            _line("程序目录", BASE_DIR),
            _line("运行时", f"{sys.executable}（Python {sys.version.split()[0]}）"),
            _line("开机自启", "已开启" if startup_enabled() else "未开启"),
            _line("监控状态", f"{st.get('phase')} / {st.get('last_result') or '本次还没锁过'}")]

    out += ["", "—— 微信 ——",
            _line("识别结果", wechat_diag_line(diag).replace("微信自检：", "")),
            _line("进程 PID", diag.get("pid") or "-"),
            _line("窗口类名", diag.get("class") or "-"),
            _line("管理员运行", "是" if diag.get("elevated") else "否"),
            _line("允许的进程名", ", ".join(sorted(wechat_exe_names(cfg))))]
    probe = wechat_request(cfg, probe=True)
    out.append(_line("原生菜单", f"{probe.get('code')}｜{probe.get('msg')}"
                                 f"（{probe.get('elapsed_ms')} 毫秒）"))
    try:
        from desktop_lock import execute as desktop_execute
        d = desktop_execute(probe=True)
        out.append(_line("桌面锁备用", f"{d.get('msg')}"))
    except Exception as exc:
        out.append(_line("桌面锁备用", f"检测失败：{exc}"))

    out += ["", "—— 手机与网络 ——",
            _line("绑定手机", f"{cfg['phone'].get('name') or '未命名'} "
                             f"{phone or '(未填 IP)'} / {cfg['phone'].get('mac') or '-'}")]
    if phone:
        try:
            ok, sig = probe_phone(cfg)
            out.append(_line("手机探测", f"{PHONE_PROBE_STATUS[ok]}（{sig}）"))
        except Exception as exc:
            out.append(_line("手机探测", f"探测失败：{exc}"))
    else:
        out.append(_line("手机探测", "未设置手机，无法探测"))
    local_ips = local_ipv4_list()
    gw = default_gateway()
    out += [_line("当前 Wi-Fi", get_ssid() or "（读不到，可能不是无线）"),
            _line("绑定 Wi-Fi", f"{cfg['network'].get('ssid') or '（未绑定）'}"
                                f"，只在绑定网络生效：{cfg['network'].get('bind_ssid')}"),
            _line("本机 IPv4", ", ".join(local_ips) or "（无）"),
            _line("网关", f"{gw or '（无）'} "
                          f"{'可达' if gw and ping_ok(gw, 900) else '不可达'}")]

    out += ["", "—— 关键设置 ——",
            _line("离开阈值", f"{cfg['detect']['away_seconds']} 秒，"
                              f"每 {cfg['detect']['interval']} 秒探测一次"),
            _line("锁定方式", LOCK_LABELS.get(cfg["lock"].get("strategy"), "锁定微信")),
            _line("锁定前倒计时", f"{cfg['action']['pre_lock_delay']} 秒"),
            _line("重试", f"{cfg['lock'].get('retry')} 次，间隔 "
                          f"{cfg['lock'].get('retry_interval')} 秒"),
            _line("静音", "是" if cfg["action"].get("muted", False) else "否")]

    lines = []
    if HUB:
        with HUB.lock:
            lines = [txt for _lvl, txt in list(HUB.lines)][-25:]
    out += ["", "—— 最近日志 ——", "\n".join(lines) or "（没有日志）",
            "", "报告只含运行状态，不含任何聊天内容。把上面整段发回即可。"]
    return "\n".join(out)


def selfcheck_file_path():
    try:
        shell = ctypes.WinDLL("shell32", use_last_error=True)
        buf = ctypes.create_unicode_buffer(260)
        if shell.SHGetFolderPathW(None, 0x0010, None, 0, buf) == 0 and buf.value:
            return os.path.join(buf.value, f"{APP_NAME}自检.txt")
    except Exception:
        pass
    return os.path.join(BASE_DIR, f"{APP_NAME}自检.txt")


def run_selfcheck(show=True, copy=True):
    cfg = HUB.cfg if HUB else DEFAULTS
    diag = wechat_diag(cfg)
    summary = selfcheck_summary(cfg, diag)
    text = selfcheck_report(cfg, diag)
    path = ""
    try:
        path = selfcheck_file_path()
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
    except Exception:
        path = ""
    copied = clipboard_copy(text) if copy else False
    if show:
        msg = ("自检结果已经帮你复制好了。\n\n" + summary
               + "\n\n现在直接在微信聊天框里按 Ctrl+V 粘贴、发送给我就行。\n")
        msg += f"另外存成了文件：{path}\n" if path else "（剪贴板被占用时请照上面结论处理）\n"
        if not copied:
            msg = "结果没能自动复制，请打开下面这个文件，全选复制后发给我：\n" + path
        user32.MessageBoxW(None, msg, f"{APP_NAME} 一键自检", 0x40)
    log(f"一键自检：结论「{summary}」，结果" + ("已复制" if copied else "未复制")
        + (f"，另存为 {path}" if path else ""))
    return text


def cmd_selfcheck(cfg):
    print(run_selfcheck(show=False, copy=False))


def cmd_run(cfg, dry_run=False):
    log("=" * 56)
    log(f"{APP_NAME} 启动（命令行模式）" + ("  [演练：只记录不锁定]" if dry_run else ""))
    t = start_monitor(cfg, dry_run)
    try:
        while t.is_alive():
            st = get_status()
            print(f"\r[{get_status()['phase']:<10}] 手机:{st['phone']} "
                  f"离开:{st['away']:.0f}s/{st['threshold']}s  {st['error'] or ''}"
                  f"          ", end="", flush=True)
            time.sleep(0.5)
    except KeyboardInterrupt:
        HUB.stop.set()
    print()
    log("退出")


def cmd_learn(cfg):
    if choose_phone_cli(cfg):
        cmd_probe(cfg)


def cmd_calibrate(cfg):
    print("准备校准：先点开微信主窗口，让左下角的锁定按钮可见。")
    print("按回车开始录制，然后在微信里手动点一次「锁定」，再按回车结束。")
    print("（若锁定按钮在 ≡ 菜单里，就把「打开菜单 + 点锁定」这两步都点一遍）")
    input()
    clicks, msg = record_clicks(cfg, should_stop=lambda: False,
                                on_event=lambda t: print("   " + t))
    print(msg)
    if clicks:
        print("路径：", clicks)


def cmd_test_lock(cfg, dry_run=False, assume_yes=False):
    ok, msg = wechat_lock(cfg, dry_run=dry_run)
    print(("[演练] " if dry_run else "") + ("成功：" if ok else "失败：") + msg)
    return ok


# ---------------------------------------------------------------- 本地网页面板

import http.server
import urllib.parse
import webbrowser

UI_PATH = os.path.join(BASE_DIR, "ui.html")

CAL = {"recording": False, "msg": "", "steps": []}
CAL_LOCK = threading.Lock()


def calib_state():
    with CAL_LOCK:
        return {"recording": CAL["recording"], "msg": CAL["msg"],
                "steps": list(CAL["steps"])}


def start_calibration():
    with CAL_LOCK:
        if CAL["recording"]:
            return False, "正在录制中…"
        CAL["recording"] = True
        CAL["steps"] = []
        CAL["msg"] = "录制中：在微信里点一次锁定按钮（若在 ≡ 菜单里，就点菜单再点锁定）"

    def worker():
        try:
            def on_event(t):
                with CAL_LOCK:
                    CAL["msg"] = t

            clicks, msg = record_clicks(
                HUB.cfg,
                should_stop=lambda: not CAL["recording"],
                on_event=on_event,
                idle_stop=12,
            )
            with CAL_LOCK:
                CAL["msg"] = msg
                CAL["steps"] = clicks or []
            log("校准：" + msg)
        except Exception as exc:
            with CAL_LOCK:
                CAL["msg"] = f"录制失败：{exc}"
        finally:
            with CAL_LOCK:
                CAL["recording"] = False

    threading.Thread(target=worker, daemon=True).start()
    return True, "开始录制"


def panel_state():
    """Read display data from the running monitor without probing Windows."""
    st = get_status()
    cfg = HUB.cfg
    with HUB.lock:
        lines = [line for _lvl, line in HUB.lines][-150:]
        schedules = cfg["schedules"][:]
    now = datetime.now()
    schedule_rows = []
    for rule in schedules:
        next_fire = next_schedule_fire(rule, now)
        row = {key: value for key, value in rule.items() if key != "last_fire"}
        row["next"] = next_fire.timestamp() if next_fire else 0
        schedule_rows.append(row)
    return {
        "version": APP_VERSION,
        "status": st,
        "log": lines,
        "startup": startup_enabled(),
        "pair_pending": pending_pair_request(),
        "config": {
            "away_seconds": cfg["detect"]["away_seconds"],
            "interval": cfg["detect"]["interval"],
            "pre_lock_delay": cfg["action"]["pre_lock_delay"],
            "muted": cfg["action"].get("muted", False),
            "bind_ssid": cfg["network"]["bind_ssid"],
            "ssid": cfg["network"].get("ssid") or "",
            "phone_ip": cfg["phone"].get("ip") or "",
            "phone_mac": cfg["phone"].get("mac") or "",
            "phone_name": cfg["phone"].get("name") or "",
            "phone_label": cfg["phone"].get("label") or "我的手机",
            "clicks": len(cfg["lock"].get("clicks") or []),
            "paused": HUB.paused.is_set(),
            "auto_clean": cfg.get("maintenance", {}).get("auto_clean", True),
            "schedules": schedule_rows,
            "lock_mode": cfg["lock"].get("mode", "wechat"),
            "lock_strategy": cfg["lock"].get("strategy", "compatible"),
            "use_uia": bool(cfg["lock"].get("use_uia", True)),
            "current_ssid": st.get("ssid") or "",
        },
    }


def build_status():
    # Keep the full diagnostic API available to callers that need fresh probes.
    result = panel_state()
    result["wechat"] = bool(find_wechat_window(HUB.cfg))
    result["calib"] = calib_state()
    result["config"]["current_ssid"] = get_ssid() or ""
    return result


# ---------------------------------------------------------------- 开机自启

def pythonw_path():
    exe = sys.executable or ""
    if exe.lower().endswith("python.exe"):
        cand = exe[:-len("python.exe")] + "pythonw.exe"
        if os.path.exists(cand):
            return cand
    return exe


def startup_enabled():
    from make_shortcuts import startup_paths
    return any(map(os.path.isfile, startup_paths()))


def install_startup(enable=True):
    from make_shortcuts import set_startup_link
    try:
        set_startup_link(enable, pythonw_path(), BASE_DIR)
        log("已开启开机自启" if enable else "已关闭开机自启")
        return True
    except Exception as exc:
        log(f"设置开机自启失败：{exc}", "error")
        return False


def schedule_settings(values, previous):
    if not isinstance(values, list) or len(values) > MAX_SCHEDULES:
        raise ValueError(f"最多设置 {MAX_SCHEDULES} 条定时锁定")
    history = {rule["id"]: rule["last_fire"] for rule in previous}
    updated = {}
    now = datetime.now()
    for value in values:
        rule = schedule_rule(value, now)
        rule_id = rule["id"]
        if rule_id in updated:
            raise ValueError("定时规则标识重复")
        rule["last_fire"] = history.get(rule_id, "")
        if rule["repeat"] == "once" and next_schedule_fire(rule, now) is None:
            rule["enabled"] = False
        updated[rule_id] = rule
    return list(updated.values())


def persist_settings(cfg, patch):
    """Write changed preferences before publishing them to the running monitor."""
    client = patch.get('editor')
    revision = int(patch.get('revision', 0))
    if client is not None and (not isinstance(client, str) or not 1 <= len(client) <= 64 or revision < 1):
        raise ValueError('无效的设置请求')
    with _SETTINGS_LOCK:
        # A closing browser tab may send its final edit ahead of an older request.
        if client and revision <= _WEB_SAVE_REVISIONS.get(client, 0):
            return
        changes = collections.defaultdict(dict)
        if 'away_seconds' in patch:
            changes['detect']['away_seconds'] = max(5, min(3600, int(patch['away_seconds'])))
        if 'pre_lock_delay' in patch:
            changes['action']['pre_lock_delay'] = max(0, min(60, int(patch['pre_lock_delay'])))
        if 'muted' in patch:
            if not isinstance(patch['muted'], bool):
                raise ValueError('静音设置需要布尔值')
            changes['action']['muted'] = patch['muted']
        if 'interval' in patch:
            changes['detect']['interval'] = max(3, min(120, int(patch['interval'])))
        if 'ssid' in patch:
            changes['network']['ssid'] = str(patch['ssid']).strip()
        if 'bind_ssid' in patch:
            changes['network']['bind_ssid'] = bool(patch['bind_ssid'])
        if 'auto_clean' in patch:
            changes['maintenance']['auto_clean'] = bool(patch['auto_clean'])
        if 'lock_strategy' in patch:
            strategy = patch['lock_strategy']
            if strategy not in LOCK_LABELS:
                raise ValueError('无效的锁定方式')
            changes['lock'].update(strategy=strategy, mode='session' if strategy == 'desktop' else 'wechat')
        if 'lock_mode' in patch:
            mode = patch['lock_mode']
            if mode not in ('wechat', 'session'):
                raise ValueError('无效的锁定目标')
            changes['lock'].update(mode=mode, strategy='desktop' if mode == 'session' else 'compatible')
        if 'startup' in patch:
            enabled = bool(patch['startup'])
            if startup_enabled() != enabled and not install_startup(enabled):
                raise OSError('开机启动设置保存失败')
        with _cfg_lock():                    # 改活字典要和其它读配置的人互斥
            with CONFIG_WRITE_LOCK:
                candidate = dict(cfg)
                for section, edits in changes.items():
                    candidate[section] = dict(cfg[section], **edits)
                if 'schedules' in patch:
                    candidate['schedules'] = schedule_settings(patch['schedules'], cfg['schedules'])
                save_config(candidate)
                for section, edits in changes.items():
                    cfg[section].update(edits)
                if 'schedules' in patch:
                    cfg['schedules'] = candidate['schedules']
        if client:
            _WEB_SAVE_REVISIONS[client] = revision
            _WEB_SAVE_REVISIONS.move_to_end(client)
            if len(_WEB_SAVE_REVISIONS) > 64:
                _WEB_SAVE_REVISIONS.popitem(last=False)
    set_status(threshold=cfg['detect']['away_seconds'])


PAIRING = None
PAIRING_LOCK = threading.Lock()

PAIR_PENDING_TTL = 60.0
PAIR_PENDING = {"ip": "", "mac": "", "name": "", "expires": 0.0}
PAIR_PENDING_LOCK = threading.Lock()


def apply_scanned_bind(ip, mac=None):
    """真正写入绑定。扫码直接通过、和电脑点「允许」之后，都走这一份。"""
    mac = (send_arp(ip) or "" if mac is None else mac).lower()
    with _cfg_lock():
        cfg = HUB.cfg
        need_ssid = bool(cfg["network"].get("bind_ssid"))
        names = cfg["phone"].get("names") or {}
        old = cfg["phone"]
        same = (mac and old.get("mac", "").lower() == mac.lower()) or old.get("ip") == ip
        name = (names.get(mac) or names.get(ip) or (old.get("name") if same else "")
                or "我的手机")
    cur = get_ssid() if need_ssid else ""          # 慢调用不要压在锁里
    with _cfg_lock():
        cfg = HUB.cfg
        cfg["phone"].update(ip=ip, mac=mac, name=name)
        if cur and cfg["network"].get("bind_ssid"):
            cfg["network"]["ssid"] = cur
        remember_phone(cfg, name, ip, mac)
        save_config(cfg)
    set_status(phone_ip=ip, phase="INIT", error="")
    log(f"扫码绑定成功：{name}（{ip}）")
    return {"name": name, "mac": mac}


def bind_scanned_phone(ip):
    """手机扫码请求绑定。

    以前任何拿到二维码、且在局域网里的设备都能一步把绑定改成它——手机换 IP
    重绑是无害的，但陌生人就从此让你围着他锁微信。现在只有两种情况直接通过：
    第一次绑定（二维码是机主自己打开的）、以及 MAC 和已绑定设备一致（同一台
    手机换了 IP）。换设备必须电脑这边点「允许」。"""
    mac = (send_arp(ip) or "").lower()
    with _cfg_lock():
        cfg = HUB.cfg
        bound_mac = (cfg["phone"].get("mac") or "").lower()
        first_bind = not (cfg["phone"].get("ip") or "").strip()
        label = cfg["phone"].get("name") or cfg["phone"].get("ip") or "当前手机"
    if first_bind or (mac and mac == bound_mac):
        return apply_scanned_bind(ip, mac)
    with PAIR_PENDING_LOCK:
        PAIR_PENDING.update(ip=ip, mac=mac, name=label,
                            expires=time.time() + PAIR_PENDING_TTL)
    log(f"手机 {ip} 想替换已绑定的「{label}」，正在等电脑上点「允许」", "warn")
    threading.Thread(target=open_panel, daemon=True).start()
    return {"name": "等待电脑确认", "mac": mac, "pending": True}


def pending_pair_request():
    with PAIR_PENDING_LOCK:
        row = dict(PAIR_PENDING)
    if not row["ip"]:
        return None
    left = row["expires"] - time.time()
    if left <= 0:
        clear_pending_pair()
        return None
    row["seconds_left"] = int(left)
    return row


def clear_pending_pair():
    with PAIR_PENDING_LOCK:
        PAIR_PENDING.update(ip="", mac="", name="", expires=0.0)


def confirm_pair_request(approve):
    row = pending_pair_request()
    if not row:
        return {"ok": False, "msg": "没有待确认的绑定请求（可能已经过期）"}
    clear_pending_pair()
    if not approve:
        log(f"已拒绝手机 {row['ip']} 的绑定请求")
        return {"ok": True, "bound": False, "msg": "已拒绝"}
    result = apply_scanned_bind(row["ip"], row["mac"])
    try:
        pairing_manager().note_bound(row["ip"], result.get("name"))
    except Exception:
        pass
    return {"ok": True, "bound": True, "msg": "已绑定", "ip": row["ip"],
            "name": result.get("name")}


def pairing_manager():
    global PAIRING
    from local_pairing import Pairing
    if PAIRING is None:
        PAIRING = Pairing(bind_scanned_phone)
    return PAIRING


def body_too_large(headers, limit=200000):
    """面板只收几个字段的小 JSON；大 body 一律不读，别让人拿来撑内存。"""
    try:
        return int(headers.get("Content-Length") or 0) > limit
    except (TypeError, ValueError):
        return True


class Panel(http.server.BaseHTTPRequestHandler):
    server_version = f"PhoneSentinel/{APP_VERSION}"
    protocol_version = "HTTP/1.1"

    def handle(self):
        try:super().handle()
        except (ConnectionResetError, BrokenPipeError):pass  # A panel closed its keep-alive connection.

    def log_message(self, fmt, *args):
        pass

    def _no_frame(self):
        """面板不能被别人的网页嵌进去点按钮（界面重定位攻击）。"""
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", "frame-ancestors 'none'")

    def _loopback_origin(self, origin):
        """只认死写死的回环地址。以前是跟请求自己的 Host 头比，
        DNS 重绑定（evil.com 解析到 127.0.0.1）时两边一模一样，等于没查。"""
        port = self.server.server_address[1]
        return origin in (f"http://127.0.0.1:{port}", f"http://localhost:{port}",
                          f"http://[::1]:{port}")

    def _json(self, obj, code=200):
        data = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        try:
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self._no_frame()
            self.end_headers()
            self.wfile.write(data)
        except Exception:
            pass

    def _body(self):
        try:
            n = int(self.headers.get("Content-Length") or 0)
            if not n:
                return {}
            return json.loads(self.rfile.read(n).decode("utf-8"))
        except Exception:
            return {}

    def do_GET(self):
        path = urllib.parse.urlparse(self.path).path
        if path in ("/", "/index.html"):
            try:
                with open(UI_PATH, "r", encoding="utf-8") as f:
                    html = f.read()
                try:
                    ver = str(int(os.path.getmtime(os.path.join(BASE_DIR, "icon.ico"))))
                except Exception:
                    ver = str(int(time.time()))
                html = html.replace("{{ICONV}}", ver).encode("utf-8")
            except Exception as exc:
                html = (f"<h2>找不到 ui.html</h2><pre>{exc}</pre>").encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html)))
            self.send_header("Cache-Control", "no-store")
            self._no_frame()
            self.end_headers()
            try:
                self.wfile.write(html)
            except Exception:
                pass
            return
        if path in ("/icon.ico", "/favicon.ico", "/icon-256.png") or \
                (path.startswith("/icon-") and path.endswith(".png")):
            name = "icon-256.png" if path.endswith(".png") else "icon.ico"
            ctype = "image/png" if name.endswith(".png") else "image/x-icon"
            try:
                with open(os.path.join(BASE_DIR, name), "rb") as f:
                    data = f.read()
            except Exception:
                data = b""
            self.send_response(200 if data else 404)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            try:
                self.wfile.write(data)
            except Exception:
                pass
            return
        if path == "/api/status":
            self._json(build_status())
            return
        if path == "/api/panel-state":
            return self._json(panel_state())
        if path == "/api/current-network":
            return self._json({"ok": True, "ssid": get_ssid() or ""})
        if path == "/api/pair/status":
            return self._json(pairing_manager().status(include_pair_id=True))
        if path == "/api/pair/interfaces":
            from local_pairing import interfaces
            return self._json({'ok': True, 'interfaces': interfaces()})
        if path == "/api/ping":
            self._json({"ok": True, "app": APP_NAME, "version": APP_VERSION})
            return
        self._json({"ok": False, "msg": "not found"}, 404)

    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path
        origin = self.headers.get("Origin")
        if origin and not self._loopback_origin(origin):
            return self._json({"ok": False, "msg": "不允许跨站请求"}, 403)
        if body_too_large(self.headers):         # 别让人用一个请求把进程内存吃掉
            self.send_response(413)
            self.send_header("Content-Length", "0")
            self.end_headers()
            self.close_connection = True
            return
        body = self._body()
        cfg = HUB.cfg
        try:
            if path == '/api/pair/start':
                from local_pairing import interfaces
                rows = interfaces()
                requested = str(body.get('ip') or '')
                selected = next((r for r in rows if r['ip'] == requested), None) if requested else (rows[0] if rows else None)
                if not selected:
                    return self._json({'ok': False, 'msg': '未找到可用局域网地址，请先连接 Wi-Fi 或网线。'})
                with PAIRING_LOCK:
                    session = pairing_manager().start(selected, [r['ip'] for r in rows])
                    clear_pending_pair()
                return self._json(session)
            if path == '/api/pair/cancel':
                with PAIRING_LOCK:
                    pairing = pairing_manager()
                    requested = body.get('pair_id')
                    if requested is None or requested == pairing.status(include_pair_id=True)['pair_id']:
                        pairing.cancel()
                        clear_pending_pair()
                return self._json({'ok': True})
            if path == '/api/pair/confirm':
                approve = bool(body.get('approve'))
                with PAIRING_LOCK:
                    requested = body.get('pair_id')
                    status = pairing_manager().status(include_pair_id=True)
                    if requested is not None and (requested != status['pair_id'] or status['state'] != 'confirm'):
                        return self._json({'ok': False, 'msg': '该绑定请求已失效，请重新扫码。'}, 409)
                    if not approve:
                        clear_pending_pair()
                        return self._json({'ok': True, 'bound': False, 'msg': '已拒绝'})
                    return self._json(confirm_pair_request(approve=True))
            if path == "/api/settings":
                try:
                    persist_settings(cfg, body)
                except (ValueError, TypeError) as exc:
                    return self._json({'ok': False, 'msg': str(exc)}, 400)
                if 'lock_strategy' in body:
                    log('锁定方式：' + LOCK_LABELS[cfg['lock']['strategy']])
                log(f"设置已保存：失联时长 {cfg['detect']['away_seconds']} 秒，"
                    f"锁前倒计时 {cfg['action']['pre_lock_delay']} 秒")
                return self._json({"ok": True, "config": panel_state()["config"]})

            if path == "/api/scan":
                ips = local_ipv4_list()
                devs = scan_devices(ips[0] if ips else "",
                                    HUB.cfg["phone"].get("history") or [],
                                    HUB.cfg["phone"].get("names") or {})
                return self._json({"ok": True, "devices": devs,
                                   "bt": bt_devices()})

            if path == '/api/maintenance/clean':
                from maintenance import clean
                result = clean(BASE_DIR, LOG_PATH)
                log(result['msg'])
                return self._json(result)
            if path == '/api/phone/clear':
                if body.get('confirm') != 'clear-phone-history':
                    return self._json({'ok': False, 'msg': '需要手动确认清除绑定记录。'}, 400)
                with HUB.lock:
                    cfg['phone'].update(ip='',mac='',name='',history=[],names={})
                    save_config(cfg)
                set_status(phone_ip='',phase='NO_PHONE',phone=None,error='',away=0)
                log('已按用户操作清除手机绑定及历史记录')
                return self._json({'ok': True})

            if path == "/api/rename":
                mac = str(body.get("mac") or "").strip().lower()
                ip = str(body.get("ip") or "").strip()
                name = str(body.get("name") or "").strip()[:40]
                if not name:
                    return self._json({"ok": False, "msg": "名字不能为空"})
                if not mac and not ip:
                    return self._json({"ok": False, "msg": "缺少设备标识"})
                with HUB.lock:
                    names = HUB.cfg["phone"].setdefault("names", {})
                    key = mac or ip
                    names[key] = name
                    if ip and mac:
                        names.pop(ip, None)     # 统一按 MAC 存，避免重复
                    save_config(HUB.cfg)
                log(f"设备改名：{key} -> {name}")
                return self._json({"ok": True})

            if path == "/api/phone":
                ip = str(body.get("ip") or "").strip()
                mac = str(body.get("mac") or "").strip().lower()
                if not ip:
                    return self._json({"ok": False, "msg": "缺少 IP"})
                if not mac:
                    mac = arp_table().get(ip) or send_arp(ip) or ""
                name = str(body.get("name") or "").strip()
                with HUB.lock:
                    need_ssid = bool(cfg["network"].get("bind_ssid"))
                    if not name:
                        names = cfg["phone"].get("names") or {}
                        name = (names.get((mac or "").lower()) or names.get(ip)
                                or cfg["phone"].get("name") or "")
                cur = get_ssid() if need_ssid else ""      # 慢调用不要压在锁里
                with HUB.lock:                             # 改和存要一起，防插队写坏绑定
                    cfg["phone"]["ip"] = ip
                    cfg["phone"]["mac"] = mac
                    cfg["phone"]["name"] = name or cfg["phone"].get("name") or "我的手机"
                    if cur and cfg["network"].get("bind_ssid"):
                        cfg["network"]["ssid"] = cur
                    remember_phone(cfg, cfg["phone"]["name"], ip, mac)
                    save_config(cfg)
                    label = cfg["phone"]["name"]
                if cur and cfg["network"].get("bind_ssid"):
                    log(f"已把当前 Wi-Fi「{cur}」设为生效网络")
                if not mac:
                    log(f"绑定 {ip} 时没读到 MAC：这台设备换了 IP 就找不回来，"
                        "建议用手机扫码绑定或在路由器上给它固定 IP", "warn")
                set_status(phone_ip=ip, phase="INIT", error="")
                log(f"已绑定手机：{label}（{ip}）")
                return self._json({"ok": True, "ip": ip, "mac": mac})

            if path == "/api/calibrate/start":
                ok, msg = start_calibration()
                return self._json({"ok": ok, "msg": msg})

            if path == "/api/calibrate/stop":
                with CAL_LOCK:
                    CAL["recording"] = False
                return self._json({"ok": True, "msg": "已停止录制"})

            if path in ("/api/lock-check", "/api/background-check"):
                if not ACTION_LOCK.acquire(blocking=False):
                    return self._json({"ok": False, "msg": "正在执行锁定，请稍后检测"})
                try:
                    ok, msg = _wechat_lock_impl(cfg, dry_run=True)
                    answer = {'ok': ok, 'msg': msg, 'checked_at': time.time()}
                    set_status(background_check=answer)
                    if not ok: log('方式检测失败：'+msg, 'error')
                    return self._json(answer)
                finally:
                    ACTION_LOCK.release()

            if path == "/api/panel-close":
                hwnd = find_panel_window()
                if hwnd:
                    user32.ShowWindow(hwnd, 0)
                return self._json({"ok": True})

            if path == "/api/test":
                dry = bool(body.get("dry"))
                ok, msg = wechat_lock(cfg, dry_run=dry)
                log(("演练：" if dry else "手动测试：") + str(msg),
                    "ok" if ok else "error")
                return self._json({"ok": ok, "msg": msg})

            if path == "/api/pause":
                paused = bool(body.get("paused"))
                if paused:
                    HUB.paused.set()
                    log("已暂停监控")
                else:
                    HUB.paused.clear()
                    log("已恢复监控")
                return self._json({"ok": True, "paused": paused})

            if path == "/api/cancel":
                HUB.cancel_countdown.set()
                return self._json({"ok": True})

            if path == "/api/startup":
                on = bool(body.get("on"))
                ok = install_startup(on)
                return self._json({"ok": ok, "on": startup_enabled()})

            if path == "/api/quit":
                if PAIRING: PAIRING.cancel()
                close_panel()
                HUB.stop.set()
                threading.Timer(0.4, lambda: os._exit(0)).start()
                return self._json({"ok": True, "msg": "已退出"})

            return self._json({"ok": False, "msg": "not found"}, 404)
        except Exception as exc:
            return self._json({"ok": False, "msg": f"服务端出错：{exc}"}, 500)


class PanelServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = False

    def server_bind(self):
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()


def already_running_port():
    from http.client import HTTPConnection, HTTPException

    for port in range(8777, 8785):
        connection = HTTPConnection("127.0.0.1", port, timeout=0.35)
        try:
            connection.request("GET", "/api/ping")
            with connection.getresponse() as response:
                if response.status == 200:
                    identity = json.loads(response.read(4096))
                    if isinstance(identity, dict) and identity.get("ok") and identity.get("app") == APP_NAME:
                        return port
        except (OSError, HTTPException, ValueError):
            pass
        finally:
            connection.close()
    return None


def run_web(cfg, open_browser=True):
    running = already_running_port()
    if running:
        url = f"http://127.0.0.1:{running}/"
        log(f"面板已在运行：{url}")
        if open_browser:
            webbrowser.open(url)
        return

    httpd = start_http()
    try:
        start_monitor(HUB.cfg)
        if open_browser:
            webbrowser.open(f"http://127.0.0.1:{HUB.port}/")
        HUB.stop.wait()
    except KeyboardInterrupt:
        HUB.stop.set()
    finally:
        httpd.shutdown()
        httpd.server_close()


# ---------------------------------------------------------------- 原生托盘（零依赖）

PANEL_BROWSERS = {"msedge.exe", "chrome.exe"}
PANEL_OPEN_LOCK = threading.Lock()
PANEL_HOST = os.path.join(BASE_DIR, "panel", "SentinelPanel.exe")
PANEL_LEGACY_PROFILE = os.path.join(BASE_DIR, "browser_profile")
PANEL_PREVIOUS_PROFILE = os.path.join(PANEL_LEGACY_PROFILE, "app")
PANEL_RELEASE_PROFILES = os.path.join(PANEL_LEGACY_PROFILE, "panel")
PANEL_RETIRED_PROFILES = (
    (PANEL_LEGACY_PROFILE, False),
    (PANEL_PREVIOUS_PROFILE, True),
    (os.path.join(PANEL_RELEASE_PROFILES, "2.1.16"), True),
    (os.path.join(PANEL_RELEASE_PROFILES, "2.1.17"), True),
    (os.path.join(PANEL_RELEASE_PROFILES, "2.1.18"), True),
)

WM_APP = 0x8000
WM_TRAY = WM_APP + 1
WM_TIMER = 0x0113
WM_CLOSE = 0x0010
WM_DESTROY = 0x0002
WM_COMMAND = 0x0111
WM_LBUTTONUP = 0x0202
WM_LBUTTONDBLCLK = 0x0203
WM_RBUTTONUP = 0x0205

NIM_ADD, NIM_MODIFY, NIM_DELETE = 0, 1, 2
NIF_MESSAGE, NIF_ICON, NIF_TIP, NIF_INFO = 0x1, 0x2, 0x4, 0x10
NIIF_INFO = 0x1
NIIF_NOSOUND = 0x10

MF_STRING = 0x0000
MF_POPUP = 0x0010
MF_SEPARATOR = 0x0800
MF_CHECKED = 0x0008
MF_GRAYED = 0x0001
TPM_RETURNCMD = 0x0100
TPM_RIGHTBUTTON = 0x0002
TPM_LEFTALIGN = 0x0000


class GUID(ctypes.Structure):
    _fields_ = [("Data1", wintypes.DWORD), ("Data2", wintypes.WORD),
                ("Data3", wintypes.WORD), ("Data4", ctypes.c_ubyte * 8)]


class NOTIFYICONDATAW(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("hWnd", wintypes.HWND),
        ("uID", wintypes.UINT),
        ("uFlags", wintypes.UINT),
        ("uCallbackMessage", wintypes.UINT),
        ("hIcon", wintypes.HICON),
        ("szTip", wintypes.WCHAR * 128),
        ("dwState", wintypes.DWORD),
        ("dwStateMask", wintypes.DWORD),
        ("szInfo", wintypes.WCHAR * 256),
        ("uVersion", wintypes.UINT),
        ("szInfoTitle", wintypes.WCHAR * 64),
        ("dwInfoFlags", wintypes.DWORD),
        ("guidItem", GUID),
        ("hBalloonIcon", wintypes.HICON),
    ]


class POINTL(ctypes.Structure):
    _fields_ = [("x", ctypes.c_long), ("y", ctypes.c_long)]


class RECTL(ctypes.Structure):
    _fields_ = [("left", ctypes.c_long), ("top", ctypes.c_long),
                ("right", ctypes.c_long), ("bottom", ctypes.c_long)]


class WINDOWPLACEMENT(ctypes.Structure):
    _fields_ = [("length", wintypes.UINT), ("flags", wintypes.UINT),
                ("showCmd", wintypes.UINT), ("ptMinPosition", POINTL),
                ("ptMaxPosition", POINTL), ("rcNormalPosition", RECTL)]


class UNICODE_STRING(ctypes.Structure):
    _fields_ = [("length", wintypes.USHORT), ("capacity", wintypes.USHORT),
                ("buffer", ctypes.c_void_p)]


class WNDCLASSW(ctypes.Structure):
    _fields_ = [
        ("style", wintypes.UINT),
        ("lpfnWndProc", ctypes.c_void_p),
        ("cbClsExtra", ctypes.c_int),
        ("cbWndExtra", ctypes.c_int),
        ("hInstance", wintypes.HINSTANCE),
        ("hIcon", wintypes.HICON),
        ("hCursor", wintypes.HANDLE),
        ("hbrBackground", wintypes.HBRUSH),
        ("lpszMenuName", wintypes.LPCWSTR),
        ("lpszClassName", wintypes.LPCWSTR),
    ]


WNDPROC = ctypes.WINFUNCTYPE(ctypes.c_ssize_t, wintypes.HWND, wintypes.UINT,
                             ctypes.c_size_t, ctypes.c_ssize_t)


def _panel_fit_query(url):
    return urllib.parse.parse_qs(url.query).get("fit") == ["1"]


def _process_arguments(pid):
    handle = kernel32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not handle:
        return ()
    try:
        # Windows caps the command line at 32,767 UTF-16 code units plus its header.
        buf = ctypes.create_string_buffer(65536 + ctypes.sizeof(UNICODE_STRING))
        if _query_process(handle, 60, buf, len(buf), None) != 0:  # ProcessCommandLineInformation
            return ()
        value = UNICODE_STRING.from_buffer(buf)
        start = ctypes.addressof(buf)
        if not value.buffer or not start <= value.buffer <= start + len(buf) - value.length:
            return ()
        command = ctypes.wstring_at(value.buffer, value.length // ctypes.sizeof(ctypes.c_wchar))
        count = ctypes.c_int()
        args = shell32.CommandLineToArgvW(command, ctypes.byref(count))
        if not args:
            return ()
        try:
            return tuple(args[i] for i in range(count.value))
        finally:
            kernel32.LocalFree(args)
    finally:
        kernel32.CloseHandle(handle)


def _dedicated_panel(pid, profile, autofit):
    switches = dict(arg.split("=", 1) for arg in _process_arguments(pid)[1:]
                    if arg.startswith("--") and "=" in arg)
    path = switches.get("--user-data-dir", "")
    if not path or os.path.normcase(os.path.normpath(path)) != os.path.normcase(profile):
        return False
    try:
        launch = urllib.parse.urlsplit(switches.get("--app", ""))
        return (launch.scheme == "http" and launch.hostname == "127.0.0.1"
                and launch.port in range(8777, 8785) and launch.path in ("", "/", "/index.html")
                and _panel_fit_query(launch) == autofit)
    except ValueError:
        return False


def _panel_windows(profile, autofit):
    for w in list_windows():
        if w["title"] != APP_NAME or not w.get("class", "").startswith("Chrome_WidgetWin"):
            continue
        if os.path.basename(process_image(w["pid"])).lower() not in PANEL_BROWSERS:
            continue
        if _dedicated_panel(w["pid"], profile, autofit):
            yield w


def find_panel_window(visible_only=False):
    """Reuse only this installation's native settings window."""
    path = os.path.normcase(PANEL_HOST)
    hidden = None
    for w in list_windows():
        if w["title"] != APP_NAME or not w.get("class", "").startswith("WindowsForms10.Window"):
            continue
        if os.path.normcase(process_image(w["pid"])) != path:
            continue
        if w["visible"]:
            return w["hwnd"]
        if not visible_only:
            hidden = hidden or w["hwnd"]
    return hidden


def ui_version():
    """页面版本号：ui.html 或 icon.ico 一变就换，用来破浏览器的页面级缓存
    （Chromium 的 favicon 是按「页面地址」缓存的，只换图标地址不管用）。"""
    try:
        stamp = max(os.path.getmtime(UI_PATH),
                    os.path.getmtime(os.path.join(BASE_DIR, "icon.ico")))
        return str(int(stamp))
    except Exception:
        return str(int(time.time()))


def panel_url(native=False):
    port = getattr(HUB, "port", 8777)
    return f"http://127.0.0.1:{port}/?v={ui_version()}" + ("&native=1" if native else "")


def activate_panel(hwnd):
    if user32.IsIconic(hwnd):
        user32.ShowWindow(hwnd, 9)
    elif not user32.IsWindowVisible(hwnd):
        user32.ShowWindow(hwnd, 5)
    user32.SetForegroundWindow(hwnd)


def close_panel():
    hwnd = find_panel_window()
    if hwnd:
        user32.PostMessageW(hwnd, WM_CLOSE, 0, 0)


def open_panel():
    """打开小窗口；已开着就把它叫到前面。"""
    if not PANEL_OPEN_LOCK.acquire(blocking=False):
        return True
    try:
        hwnd = find_panel_window()
        if hwnd:
            activate_panel(hwnd)
            return True
        for profile, autofit in PANEL_RETIRED_PROFILES:
            for stale in _panel_windows(profile, autofit):
                user32.PostMessageW(stale["hwnd"], WM_CLOSE, 0, 0)
        url = panel_url()
        if os.path.isfile(PANEL_HOST):
            try:
                host = subprocess.Popen(
                    [PANEL_HOST, panel_url(native=True)], cwd=BASE_DIR,
                    stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, encoding="utf-8",
                    errors="replace", creationflags=CREATE_NO_WINDOW,
                )
                with host.stderr:
                    for _ in range(100):
                        if host.poll() is not None:
                            reason = host.stderr.read().strip() or f"退出码 {host.returncode}"
                            log(f"原生设置窗口启动失败：{reason}", "warn")
                            break
                        hwnd = find_panel_window(visible_only=True)
                        if hwnd:
                            activate_panel(hwnd)
                            return True
                        time.sleep(0.1)
                    else:
                        host.terminate()
                        log("原生设置窗口启动超时", "warn")
            except OSError as exc:
                log(f"原生设置窗口启动失败：{exc}", "warn")
        try:
            if webbrowser.open(url):
                return True
        except OSError as exc:
            log(f"默认浏览器启动失败：{exc}", "warn")
        log(f"无法打开设置面板。可在浏览器中访问 {url}", "error")
        return False
    finally:
        PANEL_OPEN_LOCK.release()


def tray_icon_handle():
    path = os.path.join(BASE_DIR, "icon.ico")
    size = user32.GetSystemMetrics(49) or 16  # SM_CXSMICON
    if os.path.exists(path):
        h = user32.LoadImageW(None, path, 1, size, size, 0x0010)  # IMAGE_ICON, LR_LOADFROMFILE
        if h:
            return h
    return user32.LoadIconW(None, ctypes.cast(ctypes.c_void_p(32512),
                                              wintypes.LPCWSTR))  # IDI_APPLICATION


class TrayApp:
    def __init__(self, cfg):
        self.cfg = cfg
        self.hwnd = None
        self.hicon = None
        self.nid = None
        self._proc = WNDPROC(self._wndproc)  # 保持引用，防 GC

    # ---------- 窗口过程 ----------
    def _wndproc(self, hwnd, msg, wparam, lparam):
        try:
            if msg == WM_TRAY:
                ev = lparam & 0xFFFF
                if ev in (WM_LBUTTONUP, WM_LBUTTONDBLCLK):
                    # 打开面板可能要等好几秒，压在窗口过程里托盘就再也不响应了
                    threading.Thread(target=open_panel, daemon=True).start()
                elif ev == WM_RBUTTONUP:
                    self._show_menu()
                return 0
            if msg == WM_TIMER:
                self._refresh_tip()
                return 0
            if msg == WM_CLOSE:
                return 0          # 隐藏窗口被"关闭"时不要退出，否则托盘就没了
            if msg == WM_DESTROY:
                user32.PostQuitMessage(0)
                return 0
        except Exception as exc:
            log(f"托盘消息处理异常：{exc}", "error")
        return user32.DefWindowProcW(hwnd, msg, wparam, lparam)

    # ---------- 托盘 ----------
    def _refresh_tip(self):
        st = get_status()
        text = {
            "PRESENT": "手机在线 · 监控中",
            "VERIFYING": "正在复核手机连接",
            "LEAVING": f"手机失联 {int(st['away'])} 秒",
            "AWAY": "手机已离开",
            "LOCKING": "正在锁定",
            "LOCKED": "已完成锁定",
            "FAILED": "锁定失败，请查看日志",
            "PAUSED": "已暂停",
            "NET_DOWN": "网络异常，已暂停",
            "WRONG_NET": "非办公网络，已暂停",
            "NO_PHONE": "还没选择手机",
            "ERROR": "监控异常，正在自动重启",
        }.get(st["phase"], "启动中")
        tip = f"{APP_NAME} · {text}"
        if self.cfg["phone"].get("ip"):
            who = self.cfg["phone"].get("name") or self.cfg["phone"]["ip"]
            tip += f"（{who}，{self.cfg['detect']['away_seconds']} 秒阈值）"
        nid = NOTIFYICONDATAW()
        nid.cbSize = ctypes.sizeof(NOTIFYICONDATAW)
        nid.hWnd = self.hwnd
        nid.uID = 1
        nid.uFlags = NIF_TIP
        nid.szTip = tip[:120]
        shell32.Shell_NotifyIconW(NIM_MODIFY, ctypes.byref(nid))

    def _balloon(self, title, text):
        nid = NOTIFYICONDATAW()
        nid.cbSize = ctypes.sizeof(NOTIFYICONDATAW)
        nid.hWnd = self.hwnd
        nid.uID = 1
        nid.uFlags = NIF_INFO
        nid.szInfo = text[:250]
        nid.szInfoTitle = title[:60]
        nid.dwInfoFlags = NIIF_INFO
        if self.cfg['action'].get('muted', False):
            nid.dwInfoFlags |= NIIF_NOSOUND
        shell32.Shell_NotifyIconW(NIM_MODIFY, ctypes.byref(nid))

    def _menu(self):
        h = user32.CreatePopupMenu()
        user32.AppendMenuW(h, MF_STRING, 1, "打开面板")
        user32.AppendMenuW(h, MF_SEPARATOR, 0, None)

        st = get_status()
        phase_txt = {
            "PRESENT": "手机在线，监控中",
            "VERIFYING": "正在复核手机连接",
            "LEAVING": f"手机失联 {int(st['away'])} 秒",
            "AWAY": "手机已离开",
            "LOCKING": "正在锁定",
            "LOCKED": "已完成锁定",
            "FAILED": "锁定失败，请查看日志",
            "PAUSED": "监控已暂停",
            "NET_DOWN": "网络异常，已暂停",
            "WRONG_NET": "非办公网络，已暂停",
            "NO_PHONE": "还没选择手机",
            "ERROR": "监控异常，正在自动重启",
        }.get(st["phase"], "启动中")
        phone = self.cfg["phone"].get("ip") or "未绑定"
        pname = self.cfg["phone"].get("name") or ""
        user32.AppendMenuW(h, MF_STRING | MF_GRAYED, 0,
                           f"状态：{phase_txt}")
        user32.AppendMenuW(h, MF_STRING | MF_GRAYED, 0,
                           f"手机：{pname}（{phone}）" if pname else f"手机：{phone}")

        sub = user32.CreatePopupMenu()
        cur = int(self.cfg["detect"]["away_seconds"])
        for i, sec in enumerate((15, 30, 60, 90, 180)):
            label = f"{sec} 秒" if sec < 60 else f"{sec // 60} 分钟"
            flags = MF_STRING | (MF_CHECKED if cur == sec else 0)
            user32.AppendMenuW(sub, flags, 100 + i, label)
        user32.AppendMenuW(h, MF_POPUP, sub, "手机离开多久后锁定")

        user32.AppendMenuW(h, MF_SEPARATOR, 0, None)
        user32.AppendMenuW(h, MF_STRING, 2,
                           "恢复监控" if HUB.paused.is_set() else "暂停监控")
        user32.AppendMenuW(h, MF_STRING, 4, "立即" + LOCK_LABELS.get(self.cfg["lock"].get("strategy"), "锁定微信"))
        user32.AppendMenuW(h, MF_STRING, 6, "一键自检")
        user32.AppendMenuW(h, MF_SEPARATOR, 0, None)
        user32.AppendMenuW(h, MF_STRING, 5, "退出")
        user32.SetMenuDefaultItem(h, 1, 0)
        return h

    def _show_menu(self):
        h = self._menu()
        pt = wintypes.POINT()
        user32.GetCursorPos(ctypes.byref(pt))
        user32.SetForegroundWindow(self.hwnd)
        cmd = user32.TrackPopupMenu(h, TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_LEFTALIGN,
                                    pt.x, pt.y, 0, self.hwnd, None)
        user32.PostMessageW(self.hwnd, WM_NULL_MSG, 0, 0)
        user32.DestroyMenu(h)
        if cmd:
            self._handle(cmd)

    def _handle(self, cmd):
        if cmd == 1:
            threading.Thread(target=open_panel, daemon=True).start()
        elif cmd == 2:
            if HUB.paused.is_set():
                HUB.paused.clear()
                log("托盘：恢复监控")
            else:
                HUB.paused.set()
                log("托盘：已暂停监控")
            self._refresh_tip()
        elif cmd == 3:
            ok, msg = start_calibration()
            self._balloon("校准锁定动作", "请切到微信，手动点一次「锁定」，然后按 Enter 结束。")
            log("托盘：" + msg)
        elif cmd == 4:
            # 试锁要起子进程、等 UIA，最多 20 秒；放在窗口过程里托盘会假死
            self._in_thread(self._try_lock_now)
        elif cmd == 5:
            self.quit()
        elif cmd == 6:
            self._in_thread(run_selfcheck)
        elif 100 <= cmd < 105:
            sec = (15, 30, 60, 90, 180)[cmd - 100]
            HUB.cfg["detect"]["away_seconds"] = sec
            save_config(HUB.cfg)
            set_status(threshold=sec)
            log(f"托盘：阈值改为 {sec} 秒")
            self._refresh_tip()

    def _in_thread(self, fn):
        """托盘菜单一律开干线程；线程里出异常也要让他看见，别默默什么都不发生。"""
        def wrapper():
            try:
                fn()
            except Exception as exc:
                log(f"托盘操作失败：{exc!r}", "error")
                try:
                    user32.MessageBoxW(None, f"这一步没做成：{exc}", APP_NAME, 0x30)
                except Exception:
                    pass
        threading.Thread(target=wrapper, daemon=True).start()

    def _try_lock_now(self):
        ok, msg = wechat_lock(HUB.cfg, dry_run=False)
        log(("托盘试锁：" if ok else "托盘试锁失败：") + str(msg),
            "ok" if ok else "error")
        self._balloon("锁定结果", msg)

    # ---------- 生命周期 ----------
    def run(self):
        hinst = kernel32.GetModuleHandleW(None)
        wc = WNDCLASSW()
        wc.lpfnWndProc = ctypes.cast(self._proc, ctypes.c_void_p)
        wc.hInstance = hinst
        wc.lpszClassName = "PhoneSentinelTrayWnd"
        wc.hIcon = tray_icon_handle()
        if not user32.RegisterClassW(ctypes.byref(wc)):
            raise RuntimeError("注册窗口类失败")
        self.hwnd = user32.CreateWindowExW(0, wc.lpszClassName,
                                           "PhoneSentinelHostWindow", 0,
                                           0, 0, 0, 0, None, None, hinst, None)
        if not self.hwnd:
            raise RuntimeError("创建托盘窗口失败")

        self.hicon = tray_icon_handle()
        self.nid = NOTIFYICONDATAW()
        self.nid.cbSize = ctypes.sizeof(NOTIFYICONDATAW)
        self.nid.hWnd = self.hwnd
        self.nid.uID = 1
        self.nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP
        self.nid.uCallbackMessage = WM_TRAY
        self.nid.hIcon = self.hicon
        self.nid.szTip = f"{APP_NAME} · 启动中"
        if not shell32.Shell_NotifyIconW(NIM_ADD, ctypes.byref(self.nid)):
            raise RuntimeError("添加托盘图标失败")
        log("托盘图标已注册（Win11 会先放进右下角 ^ 溢出区，拖到任务栏即可常显）")

        user32.SetTimer(self.hwnd, 1, 2000, None)
        self._refresh_tip()
        self._balloon(APP_NAME, "已在后台守护：手机离开这个 Wi-Fi 就会锁微信。点击图标查看设置。")

        msg = wintypes.MSG()
        while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
            user32.TranslateMessage(ctypes.byref(msg))
            user32.DispatchMessageW(ctypes.byref(msg))

    def quit(self):
        close_panel()
        try:
            if self.nid:
                shell32.Shell_NotifyIconW(NIM_DELETE, ctypes.byref(self.nid))
            user32.DestroyWindow(self.hwnd)
        except Exception:
            pass
        HUB.stop.set()
        threading.Timer(0.3, lambda: os._exit(0)).start()


WM_NULL_MSG = 0x0000

user32.CreatePopupMenu.restype = wintypes.HMENU
user32.AppendMenuW.argtypes = (wintypes.HMENU, wintypes.UINT, ctypes.c_void_p,
                               wintypes.LPCWSTR)
user32.TrackPopupMenu.argtypes = (wintypes.HMENU, wintypes.UINT, ctypes.c_int,
                                  ctypes.c_int, ctypes.c_int, wintypes.HWND,
                                  ctypes.c_void_p)
user32.TrackPopupMenu.restype = ctypes.c_int
user32.CreateWindowExW.restype = wintypes.HWND
user32.LoadImageW.argtypes = (wintypes.HINSTANCE, wintypes.LPCWSTR, wintypes.UINT,
                              ctypes.c_int, ctypes.c_int, wintypes.UINT)
user32.LoadImageW.restype = wintypes.HANDLE
user32.LoadIconW.argtypes = (wintypes.HINSTANCE, wintypes.LPCWSTR)
user32.LoadIconW.restype = wintypes.HANDLE
user32.CreateWindowExW.argtypes = (wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR,
                                   wintypes.DWORD, ctypes.c_int, ctypes.c_int,
                                   ctypes.c_int, ctypes.c_int, wintypes.HWND,
                                   wintypes.HMENU, wintypes.HINSTANCE,
                                   ctypes.c_void_p)
user32.RegisterClassW.argtypes = (ctypes.POINTER(WNDCLASSW),)
user32.DefWindowProcW.argtypes = (wintypes.HWND, wintypes.UINT, ctypes.c_size_t,
                                  ctypes.c_ssize_t)
user32.DefWindowProcW.restype = ctypes.c_ssize_t
user32.MoveWindow.argtypes = (wintypes.HWND, ctypes.c_int, ctypes.c_int,
                              ctypes.c_int, ctypes.c_int, wintypes.BOOL)
user32.BringWindowToTop.argtypes = (wintypes.HWND,)
user32.AttachThreadInput.argtypes = (wintypes.DWORD, wintypes.DWORD, wintypes.BOOL)
user32.GetWindowThreadProcessId.restype = wintypes.DWORD
kernel32.GetCurrentThreadId.restype = wintypes.DWORD
user32.SetWindowPos.argtypes = (wintypes.HWND, wintypes.HWND, ctypes.c_int,
                                ctypes.c_int, ctypes.c_int, ctypes.c_int,
                                wintypes.UINT)
user32.DestroyWindow.argtypes = (wintypes.HWND,)
user32.GetWindow.argtypes = (wintypes.HWND, wintypes.UINT)
user32.GetWindow.restype = wintypes.HWND
user32.GetDpiForWindow.argtypes = (wintypes.HWND,)
user32.GetDpiForWindow.restype = wintypes.UINT
user32.PostMessageW.argtypes = (wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)
HWND_TOPMOST = wintypes.HWND(-1)
HWND_NOTOPMOST = wintypes.HWND(-2)
user32.DefWindowProcW.restype = ctypes.c_ssize_t
kernel32.GetModuleHandleW.restype = wintypes.HMODULE

shell32 = ctypes.WinDLL("shell32", use_last_error=True)
shell32.Shell_NotifyIconW.argtypes = (wintypes.DWORD,
                                      ctypes.POINTER(NOTIFYICONDATAW))
shell32.CommandLineToArgvW.argtypes = (wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_int))
shell32.CommandLineToArgvW.restype = ctypes.POINTER(wintypes.LPWSTR)
kernel32.LocalFree.argtypes = (wintypes.HLOCAL,)
kernel32.LocalFree.restype = wintypes.HLOCAL
_query_process = ctypes.WinDLL("ntdll").NtQueryInformationProcess
_query_process.argtypes = (wintypes.HANDLE, wintypes.ULONG, ctypes.c_void_p,
                           wintypes.ULONG, ctypes.POINTER(wintypes.ULONG))
_query_process.restype = wintypes.LONG


def start_http():
    bind_error = None
    for port in range(8777, 8785):
        try:
            httpd = PanelServer(("127.0.0.1", port), Panel)
        except OSError as exc:
            bind_error = exc
            continue
        HUB.port = port
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        log(f"面板地址：http://127.0.0.1:{port}/")
        return httpd
    raise OSError("无法监听本机面板端口 8777–8784") from bind_error


def maintenance_thread():
    from maintenance import clean
    while not HUB.stop.is_set():
        if HUB.cfg.get('maintenance', {}).get('auto_clean', True):
            try:
                result = clean(BASE_DIR, LOG_PATH)
                if result['bytes']:log(result['msg'])
            except Exception as exc:log('清理暂未完成：'+str(exc), 'error')
        HUB.stop.wait(6*3600)


def run_tray(cfg, open_at_start=False):
    running = already_running_port()
    if running:
        HUB.port = running
        log("已经有实例在运行，直接打开面板")
        open_panel()
        return
    httpd = start_http()
    try:
        start_monitor(HUB.cfg)
        if open_at_start:
            threading.Thread(target=open_panel, daemon=True).start()
        try:
            TrayApp(cfg).run()
        except Exception as exc:
            log(f"托盘启动失败：{exc}。正在后台运行，仍可打开设置面板。", "error")
            HUB.stop.wait()
    finally:
        HUB.stop.set()
        httpd.shutdown()
        httpd.server_close()


# ---------------------------------------------------------------- 入口

def main():
    global HUB
    enable_dpi_awareness()
    cfg = load_config()
    HUB = Hub(cfg)

    ap = argparse.ArgumentParser(description=f"{APP_NAME} - 手机离开自动锁定微信")
    ap.add_argument("cmd", nargs="?", default="tray",
                    choices=["tray", "web", "gui", "learn", "calibrate", "run",
                             "probe", "selfcheck", "test-lock", "install-startup",
                             "uninstall-startup"])
    ap.add_argument("--dry-run", action="store_true", help="只演练，不真正点击")
    ap.add_argument("--no-browser", action="store_true", help="不自动打开浏览器")
    ap.add_argument("--open", action="store_true", help="启动时直接弹出面板")
    args = ap.parse_args()

    if args.cmd == "tray":
        run_tray(cfg, open_at_start=args.open)
    elif args.cmd in ("web", "gui"):
        run_web(cfg, open_browser=not args.no_browser)
    elif args.cmd == "learn":
        cmd_learn(cfg)
    elif args.cmd == "calibrate":
        cmd_calibrate(cfg)
    elif args.cmd == "probe":
        cmd_probe(cfg)
    elif args.cmd == "selfcheck":
        cmd_selfcheck(cfg)
    elif args.cmd == "test-lock":
        cmd_test_lock(cfg, dry_run=args.dry_run)
    elif args.cmd == "run":
        cmd_run(cfg, dry_run=args.dry_run)
    elif args.cmd == "install-startup":
        install_startup(True)
        print("开机自启：" + ("已开启" if startup_enabled() else "设置失败"))
    elif args.cmd == "uninstall-startup":
        install_startup(False)
        print("开机自启：已关闭")


if __name__ == "__main__":
    try:
        main()
    except Exception:
        import traceback
        log("哨兵启动出错：\n" + traceback.format_exc(), "error")
        sys.exit(1)
