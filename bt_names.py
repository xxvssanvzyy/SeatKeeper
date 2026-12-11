# -*- coding: utf-8 -*-
"""读取电脑蓝牙里认识（配对/连接过）的设备名。

数据源：HKLM\\SYSTEM\\CurrentControlSet\\Services\\BTHPORT\\Parameters\\Devices
每个子键是一个蓝牙 MAC，值里有 Name（ASCII）和 COD（Class of Device，用来判断是手机还是耳机）。
只读注册表，不需要管理员权限，也不需要 Bluetooth API（那套 API 在本机会返回 1306）。
"""
import winreg

BTHPORT = r"SYSTEM\CurrentControlSet\Services\BTHPORT\Parameters\Devices"

MAJOR = {0: "其他", 1: "电脑", 2: "手机", 3: "网络", 4: "音频", 5: "外设",
         6: "影像", 7: "穿戴", 8: "玩具", 9: "健康"}


def _decode(raw):
    if isinstance(raw, bytes):
        for enc in ("utf-8", "gbk", "utf-16-le"):
            try:
                text = raw.decode(enc).replace("\x00", "").strip()
                if text and all(ch.isprintable() for ch in text):
                    return text
            except Exception:
                continue
        return ""
    return str(raw).strip() if raw is not None else ""


def known_devices():
    """返回 [{name, mac, kind, major}]，手机类排最前。"""
    out = []
    try:
        key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, BTHPORT)
    except Exception:
        return out

    with key:
        try:
            count = winreg.QueryInfoKey(key)[0]
        except Exception:
            return out
        for i in range(count):
            try:
                sub = winreg.EnumKey(key, i)
            except OSError:
                break
            raw_key = sub.replace("-", "").lower()
            if len(raw_key) != 12:
                continue
            mac = ":".join(raw_key[j:j + 2] for j in range(0, 12, 2))
            name, cod = "", 0
            try:
                with winreg.OpenKey(key, sub) as sk:
                    try:
                        name = _decode(winreg.QueryValueEx(sk, "Name")[0])
                    except Exception:
                        pass
                    try:
                        cod = int(winreg.QueryValueEx(sk, "COD")[0])
                    except Exception:
                        pass
            except Exception:
                continue
            if not name:
                continue
            major = (cod >> 8) & 0x1F
            out.append({"name": name, "mac": mac, "cod": cod,
                        "major": major, "kind": MAJOR.get(major, "其他")})

    out.sort(key=lambda d: (0 if d["kind"] == "手机" else 1, d["name"].lower()))
    return out


def oui(mac):
    return mac.replace(":", "").replace("-", "").lower()[:6]


if __name__ == "__main__":
    rows = known_devices()
    print(f"共 {len(rows)} 台蓝牙设备：")
    for d in rows:
        print(f"  {d['name']:<26} {d['mac']}  {d['kind']}  COD={d['cod']}")
    if not any(d["kind"] == "手机" for d in rows):
        print("\n提示：没有手机类设备。用电脑蓝牙配对一次手机，这里就会出现手机名。")
