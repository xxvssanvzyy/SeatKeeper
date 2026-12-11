# -*- coding: utf-8 -*-
"""UI Automation 极简封装（纯 ctypes）：直接读微信的控件树、调用控件动作。

对应 COM 接口：IUIAutomation / IUIAutomationElement / IUIAutomationElementArray /
IUIAutomationInvokePattern。虚表位置按 UIAutomationClient.h 的定义。
"""
import ctypes
from ctypes import byref, POINTER, c_void_p

ole32 = ctypes.WinDLL("ole32")
oleaut = ctypes.WinDLL("oleaut32")
user32 = ctypes.WinDLL("user32")
user32.GetWindowTextLengthW.argtypes = (c_void_p,)
user32.GetWindowTextW.argtypes = (c_void_p, ctypes.c_wchar_p, ctypes.c_int)
user32.GetClassNameW.argtypes = (c_void_p, ctypes.c_wchar_p, ctypes.c_int)
user32.IsWindowVisible.argtypes = (c_void_p,)

CLSCTX_INPROC_SERVER = 1
TreeScope_Descendants = 4
TreeScope_Children = 2

P_NAME = 30005
P_CONTROL_TYPE = 30003
P_AUTOMATION_ID = 30011
P_IS_OFFSCREEN = 30022
P_IS_ENABLED = 30010
P_BOUNDING_RECT = 30001

PATTERN_INVOKE = 10000
PATTERN_LEGACY = 10018

CONTROL_TYPES = {
    50000: "Button", 50001: "Calendar", 50002: "CheckBox", 50003: "ComboBox",
    50004: "Edit", 50005: "Hyperlink", 50006: "Image", 50007: "ListItem",
    50008: "List", 50009: "Menu", 50010: "MenuBar", 50011: "MenuItem",
    50012: "ProgressBar", 50013: "RadioButton", 50014: "ScrollBar",
    50015: "Slider", 50016: "Spinner", 50017: "StatusBar", 50018: "Tab",
    50019: "TabItem", 50020: "Text", 50021: "ToolBar", 50022: "ToolTip",
    50023: "Tree", 50024: "TreeItem", 50025: "Custom", 50026: "Group",
    50027: "Thumb", 50032: "Window", 50033: "Pane", 50036: "Table",
    50037: "TitleBar",
}


class VARIANT(ctypes.Structure):
    _fields_ = [("vt", ctypes.c_ushort), ("r1", ctypes.c_ushort),
                ("r2", ctypes.c_ushort), ("r3", ctypes.c_ushort),
                ("val", ctypes.c_uint64 * 2)]


class GUID(ctypes.Structure):
    _fields_ = [("d1", ctypes.c_ulong), ("d2", ctypes.c_ushort),
                ("d3", ctypes.c_ushort), ("d4", ctypes.c_ubyte * 8)]


def _guid(d1, d2, d3, tail):
    return GUID(d1, d2, d3, (ctypes.c_ubyte * 8)(*tail))


CLSID_CUIAutomation = _guid(0xFF48DBA4, 0x60EF, 0x4201,
                            (0xAA, 0x87, 0x54, 0x10, 0x3E, 0xEF, 0x59, 0x4E))
IID_IUIAutomation = _guid(0x30CBE57D, 0xD9D0, 0x452A,
                          (0xAB, 0x13, 0x7A, 0xC5, 0xAC, 0x48, 0x25, 0xEE))


def _vcall(obj, idx, argtypes, *args):
    ptr = obj if isinstance(obj, ctypes.c_void_p) else ctypes.c_void_p(obj)
    vtable = ctypes.cast(ptr, POINTER(POINTER(c_void_p)))[0]
    proto = ctypes.WINFUNCTYPE(ctypes.c_long, c_void_p, *argtypes)
    return proto(vtable[idx])(ptr, *args)


def _release(obj):
    try:
        ptr = obj if isinstance(obj, ctypes.c_void_p) else ctypes.c_void_p(obj)
        ctypes.WINFUNCTYPE(ctypes.c_ulong, c_void_p)(
            ctypes.cast(ptr, POINTER(POINTER(c_void_p)))[0][2])(ptr)
    except Exception:
        pass


class UIA:
    def __init__(self):
        ole32.CoInitializeEx(None, 0x2)
        self.app = c_void_p()
        hr = ole32.CoCreateInstance(byref(CLSID_CUIAutomation), None,
                                    CLSCTX_INPROC_SERVER, byref(IID_IUIAutomation),
                                    byref(self.app))
        if hr != 0:
            raise RuntimeError(f"创建 IUIAutomation 失败: {hr:#x}")

    # ---------- 元素 ----------
    def from_hwnd(self, hwnd):
        elem = c_void_p()
        hr = _vcall(self.app, 6, (c_void_p, POINTER(c_void_p)), hwnd, byref(elem))
        return elem if hr == 0 and elem else None

    def _find(self, parent, scope, cond):
        arr = c_void_p()
        hr = _vcall(parent, 6, (ctypes.c_int, c_void_p, POINTER(c_void_p)),
                    scope, cond, byref(arr))
        if hr != 0 or not arr:
            return []
        n = ctypes.c_int(0)
        _vcall(arr, 3, (POINTER(ctypes.c_int),), byref(n))
        out = []
        for i in range(n.value):
            e = c_void_p()
            if _vcall(arr, 4, (ctypes.c_int, POINTER(c_void_p)), i, byref(e)) == 0 and e:
                out.append(e)
        _release(arr)
        return out

    def descendants(self, parent):
        cond = c_void_p()
        _vcall(self.app, 21, (POINTER(c_void_p),), byref(cond))
        out = self._find(parent, TreeScope_Descendants, cond)
        _release(cond)
        return out

    def children(self, parent):
        cond = c_void_p()
        _vcall(self.app, 21, (POINTER(c_void_p),), byref(cond))
        out = self._find(parent, TreeScope_Children, cond)
        _release(cond)
        return out

    # ---------- 属性 ----------
    def prop(self, elem, pid):
        var = VARIANT()
        hr = _vcall(elem, 10, (ctypes.c_int, POINTER(VARIANT)), pid, byref(var))
        if hr != 0:
            return None
        if var.vt == 8:      # BSTR
            ptr = ctypes.cast(byref(var, 8), POINTER(c_void_p))[0]
            if not ptr:
                return ""
            s = ctypes.wstring_at(ptr)
            oleaut.SysFreeString(c_void_p(ptr))
            return s
        if var.vt == 3:
            return int(var.val[0]) & 0xFFFFFFFF
        if var.vt == 19:
            return int(var.val[0]) & 0xFFFFFFFF
        if var.vt == 11:
            return bool(int(var.val[0]) & 0xFFFF)
        return None

    def name(self, elem):
        return self.prop(elem, P_NAME) or ""

    def automation_id(self, elem):
        return self.prop(elem, P_AUTOMATION_ID) or ""

    def control_type(self, elem):
        ct = self.prop(elem, P_CONTROL_TYPE)
        return CONTROL_TYPES.get(ct, str(ct))

    def is_offscreen(self, elem):
        return bool(self.prop(elem, P_IS_OFFSCREEN))

    def is_enabled(self, elem):
        return bool(self.prop(elem, P_IS_ENABLED))

    def rect(self, elem):
        """返回 (x, y, w, h)；BoundingRectangle 是 VT_ARRAY|VT_R8 的 4 个 double。"""
        var = VARIANT()
        hr = _vcall(elem, 10, (ctypes.c_int, POINTER(VARIANT)),
                    P_BOUNDING_RECT, byref(var))
        if hr != 0 or var.vt != 0x2005:      # VT_ARRAY | VT_R8
            return None
        psa = ctypes.cast(byref(var, 8), POINTER(c_void_p))[0]
        if not psa:
            return None
        data = c_void_p()
        oleaut.SafeArrayAccessData.argtypes = (c_void_p, POINTER(c_void_p))
        oleaut.SafeArrayUnaccessData.argtypes = (c_void_p,)
        if oleaut.SafeArrayAccessData(c_void_p(psa), byref(data)) != 0:
            return None
        try:
            d = ctypes.cast(data, POINTER(ctypes.c_double))
            # UIA packs UiaRect as left, top, width, height (not RECT).
            return tuple(int(d[i]) for i in range(4))
        finally:
            oleaut.SafeArrayUnaccessData(c_void_p(psa))
            oleaut.VariantClear(byref(var))

    # ---------- 动作 ----------
    def supports_invoke(self, elem):
        pat = c_void_p()
        hr = _vcall(elem, 16, (ctypes.c_int, POINTER(c_void_p)),
                    PATTERN_INVOKE, byref(pat))
        supported = hr == 0 and bool(pat)
        if pat:
            _release(pat)
        return supported

    def close(self):
        if self.app:
            _release(self.app)
            self.app = c_void_p()
            ole32.CoUninitialize()

    def invoke(self, elem):
        """调用按钮/菜单项（InvokePattern）。"""
        pat = c_void_p()
        hr = _vcall(elem, 16, (ctypes.c_int, POINTER(c_void_p)),
                    PATTERN_INVOKE, byref(pat))
        if hr != 0 or not pat:
            return False
        try:
            hr2 = _vcall(pat, 3, ())
            return hr2 in (0, 1)
        finally:
            _release(pat)

    # ---------- 查找 ----------
    def find(self, parent, name=None, aid=None, exact=True):
        for e in self.descendants(parent):
            if aid and self.automation_id(e) == aid:
                return e
            if name:
                nm = self.name(e)
                if (nm == name) if exact else (name in nm):
                    return e
            _release(e)
        return None

    def find_by_name(self, parent, text, exact=False):
        for e in self.descendants(parent):
            nm = self.name(e)
            if nm and ((nm == text) if exact else (text in nm)):
                return e
            _release(e)
        return None

    def dump(self, parent, limit=200):
        rows = []
        for e in self.descendants(parent)[:limit]:
            rows.append((self.control_type(e), self.name(e),
                         self.automation_id(e), self.is_offscreen(e)))
            _release(e)
        return rows


def enum_windows(title=None, class_prefix=None, pid=None):
    """枚举顶层窗口，可按标题/类名前缀/进程过滤。"""

    class RECT(ctypes.Structure):
        _fields_ = [("left", ctypes.c_long), ("top", ctypes.c_long),
                    ("right", ctypes.c_long), ("bottom", ctypes.c_long)]

    res = []

    def cb(hwnd, lparam):
        n = user32.GetWindowTextLengthW(hwnd)
        buf = ctypes.create_unicode_buffer(n + 2)
        if n:
            user32.GetWindowTextW(hwnd, buf, n + 2)
        cls = ctypes.create_unicode_buffer(256)
        user32.GetClassNameW(hwnd, cls, 256)
        if title is not None and title not in buf.value:
            return True
        if class_prefix and not cls.value.startswith(class_prefix):
            return True
        if pid is not None:
            wp = ctypes.c_ulong(0)
            user32.GetWindowThreadProcessId(c_void_p(hwnd), byref(wp))
            if wp.value != pid:
                return True
        r = RECT()
        user32.GetWindowRect(c_void_p(hwnd), byref(r))
        res.append({"hwnd": hwnd, "title": buf.value, "class": cls.value,
                    "visible": bool(user32.IsWindowVisible(c_void_p(hwnd))),
                    "rect": (r.left, r.top, r.right - r.left, r.bottom - r.top)})
        return True

    user32.EnumWindows(ctypes.WINFUNCTYPE(ctypes.c_bool, c_void_p, c_void_p)(cb), 0)
    return res
