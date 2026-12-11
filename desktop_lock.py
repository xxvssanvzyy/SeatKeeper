"""Windows desktop locking with explicit session-state verification."""
import ctypes
from ctypes import wintypes as W
import sys
import time

class SessionInfo(ctypes.Structure):
    _fields_=[('session_id',W.ULONG),('state',ctypes.c_int),('flags',W.LONG),
              ('station',W.WCHAR*33),('user',W.WCHAR*21),('domain',W.WCHAR*18),
              ('times',ctypes.c_longlong*5),('counters',W.DWORD*6)]
class SessionData(ctypes.Union):
    _fields_=[('info',SessionInfo)]
class SessionInfoEx(ctypes.Structure):
    _fields_=[('level',W.DWORD),('data',SessionData)]

wts=ctypes.WinDLL('wtsapi32',use_last_error=True)
wts.WTSQuerySessionInformationW.argtypes=(W.HANDLE,W.DWORD,ctypes.c_int,ctypes.POINTER(ctypes.c_void_p),ctypes.POINTER(W.DWORD))
wts.WTSQuerySessionInformationW.restype=W.BOOL
wts.WTSFreeMemory.argtypes=(ctypes.c_void_p,)
user=ctypes.WinDLL('user32',use_last_error=True)
user.LockWorkStation.argtypes=();user.LockWorkStation.restype=W.BOOL

def session_locked():
    ptr=ctypes.c_void_p();size=W.DWORD()
    if not wts.WTSQuerySessionInformationW(None,0xffffffff,25,ctypes.byref(ptr),ctypes.byref(size)):
        return None
    try:
        if size.value<ctypes.sizeof(SessionInfoEx):return None
        info=ctypes.cast(ptr,ctypes.POINTER(SessionInfoEx)).contents
        if info.level!=1 or info.data.info.flags not in (0,1):return None
        flag=info.data.info.flags
        ver=sys.getwindowsversion()
        return flag==1 if (ver.major,ver.minor)==(6,1) else flag==0
    finally:wts.WTSFreeMemory(ptr)

def execute(probe=False,query=session_locked,request=None,now=time.monotonic,sleep=time.sleep):
    start=now();state=query()
    if probe:
        return {'ok':state is not None,'msg':'Windows 锁屏接口已就绪，当前桌面'+('已锁定。' if state else '未锁定。') if state is not None else '无法读取 Windows 会话状态，请检查当前登录会话。'}
    if state is True:return {'ok':True,'msg':'Windows 桌面已经锁定。','elapsed_ms':0}
    if request is None:request=user.LockWorkStation
    if not request():return {'ok':False,'msg':'Windows 拒绝了锁屏请求，请查看系统会话状态。'}
    deadline=now()+2
    while now()<deadline:
        if query() is True:
            ms=round((now()-start)*1000)
            return {'ok':True,'msg':f'已确认 Windows 桌面锁定（{ms} 毫秒）。','elapsed_ms':ms}
        sleep(.03)
    return {'ok':False,'msg':'已提交 Windows 锁屏请求，但尚未确认桌面已锁定。'}
