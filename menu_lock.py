"""Fast native menu locking. No global keyboard or real mouse input."""
import ctypes
import json
import os
import sys
import time

import sentinel
import uia
from wechat_state import confirmed_locked

u=sentinel.user32
u.PostMessageW.argtypes=(ctypes.c_void_p,ctypes.c_uint,ctypes.c_size_t,ctypes.c_ssize_t)
u.IsWindow.argtypes=(ctypes.c_void_p,)
MORE='MainView.main_tabbar.tabbar_setting'

class POINT(ctypes.Structure):
    _fields_=[("x",ctypes.c_long),("y",ctypes.c_long)]

class RECT(ctypes.Structure):
    _fields_=[("left",ctypes.c_long),("top",ctypes.c_long),
              ("right",ctypes.c_long),("bottom",ctypes.c_long)]

u.GetClientRect.argtypes=(ctypes.c_void_p,ctypes.POINTER(RECT))
u.ClientToScreen.argtypes=(ctypes.c_void_p,ctypes.POINTER(POINT))

def client_geometry(hwnd):
    """客户区：(左上角屏幕坐标 x, y, 宽, 高)。拿不到返回 None。"""
    r=RECT()
    if not u.GetClientRect(hwnd,ctypes.byref(r)) or r.right<=0 or r.bottom<=0:
        return None
    p=POINT(0,0)
    if not u.ClientToScreen(hwnd,ctypes.byref(p)):
        return None
    return (p.x,p.y,r.right,r.bottom)

def click_target(hwnd,ui_rect,button_rect):
    """按钮中心相对客户区的坐标。

    UIA 给的是整个窗口的矩形。微信 4.x 无边框，两者一致；有标题栏/边框的窗口
    按窗口矩形换算会让 PostMessage 的坐标整体偏掉几十字节，落点跑到控件外面。
    但微信收进托盘时窗口矩形停在 -32000、客户区只剩一百多像素，两个数都是失真的，
    这时客户区算不通就退回窗口矩形——和以前一样能算对。"""
    for origin in (client_geometry(hwnd), ui_rect):
        if not origin:
            continue
        try:
            return client_point(origin,button_rect)
        except RuntimeError:
            continue
    raise RuntimeError('控件位置与当前窗口不匹配，已停止点击')

def client_point(root_rect,button_rect):
    if not root_rect or not button_rect:raise RuntimeError('无法读取菜单控件位置')
    x=button_rect[0]+button_rect[2]//2-root_rect[0]
    y=button_rect[1]+button_rect[3]//2-root_rect[1]
    if button_rect[2]<=0 or button_rect[3]<=0 or not (0<=x<root_rect[2] and 0<=y<root_rect[3]) or max(x,y)>32767:
        raise RuntimeError('控件位置与当前窗口不匹配，已停止点击')
    return x,y

def click(hwnd,point):
    x,y=point;lp=(y<<16)|x
    for msg,key in ((0x200,0),(0x201,1),(0x202,0)):
        if not u.PostMessageW(hwnd,msg,key,lp):raise RuntimeError('微信拒绝窗口消息')

def read(a,hwnd):
    root=a.from_hwnd(hwnd)
    if not root:return None,[],[]
    es=a.descendants(root)
    rows=[{'name':a.name(e),'aid':a.automation_id(e),'type':a.control_type(e),'element':e} for e in es]
    return root,es,rows

def release(root,es):
    for e in es:uia._release(e)
    if root:uia._release(root)

def main_rows(a,hwnd):
    root,es,rows=read(a,hwnd)
    try:return [{k:v for k,v in r.items() if k!='element'} for r in rows]
    finally:release(root,es)

def response(ok,code,msg,start,**kw):
    return dict(ok=ok,code=code,msg=msg,elapsed_ms=round((time.monotonic()-start)*1000),**kw)

def execute(cfg,probe=False):
    sentinel.enable_dpi_awareness()
    start=time.monotonic()
    win=sentinel.find_wechat_window(cfg)
    if not win:return response(False,'not_running',
        sentinel.wechat_missing_message(sentinel.wechat_diag(cfg)),start)
    hwnd,pid=win['hwnd'],win['pid']
    if win['kind']=='legacy':
        return response(False,'legacy_client',
            '这台电脑是微信 3.x，没有原生「锁定」菜单。请在设置里改用「锁定电脑桌面」，或把微信升级到 4.0。',start)
    mine,theirs=sentinel.process_integrity(os.getpid()),sentinel.process_integrity(pid)
    if mine is not None and theirs is not None and theirs>mine:
        return response(False,'elevated_target',
            '微信正以管理员身份运行，普通权限的哨兵点不到它。请用普通方式启动微信，或让哨兵也以管理员身份运行。',start)
    initial_fg=u.GetForegroundWindow()
    a=uia.UIA()
    menu_handles=[]
    locked_confirmed=False
    try:
        rows=main_rows(a,hwnd)
        if confirmed_locked(rows):
            locked_confirmed=not probe
            return response(True,'already_locked','微信已锁定，已收回托盘。',start)
        if not rows and (win['title'] or '').strip().lower() in sentinel.WECHAT_TITLES:
            return response(False,'uia_unavailable',
                '读不到微信界面控件（无障碍接口没有响应）。请检查安全软件是否拦截了无障碍访问，或在设置里改用「锁定电脑桌面」。',start)
        root,es,rows=read(a,hwnd)
        try:
            more=next((r for r in rows if r['aid']==MORE and r['type'] in ('Button','TabItem') and a.is_enabled(r['element'])),None)
            if not more:return response(False,'not_logged_in',
                f'未找到微信主界面的“更多”按钮，请先登录微信。（读到 {len(rows)} 个控件）',start)
            point=click_target(hwnd,a.rect(root),a.rect(more['element']))
        finally:release(root,es)
        if probe:return response(True,'candidate','微信原生锁定菜单已定位，未执行锁定。',start)
        click(hwnd,point)
        # 老机器上菜单窗口出现得慢，1.2 秒的余量不够就会误报「菜单打不开」
        menu_deadline=time.monotonic()+2.5
        selected=False
        while time.monotonic()<menu_deadline and not selected:
            for w in uia.enum_windows(pid=pid):
                # 只点真的弹出来、尺寸像菜单的那一个，别打到同族的其它 Qt 浮窗
                if 'SaveBits' not in w['class']:continue
                if not w['visible'] or w['rect'][2] < 60 or w['rect'][3] < 40:continue
                menu=w['hwnd']
                if menu not in menu_handles:menu_handles.append(menu)
                root,es,rows=read(a,menu)
                try:
                    lock=next((r for r in rows if r['name'] in ('锁定','锁定微信','Lock','Lock WeChat') and r['type'] in ('Button','MenuItem') and a.is_enabled(r['element'])),None)
                    if not lock:continue
                    click(menu,click_target(menu,a.rect(root),a.rect(lock['element'])))
                    selected=True
                    break
                finally:release(root,es)
            if not selected:time.sleep(.025)
        if not selected:return response(False,'menu_unavailable','未能定位原生锁定菜单；没有输入任何按键。',start)
        deadline=time.monotonic()+3.0
        final_rows=[]
        while time.monotonic()<deadline:
            for w in uia.enum_windows(pid=pid):
                if not w['class'].endswith('QWindowIcon'):continue
                final_rows=main_rows(a,w['hwnd'])
                if confirmed_locked(final_rows):
                    locked_confirmed=True
                    return response(True,'locked','已通过原生菜单锁定微信，已收回托盘。',start,foreground_preserved=u.GetForegroundWindow()==initial_fg)
            time.sleep(.035)
        # Only lock-related labels are recorded; never log conversation text.
        evidence=[r['name'] for r in final_rows if any(x in r['name'] for x in ('已被锁定','已锁定','解锁')) and len(r['name'])<90]
        return response(False,'unconfirmed','已执行锁定菜单，但尚未确认锁定结果。',start,lock_evidence=evidence)
    except Exception as exc:
        return response(False,'error','锁定未完成：'+str(exc),start)
    finally:
        # 收尾自己出错不能把结果吞掉：否则明明锁上了，父进程只看到空输出。
        try:
            for menu in menu_handles:
                if u.IsWindow(menu):u.PostMessageW(menu,0x10,0,0)
            if locked_confirmed:
                for w in uia.enum_windows(pid=pid):
                    if w['class'].endswith('QWindowIcon') and u.IsWindowVisible(w['hwnd']):
                        u.ShowWindow(w['hwnd'],0)
            # Keep a previously minimized/hidden main window that way, without activation.
            if not locked_confirmed and u.IsWindow(hwnd):
                if not win['visible'] and u.IsWindowVisible(hwnd):u.ShowWindow(hwnd,0)
                elif win['iconic'] and not u.IsIconic(hwnd):u.ShowWindow(hwnd,7)
            if initial_fg and u.IsWindow(initial_fg):
                fgpid=ctypes.c_ulong();u.GetWindowThreadProcessId(u.GetForegroundWindow(),ctypes.byref(fgpid))
                if fgpid.value==pid:u.SetForegroundWindow(initial_fg)
        except Exception:
            pass
        try:
            a.close()
        except Exception:
            pass

if __name__=='__main__':
    payload=json.load(sys.stdin)
    print(json.dumps(execute(payload['config'],bool(payload.get('probe'))),ensure_ascii=True))
