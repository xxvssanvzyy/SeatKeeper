"""Ephemeral LAN-only phone pairing. No cloud, DNS lookup or external assets."""
import base64
import ctypes
import hmac
import io
import ipaddress
import json
import secrets
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def interfaces():
    """Read IPv4 addresses and masks from Windows, including offline LANs."""
    class Address(ctypes.Structure):
        pass
    Address._fields_=[('next',ctypes.POINTER(Address)),('ip',ctypes.c_char*16),
                     ('mask',ctypes.c_char*16),('context',ctypes.c_ulong)]
    class Adapter(ctypes.Structure):
        pass
    Adapter._fields_=[('next',ctypes.POINTER(Adapter)),('index_combo',ctypes.c_ulong),
        ('name',ctypes.c_char*260),('description',ctypes.c_char*132),
        ('address_length',ctypes.c_uint),('address',ctypes.c_ubyte*8),
        ('index',ctypes.c_ulong),('type',ctypes.c_uint),('dhcp',ctypes.c_uint),
        ('current',ctypes.POINTER(Address)),('ips',Address),('gateway',Address),
        ('dhcp_server',Address),('has_wins',ctypes.c_int),('primary_wins',Address),
        ('secondary_wins',Address),('lease_obtained',ctypes.c_longlong),
        ('lease_expires',ctypes.c_longlong)]
    api=ctypes.WinDLL('iphlpapi').GetAdaptersInfo
    size=ctypes.c_ulong()
    api(None,ctypes.byref(size))
    if not size.value:return []
    buf=ctypes.create_string_buffer(size.value)
    if api(buf,ctypes.byref(size))!=0:return []
    rows=[];p=ctypes.cast(buf,ctypes.POINTER(Adapter))
    while p:
        adapter=p.contents
        q=ctypes.pointer(adapter.ips)
        while q:
            try:
                ip=q.contents.ip.decode('ascii');mask=q.contents.mask.decode('ascii')
                address=ipaddress.IPv4Address(ip)
                if not (address.is_unspecified or address.is_loopback or address.is_link_local):
                    network=str(ipaddress.IPv4Network(ip+'/'+mask,strict=False))
                    rows.append({'ip':ip,'network':network,'index':adapter.index,'name':adapter.description.decode('mbcs','replace'),
                                 'gateway':adapter.gateway.ip.decode('ascii')})
            except (ValueError,UnicodeError):pass
            q=q.contents.next
        p=adapter.next
    return sorted(rows,key=lambda r:(not bool(r['gateway'] and r['gateway']!='0.0.0.0'),r['ip']))


PAGE='''<!doctype html><html lang="zh-CN"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>萨卡兹哨兵 · 绑定手机</title>
<style>body{font:17px system-ui;margin:48px 24px;background:#f7f7f7;color:#222}main{max-width:420px;margin:auto}h1{font-size:23px}p{line-height:1.6}small{color:#666}button{padding:10px 24px;font:inherit}</style>
<main><h1>绑定这部手机</h1><p id="status">正在与电脑建立本地连接…</p>
<button id="retry" hidden>重试绑定</button><p><small>手机与电脑直接连接，不需要互联网。<br>仅绑定当前手机的局域网地址。</small></p></main>
<script>let busy=false,timer=null;const S=()=>document.getElementById('status'),R=()=>document.getElementById('retry');
async function poll(){clearTimeout(timer);let d;try{const r=await fetch(location.pathname,{headers:{Accept:'application/json'},cache:'no-store'});d=await r.json();}catch(e){d={state:'waiting'};}
if(d.state==='bound'){S().textContent='绑定成功，手机地址：'+(d.ip||'')+'。可以关闭此页。';R().hidden=true;return;}
if(d.state==='confirm'){S().textContent='请求已发到电脑，请让电脑前的人点击「允许」。';timer=setTimeout(poll,1500);return;}
if(d.state==='expired'||d.state==='closed'){S().textContent='二维码已失效，请在电脑上重新打开绑定。';R().hidden=false;return;}
timer=setTimeout(poll,1500);}
async function bind(){if(busy||document.visibilityState==='hidden')return;busy=true;clearTimeout(timer);
try{const r=await fetch(location.pathname,{method:'POST',headers:{'Content-Type':'application/json'},body:'{}',cache:'no-store'});const d=await r.json();
if(d.pending){S().textContent=d.msg||'请在电脑上点击「允许」。';poll();}
else{S().textContent=d.ok?'绑定成功，手机地址：'+d.ip+'。可以关闭此页。':d.msg;R().hidden=!!d.ok;}}
catch(e){S().textContent='连接未完成，请保持与电脑连接同一 Wi-Fi，然后重试。';R().hidden=false;}finally{busy=false;}}
document.getElementById('retry').onclick=bind;document.addEventListener('visibilitychange',()=>{if(document.visibilityState==='visible')bind();});bind();</script></html>'''


class PairingServer(ThreadingHTTPServer):
    daemon_threads=True
    allow_reuse_address=False
    request_queue_size=8
    def get_request(self):
        conn,address=super().get_request();conn.settimeout(4);return conn,address


class Pairing:
    def __init__(self,on_bind,ttl=120,clock=time.monotonic,max_attempts=10):
        self.on_bind=on_bind;self.ttl=ttl;self.clock=clock
        self.lock=threading.RLock();self.server=None;self.timer=None
        self.token='';self.pair_id=None;self.state='closed';self.result={};self.expires=0
        self.ip='';self.network=None;self.port=0;self.own_ips=set()
        # 局域网里任何主机都能连过来：限制并发数和同一地址的尝试次数，
        # 否则一直刷连接就能把这个常驻进程拖死（监控断了就再也不会锁）。
        self.slot=threading.Semaphore(4)
        self.max_attempts=max_attempts;self.attempts={}

    def allow_attempt(self,peer):
        """同一台设备在一轮二维码有效期内最多试这么多次。"""
        with self.lock:
            now=self.clock()
            hits=[t for t in self.attempts.get(peer,[]) if now-t<self.ttl]
            hits.append(now)
            self.attempts[peer]=hits
            return len(hits)<=self.max_attempts

    def start(self,interface,own_ips=()):
        self.cancel()
        owner=self
        class Handler(BaseHTTPRequestHandler):
            protocol_version='HTTP/1.0'
            def log_message(self,*args):pass  # Never log a pairing token.
            def reply(self,code,data,ctype='application/json; charset=utf-8'):
                if not isinstance(data,bytes):data=json.dumps(data,ensure_ascii=False).encode('utf-8')
                self.send_response(code)
                for k,v in [('Content-Type',ctype),('Content-Length',str(len(data))),
                            ('Cache-Control','no-store'),('Referrer-Policy','no-referrer'),
                            ('X-Content-Type-Options','nosniff'),('X-Frame-Options','DENY'),
                            ('Content-Security-Policy',"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'")]:
                    self.send_header(k,v)
                self.end_headers()
                try:self.wfile.write(data)
                except (OSError,ConnectionError):pass
            def allowed(self):
                return self.path=='/p/'+owner.token and self.headers.get('Host')==owner.host
            def do_GET(self):
                if not self.allowed():return self.reply(404,{'ok':False,'msg':'入口不存在'})
                state=owner.status()['state']
                if 'application/json' in self.headers.get('Accept',''):
                    return self.reply(200,owner.status())   # 手机页面轮询确认结果
                if state not in ('waiting','confirm'):
                    return self.reply(410,{'ok':False,'msg':'二维码已失效，请在电脑端刷新'})
                self.reply(200,PAGE.encode('utf-8'),'text/html; charset=utf-8')
            def do_POST(self):
                if not self.allowed():return self.reply(404,{'ok':False,'msg':'入口不存在'})
                origin=self.headers.get('Origin')
                if origin and origin!='http://'+owner.host:return self.reply(403,{'ok':False,'msg':'来源不匹配'})
                if self.headers.get('Content-Type','').split(';')[0]!='application/json':return self.reply(415,{'ok':False,'msg':'请求格式错误'})
                try:n=int(self.headers.get('Content-Length','0'))
                except ValueError:n=-1
                if n<0 or n>1024:return self.reply(413,{'ok':False,'msg':'请求过大'})
                if not owner.allow_attempt(self.client_address[0]):
                    return self.reply(429,{'ok':False,'msg':'尝试次数太多，请在电脑上重新生成二维码'})
                if not owner.slot.acquire(timeout=2):
                    return self.reply(503,{'ok':False,'msg':'电脑正忙，请稍后再试'})
                try:
                    self.rfile.read(n)  # Ignore supplied IP/name/forwarding headers.
                    result=owner.bind(owner.token,self.client_address[0])
                finally:
                    owner.slot.release()
                self.reply(200 if result.get('ok') else 409,result)
        with self.lock:
            self.ip=interface['ip'];self.network=ipaddress.IPv4Network(interface['network'])
            self.own_ips=set(own_ips);self.own_ips.add(self.ip)
            self.server=PairingServer((self.ip,0),Handler)
            self.port=self.server.server_address[1];self.host=f'{self.ip}:{self.port}'
            self.token=secrets.token_urlsafe(24);self.pair_id=secrets.token_hex(12)
            self.state='waiting';self.result={}
            self.expires=self.clock()+self.ttl
            threading.Thread(target=self.server.serve_forever,kwargs={'poll_interval':.1},daemon=True).start()
            token=self.token
            self.timer=threading.Timer(self.ttl,lambda:self.expire(token));self.timer.daemon=True;self.timer.start()
            return self.details()

    def details(self):
        import segno
        url='http://'+self.host+'/p/'+self.token
        data=io.BytesIO();segno.make(url,error='m',micro=False).save(data,kind='png',scale=6,border=4)
        return dict(self.status(include_pair_id=True),url=url,qr_png=base64.b64encode(data.getvalue()).decode('ascii'),local_ip=self.ip)

    def status(self, *, include_pair_id=False):
        with self.lock:
            if self.state=='waiting' and self.clock()>=self.expires:self.state='expired'
            info=dict(ok=True,state=self.state,seconds=max(0,int(self.expires-self.clock())),**self.result)
            if include_pair_id:info['pair_id']=self.pair_id
            return info

    def bind(self,token,peer):
        with self.lock:
            if not token or not hmac.compare_digest(token,self.token) or self.status()['state'] not in ('waiting','confirm'):
                return {'ok':False,'msg':'二维码已失效，请在电脑端刷新'}
            try:ip=ipaddress.IPv4Address(peer)
            except ValueError:return {'ok':False,'msg':'无效的设备地址'}
            if ip not in self.network or peer in self.own_ips or ip in (self.network.network_address,self.network.broadcast_address):
                return {'ok':False,'msg':'请使用同一局域网内的手机扫码'}
            try:
                self.state='binding'
                result=self.on_bind(peer)
                if result.get('pending'):
                    # 电脑还没点「允许」：保持监听，手机页面继续轮询，绑定不动
                    self.result={'ip':peer,'name':'','pending':True,
                                 'msg':'请在电脑上点击「允许」'}
                    self.state='confirm'
                    return {'ok':True,'pending':True,'msg':self.result['msg']}
                self.result={'ip':peer,'name':result.get('name','我的手机')};self.state='bound'
            except Exception:
                self.state='waiting';return {'ok':False,'msg':'保存绑定失败，请重试'}
            # Let the successful response finish before closing the listener.
            server=self.server
            stop=threading.Timer(.4,lambda:self.stop_listener(server));stop.daemon=True;stop.start()
            return dict(ok=True,**self.result)

    def note_bound(self,peer,name=None):
        """电脑点了「允许」：把待确认改成已绑定，手机下一次轮询就知道成功了。"""
        with self.lock:
            if self.state not in ('waiting','binding','confirm'):
                return
            self.result={'ip':peer,'name':name or self.result.get('name') or '我的手机'}
            self.state='bound'
            server=self.server
        if server:
            stop=threading.Timer(3.0,lambda:self.stop_listener(server))
            stop.daemon=True;stop.start()

    def stop_listener(self,expected=None):
        with self.lock:
            if expected is not None and self.server is not expected:return
            server=self.server;self.server=None
            if self.timer:self.timer.cancel();self.timer=None
        if server:server.shutdown();server.server_close()

    def expire(self,token=None):
        with self.lock:
            if token is not None and token!=self.token:return
            if self.state in ('waiting','confirm','binding'):self.state='expired'
            server=self.server
        self.stop_listener(server)

    def cancel(self):
        self.stop_listener()
        with self.lock:
            self.state='closed';self.token='';self.pair_id=None;self.result={}
            self.attempts={}      # 重新生成二维码就是从头再来，包括尝试次数
