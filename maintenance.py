"""Bounded logs and app-owned temporary files. Never touches device settings."""
import datetime
import os
from pathlib import Path
import threading
import time

LOG_LOCK=threading.RLock()
LOG_LIMIT=1024*1024
BACKUPS=4

def append_log(path,line):
    path=Path(path);data=line.encode('utf-8')
    # A single pathological message cannot bypass the size limit.
    if len(data)>LOG_LIMIT:data=data[:LOG_LIMIT-40].decode('utf-8','ignore').encode('utf-8')+b' [truncated]\n'
    with LOG_LOCK:
        if path.exists() and path.stat().st_size+len(data)>LOG_LIMIT:
            for n in range(BACKUPS,0,-1):
                target=Path(str(path)+'.'+str(n))
                source=path if n==1 else Path(str(path)+'.'+str(n-1))
                if n==BACKUPS and target.exists():target.unlink()
                if source.exists():os.replace(source,target)
        with path.open('ab') as f:f.write(data)

def _plain(path):
    return not path.is_symlink() and not (hasattr(path,'is_junction') and path.is_junction())

def clean(root,log_path=None,now=None):
    root=Path(root).resolve();now=time.time() if now is None else now
    log=Path(log_path) if log_path else root/'sentinel.log'
    if log.parent.resolve()!=root:raise ValueError('日志路径不在程序目录内')
    cutoff=datetime.datetime.fromtimestamp(now-14*86400).strftime('%Y-%m-%d')
    removed=0;freed=0
    with LOG_LOCK:
        for path in [log]+[Path(str(log)+'.'+str(n)) for n in range(1,BACKUPS+1)]:
            if not path.is_file() or not _plain(path):continue
            size=path.stat().st_size
            if path.stat().st_mtime<now-14*86400:
                path.unlink();removed+=1;freed+=size;continue
            with path.open('rb') as f:
                if size>LOG_LIMIT:f.seek(-LOG_LIMIT,2);f.readline()
                lines=f.read().splitlines(keepends=True)
            kept=[]
            for line in lines:
                date=line[:10].decode('ascii','ignore')
                try:datetime.date.fromisoformat(date)
                except ValueError:kept.append(line);continue
                if date>=cutoff:kept.append(line)
            data=b''.join(kept)
            if len(data)<size:
                path.write_bytes(data);freed+=size-len(data)
    # Only dedicated disposable folders, never arbitrary app files, runtime,
    # config.json, phone histories or upgrade backups. Do not follow junctions.
    def visit(folder):
        nonlocal removed,freed
        if not folder.exists() or not _plain(folder):return
        for p in folder.iterdir():
            if not _plain(p):continue
            if p.name.lower() in ('config.json','backups','history.json','phones.json'):continue
            if p.is_dir():visit(p)
            elif p.is_file() and p.stat().st_mtime<now-3*86400:
                try:
                    size=p.stat().st_size;p.unlink();removed+=1;freed+=size
                except OSError:pass  # In-use temporary files wait for the next pass.
    for name in ('cache','temp'):visit(root/name)
    return {'ok':True,'removed':removed,'bytes':freed,
            'msg':f'已清理 {freed/1024:.1f} KB；手机绑定、IP 和历史记录已保留。'}
