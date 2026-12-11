"""Check the packaged runtime without changing the Windows user profile."""

import shutil
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "payload"))

import make_shortcuts
import sentinel


def test_unicode_shortcut():
    with tempfile.TemporaryDirectory(prefix="哨兵-é-") as temporary:
        directory = Path(temporary)
        target = directory / "运行.exe"
        shutil.copyfile(sys.executable, target)
        shortcut = directory / "开始.lnk"
        assert make_shortcuts.make_lnk(
            str(shortcut), str(target), "", str(directory),
            str(ROOT / "payload" / "icon.ico"),
        )
        assert shortcut.read_bytes()[:4] == b"L\x00\x00\x00"


def test_tray_failure_preserves_server():
    calls = []

    class BrokenTray:
        def __init__(self, cfg):
            pass

        def run(self):
            raise RuntimeError("Explorer unavailable")

    class Event:
        def wait(self):
            calls.append("wait")

        def set(self):
            calls.append("stop")

    old = dict(vars(sentinel))
    try:
        sentinel.HUB = SimpleNamespace(cfg={}, stop=Event())
        sentinel.already_running_port = lambda: None
        sentinel.start_http = lambda: SimpleNamespace(
            shutdown=lambda: calls.append("shutdown"),
            server_close=lambda: calls.append("close"),
        )
        sentinel.start_monitor = lambda cfg: calls.append("monitor")
        sentinel.log = lambda *_: calls.append("log")
        sentinel.TrayApp = BrokenTray
        sentinel.run_tray({})
        assert calls == ["monitor", "log", "wait", "stop", "shutdown", "close"], calls
    finally:
        for name in ("HUB", "already_running_port", "start_http", "start_monitor", "log", "TrayApp"):
            setattr(sentinel, name, old[name])


if __name__ == "__main__":
    test_unicode_shortcut()
    test_tray_failure_preserves_server()
    print("PASS: Unicode Windows link and tray fallback")
