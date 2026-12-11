"""Check native settings window identification, upgrade and browser fallback."""

import io
import os
import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent / "payload"))
import sentinel


def test_native_settings_launch():
    assert Path(sentinel._process_arguments(os.getpid())[0]).name.lower() == "python.exe"
    closes, activations, launches, fallbacks = [], [], [], []
    browser = r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"
    fallback_url, native_url = sentinel.panel_url(), sentinel.panel_url(native=True)
    previous_profile = Path(sentinel.PANEL_RELEASE_PROFILES) / "2.1.18"
    args = {
        1: [browser, f"--app={fallback_url}&fit=1", f"--user-data-dir={previous_profile}"],
        2: [browser, fallback_url, f"--user-data-dir={previous_profile}"],
        3: [browser, f"--app={fallback_url}", f"--user-data-dir={sentinel.PANEL_LEGACY_PROFILE}"],
    }
    windows = [
        {"hwnd": pid, "pid": pid, "title": sentinel.APP_NAME,
         "class": "Chrome_WidgetWin_1", "visible": True}
        for pid in args
    ]
    windows.append({"hwnd": 4, "pid": 4, "title": sentinel.APP_NAME,
                    "class": "WindowsForms10.Window", "visible": True})
    executables = {1: browser, 2: browser, 3: browser, 4: r"C:\elsewhere\SentinelPanel.exe"}
    saved = {name: getattr(sentinel, name) for name in (
        "user32", "list_windows", "process_image", "_process_arguments", "activate_panel",
    )}
    old_popen, old_sleep = sentinel.subprocess.Popen, sentinel.time.sleep
    old_isfile, old_open = sentinel.os.path.isfile, sentinel.webbrowser.open
    old_log = sentinel.log

    def launch(arguments, **kwargs):
        launches.append(arguments)
        pid = 5
        windows.append({"hwnd": pid, "pid": pid, "title": sentinel.APP_NAME,
                        "class": "WindowsForms10.Window.8.app.0", "visible": True})
        executables[pid] = sentinel.PANEL_HOST
        return SimpleNamespace(poll=lambda: None, stderr=io.StringIO())

    try:
        sentinel.user32 = SimpleNamespace(PostMessageW=lambda hwnd, msg, *args: closes.append((hwnd, msg)))
        sentinel.list_windows = lambda: windows
        sentinel.process_image = executables.__getitem__
        sentinel._process_arguments = lambda pid: args.get(pid, ())
        sentinel.activate_panel = activations.append
        sentinel.subprocess.Popen = launch
        sentinel.time.sleep = lambda _: None
        sentinel.os.path.isfile = lambda path: path == sentinel.PANEL_HOST
        sentinel.webbrowser.open = lambda url: fallbacks.append(url) or True
        sentinel.log = lambda *_: None

        assert sentinel.open_panel()
        assert closes == [(3, sentinel.WM_CLOSE), (1, sentinel.WM_CLOSE)]
        assert activations == [5]
        assert launches == [[sentinel.PANEL_HOST, native_url]]
        assert sentinel.open_panel()
        assert activations == [5, 5] and len(launches) == 1
        sentinel.close_panel()
        assert closes[-1] == (5, sentinel.WM_CLOSE)
        assert not fallbacks

        windows[:] = []
        sentinel.subprocess.Popen = lambda *args, **kwargs: SimpleNamespace(
            poll=lambda: 1, returncode=1, stderr=io.StringIO("WebView2 unavailable"),
        )
        assert sentinel.open_panel()
        assert fallbacks == [fallback_url] and "native=1" not in fallback_url
    finally:
        for name, previous in saved.items():
            setattr(sentinel, name, previous)
        sentinel.subprocess.Popen, sentinel.time.sleep = old_popen, old_sleep
        sentinel.os.path.isfile, sentinel.webbrowser.open = old_isfile, old_open
        sentinel.log = old_log


if __name__ == "__main__":
    test_native_settings_launch()
    print("PASS: native panel launch and reuse, legacy retirement and browser fallback")
