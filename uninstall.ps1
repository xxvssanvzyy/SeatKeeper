$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
$dest = [IO.Path]::GetFullPath((Join-Path $env:LOCALAPPDATA 'SarkazSentinel'))
if ([IO.Path]::GetFullPath($PSScriptRoot).TrimEnd('\') -ne $dest.TrimEnd('\')) { throw '请从系统应用列表卸载已安装的版本。' }
$answer = [Windows.Forms.MessageBox]::Show('退出并卸载萨卡兹哨兵？手机、网络配置和升级备份将保留。', '卸载萨卡兹哨兵', 'YesNo', 'Question')
if ($answer -ne 'Yes') { exit }

function Say([string]$text, [string]$icon) {
    [Windows.Forms.MessageBox]::Show($text, '萨卡兹哨兵', 'OK', $icon) | Out-Null
}
$installedExecutables = @(
    (Join-Path $dest 'SentinelSettings.exe'),
    (Join-Path $dest 'panel\SentinelPanel.exe'),
    (Join-Path $dest 'runtime\python.exe'),
    (Join-Path $dest 'runtime\pythonw.exe')
)
foreach ($proc in Get-Process -Name SentinelPanel,SentinelSettings,python,pythonw -ErrorAction SilentlyContinue) {
    try { $path = $proc.Path } catch { continue }
    if ($path -and $installedExecutables -contains $path) {
        if ($proc.ProcessName -eq 'SentinelPanel') {
            try {
                $null = $proc.CloseMainWindow()
                if ($proc.WaitForExit(1000)) { continue }
            } catch { }
        }
        Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
        Wait-Process -Id $proc.Id -Timeout 10 -ErrorAction SilentlyContinue
    }
}
$profile = [IO.Path]::GetFullPath((Join-Path $dest 'browser_profile'))
$profileOption = '(?i)(?:^|\s)(?:"--user-data-dir=(?<dir>[^"]+)"|--user-data-dir=(?:"(?<dir>[^"]+)"|(?<dir>\S+)))'
foreach ($proc in Get-CimInstance Win32_Process -Filter "Name='msedge.exe' OR Name='chrome.exe' OR Name='msedgewebview2.exe'" -ErrorAction SilentlyContinue) {
    $match = [regex]::Match([string]$proc.CommandLine, $profileOption)
    if (-not $match.Success) { continue }
    try { $processProfile = [IO.Path]::GetFullPath($match.Groups['dir'].Value).TrimEnd('\') } catch { continue }
    if ($processProfile -eq $profile -or $processProfile.StartsWith($profile + '\', [StringComparison]::OrdinalIgnoreCase)) {
        Stop-Process -Id $proc.ProcessId -Force -ErrorAction SilentlyContinue
        Wait-Process -Id $proc.ProcessId -Timeout 5 -ErrorAction SilentlyContinue
    }
}
# 创建用的是 CSIDL_DESKTOPDIRECTORY / CSIDL_PROGRAMS，删除必须用同一个位置，
# 否则 OneDrive 重定向桌面的电脑上会留下一个点了没反应的死图标。
foreach ($folder in @([Environment]::GetFolderPath('DesktopDirectory'), [Environment]::GetFolderPath('Programs'))) {
    if (-not $folder) { continue }
    foreach ($link in @((Join-Path $folder '萨卡兹哨兵.lnk'), (Join-Path (Join-Path $folder '萨卡兹哨兵') '萨卡兹哨兵.lnk'))) {
        if (Test-Path -LiteralPath $link) { Remove-Item -LiteralPath $link -Force -ErrorAction SilentlyContinue }
    }
    $sub = Join-Path $folder '萨卡兹哨兵'
    if ((Test-Path -LiteralPath $sub) -and -not (Get-ChildItem -LiteralPath $sub -Force)) {
        Remove-Item -LiteralPath $sub -Force -ErrorAction SilentlyContinue
    }
}
$startupFolder = [Environment]::GetFolderPath('Startup')
if (-not $startupFolder) {
    $startupFolder = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup'
}
$startupLink = Join-Path $startupFolder 'PhoneSentinel.lnk'
if (Test-Path -LiteralPath $startupLink) {
    Remove-Item -LiteralPath $startupLink -Force -ErrorAction SilentlyContinue
}
$startup = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup\PhoneSentinel.bat'
if (Test-Path -LiteralPath $startup) {
    $bat = (Get-Content -LiteralPath $startup -Raw)
    if ($bat -and $bat.IndexOf($dest, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
        Remove-Item -LiteralPath $startup -Force -ErrorAction SilentlyContinue
    }
}
foreach ($name in @('panel','SentinelSettings.exe','runtime','browser_profile','__pycache__','sentinel.py','menu_lock.py','wechat_state.py','desktop_lock.py','local_pairing.py','lan_presence.py','maintenance.py','bt_names.py','make_shortcuts.py','segno','uia.py','ui.html','icon.ico','icon-256.png','README.md','window_guard.py','window_guard.dll','background_lock.py','启动萨卡兹哨兵.cmd','卸载.cmd')) {
    $target = [IO.Path]::GetFullPath((Join-Path $dest $name))
    if (-not $target.StartsWith($dest + '\', [StringComparison]::OrdinalIgnoreCase)) { throw '卸载路径校验失败。' }
    try {
        $item = Get-Item -LiteralPath $target -Force -ErrorAction SilentlyContinue
        if ($item) {
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw '目标是重解析点。' }
            Remove-Item -LiteralPath $target -Recurse -Force
        }
    } catch { Say "有个文件删不掉：$name（$($_.Exception.Message)）" Warning }
}
try {
    # 卸载信息一定要清掉，不然「应用列表」里会留一个点了没反应的死条目。
    Remove-Item -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\SarkazSentinel' -Recurse -Force -ErrorAction SilentlyContinue
} finally {
    Say ('已卸载。配置及备份保留在：' + $dest) None
}
