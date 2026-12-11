param([switch]$Quiet)
$ErrorActionPreference = 'Stop'
try { [Console]::OutputEncoding = New-Object Text.UTF8Encoding($false) } catch { }
$app = '萨卡兹哨兵'
$expectedVersion = '1.10'
$dest = [IO.Path]::GetFullPath((Join-Path $env:LOCALAPPDATA 'SarkazSentinel'))
$backup = Join-Path $dest ('backups\before-' + $expectedVersion + '-' + (Get-Date -Format 'yyyyMMdd-HHmmss-fff'))
$panelPath = [IO.Path]::GetFullPath((Join-Path $dest 'panel'))
$panelBackup = [IO.Path]::GetFullPath((Join-Path $backup 'panel'))
$panelFiles = @('SentinelPanel.exe','Microsoft.Web.WebView2.Core.dll','Microsoft.Web.WebView2.WinForms.dll','WebView2Loader.dll')
$stagePrefix = 'SarkazSentinel-' + $expectedVersion + '-'
$stage = Join-Path $env:TEMP ($stagePrefix + [Guid]::NewGuid().ToString('N'))
$installLog = Join-Path $dest 'install.log'

function Write-InstallLog([string]$text) {
    try { Add-Content -LiteralPath $installLog -Value ("[{0:yyyy-MM-dd HH:mm:ss}] {1}" -f (Get-Date), $text) -Encoding UTF8 }
    catch { }
}

function Show-InstallResult([string]$text, [string]$icon) {
    Write-InstallLog $text
    if ($Quiet) {
        [Console]::WriteLine($text)
    } else {
        Add-Type -AssemblyName System.Windows.Forms
        [Windows.Forms.MessageBox]::Show($text, $app, 'OK', $icon) | Out-Null
    }
}

function Invoke-SentinelRequest([int]$port, [string]$path, [string]$method = 'GET') {
    $request = [Net.HttpWebRequest]::Create("http://127.0.0.1:$port$path")
    $request.Method = $method
    $request.Proxy = $null
    $request.AllowAutoRedirect = $false
    $request.KeepAlive = $false
    $request.Timeout = 450
    $request.ReadWriteTimeout = 450
    if ($method -eq 'POST') {
        $request.ContentType = 'application/json'
        $request.ContentLength = 2
        $output = $request.GetRequestStream()
        try { $output.Write([Text.Encoding]::ASCII.GetBytes('{}'), 0, 2) } finally { $output.Dispose() }
    }
    $response = $request.GetResponse()
    try {
        $reader = New-Object IO.StreamReader($response.GetResponseStream(), [Text.Encoding]::UTF8)
        try { return $reader.ReadToEnd() | ConvertFrom-Json } finally { $reader.Dispose() }
    } finally { $response.Dispose() }
}

function Stop-Sentinel {
    foreach ($port in 8777..8784) {
        try {
            $identity = Invoke-SentinelRequest $port '/api/ping'
            if ($identity.ok -and $identity.app -eq $app) {
                Invoke-SentinelRequest $port '/api/quit' 'POST' | Out-Null
            }
        } catch { }
    }
    $oldExecutables = @(
        (Join-Path $dest 'SentinelSettings.exe'),
        (Join-Path $panelPath 'SentinelPanel.exe'),
        (Join-Path $dest 'runtime\python.exe'),
        (Join-Path $dest 'runtime\pythonw.exe')
    )
    foreach ($proc in Get-Process -Name SentinelSettings,SentinelPanel,python,pythonw -ErrorAction SilentlyContinue) {
        try { $path = $proc.Path } catch { continue }
        if ($path -and $oldExecutables -contains $path) {
            if ($proc.ProcessName -eq 'SentinelPanel') {
                try { $null = $proc.CloseMainWindow() } catch { }
            }
            if (-not $proc.WaitForExit(1000)) {
                Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
                if (-not $proc.WaitForExit(5000)) { throw "旧版本进程仍在运行（PID $($proc.Id)）。请先从托盘退出哨兵。" }
            }
        }
    }
}

$copyStarted = $false
try {
    New-Item -ItemType Directory -Path $dest -Force | Out-Null
    Write-InstallLog "开始安装 $expectedVersion。"
    # 在替换运行中的旧版之前校验解压结果与随包运行时。
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [IO.Compression.ZipFile]::ExtractToDirectory((Join-Path $PSScriptRoot 'payload.zip'), $stage)
    foreach ($required in @('sentinel.py','menu_lock.py','desktop_lock.py','local_pairing.py','lan_presence.py','maintenance.py','wechat_state.py','make_shortcuts.py','ui.html','uninstall.ps1','segno\__init__.py','runtime\python313._pth','runtime\python.exe','runtime\pythonw.exe')) {
        if (-not (Test-Path -LiteralPath (Join-Path $stage $required) -PathType Leaf)) { throw "安装包缺少文件：$required" }
    }
    foreach ($file in $panelFiles) {
        $required = Join-Path 'panel' $file
        if (-not (Test-Path -LiteralPath (Join-Path $stage $required) -PathType Leaf)) { throw "安装包缺少文件：$required" }
    }
    $runtime = Join-Path $stage 'runtime\python.exe'
    $check = & $runtime -B -X utf8 -c 'import sentinel, menu_lock, desktop_lock, make_shortcuts, segno; print(sentinel.APP_VERSION)'
    if ($LASTEXITCODE -ne 0 -or $check -ne $expectedVersion) { throw '随包 Python 运行环境检查失败。此安装包需要可以运行 x64 应用的 Windows。' }

    Stop-Sentinel
    foreach ($name in @('sentinel.py','uia.py','ui.html','background_lock.py','menu_lock.py','desktop_lock.py','local_pairing.py','lan_presence.py','maintenance.py','wechat_state.py','make_shortcuts.py','uninstall.ps1','config.json','README.md','SentinelSettings.exe')) {
        $old = Join-Path $dest $name
        if (Test-Path -LiteralPath $old -PathType Leaf) {
            New-Item -ItemType Directory -Path $backup -Force | Out-Null
            Copy-Item -LiteralPath $old -Destination (Join-Path $backup $name)
        }
    }
    if (-not $panelPath.StartsWith($dest + '\', [StringComparison]::OrdinalIgnoreCase) -or
        -not $panelBackup.StartsWith((Join-Path $dest 'backups') + '\', [StringComparison]::OrdinalIgnoreCase)) {
        throw '设置面板路径校验失败。'
    }
    $oldPanel = Get-Item -LiteralPath $panelPath -Force -ErrorAction SilentlyContinue
    if ($oldPanel) {
        if (-not $oldPanel.PSIsContainer -or ($oldPanel.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw '设置面板路径不是正常的应用目录。'
        }
        New-Item -ItemType Directory -Path $backup -Force | Out-Null
        Move-Item -LiteralPath $panelPath -Destination $panelBackup
    }
    $copyStarted = $true
    foreach ($item in Get-ChildItem -LiteralPath $stage) {
        Copy-Item -LiteralPath $item.FullName -Destination $dest -Recurse -Force
    }
    $copyStarted = $false

    $python = Join-Path $dest 'runtime\python.exe'
    $links = & $python -B -X utf8 (Join-Path $dest 'make_shortcuts.py') --migrate-startup
    foreach ($line in $links) { Write-InstallLog $line }
    if ($LASTEXITCODE -ne 0) { Write-InstallLog '快捷方式未全部创建。' }

    $reg = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\SarkazSentinel'
    New-Item -Path $reg -Force | Out-Null
    $systemPowerShell = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
    $uninstall = '"' + $systemPowerShell + '" -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "' + (Join-Path $dest 'uninstall.ps1') + '"'
    @{DisplayName=$app;DisplayVersion=$expectedVersion;Publisher='PhoneSentinel';InstallLocation=$dest;DisplayIcon=(Join-Path $dest 'icon.ico');UninstallString=$uninstall}.GetEnumerator() | ForEach-Object {
        New-ItemProperty -Path $reg -Name $_.Key -Value $_.Value -PropertyType String -Force | Out-Null
    }
    New-ItemProperty -Path $reg -Name NoModify -Value 1 -PropertyType DWord -Force | Out-Null
    New-ItemProperty -Path $reg -Name NoRepair -Value 1 -PropertyType DWord -Force | Out-Null

    $arguments = '-B "' + (Join-Path $dest 'sentinel.py') + '" tray'
    if (-not $Quiet) { $arguments += ' --open' }
    $worker = Start-Process -FilePath (Join-Path $dest 'runtime\pythonw.exe') -ArgumentList $arguments -WorkingDirectory $dest -WindowStyle Hidden -PassThru
    $ready = $false
    $elapsed = [Diagnostics.Stopwatch]::StartNew()
    do {
        foreach ($port in 8777..8784) {
            try {
                $identity = Invoke-SentinelRequest $port '/api/ping'
                if ($identity.ok -and $identity.app -eq $app -and $identity.version -eq $expectedVersion) {
                    $ready = $true
                    break
                }
            } catch { }
        }
        if (-not $ready -and -not $worker.HasExited) { Start-Sleep -Milliseconds 300 }
    } while (-not $ready -and -not $worker.HasExited -and $elapsed.Elapsed.TotalSeconds -lt 18)
    if (-not $ready) {
        $reason = if ($worker.HasExited) { "后台进程已退出（退出码 $($worker.ExitCode)）。" } else { '后台进程未在等待时间内就绪。' }
        Show-InstallResult "文件已安装，$reason`n排查日志：$installLog" Error
        exit 2
    }
    Show-InstallResult "安装完成，萨卡兹哨兵 $expectedVersion 已在后台运行。原有手机和网络设置已保留。" Information
} catch {
    if ($copyStarted) {
        try {
            if (Test-Path -LiteralPath $panelPath) { Remove-Item -LiteralPath $panelPath -Recurse -Force }
            if (Test-Path -LiteralPath $panelBackup) { Move-Item -LiteralPath $panelBackup -Destination $panelPath }
        } catch { Write-InstallLog "恢复旧设置面板失败：$($_.Exception.Message)" }
        if (Test-Path -LiteralPath $backup) {
            foreach ($item in Get-ChildItem -LiteralPath $backup -File) {
                if ($item.Name -ne 'config.json') {
                    Copy-Item -LiteralPath $item.FullName -Destination (Join-Path $dest $item.Name) -Force -ErrorAction SilentlyContinue
                }
            }
        }
    }
    Show-InstallResult "安装未完成：$($_.Exception.Message)`n排查日志：$installLog" Error
    exit 1
} finally {
    $stageResolved = [IO.Path]::GetFullPath($stage)
    $tempResolved = [IO.Path]::GetFullPath($env:TEMP).TrimEnd('\') + '\'
    if ($stageResolved.StartsWith($tempResolved, [StringComparison]::OrdinalIgnoreCase) -and
        [IO.Path]::GetFileName($stageResolved).StartsWith($stagePrefix) -and (Test-Path -LiteralPath $stageResolved)) {
        Remove-Item -LiteralPath $stageResolved -Recurse -Force -ErrorAction SilentlyContinue
    }
}
