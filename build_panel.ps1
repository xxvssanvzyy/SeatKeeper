param(
    [string]$SdkPackage = (Join-Path $PSScriptRoot 'microsoft.web.webview2.1.0.2903.40.nupkg')
)
$ErrorActionPreference = 'Stop'
$expected = 'EF128016DD1E51C59178C827ED5B8AA3322C57AFA8675D930F8109505542AD74'
if ((Get-FileHash -LiteralPath $SdkPackage -Algorithm SHA256).Hash -ne $expected) {
    throw 'Unexpected Microsoft.Web.WebView2 1.0.2903.40 package hash.'
}
Add-Type -AssemblyName System.IO.Compression.FileSystem
$panel = Join-Path $PSScriptRoot 'payload\panel'
New-Item -ItemType Directory -Path $panel -Force | Out-Null
$files = @{
    'lib/net462/Microsoft.Web.WebView2.Core.dll' = 'Microsoft.Web.WebView2.Core.dll'
    'lib/net462/Microsoft.Web.WebView2.WinForms.dll' = 'Microsoft.Web.WebView2.WinForms.dll'
    'runtimes/win-x64/native/WebView2Loader.dll' = 'WebView2Loader.dll'
    'LICENSE.txt' = 'WEBVIEW2-LICENSE.txt'
}
$archive = [IO.Compression.ZipFile]::OpenRead((Resolve-Path -LiteralPath $SdkPackage))
try {
    foreach ($file in $files.GetEnumerator()) {
        $entry = $archive.GetEntry($file.Key)
        if (-not $entry) { throw "Missing SDK asset $($file.Key)." }
        [IO.Compression.ZipFileExtensions]::ExtractToFile($entry, (Join-Path $panel $file.Value), $true)
    }
} finally {
    $archive.Dispose()
}

$csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$arguments = @(
    '/nologo', '/target:winexe', '/platform:x64', '/optimize+', '/codepage:65001',
    '/reference:System.Windows.Forms.dll', '/reference:System.Drawing.dll',
    '/reference:System.Web.dll', '/reference:System.Web.Extensions.dll',
    "/reference:$panel\Microsoft.Web.WebView2.Core.dll",
    "/reference:$panel\Microsoft.Web.WebView2.WinForms.dll",
    "/win32manifest:$PSScriptRoot\SentinelPanel.manifest",
    "/win32icon:$PSScriptRoot\payload\icon.ico", "/out:$panel\SentinelPanel.exe",
    (Join-Path $PSScriptRoot 'SentinelPanel.cs')
)
& $csc @arguments
if ($LASTEXITCODE -ne 0) { throw "SentinelPanel compiler returned $LASTEXITCODE." }
