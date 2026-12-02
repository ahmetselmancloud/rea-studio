param(
    [string]$ExePath = "",
    [switch]$NoStartup,
    [switch]$NoStartMenu
)

$ErrorActionPreference = "Stop"

if (-not $ExePath) {
    $ExePath = Join-Path $PSScriptRoot "..\release\REA Studio-win32-x64\REA Studio.exe"
}
$ExePath = [System.IO.Path]::GetFullPath($ExePath)
if (-not (Test-Path $ExePath)) {
    throw "Uygulama bulunamadi: $ExePath - once 'npm run package' calistirin."
}

$appDir = Split-Path -Parent $ExePath
$shell = New-Object -ComObject WScript.Shell

function New-AppShortcut([string]$linkPath) {
    $shortcut = $shell.CreateShortcut($linkPath)
    $shortcut.TargetPath = $ExePath
    $shortcut.WorkingDirectory = $appDir
    $shortcut.IconLocation = "$ExePath,0"
    $shortcut.Description = "REA Studio"
    $shortcut.WindowStyle = 1
    $shortcut.Save()
    Write-Output "  OK: $linkPath"
}

$desktop = [Environment]::GetFolderPath("Desktop")
New-AppShortcut (Join-Path $desktop "REA Studio.lnk")

if (-not $NoStartMenu) {
    $startMenu = Join-Path ([Environment]::GetFolderPath("StartMenu")) "Programs"
    New-Item -ItemType Directory -Force -Path $startMenu | Out-Null
    New-AppShortcut (Join-Path $startMenu "REA Studio.lnk")
}

if (-not $NoStartup) {
    $startup = [Environment]::GetFolderPath("Startup")
    New-AppShortcut (Join-Path $startup "REA Studio.lnk")
}

Write-Output "Kisayollar hazir. Hedef: $ExePath"
