# Builds the MSI installer from the staged distribution using WiX Toolset v5.
# Prerequisite: `dotnet tool install --global wix --version 5.0.2`
# Usage:
#   powershell -ExecutionPolicy Bypass -File scripts/build-msi.ps1
#   powershell -ExecutionPolicy Bypass -File scripts/build-msi.ps1 -Wix "C:\path\to\wix.exe" -SkipStage
param(
    [string]$Version = "",
    [string]$Wix = "wix",
    [switch]$SkipStage
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

if (-not $Version) {
    $cargo = Get-Content -Raw "Cargo.toml"
    if ($cargo -match '(?m)^version\s*=\s*"([^"]+)"') {
        $Version = $Matches[1]
    } else {
        throw "Unable to determine workspace version from Cargo.toml"
    }
}

$stage = Join-Path $root "dist/PProxy-$Version"
if (-not $SkipStage) {
    if (-not (Test-Path (Join-Path $stage "pproxy.exe"))) {
        throw "Staged distribution missing at $stage; run scripts/build-dist.ps1 first"
    }
}

$wixExe = $Wix
if (-not (Test-Path $wixExe)) {
    $cmd = Get-Command $Wix -ErrorAction SilentlyContinue
    if ($null -eq $cmd) {
        throw "WiX tool not found. Install it with: dotnet tool install --global wix --version 5.0.2"
    }
    $wixExe = $cmd.Source
}

$out = Join-Path $root "dist/PProxy-$Version-windows-x64.msi"
if (Test-Path $out) { Remove-Item -Force $out }

& $wixExe build `
    (Join-Path $root "packaging/wix/pproxy.wxs") `
    -arch x64 `
    -d "Version=$Version" `
    -d "StageDir=$stage" `
    -o $out
if ($LASTEXITCODE -ne 0) { throw "WiX build failed" }

Write-Output "Packaged $out"
Get-Item $out | Select-Object Name, Length | Format-Table -AutoSize
