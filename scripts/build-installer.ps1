# Builds the EXE setup installer from the staged distribution using Inno Setup.
# Prerequisite: Inno Setup 6 installed (ISCC.exe in PATH or standard location).
# Usage:
#   powershell -ExecutionPolicy Bypass -File scripts/build-installer.ps1
#   powershell -ExecutionPolicy Bypass -File scripts/build-installer.ps1 -Iscc "C:\path\ISCC.exe"
param(
    [string]$Version = "",
    [string]$Iscc = "",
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

$candidates = @()
if ($Iscc) { $candidates += $Iscc }
$cmd = Get-Command iscc -ErrorAction SilentlyContinue
if ($cmd) { $candidates += $cmd.Source }
foreach ($rootDir in @("${env:ProgramFiles(x86)}", "$env:ProgramFiles")) {
    if ($rootDir -and (Test-Path $rootDir)) {
        Get-ChildItem -Path $rootDir -Filter "Inno Setup*" -Directory -ErrorAction SilentlyContinue |
            Sort-Object Name -Descending |
            ForEach-Object { $candidates += (Join-Path $_.FullName "ISCC.exe") }
    }
}
$isccExe = $candidates | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
if (-not $isccExe) {
    throw "ISCC.exe (Inno Setup) not found. Install with: choco install innosetup --no-progress -y"
}

$out = Join-Path $root "dist/PProxy-$Version-windows-x64-setup.exe"
if (Test-Path $out) { Remove-Item -Force $out }

& $isccExe `
    "/DMyAppVersion=$Version" `
    "/DStageDir=$stage" `
    "/DSetupIcon=$(Join-Path $root 'crates/pproxy-app/assets/pproxy.ico')" `
    "/DLangFile=$(Join-Path $root 'packaging/inno/ChineseSimplified.isl')" `
    (Join-Path $root "packaging/inno/pproxy.iss")
if ($LASTEXITCODE -ne 0) { throw "Inno Setup build failed" }

Write-Output "Packaged $out"
Get-Item $out | Select-Object Name, Length | Format-Table -AutoSize
