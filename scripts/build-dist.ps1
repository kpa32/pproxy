# Builds release artifacts and packages them into dist/PProxy-<version>-windows-x64.zip.
# Usage:
#   powershell -ExecutionPolicy Bypass -File scripts/build-dist.ps1
#   powershell -ExecutionPolicy Bypass -File scripts/build-dist.ps1 -SkipBuild   # CI: binaries already built
param(
    [switch]$SkipBuild,
    [string]$Version = ""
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

if (-not $SkipBuild) {
    rustup target add i686-pc-windows-msvc | Out-Null
    cargo build --release --workspace
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed" }
    cargo build --release -p pproxy-hook --target i686-pc-windows-msvc
    if ($LASTEXITCODE -ne 0) { throw "32-bit hook build failed" }
    cargo build --release -p pproxy-wow64 --target i686-pc-windows-msvc
    if ($LASTEXITCODE -ne 0) { throw "32-bit wow64 helper build failed" }
}

$stage = Join-Path "dist" "PProxy-$Version"
if (Test-Path $stage) { Remove-Item -Recurse -Force $stage }
New-Item -ItemType Directory -Path $stage -Force | Out-Null

$files = @{
    "target/release/pproxy.exe"                                   = "pproxy.exe"
    "target/release/pproxy_hook.dll"                              = "pproxy_hook_x64.dll"
    "target/i686-pc-windows-msvc/release/pproxy_hook.dll"         = "pproxy_hook_x86.dll"
    "target/i686-pc-windows-msvc/release/pproxy-wow64.exe"        = "pproxy-wow64.exe"
    "README.md"                                                   = "README.md"
    "LICENSE"                                                     = "LICENSE"
    "CHANGELOG.md"                                                = "CHANGELOG.md"
}
foreach ($source in $files.Keys) {
    if (-not (Test-Path $source)) {
        throw "Missing release artifact: $source (run without -SkipBuild first)"
    }
    Copy-Item $source (Join-Path $stage $files[$source])
}

$zip = "dist/PProxy-$Version-windows-x64.zip"
if (Test-Path $zip) { Remove-Item -Force $zip }
Compress-Archive -Path (Join-Path $stage "*") -DestinationPath $zip -Force
Write-Output "Packaged $zip"
Get-ChildItem $stage | Select-Object Name, Length | Format-Table -AutoSize
