# Captures the PProxy window to a PNG (used for docs/screenshots).
# Optionally clicks a sidebar navigation item first.
param(
    [Parameter(Mandatory = $true)][string]$OutFile,
    [string]$Exe = "target\debug\pproxy.exe",
    [int]$WaitMs = 1800,
    [int]$NavIndex = -1,
    [int]$NavIndex2 = -1,
    [string[]]$Clicks = @(),
    [switch]$KeepOpen,
    [string]$ConfigPath = ""
)

Add-Type -AssemblyName System.Drawing
Add-Type @"
using System;
using System.Runtime.InteropServices;
public class PProxyWin32 {
    [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hWnd, out RECT lpRect);
    [DllImport("user32.dll")] public static extern bool GetClientRect(IntPtr hWnd, out RECT lpRect);
    [DllImport("user32.dll")] public static extern bool ClientToScreen(IntPtr hWnd, ref POINT lpPoint);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
    [DllImport("user32.dll")] public static extern bool SetWindowPos(IntPtr hWnd, IntPtr hWndInsertAfter, int X, int Y, int cx, int cy, uint uFlags);
    [DllImport("user32.dll")] public static extern bool SetCursorPos(int X, int Y);
    [DllImport("user32.dll")] public static extern void mouse_event(uint dwFlags, uint dx, uint dy, uint dwData, UIntPtr dwExtraInfo);
    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int Left, Top, Right, Bottom; }
    [StructLayout(LayoutKind.Sequential)] public struct POINT { public int X, Y; }
}
"@
[PProxyWin32]::SetProcessDPIAware() | Out-Null

function Click-At([int]$x, [int]$y) {
    [PProxyWin32]::SetCursorPos($x, $y) | Out-Null
    Start-Sleep -Milliseconds 120
    [PProxyWin32]::mouse_event(0x0002, 0, 0, 0, [UIntPtr]::Zero)
    Start-Sleep -Milliseconds 60
    [PProxyWin32]::mouse_event(0x0004, 0, 0, 0, [UIntPtr]::Zero)
    Start-Sleep -Milliseconds 500
}

if ($ConfigPath -ne "") {
    $env:PPROXY_CONFIG_PATH = $ConfigPath
}

$proc = Start-Process -FilePath $Exe -PassThru
$handle = [IntPtr]::Zero
for ($i = 0; $i -lt 80; $i++) {
    Start-Sleep -Milliseconds 100
    $proc.Refresh()
    if ($proc.MainWindowHandle -ne 0) { $handle = $proc.MainWindowHandle; break }
}
if ($handle -eq [IntPtr]::Zero) {
    if (-not $proc.HasExited) { $proc.Kill() }
    throw "PProxy window did not appear"
}
Start-Sleep -Milliseconds $WaitMs
[PProxyWin32]::ShowWindow($handle, 9) | Out-Null
# Keep the capture window above other apps so the screen grab always sees it.
[PProxyWin32]::SetWindowPos($handle, [IntPtr](-1), 0, 0, 0, 0, 0x0003) | Out-Null
[PProxyWin32]::SetForegroundWindow($handle) | Out-Null
Start-Sleep -Milliseconds 400

$client = New-Object PProxyWin32+RECT
[PProxyWin32]::GetClientRect($handle, [ref]$client) | Out-Null
$origin = New-Object PProxyWin32+POINT
$origin.X = 0; $origin.Y = 0
[PProxyWin32]::ClientToScreen($handle, [ref]$origin) | Out-Null
$rect = New-Object PProxyWin32+RECT
$rect.Left = $origin.X
$rect.Top = $origin.Y
$rect.Right = $origin.X + ($client.Right - $client.Left)
$rect.Bottom = $origin.Y + ($client.Bottom - $client.Top)
$w = $rect.Right - $rect.Left
$h = $rect.Bottom - $rect.Top

# Sidebar navigation item positions relative to the window, measured from
# the rendered layout (works at any DPI scale).
function NavPoint([int]$index) {
    $x = [int]($rect.Left + $w * 0.093)
    $y = [int]($rect.Top + $h * (0.234 + 0.054 * $index))
    return @($x, $y)
}
if ($NavIndex -ge 0) {
    $pt = NavPoint $NavIndex
    Click-At $pt[0] $pt[1]
}
if ($NavIndex2 -ge 0) {
    $pt2 = NavPoint $NavIndex2
    Click-At $pt2[0] $pt2[1]
}
foreach ($click in $Clicks) {
    $parts = $click.Split(",")
    $fx = [double]$parts[0]
    $fy = [double]$parts[1]
    Click-At ([int]($rect.Left + $w * $fx)) ([int]($rect.Top + $h * $fy))
}
# Give async UI work (probe, dialog transitions) time to settle before capture.
# Move the cursor off the window so hover styles do not show in screenshots;
# the synthetic move makes sure the hover state is cleared even when the
# cursor was already parked at the corner.
[PProxyWin32]::SetCursorPos(0, 0) | Out-Null
[PProxyWin32]::mouse_event(0x0001, 1, 0, 0, [UIntPtr]::Zero)
[PProxyWin32]::SetCursorPos(0, 0) | Out-Null
Start-Sleep -Milliseconds 900

$outDir = Split-Path -Parent $OutFile
if ($outDir -and -not (Test-Path $outDir)) { New-Item -ItemType Directory -Path $outDir -Force | Out-Null }

$bmp = New-Object System.Drawing.Bitmap $w, $h
$g = [System.Drawing.Graphics]::FromImage($bmp)
$g.CopyFromScreen($rect.Left, $rect.Top, 0, 0, (New-Object System.Drawing.Size $w, $h))
$bmp.Save($OutFile, [System.Drawing.Imaging.ImageFormat]::Png)
$g.Dispose()
$bmp.Dispose()

if (-not $KeepOpen) {
    $proc.CloseMainWindow() | Out-Null
    if (-not $proc.WaitForExit(3000)) { $proc.Kill() }
}
Write-Output "saved $OutFile"
