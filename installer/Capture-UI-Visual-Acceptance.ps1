# Engineering visual gate: captures REAL Windows pixels from the compiled edition.
# This is evidence collection, NOT automatic visual approval. Never assert PASS
# without a human inspecting all viewport images and interactive workflows.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$Executable,
    [ValidateSet('Full','Host','QuickSupport')][string]$Edition = 'Full',
    [ValidateSet('Home','Computers','Settings')][string]$Page = 'Home',
    [switch]$ConfirmInteractiveDesktop,
    [string]$EvidenceDirectory = ''
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $ConfirmInteractiveDesktop) {
    throw 'Must explicitly pass -ConfirmInteractiveDesktop. Run on a disposable interactive Windows desktop.'
}
if (-not [Environment]::UserInteractive) { throw 'Interactive Windows desktop is required.' }
if ($env:OS -ne 'Windows_NT') { throw 'This test only runs on Windows.' }
$exe = (Resolve-Path -LiteralPath $Executable -ErrorAction Stop).Path
if ([IO.Path]::GetExtension($exe).ToLowerInvariant() -ne '.exe') { throw 'Expected a compiled Windows edition .exe.' }
if ($Page -eq 'Computers' -and $Edition -ne 'Full') { throw 'Computers requires Full.' }
if ($Page -eq 'Settings' -and $Edition -eq 'QuickSupport') { throw 'Quick Support has no Settings page.' }
$names = @{Full='aegis-remote';Host='aegis-host';QuickSupport=@('aegis-quicksupport','AEGISQuickSupport-3.6.0')}
if ([IO.Path]::GetFileNameWithoutExtension($exe) -notin @($names[$Edition])) {
    throw 'Specify the compiled edition executable, not the installer or launcher.'
}
if (Get-Process -Name $names[$Edition] -ErrorAction SilentlyContinue) {
    throw 'Use an isolated Windows test account. Exit any existing instance first.'
}
$arguments = @('--no-share')
if ($Page -ne 'Home') { $arguments += '--' + $Page.ToLowerInvariant() }
if (-not $EvidenceDirectory) {
    $EvidenceDirectory = Join-Path $env:TEMP ('AEGIS-UI-Visual-' + [guid]::NewGuid().ToString('N'))
}
if (Test-Path -LiteralPath $EvidenceDirectory) { throw 'Use a new private evidence directory for each capture.' }
New-Item -ItemType Directory -Path $EvidenceDirectory | Out-Null
Add-Type -AssemblyName System.Drawing
Add-Type -AssemblyName System.Windows.Forms
if (-not ('AegisVisualAcceptanceWindow' -as [type])) {
Add-Type @'
using System;
using System.Runtime.InteropServices;
public static class AegisVisualAcceptanceWindow {
    [StructLayout(LayoutKind.Sequential)]
    public struct Rect { public int Left; public int Top; public int Right; public int Bottom; }
    [DllImport("user32.dll", SetLastError=true)]
    public static extern bool MoveWindow(IntPtr hWnd, int x, int y, int width, int height, bool repaint);
    [DllImport("user32.dll", SetLastError=true)]
    public static extern bool GetWindowRect(IntPtr hWnd, out Rect rectangle);
    [StructLayout(LayoutKind.Sequential)]
    public struct Point { public int X; public int Y; }
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] public static extern bool GetClientRect(IntPtr hWnd, out Rect r);
    [DllImport("user32.dll")] public static extern bool ClientToScreen(IntPtr hWnd, ref Point p);
    [DllImport("user32.dll")] public static extern uint GetDpiForWindow(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
}
'@
}
$record = [ordered]@{
    schema = 'aegis-ui-visual-evidence-v1'
    edition = $Edition
    page = $Page
    error = $null
    finished_utc = $null
    executable = $exe
    executable_sha256 = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash
    started_utc = (Get-Date).ToUniversalTime().ToString('o')
    automated_visual_approval = $false
    manual_review_required = $true
    status = 'FAIL_NOT_CAPTURED'
    captures = @()
}
$proc = $null
try {
    $proc = Start-Process -FilePath $exe -ArgumentList $arguments -PassThru
    $handle = [IntPtr]::Zero
    for ($i = 0; $i -lt 60; $i++) {
        Start-Sleep -Milliseconds 250
        $proc.Refresh()
        if ($proc.HasExited) { throw "Application exited during visual test (code $($proc.ExitCode))." }
        $handle = $proc.MainWindowHandle
        if ($handle -ne [IntPtr]::Zero) { break }
    }
    if ($handle -eq [IntPtr]::Zero) { throw 'Application failed to show a Windows window.' }
    $sizes = if ($Edition -eq 'Full') {
        @(@(1280, 760), @(1024, 680), @(932, 625), @(700, 560))
    } elseif ($Edition -eq 'Host') {
        # Wide navigation, medium compact navigation and small viewport.
        @(@(1050, 720), @(900, 660), @(640, 520))
    } else {
        @(@(760, 590), @(640, 520))
    }
    foreach ($size in $sizes) {
        $w = [int]$size[0]
        $h = [int]$size[1]
        $work = [System.Windows.Forms.Screen]::PrimaryScreen.WorkingArea
        $actualTargetW = [Math]::Min($w, $work.Width - 20)
        $actualTargetH = [Math]::Min($h, $work.Height - 20)
        if (-not [AegisVisualAcceptanceWindow]::MoveWindow($handle,
            ($work.Left + 10), ($work.Top + 10), $actualTargetW, $actualTargetH, $true)) {
            throw "Could not resize window to ${actualTargetW}x${actualTargetH}."
        }
        $null = [AegisVisualAcceptanceWindow]::SetForegroundWindow($handle)
        Start-Sleep -Seconds 2
        $rectangle = [AegisVisualAcceptanceWindow+Rect]::new()
        if (-not [AegisVisualAcceptanceWindow]::GetWindowRect($handle, [ref]$rectangle)) {
            throw 'Could not read window bounds.'
        }
        $client = [AegisVisualAcceptanceWindow+Rect]::new()
        $origin = [AegisVisualAcceptanceWindow+Point]::new()
        if (-not [AegisVisualAcceptanceWindow]::GetClientRect($handle, [ref]$client) -or
            -not [AegisVisualAcceptanceWindow]::ClientToScreen($handle, [ref]$origin)) {
            throw 'Could not resolve client bounds.'
        }
        $actualW = $client.Right
        $actualH = $client.Bottom
        $proc.Refresh()
        if ($proc.HasExited -or $proc.MainWindowHandle -ne $handle -or
            [AegisVisualAcceptanceWindow]::GetForegroundWindow() -ne $handle -or
            $origin.X -lt $work.Left -or $origin.Y -lt $work.Top -or
            ($origin.X + $actualW) -gt $work.Right -or ($origin.Y + $actualH) -gt $work.Bottom) {
            throw 'Keep the AEGIS test window fully visible in the foreground.'
        }
        if ($actualW -lt 400 -or $actualH -lt 300) { throw 'Window bounds unexpectedly small.' }
        $bitmap = [System.Drawing.Bitmap]::new($actualW, $actualH)
        $graphics = [System.Drawing.Graphics]::FromImage($bitmap)
        try {
            $graphics.CopyFromScreen($origin.X, $origin.Y, 0, 0,
                [System.Drawing.Size]::new($actualW, $actualH))
            if ([AegisVisualAcceptanceWindow]::GetForegroundWindow() -ne $handle) {
                throw 'The foreground changed during capture. The image was discarded.'
            }
            $colors = [Collections.Generic.HashSet[int]]::new()
            $worstBlack = 0.0
            for ($row = 1; $row -le 28; $row++) {
                $black = 0
                for ($col = 1; $col -le 100; $col++) {
                    $c = $bitmap.GetPixel([int]($actualW*$col/101), [int]($actualH*$row/29))
                    $null = $colors.Add($c.ToArgb())
                    if ($c.R -lt 10 -and $c.G -lt 10 -and $c.B -lt 10) { $black++ }
                }
                $worstBlack = [math]::Max([double]$worstBlack, [double]($black/100.0))
            }
            if ($worstBlack -gt 0.35 -or $colors.Count -lt 5) {
                throw 'The client has an unpainted black band or too few colors.'
            }
            $png = Join-Path $EvidenceDirectory ("$Edition-$Page-${w}x${h}.png")
            $bitmap.Save($png, [System.Drawing.Imaging.ImageFormat]::Png)
        } finally {
            $graphics.Dispose()
            $bitmap.Dispose()
        }
        $record.captures += [ordered]@{
            target = "${w}x${h}"; actual = "${actualW}x${actualH}"
            dpi = [AegisVisualAcceptanceWindow]::GetDpiForWindow($handle)
            sample_colors = $colors.Count
            largest_black_fraction = $worstBlack
            file = $png; sha256 = (Get-FileHash -LiteralPath $png -Algorithm SHA256).Hash
            visual_review = 'PENDING_HUMAN_REVIEW'
        }
    }
    $record.status = 'CAPTURED_REVIEW_REQUIRED'
} catch {
    $record.error = $_.Exception.Message
    throw
} finally {
    if ($null -ne $proc) {
        try { if (-not $proc.HasExited) { Stop-Process -InputObject $proc -Force -ErrorAction Stop } } catch { }
    }
    $record.finished_utc = (Get-Date).ToUniversalTime().ToString('o')
    $record | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (
        Join-Path $EvidenceDirectory 'visual-evidence.json') -Encoding UTF8
    Write-Host "AEGIS screenshot evidence: $EvidenceDirectory (requires visual review)"
}
