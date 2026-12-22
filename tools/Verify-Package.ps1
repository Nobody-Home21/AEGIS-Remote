#requires -Version 7.0
# Read-only corruption and mix-up checks for the delivered ZIP after extraction.
# Trust the independently supplied ZIP digest, not just the manifest inside it.
[CmdletBinding()]
param([string]$Root = $PSScriptRoot)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$dir = [IO.Path]::TrimEndingDirectorySeparator((Resolve-Path -LiteralPath $Root).ProviderPath)
# A folder link can redirect a hash outside the extracted tree. Check each
# directory before visiting its children, including the manifest's parent.
$folders = [Collections.Generic.Stack[string]]::new()
$folders.Push($dir)
while ($folders.Count) {
    $folder = $folders.Pop()
    if ([IO.File]::GetAttributes($folder).HasFlag([IO.FileAttributes]::ReparsePoint)) {
        throw 'Unexpected directory link. Use a clean extraction.'
    }
    foreach ($item in Get-ChildItem -LiteralPath $folder -Force) {
        if ($item.Attributes.HasFlag([IO.FileAttributes]::ReparsePoint)) { throw "Unexpected link $($item.Name)" }
        if ($item.PSIsContainer) { $folders.Push($item.FullName) }
    }
}
$prefix = $dir + [IO.Path]::DirectorySeparatorChar
$manifest = Join-Path $dir 'SHA256SUMS.txt'
$seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($line in [IO.File]::ReadLines($manifest)) {
    if ($line -cnotmatch '^([a-f0-9]{64})  (.+)$') { throw 'Invalid SHA256SUMS.txt row.' }
    $hash = $Matches[1]
    $name = $Matches[2]
    if (-not $seen.Add($name) -or [IO.Path]::IsPathRooted($name) -or $name.Contains(':') -or $name.Contains('\') -or
        $name -match '(^|/)\.{1,2}(/|$)') { throw "Invalid file name $name" }
    $path = [IO.Path]::GetFullPath((Join-Path $dir $name))
    if (-not $path.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) { throw "Invalid path $name" }
    $file = Get-Item -LiteralPath $path -Force
    if ($file.Attributes.HasFlag([IO.FileAttributes]::ReparsePoint)) { throw "Unexpected link $name" }
    if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $hash) { throw "File changed $name" }
}
foreach ($file in Get-ChildItem -LiteralPath $dir -File -Recurse -Force) {
    $name = [IO.Path]::GetRelativePath($dir,$file.FullName).Replace('\','/')
    if ($name -ne 'SHA256SUMS.txt' -and -not $seen.Contains($name)) { throw "Unexpected file $name. Check a clean extraction." }
}
foreach ($file in @('Windows/Full/AEGISFull-3.6.0-Engineering-Setup.exe',
                     'Windows/Host/AEGISHost-3.6.0-Engineering-Setup.exe',
                     'Windows/QuickSupport/AEGISQuickSupport-3.6.0.exe',
                     'Start-AEGIS.exe','Check-This-PC.cmd','Check-This-PC.ps1','Verification/Build.json',
                     'Source/installer/Verify-M25-Edition-Isolation.ps1','Windows/M25-Edition-Build-Evidence.json',
                     'Windows/QuickSupport/AEGISQuickSupport-3.6.0-Portable.zip','Source/Cargo.lock','Source/SOURCE_MANIFEST.json','Web/pkg/aegis_web_bg.wasm','Web/codec.js','Web/codec_bg.wasm',
                     'Hub/aegis-hub.exe','Hub/aegis-link.exe','START-HERE.html')) {
    if (-not $seen.Contains($file)) { throw "Missing required artifact $file" }
}
Write-Host "PASS  $($seen.Count) package files matched their SHA-256 values." -ForegroundColor Green
Write-Host 'Engineering build. File integrity does not establish publisher identity or production approval.'
if ($IsWindows) {
    if (-not [Environment]::Is64BitOperatingSystem) { throw 'The Windows applications require an x64 system.' }
    if ((Test-Path -LiteralPath 'HKLM:\Software\AEGISRemote') -or (Get-Service -Name AegisRemoteService -ErrorAction SilentlyContinue)) {
        Write-Warning 'A managed AEGIS edition is already present. Full and Host use the same service. Setup will refuse to overwrite an existing installation.'
    }
}
