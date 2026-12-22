#requires -Version 7.0
<#
Build the Ubuntu/Debian x64 MUSL Hub + live WASM Web Client inside WSL2.
Runs only a verified checkout, stages a complete source tar, compiles natively
on WSL2 ext4, then re-verifies and publishes the Linux engineering archive.
No cross-platform pretend .exe renaming, no generated credentials, no signing.
#>
[CmdletBinding()]
param(
    [string]$LinuxDistro = '',
    [switch]$Preflight
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $IsWindows) {
    throw 'Windows Linux-kit wrapper requires Windows with WSL2. On Linux run: bash deploy/web-linux/build.sh /absolute/new/kit'
}
if ($LinuxDistro -eq '' -and $env:AEGIS_LINUX_DISTRO) { $LinuxDistro = $env:AEGIS_LINUX_DISTRO }
if ($LinuxDistro -and $LinuxDistro -notmatch '^[A-Za-z0-9_.-]{1,64}$') {
    throw 'WSL distribution name contains invalid characters.'
}
$project = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).ProviderPath
$wsl = Get-Command wsl.exe -ErrorAction SilentlyContinue
if (-not $wsl) {
    throw 'WSL2 is unavailable. Install WSL2 and an Ubuntu/Debian distribution, then install Linux Rust + musl-tools + wasm-bindgen-cli.'
}
$wslArgs = @()
if ($LinuxDistro) { $wslArgs += @('--distribution', $LinuxDistro) }
function Convert-ToWslPath([string]$WindowsPath) {
    $native = @($wslArgs) + @('--exec', 'wslpath', '-a', '-u', $WindowsPath)
    $resolved = (& $wsl.Source @native | Out-String).Trim()
    if ($LASTEXITCODE -ne 0 -or -not $resolved.StartsWith('/')) {
        throw "WSL cannot reach Windows build path: $WindowsPath. Check WSL2 drive mounting."
    }
    return $resolved
}
$runner = Convert-ToWslPath (Join-Path $project 'deploy/web-linux/build-wsl.sh')
$probe = @($wslArgs) + @('--exec', 'bash', $runner, '--preflight')
Write-Host 'Checking Linux x64 build prerequisites in WSL2...' -ForegroundColor Cyan
& $wsl.Source @probe
if ($LASTEXITCODE -ne 0) {
    throw 'Linux prerequisites missing. Run .\Setup-Linux.cmd -LinuxDistro Debian, then retry. See docs/M38-HF4-DEBIAN-SETUP.md.'
}
if ($Preflight) {
    Write-Host 'PASS: WSL2 Linux build preflight.' -ForegroundColor Green
    return
}
& (Join-Path $project 'Verify-Full-Product.ps1') -Root $project
if (Test-Path -LiteralPath (Join-Path $project 'Cargo.lock') -PathType Leaf) {
    Write-Host 'Pinned Cargo.lock present (engineering; independent dependency review still required).'
} else { throw 'Cargo.lock is missing.' }
$dist = Join-Path $project 'dist'
New-Item -ItemType Directory -Path $dist -Force | Out-Null
$final = Join-Path $dist 'Linux-x64'
$pending = Join-Path $dist 'Linux-x64.pending'
if (Test-Path -LiteralPath $final) { throw "Refusing to overwrite Linux kit: $final" }
if (Test-Path -LiteralPath $pending) { throw "Stale pending Linux kit requires investigation: $pending" }
New-Item -ItemType Directory -Path $pending -ErrorAction Stop | Out-Null
$complete = $false
try {
    $manifest = Get-Content -LiteralPath (Join-Path $project 'SOURCE_MANIFEST.json') -Raw -Encoding UTF8 | ConvertFrom-Json -AsHashtable
    $inputPaths = @($manifest.files.Keys | ForEach-Object { [string]$_ } | Sort-Object -CaseSensitive)
    if ($inputPaths.Count -lt 400) { throw 'Incomplete source inventory for Linux build.' }
    $inputPaths += 'SOURCE_MANIFEST.json'
    $fileList = Join-Path $pending 'source.paths'
    [IO.File]::WriteAllLines($fileList, $inputPaths, [Text.UTF8Encoding]::new($false))
    $inputTar = Join-Path $pending 'source.tar.gz'
    $tarCmd = Get-Command tar.exe -ErrorAction Stop
    & $tarCmd.Source -czf $inputTar -C $project -T $fileList
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $inputTar -PathType Leaf)) {
        throw 'Windows source staging archive creation failed.'
    }
    $bundle = Join-Path $pending 'AEGIS-M38-Linux-x64.tar.gz'
    $linuxArguments = @($wslArgs) + @(
        '--exec', 'bash', $runner,
        (Convert-ToWslPath $inputTar), (Convert-ToWslPath $bundle)
    )
    Write-Host 'Compiling Linux Hub + Link (MUSL x86-64) and matching WebAssembly in WSL2...' -ForegroundColor Cyan
    & $wsl.Source @linuxArguments
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $bundle -PathType Leaf)) {
        throw 'WSL2 Linux build failed; the Linux release kit was not published.'
    }
    $python = Get-Command python.exe -ErrorAction Stop
    & $python.Source -B (Join-Path $project 'tools/verify_linux_kit.py') --archive $bundle --source-manifest (Join-Path $project 'SOURCE_MANIFEST.json')
    if ($LASTEXITCODE -ne 0) { throw 'Windows-side Linux kit verification rejected the WSL2 artifact.' }
    $bundleHash = (Get-FileHash -LiteralPath $bundle -Algorithm SHA256).Hash.ToLowerInvariant()
    Remove-Item -LiteralPath $inputTar, $fileList -Force
    $evidence = [ordered]@{
        schema='aegis.m38.linux-build-from-wsl.v1'
        utc=(Get-Date).ToUniversalTime().ToString('o')
        linux_distribution= $(if ($LinuxDistro) { $LinuxDistro } else { 'WSL default distribution' })
        source_manifest_sha256=(Get-FileHash -LiteralPath (Join-Path $project 'SOURCE_MANIFEST.json') -Algorithm SHA256).Hash.ToLowerInvariant()
        artifact='AEGIS-M38-Linux-x64.tar.gz'
        artifact_sha256=$bundleHash
        build='native Linux MUSL and browser WASM built, tested and checked within WSL2'
        production_ready=$false
        signed=$false
        warning='Engineering artifact only; use independent signing and real Linux server acceptance before production.'
    }
    $evidence | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $pending 'Linux-Build-Evidence.json') -Encoding UTF8
    [IO.File]::WriteAllText((Join-Path $pending 'AEGIS-M38-Linux-x64.sha256'),
        "$bundleHash  AEGIS-M38-Linux-x64.tar.gz`n", [Text.UTF8Encoding]::new($false))
    if (Test-Path -LiteralPath $final) { throw 'Linux output appeared unexpectedly while building.' }
    [IO.Directory]::Move($pending, $final)
    $complete = $true
    Write-Host "PASS: Linux x64 engineering kit published: $final" -ForegroundColor Green
} finally {
    if (-not $complete -and (Test-Path -LiteralPath $pending)) {
        # Remove source-tar copies from the failed WSL build; no partial release.
        Remove-Item -LiteralPath $pending -Recurse -Force -ErrorAction SilentlyContinue
    }
}
