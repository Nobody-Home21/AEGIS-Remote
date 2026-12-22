# AEGIS M20 - independent engineering editions. NO combined installer.
# Full/Host are mutually exclusive managed endpoint editions using the same
# legacy Windows service name; QuickSupport is a portable EXE/ZIP only.
[CmdletBinding()]
param(
    [ValidateSet('All','Full','Host','QuickSupport')][string]$Edition = 'All',
    [switch]$PackageOnly,
    [switch]$PreflightOnly,
    [switch]$Strict,
    [switch]$Production,
    [switch]$SecureCandidate,
    [switch]$GenerateDevelopmentLockfile,
    [switch]$ApplyFormatting,
    [string]$ExistingBuildRoot = '',
    [string]$BinaryDirectory = '',
    [string]$SignThumbprint = '',
    [string]$MakeNsisPath = ''
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($Production) { throw 'NO-GO: commercial remote access, unattended control, SaaS and Windows acceptance remain incomplete.' }
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
if ($SignThumbprint -and $SignThumbprint -notmatch '^[0-9a-fA-F]{40}$') { throw 'Signing thumbprint must be exactly 40 hex characters.' }
if ($SecureCandidate) {
    if (-not $IsWindows -or -not $Strict -or -not $SignThumbprint -or
        $PackageOnly -or $PreflightOnly -or $GenerateDevelopmentLockfile -or $ApplyFormatting) {
        throw 'Secure candidate requires a fresh strict Windows MSVC build, authorized signing thumbprint and reviewed lockfile. PackageOnly/unreviewed builds are forbidden.'
    }
    & (Join-Path $root 'Verify-Full-Product.ps1') -Root $root
}

$lock = Join-Path $root 'Cargo.lock'
$target = 'x86_64-pc-windows-msvc'
$dist = Join-Path $root 'dist'
$binDir = Join-Path $root "target\$target\release"
$managed = $Edition -in @('All','Full','Host')
$editions = if ($Edition -eq 'All') { @('Full','Host','QuickSupport') } else { @($Edition) }
$required = [System.Collections.Generic.List[string]]::new()
foreach ($e in $editions) {
    switch ($e) {
        Full { foreach ($n in @('aegis-service.exe','aegis-tray.exe','aegis-remote.exe')) { if (-not $required.Contains($n)) { $required.Add($n) } } }
        Host { foreach ($n in @('aegis-service.exe','aegis-tray.exe','aegis-host.exe')) { if (-not $required.Contains($n)) { $required.Add($n) } } }
        QuickSupport { if (-not $required.Contains('aegis-quicksupport.exe')) { $required.Add('aegis-quicksupport.exe') } }
    }
}

function Find-NSISCompiler([string]$Requested) {
    if ($Requested) {
        $resolved = (Resolve-Path -LiteralPath $Requested -ErrorAction Stop).Path
        if (-not (Test-Path -LiteralPath $resolved -PathType Leaf)) { throw "NSIS compiler is not a file: $resolved" }
        return $resolved
    }
    $cmd = Get-Command 'makensis.exe' -ErrorAction SilentlyContinue
    if ($null -ne $cmd) { return $cmd.Source }
    foreach ($folder in @($env:ProgramFiles, ${env:ProgramFiles(x86)})) {
        if (-not $folder) { continue }
        $candidate = Join-Path $folder 'NSIS\makensis.exe'
        if (Test-Path -LiteralPath $candidate -PathType Leaf) { return $candidate }
    }
    throw 'makensis.exe not found. Install NSIS 3.x (winget install --id NSIS.NSIS --exact), then rerun. WiX is not required.'
}
function Assert-TrustedAuthenticode([string]$File) {
    if (-not $SignThumbprint) { return }
    & signtool.exe verify /pa /all /tw $File
    if ($LASTEXITCODE -ne 0) { throw "Authenticode trust verification failed: $File" }
    $signature = Get-AuthenticodeSignature -LiteralPath $File
    if ($signature.Status -ne [Management.Automation.SignatureStatus]::Valid -or
        $null -eq $signature.SignerCertificate -or
        $signature.SignerCertificate.Thumbprint.ToUpperInvariant() -cne $SignThumbprint.ToUpperInvariant()) {
        throw "Signer identity does not match the administrator-approved thumbprint: $File"
    }
    if ($SecureCandidate -and $null -eq $signature.TimeStamperCertificate) {
        throw "RFC 3161 signing timestamp is missing: $File"
    }
}
function Test-WindowsPE([string]$File, [switch]$AllowX86) {
    if (-not (Test-Path -LiteralPath $File -PathType Leaf)) { throw "Missing release executable: $File" }
    $f = [System.IO.File]::OpenRead($File)
    try {
        if ($f.Length -lt 1024) { throw "Executable is unexpectedly small: $File" }
        $r = [System.IO.BinaryReader]::new($f)
        if ($r.ReadUInt16() -ne 0x5a4d) { throw "Not an MZ executable: $File" }
        $f.Position = 0x3c
        $peOffset = $r.ReadInt32()
        if ($peOffset -lt 0x40 -or $peOffset -gt ($f.Length - 6)) { throw "Invalid PE header offset: $File" }
        $f.Position = $peOffset
        if ($r.ReadUInt32() -ne 0x00004550) { throw "Missing PE signature: $File" }
        $machine = $r.ReadUInt16()
        if ($machine -ne 0x8664 -and -not ($AllowX86 -and $machine -eq 0x014c)) { throw "Unsupported PE architecture for $File : $machine" }
    } finally { $f.Dispose() }
}
function Test-BinarySet([string]$Folder) {
    if (-not (Test-Path -LiteralPath $Folder -PathType Container)) { return $false }
    foreach ($name in $required) {
        $p = Join-Path $Folder $name
        if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { return $false }
    }
    return $true
}
function Get-SourceDigest([string]$Project) {
    $items = New-Object System.Collections.Generic.List[string]
    foreach ($area in @('crates')) {
        $base = Join-Path $Project $area
        if (-not (Test-Path $base)) { return '' }
        Get-ChildItem -LiteralPath $base -Recurse -File |
            Where-Object { $_.Extension -eq '.rs' -or $_.Name -eq 'Cargo.toml' } |
            ForEach-Object {
                $relative = $_.FullName.Substring($Project.Length).TrimStart('\','/') -replace '\\','/'
                $items.Add("$relative|$((Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash)")
            }
    }
    $joined = ($items | Sort-Object -CaseSensitive) -join "`n"
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes($joined)
        return ([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-','')
    } finally { $sha.Dispose() }
}


if ($managed) {
    $MakeNsisPath = Find-NSISCompiler $MakeNsisPath
    & (Join-Path $PSScriptRoot 'Test-NSIS-Compiler.ps1') -MakeNsisPath $MakeNsisPath
    if ($LASTEXITCODE -ne 0) { throw 'NSIS preflight failed.' }
}
if ($PreflightOnly) {
    Write-Host 'PASS: NSIS strict metadata preflight completed without Cargo or real application binaries.'
    return
}
if ($BinaryDirectory -and $ExistingBuildRoot) { throw 'Choose -BinaryDirectory OR -ExistingBuildRoot, never both.' }
if ($PackageOnly) {
    if ($ApplyFormatting) { throw '-PackageOnly never modifies or compiles source.' }
    if ($BinaryDirectory) { $binDir = (Resolve-Path -LiteralPath $BinaryDirectory).Path }
    elseif ($ExistingBuildRoot) {
        $old = (Resolve-Path -LiteralPath $ExistingBuildRoot).Path
        $binDir = Join-Path $old "target\$target\release"
    }
} else {
    if ($BinaryDirectory -or $ExistingBuildRoot) { throw 'External binaries require -PackageOnly.' }
    if (-not (Get-Command 'cargo.exe' -ErrorAction SilentlyContinue)) { throw 'Rust/Cargo MSVC toolchain is missing.' }
    if (-not (Test-Path -LiteralPath $lock -PathType Leaf)) {
        if (-not $GenerateDevelopmentLockfile) { throw 'Reviewed Cargo.lock is required. Only engineering builds may use -GenerateDevelopmentLockfile.' }
        & cargo.exe generate-lockfile --manifest-path (Join-Path $root 'Cargo.toml')
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $lock)) { throw 'Cargo.lock generation failed.' }
        Write-Warning 'Created UNREVIEWED engineering Cargo.lock. Production distribution remains blocked.'
    }
    $priorRustFlags = $env:RUSTFLAGS
    if ($SecureCandidate) {
        if ($priorRustFlags) { throw 'Secure candidate refuses unreviewed inherited RUSTFLAGS.' }
        # rustc's documented Windows Control Flow Guard codegen setting.
        $env:RUSTFLAGS = '-C control-flow-guard=yes'
    }
    Push-Location $root
    try {
        & (Join-Path $PSScriptRoot 'Invoke-RustLiteralPreflight.ps1')
    & (Join-Path $PSScriptRoot 'Invoke-TestModuleOrderPreflight.ps1')
    & (Join-Path $PSScriptRoot 'Invoke-M28-IntegrationPreflight.ps1')
        & (Join-Path $PSScriptRoot 'Invoke-QuickActionsClippyPreflight.ps1')
        & (Join-Path $PSScriptRoot 'Invoke-DefaultFieldClippyPreflight.ps1')
        if ($ApplyFormatting) {
            & cargo.exe fmt --all
            if ($LASTEXITCODE -ne 0) { throw 'Rust formatting failed.' }
        }
        if ($Strict) {
            & cargo.exe fmt --all -- --check
            if ($LASTEXITCODE -ne 0) { throw 'Rustfmt --check failed.' }
            # Catch shared data-model tests' strict warnings before the more
            # expensive GUI and workspace Clippy checks.
            & cargo.exe clippy --locked -p aegis-common --all-targets -- -D warnings
            if ($LASTEXITCODE -ne 0) { throw 'AEGIS shared-common strict Clippy failed.' }
            # The attended binary's cfg(test) module must be last in its file.
            # Validate all targets, including the attended lab bin's tests.
            & cargo.exe clippy --locked -p aegis-attended --all-targets -- -D warnings
            if ($LASTEXITCODE -ne 0) { throw 'AEGIS attended engine strict Clippy failed.' }
            # Fast, edition-neutral GUI gate before the expensive workspace
            # Clippy run. Catches breaking egui / eframe API changes early.
            & cargo.exe check --locked -p aegis-ui --all-targets
            if ($LASTEXITCODE -ne 0) { throw 'AEGIS UI / egui 0.37 API compile preflight failed.' }
            & cargo.exe clippy --locked -p aegis-ui --all-targets -- -D warnings
            if ($LASTEXITCODE -ne 0) { throw 'AEGIS UI strict Clippy preflight failed.' }
            & cargo.exe clippy --locked --workspace --exclude aegis-web --all-targets -- -D warnings
            if ($LASTEXITCODE -ne 0) { throw 'Strict Clippy failed.' }
            & cargo.exe test --locked --workspace --exclude aegis-web
            if ($LASTEXITCODE -ne 0) { throw 'Native Rust tests failed.' }
        }
        $bins = $required | ForEach-Object { [IO.Path]::GetFileNameWithoutExtension($_) }
        $args = @('build','--release','--locked','--target',$target)
        foreach ($bin in $bins) { $args += @('--bin',$bin) }
        & cargo.exe @args
        if ($LASTEXITCODE -ne 0) { throw 'Rust release executables compilation failed.' }
    } finally { Pop-Location; $env:RUSTFLAGS = $priorRustFlags }
}
foreach ($name in $required) {
    Test-WindowsPE (Join-Path $binDir $name)
}
if (-not (Test-Path -LiteralPath $dist)) { New-Item -ItemType Directory -Path $dist -Force | Out-Null }
# Prepare the entire edition set in a single pending directory. Partial builds
# are never published as a complete release set.
$bundle = Join-Path $dist 'M25-Engineering-Editions'
$working = Join-Path $dist 'M25-Engineering-Editions.pending'
if (Test-Path -LiteralPath $bundle) { throw "Previous engineering edition set exists: $bundle. Use a new build checkout." }
if (Test-Path -LiteralPath $working) { throw "Unclean pending edition set exists: $working. Inspect and repair before retrying." }
New-Item -ItemType Directory -Path $working -Force | Out-Null
$inputs = @()
$artifacts = @()
foreach ($editionName in $editions) {
    $outputDir = Join-Path $working $editionName
    New-Item -ItemType Directory -Path $outputDir -Force | Out-Null
    $editionFiles = switch ($editionName) {
        Full { @('aegis-service.exe','aegis-tray.exe','aegis-remote.exe') }
        Host { @('aegis-service.exe','aegis-tray.exe','aegis-host.exe') }
        QuickSupport { @('aegis-quicksupport.exe') }
    }
    $stage = Join-Path $PSScriptRoot ('.nsis-stage-' + $editionName)
    if (Test-Path -LiteralPath $stage) { throw "Stale packaging stage detected: $stage. Inspect it before deleting." }
    New-Item -ItemType Directory -Path $stage -Force | Out-Null
    try {
        foreach ($name in $editionFiles) {
            $src = Join-Path $binDir $name
            $dst = Join-Path $stage $name
            Copy-Item -LiteralPath $src -Destination $dst -ErrorAction Stop
            $before = (Get-FileHash -LiteralPath $src -Algorithm SHA256).Hash
            $after = (Get-FileHash -LiteralPath $dst -Algorithm SHA256).Hash
            if ($before -ne $after) { throw "Source/staged SHA-256 mismatch: $name" }
            if ($SignThumbprint) {
                if (-not (Get-Command 'signtool.exe' -ErrorAction SilentlyContinue)) { throw 'SignTool missing.' }
                & signtool.exe sign /sha1 $SignThumbprint /fd SHA256 /tr 'http://timestamp.digicert.com' /td SHA256 $dst
                if ($LASTEXITCODE -ne 0) { throw "Code signing failed: $name" }
                Assert-TrustedAuthenticode $dst
            }
            $inputs += [ordered]@{ edition=$editionName; file=$name; source_sha256=$before; packaged_sha256=(Get-FileHash $dst -Algorithm SHA256).Hash }
        }
        if ($editionName -eq 'QuickSupport') {
            # Portable support is NEVER an installed service or startup task.
            $portableExe = Join-Path $outputDir 'AEGISQuickSupport-3.6.0.exe'
            $portableZip = Join-Path $outputDir 'AEGISQuickSupport-3.6.0-Portable.zip'
            if (Test-Path -LiteralPath $portableExe) { throw "Existing QuickSupport build would be overwritten: $portableExe" }
            if (Test-Path -LiteralPath $portableZip) { throw "Existing QuickSupport archive would be overwritten: $portableZip" }
            Copy-Item -LiteralPath (Join-Path $stage 'aegis-quicksupport.exe') -Destination $portableExe
            Compress-Archive -LiteralPath $portableExe -DestinationPath $portableZip -CompressionLevel Optimal
            $artifacts += $portableExe, $portableZip
            continue
        }
        $setup = Join-Path $outputDir ("AEGIS"+$editionName+"-3.6.0-Engineering-Setup.exe")
        $pending = Join-Path $outputDir ("AEGIS"+$editionName+"-3.6.0-Engineering-Setup.pending.exe")
        if (Test-Path -LiteralPath $setup) { throw "Existing installer would be overwritten: $setup. Use a fresh staging directory." }
        $flag = if ($editionName -eq 'Full') { '/DAEGIS_FULL' } else { '/DAEGIS_HOST' }
        Push-Location $PSScriptRoot
        try {
            & $MakeNsisPath '/V2' '/WX' $flag "/DBUILD_DIR=.nsis-stage-$editionName" "/DOUTPUT_EXE=..\dist\M25-Engineering-Editions.pending\$editionName\AEGIS$editionName-3.6.0-Engineering-Setup.pending.exe" 'AEGIS-Engineering-Setup.nsi'
            if ($LASTEXITCODE -ne 0) { throw "NSIS $editionName compilation failed; no installer published." }
        } finally { Pop-Location }
        if (-not (Test-Path $pending -PathType Leaf)) { throw "NSIS did not generate $pending" }
        Test-WindowsPE $pending -AllowX86
        if ($SignThumbprint) {
            & signtool.exe sign /sha1 $SignThumbprint /fd SHA256 /tr 'http://timestamp.digicert.com' /td SHA256 $pending
            if ($LASTEXITCODE -ne 0) { throw "Installer signing failed: $editionName" }
            Assert-TrustedAuthenticode $pending
        }
        [IO.File]::Move($pending,$setup)
        $artifacts += $setup
    } finally {
        Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
    }
}
$summary = [ordered]@{
    schema='aegis-m25-editions-engineering-v1'; editions=$editions;
    production_approved=$false; signed=[bool]$SignThumbprint; secure_candidate=[bool]$SecureCandidate;
    package_only=[bool]$PackageOnly; input_directory=$(if ($SecureCandidate) { 'PRIVATE_BUILD_PATH_REDACTED' } else { $binDir });
    inputs=$inputs; products=@($artifacts | ForEach-Object {
        [ordered]@{ path=$_.Substring($working.Length+1); sha256=(Get-FileHash $_ -Algorithm SHA256).Hash }
    })
}
$summary | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $working 'M25-Edition-Build-Evidence.json') -Encoding UTF8
if ($SecureCandidate) {
    $py = Get-Command 'python.exe' -ErrorAction Stop
    & $py.Source -B (Join-Path $root 'tools/hardened_artifact_gate.py') --root $working --native windows
    if ($LASTEXITCODE -ne 0) { throw 'Hardened artifact content gate failed; no distributable published.' }
}
# Same-volume directory rename publishes this edition set as one unit.
[IO.Directory]::Move($working, $bundle)
Write-Host "Engineering distribution complete: $($artifacts.Count) independent outputs in $bundle."
Write-Warning 'No remote access engine or production SaaS acceptance is inferred from successful packaging.'
