#requires -Version 7.0
[CmdletBinding()]
param([string]$Output = '', [string]$SignThumbprint = '', [switch]$SecureCandidate)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
if ($SecureCandidate) {
    if (-not $IsWindows -or $SignThumbprint -notmatch '^[a-fA-F0-9]{40}$') {
        throw 'Secure Hub candidate requires a Windows build host and authorized signer thumbprint.'
    }
    & (Join-Path $root 'Verify-Full-Product.ps1') -Root $root
}

if (-not (Get-Command cargo.exe -ErrorAction SilentlyContinue)) { throw 'Rust Cargo is required. No Go toolchain is needed.' }
if (-not $Output) { $Output = Join-Path $root 'dist/M27-Rust-Hub-Engineering' }
$Output = [IO.Path]::GetFullPath($Output)
New-Item -ItemType Directory -Path $Output -Force | Out-Null
# Mark invalid BEFORE touching previous outputs. Even if deletion fails due
# to ACLs or a running process, old binaries must not appear validated.
$incomplete = Join-Path $Output 'BUILD_NOT_VALIDATED.txt'
[IO.File]::WriteAllText($incomplete, 'AEGIS Hub executable build has not passed Rust tests, strict Clippy and release compilation. Do NOT deploy artifacts from this directory.', [Text.UTF8Encoding]::new($false))
# An earlier successful engineering build must never look like the output of
# a subsequent failed build. Delete ONLY the known Hub product artifacts.
foreach ($oldName in @('aegis-hub.exe', 'aegis-link.exe', 'aegis-hub', 'aegis-link', 'SHA256.json')) {
    $oldArtifact = Join-Path $Output $oldName
    if (Test-Path -LiteralPath $oldArtifact -PathType Leaf) {
        Remove-Item -LiteralPath $oldArtifact -Force -ErrorAction Stop
    }
}
$originalRustFlags = $env:RUSTFLAGS
if ($SecureCandidate) {
    if ($originalRustFlags) { throw 'Secure Hub build refuses inherited RUSTFLAGS.' }
    $env:RUSTFLAGS = '-C control-flow-guard=yes'
}
Push-Location $root
try {
    # Advisory fast source guard for previously observed Hub Clippy and rustls
    # regressions. Absence of Python does NOT bypass mandatory Cargo gates.
    $py = Get-Command 'py.exe' -ErrorAction SilentlyContinue
    $python = Get-Command 'python.exe' -ErrorAction SilentlyContinue
    if ($null -ne $py) {
        & $py.Source -3 -B -m quality.rust_hub_clippy_preflight --root .
        if ($LASTEXITCODE -ne 0) { throw 'AEGIS Hub preflight rejected a known rustls or Clippy regression' }
    } elseif ($null -ne $python -and $python.Source -notlike '*\WindowsApps\python.exe') {
        & $python.Source -B -m quality.rust_hub_clippy_preflight --root .
        if ($LASTEXITCODE -ne 0) { throw 'AEGIS Hub preflight rejected a known rustls or Clippy regression' }
    } else {
        Write-Host '[source guard] Python not installed; mandatory Cargo strict Clippy remains enabled.'
    }
    & (Join-Path $PSScriptRoot 'Invoke-M28-IntegrationPreflight.ps1')
    if (-not (Test-Path -LiteralPath 'Cargo.lock' -PathType Leaf)) {
        Write-Warning 'No reviewed Cargo.lock present. Generating a DEVELOPMENT lockfile; dependency review is still required.'
        & cargo.exe generate-lockfile
        if ($LASTEXITCODE -ne 0) { throw 'Cargo.lock generation failed' }
    }
    Write-Host '[engineering] Normalize Rust formatting before validation'
    & cargo.exe fmt --all
    if ($LASTEXITCODE -ne 0) { throw 'Rust format normalization failed' }
    & cargo.exe fmt --all -- --check
    if ($LASTEXITCODE -ne 0) { throw 'Rust formatting gate failed' }
    Write-Host '[engineering] Run the durable replay/restart regression before all other tests'
    & cargo.exe test --locked -p aegis-hub --lib ledger::tests::replay_cannot_be_reset_by_reinitialization -- --exact
    if ($LASTEXITCODE -ne 0) { throw 'AEGIS Hub replay-persistence regression failed' }
    Write-Host '[engineering] Run ALL Rust Hub targets including mTLS and live relay'
    & cargo.exe test --locked -p aegis-hub --all-targets
    if ($LASTEXITCODE -ne 0) { throw 'Rust Hub integration/unit tests failed' }
    & cargo.exe check --locked -p aegis-hub --all-targets
    if ($LASTEXITCODE -ne 0) { throw 'Rust Hub check failed' }
    & cargo.exe clippy --locked -p aegis-hub --all-targets -- -D warnings
    if ($LASTEXITCODE -ne 0) { throw 'Rust Hub strict Clippy failed' }
    $priorJs = $env:AEGIS_CODEC_JS_SHA256
    $priorWasm = $env:AEGIS_CODEC_WASM_SHA256
    try {
        $env:AEGIS_CODEC_JS_SHA256 = $null
        $env:AEGIS_CODEC_WASM_SHA256 = $null
        if (Test-Path -LiteralPath 'dist/Web') {
            $env:AEGIS_CODEC_JS_SHA256 = (Get-FileHash -LiteralPath 'dist/Web/codec.js' -Algorithm SHA256).Hash.ToLowerInvariant()
            $env:AEGIS_CODEC_WASM_SHA256 = (Get-FileHash -LiteralPath 'dist/Web/codec_bg.wasm' -Algorithm SHA256).Hash.ToLowerInvariant()
        } else { Write-Warning 'Native Hub only. Build All to bind the Web assets.' }
        & cargo.exe build --locked --release -p aegis-hub --bin aegis-hub --bin aegis-link
        if ($LASTEXITCODE -ne 0) { throw 'Rust Hub release compilation failed' }
    } finally {
        $env:AEGIS_CODEC_JS_SHA256 = $priorJs
        $env:AEGIS_CODEC_WASM_SHA256 = $priorWasm
    }
    $suffix = if ($IsWindows) { '.exe' } else { '' }
    foreach ($name in @('aegis-hub', 'aegis-link')) {
        $built = Join-Path $root "target/release/$name$suffix"
        if (-not (Test-Path -LiteralPath $built -PathType Leaf)) { throw "Missing Rust executable: $built" }
        Copy-Item -LiteralPath $built -Destination (Join-Path $Output "$name$suffix") -Force
    }
    if ($SecureCandidate) {
        $signTool = Get-Command 'signtool.exe' -ErrorAction Stop
        foreach ($exe in @('aegis-hub.exe','aegis-link.exe')) {
            $file = Join-Path $Output $exe
            & $signTool.Source sign /sha1 $SignThumbprint /fd SHA256 /tr 'http://timestamp.digicert.com' /td SHA256 $file
            if ($LASTEXITCODE -ne 0) { throw "Hub Authenticode signing failed: $exe" }
        }
        & (Join-Path $PSScriptRoot 'Verify-ReleaseAuthenticode.ps1') -ArtifactDirectory $Output -PublisherThumbprint $SignThumbprint -RequireTimestamp
    }
    $hashes = Get-ChildItem -LiteralPath $Output -File | Where-Object { $_.Name -in @("aegis-hub$suffix", "aegis-link$suffix") } |
        Get-FileHash -Algorithm SHA256 | Select-Object @{n='File';e={Split-Path $_.Path -Leaf}}, Hash
    $hashes | ConvertTo-Json -Depth 3 | Set-Content -LiteralPath (Join-Path $Output 'SHA256.json') -Encoding utf8
    Remove-Item -LiteralPath $incomplete -ErrorAction Stop
    Write-Host "Rust-only AEGIS Hub and Link built in $Output" -ForegroundColor Green
    if ($SecureCandidate) {
        Write-Warning 'Publisher-signed Hub source candidate; still requires dual post-quantum release signatures and acceptance. NO production approval.'
    } else {
        Write-Warning 'Engineering build. Unsigned, and NOT accepted for enterprise production or unattended access.'
    }
}
finally { Pop-Location; $env:RUSTFLAGS = $originalRustFlags }
