# M36 attended session codec plus independent offline Web readiness app.
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Set-Location $root
foreach ($tool in @('cargo.exe', 'rustup.exe', 'wasm-bindgen.exe')) {
  if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) { throw "Missing prerequisite: $tool" }
}
# This is advisory; the WASM Cargo compiler and strict Clippy remain mandatory.
& (Join-Path $PSScriptRoot 'Invoke-M28-IntegrationPreflight.ps1')
if (-not (Test-Path (Join-Path $root 'Cargo.lock'))) {
  throw 'Cargo.lock required. For ENGINEERING tests, first run Run-UI-Quality.cmd from the project root. Review and approve the lockfile separately before any release.'
}
$targets = & rustup.exe target list --installed
if ($LASTEXITCODE -ne 0) { throw 'Failed to inspect Rust targets' }
if ($targets -notcontains 'wasm32-unknown-unknown') { throw 'Install wasm32-unknown-unknown via rustup' }
# WASM-specific source is behind cfg(target_arch = "wasm32") and is NEVER
# compiled by the Windows native aegis-ui preflight. Check it explicitly.
& cargo.exe check --locked --target wasm32-unknown-unknown -p aegis-web -p aegis-browser-session --all-targets
if ($LASTEXITCODE -ne 0) { throw 'WASM code/API check failed (do not distribute Web preview)' }
& cargo.exe clippy --locked --target wasm32-unknown-unknown -p aegis-web -p aegis-browser-session --all-targets -- -D warnings
if ($LASTEXITCODE -ne 0) { throw 'Strict WASM Clippy failed (do not distribute Web preview)' }
$originalStrip = $env:CARGO_PROFILE_RELEASE_STRIP
try {
    # Let wasm-bindgen read Rust's target feature metadata before stripping.
    $env:CARGO_PROFILE_RELEASE_STRIP = 'none'
    & cargo.exe build --locked --target wasm32-unknown-unknown --release -p aegis-web -p aegis-browser-session
    if ($LASTEXITCODE -ne 0) { throw 'Rust WASM release compilation failed' }
} finally { $env:CARGO_PROFILE_RELEASE_STRIP = $originalStrip }
$wasm = Join-Path $root 'target\wasm32-unknown-unknown\release\aegis_web.wasm'
if (-not (Test-Path -LiteralPath $wasm)) { throw 'Compiled WASM file missing' }
# Create the entire Web distribution in a same-volume staging folder.
# Never publish incomplete Web assets after wasm-bindgen failure.
$dist = Join-Path $root 'dist'
$dir = Join-Path $dist 'Web'
$pending = Join-Path $dist 'Web.pending'
if (Test-Path -LiteralPath $dir) { throw "Previous Web distribution exists: $dir. Use a fresh checkout." }
if (Test-Path -LiteralPath $pending) { throw "Stale Web pending stage: $pending. Inspect before retrying." }
New-Item -ItemType Directory -Path $pending -Force | Out-Null
try {
  $pkg = Join-Path $pending 'pkg'
  & wasm-bindgen.exe --target web --out-dir $pkg $wasm
  if ($LASTEXITCODE -ne 0) { throw 'wasm-bindgen failed (CLI version must match crate)' }
  $js = Join-Path $pkg 'aegis_web.js'
  $linkedWasm = Join-Path $pkg 'aegis_web_bg.wasm'
  $sessionWasm = Join-Path $root 'target\wasm32-unknown-unknown\release\aegis_browser_session.wasm'
  & wasm-bindgen.exe --target web --no-typescript --out-name codec --out-dir $pending $sessionWasm
  if ($LASTEXITCODE -ne 0) { throw 'Session codec binding generation failed' }
  $codecJs = Join-Path $pending 'codec.js'
  $codecWasm = Join-Path $pending 'codec_bg.wasm'
  foreach ($asset in @($js, $linkedWasm, $codecJs, $codecWasm)) {
    if (-not (Test-Path -LiteralPath $asset -PathType Leaf) -or (Get-Item -LiteralPath $asset).Length -le 0) {
      throw "Web build missing required nonempty asset: $asset"
    }
  }
  Copy-Item -LiteralPath (Join-Path $root 'crates\aegis-web\index.html') -Destination (Join-Path $pending 'index.html')
  $assets = @((Join-Path $pending 'index.html'), $js, $linkedWasm, $codecJs, $codecWasm)
  $inventory = @($assets | ForEach-Object {
    [ordered]@{ file=$_.Substring($pending.Length + 1); sha256=(Get-FileHash -LiteralPath $_ -Algorithm SHA256).Hash }
  })
  $evidence = [ordered]@{ schema='aegis.m20.web-engineering-build.v2'; production_ready=$false; assets=$inventory }
  $evidence | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $pending 'Web-Build-Evidence.json') -Encoding UTF8
  [IO.Directory]::Move($pending, $dir)
} finally {
  if (Test-Path -LiteralPath $pending) { Remove-Item -LiteralPath $pending -Recurse -Force }
}
Write-Host "Independent AEGIS Web edition created in $dir. Rebuild Hub with these assets for serve-web. The static index is a readiness check only."
