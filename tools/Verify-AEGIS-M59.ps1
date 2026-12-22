#requires -Version 7.0
# Read-only distribution check for AEGIS M59. Does not install, sign or build.
[CmdletBinding()]
param([Parameter(Position=0)][string]$Root = (Get-Location).Path)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$project = (Resolve-Path -LiteralPath $Root -ErrorAction Stop).ProviderPath
$child = Join-Path $project 'AEGIS-M59'
if (-not [IO.File]::Exists((Join-Path $project 'SOURCE_MANIFEST.json')) -and
    [IO.File]::Exists((Join-Path $child 'SOURCE_MANIFEST.json'))) { $project = $child }
$manifestPath = Join-Path $project 'SOURCE_MANIFEST.json'
if (-not [IO.File]::Exists($manifestPath)) { throw "No SOURCE_MANIFEST.json in $project. Select the extracted AEGIS-M59 folder." }
if ([IO.File]::GetAttributes($manifestPath) -band [IO.FileAttributes]::ReparsePoint) { throw 'Linked source manifest refused.' }
$raw = [IO.File]::ReadAllBytes($manifestPath)
$sha = [Security.Cryptography.SHA256]::Create()
try { $digest = [BitConverter]::ToString($sha.ComputeHash($raw)).Replace('-', '') }
finally { $sha.Dispose() }
if ($digest -ne '956bdbad33bcf2ed6ef04727354cfabffee696de4bcac0bdca79b8f7ec899cdf') {
    throw 'Manifest differs from the original M59 ZIP. Extract a clean copy before retrying.'
}
$manifest = [Text.Encoding]::UTF8.GetString($raw) | ConvertFrom-Json -AsHashtable
if ($manifest.milestone -cne 'M59' -or
    $manifest.application_runtime_language -cne 'Rust workspace, Python Assist reference, browser JavaScript' -or
    $manifest.files -isnot [System.Collections.IDictionary] -or $manifest.files.Count -ne 721 -or
    $manifest.application_runtime_rust_files -ne 83 -or $manifest.commercial_approval -isnot [bool] -or
    $manifest.commercial_approval -or $manifest.cargo_lock_included -isnot [bool] -or
    -not $manifest.cargo_lock_included -or
    $manifest.files['Cargo.lock'] -cne '192842c57d1a6c88c4e7e17eceba7106cefffb4d59b6161cf0cc0fb390b93269') {
    throw 'Expected the complete M59 Rust, Python Assist and browser JavaScript distribution with its pinned Cargo.lock.'
}
$seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$count = 0
$rustFiles = 0
foreach ($entry in $manifest.files.GetEnumerator()) {
    $relative = [string]$entry.Key
    $expected = [string]$entry.Value
    if (-not $seen.Add($relative) -or $relative -match '[:\\\x00-\x1F]' -or
        [IO.Path]::IsPathRooted($relative) -or $expected -cnotmatch '^[a-f0-9]{64}$') {
        throw "Duplicate, unsafe or malformed manifest entry $relative"
    }
    $path = $project
    foreach ($part in $relative.Split('/')) {
        if (-not $part -or $part -match '[. ]$') { throw "Invalid path component in $relative" }
        $path = [IO.Path]::Combine($path, $part)
        if (-not ([IO.File]::Exists($path) -or [IO.Directory]::Exists($path))) { throw "Missing product source file $relative" }
        if ([IO.File]::GetAttributes($path) -band [IO.FileAttributes]::ReparsePoint) {
            throw "Linked product source refused $relative"
        }
    }
    if (-not [IO.File]::Exists($path)) { throw "Expected regular file $relative" }
    $actual = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
    if ($actual -ne $expected) {
        throw "SHA-256 mismatch in $relative. Expected $expected, got $actual. Extract a clean original ZIP to a new folder and keep local changes separate."
    }
    if ($relative -cmatch '^crates/.+\.rs$') { $rustFiles++ }
    $count++
}
if ($rustFiles -ne $manifest.application_runtime_rust_files) { throw 'Rust workspace inventory differs.' }
foreach ($required in @('Cargo.lock','Verify-Full-Product.ps1','assist/hub.py','assist/web/app.mjs','assist/web/index.html',
    'tools/verify_m59.py','M59_RELEASE_GATES.json','Cargo.toml','Build-Hub.cmd','Build-Full.cmd','Build-Host.cmd','Build-QuickSupport.cmd','Build-Web.cmd',
    'crates/aegis-hub/Cargo.toml','crates/aegis-hub/src/client.rs','crates/aegis-hub/src/server.rs',
    'crates/aegis-ui/Cargo.toml','crates/aegis-attended/Cargo.toml','crates/aegis-web/Cargo.toml',
    'installer/Build-M27-Rust-Hub.ps1','installer/Build-Windows.ps1','installer/Build-Web.ps1')) {
    if (-not $manifest.files.Contains($required) -or -not (Test-Path -LiteralPath (Join-Path $project $required) -PathType Leaf)) { throw "Missing product component: $required" }
}
$client = Get-Content -LiteralPath (Join-Path $project 'crates/aegis-hub/src/client.rs') -Raw
$server = Get-Content -LiteralPath (Join-Path $project 'crates/aegis-hub/src/server.rs') -Raw
$toml = Get-Content -LiteralPath (Join-Path $project 'crates/aegis-hub/Cargo.toml') -Raw
foreach ($content in @($client,$server)) {
    if ($content -match 'rustls\s*::\s*crypto\s*::\s*ring\s*::\s*default_provider\s*\(') {
        throw 'DEPRECATED RING provider is still in the Rust Hub being verified. Check the source directory before compiling.'
    }
    if ($content -notmatch 'rustls\s*::\s*crypto\s*::\s*aws_lc_rs\s*::\s*default_provider\s*\(') {
        throw 'Expected aws-lc-rs Hub provider is missing.'
    }
}
if ($toml -notmatch '"rustls-tls-no-provider"' -or $toml -notmatch '"aws_lc_rs"') {
    throw 'Rust TLS dependency features are missing in the selected Cargo.toml.'
}
Write-Host "PASS: $count manifest SHA-256 hashes, all application editions and Hub TLS providers verified." -ForegroundColor Green
Write-Host "AEGIS verified source root: $project" -ForegroundColor Cyan
Write-Host 'Integrity check only. Native execution, signing and commercial acceptance are separate checks.'
