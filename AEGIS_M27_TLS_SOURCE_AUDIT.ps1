# Read-only diagnostic: shows which AEGIS checkout and provider source Cargo sees.
[CmdletBinding()]
param([string]$Root = $PSScriptRoot)
$ErrorActionPreference = 'Stop'
$rootDir = (Resolve-Path -LiteralPath $Root).ProviderPath
$client = Join-Path $rootDir 'crates\aegis-hub\src\client.rs'
$server = Join-Path $rootDir 'crates\aegis-hub\src\server.rs'
$toml = Join-Path $rootDir 'crates\aegis-hub\Cargo.toml'
if (-not (Test-Path -LiteralPath (Join-Path $rootDir 'Cargo.toml'))) { throw "Cargo workspace not found: $rootDir" }
foreach ($file in @($client, $server, $toml)) {
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw "Missing AEGIS Hub source: $file" }
}
Write-Host "AEGIS workspace resolved: $rootDir" -ForegroundColor Cyan
foreach ($file in @($client, $server)) {
    Write-Host "`n$file" -ForegroundColor Cyan
    $found = Select-String -LiteralPath $file -Pattern '(?:ring|aws_lc_rs)::default_provider\(' -AllMatches
    if ($found) { $found | ForEach-Object { '{0}:{1} {2}' -f $_.Path,$_.LineNumber,$_.Line.Trim() | Write-Host } }
    else { Write-Warning 'Neither recognized provider was found in this source; inspect manually.' }
}
Write-Host "`n$toml" -ForegroundColor Cyan
Select-String -LiteralPath $toml -Pattern '^\s*(reqwest|tokio-rustls)\s*=' | ForEach-Object { '{0}:{1} {2}' -f $_.Path,$_.LineNumber,$_.Line.Trim() | Write-Host }
$legacy = @($client,$server) | ForEach-Object { Select-String -LiteralPath $_ -Pattern 'rustls::crypto::ring::default_provider\(' -Quiet }
if ($legacy -contains $true) {
    Write-Warning 'OLD TLS SOURCE detected. Run AEGIS_M27_TLS_REPAIR.cmd --apply to repair and back up files.'
} else {
    Write-Host 'No deprecated ring provider calls in the selected source files.' -ForegroundColor Green
}
if (Get-Command cargo.exe -ErrorAction SilentlyContinue) {
    Push-Location $rootDir
    try {
        Write-Host "`nCargo's resolved workspace:" -ForegroundColor Cyan
        & cargo.exe locate-project --workspace --message-format plain
        if ($LASTEXITCODE -ne 0) { Write-Warning 'cargo locate-project failed; check the working directory.' }
    } finally { Pop-Location }
}
