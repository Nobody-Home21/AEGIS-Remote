# Read-only packaging verifier. Does not install, launch or patch any binary.
[CmdletBinding()]
param([string]$EditionRoot = '', [ValidateSet('All','Full','Host','QuickSupport')][string]$Edition = 'All')
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$project = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
if (-not $EditionRoot) { $EditionRoot = Join-Path $project 'dist\M25-Engineering-Editions' }
$release = (Resolve-Path -LiteralPath $EditionRoot -ErrorAction Stop).Path
$manifestPath = Join-Path $release 'M25-Edition-Build-Evidence.json'
if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) { throw 'Edition evidence missing' }
$manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json -ErrorAction Stop
if ($manifest.production_approved -ne $false) { throw 'Engineering manifest must not claim production approval' }
$expected = @{
    Full = @('AEGISFull-3.6.0-Engineering-Setup.exe');
    Host = @('AEGISHost-3.6.0-Engineering-Setup.exe');
    QuickSupport = @('AEGISQuickSupport-3.6.0.exe','AEGISQuickSupport-3.6.0-Portable.zip');
}
$chosen = if ($Edition -eq 'All') { @('Full','Host','QuickSupport') } else { @($Edition) }
$stated = @($manifest.editions | Sort-Object)
$wanted = @($chosen | Sort-Object)
if (($stated -join '|') -ne ($wanted -join '|')) {
    throw "Edition manifest does not match requested product set: requested $($wanted -join ','), found $($stated -join ',')"
}
$present = @(Get-ChildItem -LiteralPath $release -Directory | ForEach-Object Name | Sort-Object)
if (($present -join '|') -ne ($wanted -join '|')) {
    throw "Release contains unexpected or missing edition directories: $($present -join ', ')"
}
foreach ($edition in $chosen) {
    $folder = Join-Path $release $edition
    if (-not (Test-Path -LiteralPath $folder -PathType Container)) { throw "Missing product folder: $edition" }
    $actual = @(Get-ChildItem -LiteralPath $folder -File | ForEach-Object Name | Sort-Object)
    $want = @($expected[$edition] | Sort-Object)
    if (($actual -join '|') -ne ($want -join '|')) {
        throw "Edition $edition contains missing/foreign files: $($actual -join ', ')"
    }
}
$labNames = @('aegis-attended-lab.exe','aegis-viewer-lab.exe','aegis-coordinator.exe','aegis-service.exe','aegis-tray.exe')
foreach ($file in Get-ChildItem -LiteralPath $release -Recurse -File) {
    if ($labNames -contains $file.Name) { throw "Private laboratory/service binary leaked into end-user output: $($file.FullName)" }
}
# Verify the evidence inventory is EXACT, not merely a subset. A source
# package could otherwise pass with an omitted hash record or an extra entry.
$expectedProducts = @(
    foreach ($edition in $chosen) {
        foreach ($filename in $expected[$edition]) {
            "$edition/$filename"
        }
    }
)
$declaredProducts = @($manifest.products | ForEach-Object { ([string]$_.path).Replace('\','/') })
if ($declaredProducts.Count -ne $expectedProducts.Count -or
    (($declaredProducts | Sort-Object) -join '|') -cne (($expectedProducts | Sort-Object) -join '|')) {
    throw "Edition evidence product inventory mismatch: declared $($declaredProducts -join ', '); expected $($expectedProducts -join ', ')"
}
foreach ($product in @($manifest.products)) {
    $path = [IO.Path]::GetFullPath((Join-Path $release $product.path))
    $safeRoot = [IO.Path]::GetFullPath($release).TrimEnd([IO.Path]::DirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
    if (-not $path.StartsWith($safeRoot, [StringComparison]::OrdinalIgnoreCase)) {
        throw "Product manifest contains an unsafe path: $($product.path)"
    }
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Manifest product missing: $($product.path)" }
    $actual = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
    if ($actual -ne $product.sha256) { throw "Manifest SHA-256 mismatch: $($product.path)" }
}
Add-Type -AssemblyName System.IO.Compression
if ($chosen -contains 'QuickSupport') {
    $portable = Join-Path $release 'QuickSupport\AEGISQuickSupport-3.6.0-Portable.zip'
    $zip = [IO.Compression.ZipFile]::OpenRead($portable)
    try {
        $entries = @($zip.Entries)
        if ($entries.Count -ne 1 -or $entries[0].FullName -cne 'AEGISQuickSupport-3.6.0.exe') {
            throw 'QuickSupport archive must contain exactly one portable EXE, no service or other products'
        }
        # Hashing the archive and the EXE separately cannot detect a stale embedded client.
        $loose = Get-Item -LiteralPath (Join-Path $release 'QuickSupport/AEGISQuickSupport-3.6.0.exe')
        if ($entries[0].Length -ne $loose.Length) { throw 'Portable Quick Support length mismatch.' }
        $stream = $entries[0].Open()
        try {
            $archived = (Get-FileHash -Algorithm SHA256 -InputStream $stream).Hash
        } finally { $stream.Dispose() }
        if ($archived -ne (Get-FileHash -Algorithm SHA256 -LiteralPath $loose.FullName).Hash) {
            throw 'Portable Quick Support contents differ from the standalone application.'
        }
    } finally { $zip.Dispose() }
}
Write-Host "PASS: M25 independent $($chosen -join '/') engineering artifact set, SHA-256 and edition boundaries: $release"
Write-Warning 'Packaging integrity does not prove executable installation, remote control or commercial acceptance.'
