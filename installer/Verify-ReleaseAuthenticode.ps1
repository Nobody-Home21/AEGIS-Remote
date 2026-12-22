#requires -Version 7.2
<#
  Fail-closed Windows release publisher and debug-information check.
  Run only on a trusted build/release workstation or managed deployment gate.
  Code signing protects provenance and tampering, not reverse-engineering.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ArtifactDirectory,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{40}$')][string]$PublisherThumbprint,
    [switch]$RequireTimestamp
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $IsWindows) { throw 'Windows Authenticode verification requires Windows.' }
$root = (Resolve-Path -LiteralPath $ArtifactDirectory).ProviderPath
if (-not (Test-Path -LiteralPath $root -PathType Container)) { throw 'Artifact directory missing.' }
$items = @(Get-ChildItem -LiteralPath $root -Recurse -Force)
foreach ($item in $items) {
    if ($item.Attributes.HasFlag([IO.FileAttributes]::ReparsePoint)) {
        throw "Linked release object refused: $($item.FullName)"
    }
}
$files = @($items | Where-Object { -not $_.PSIsContainer })
foreach ($f in $files) {
    if ($f.Extension -in @('.pdb','.ilk','.map','.dmp') -or $f.Name -like '*private*.pem' -or $f.Extension -in @('.pfx','.p12')) {
        throw "Forbidden debug data or private credential in release: $($f.FullName)"
    }
    if ($f.Attributes.HasFlag([IO.FileAttributes]::ReparsePoint)) { throw "Linked release file refused: $($f.FullName)" }
}
$binaries = @($files | Where-Object { $_.Extension -in @('.exe','.dll','.msi','.sys') })
if ($binaries.Count -eq 0) { throw 'No signable Windows artifacts found.' }
$expected = $PublisherThumbprint.ToUpperInvariant()
function Assert-AuthenticatedBinary([string]$File) {
    $sig = Get-AuthenticodeSignature -LiteralPath $File
    if ($sig.Status -ne [Management.Automation.SignatureStatus]::Valid -or
        $null -eq $sig.SignerCertificate -or
        $sig.SignerCertificate.Thumbprint.ToUpperInvariant() -cne $expected) {
        throw "Unsigned, untrusted or wrong-publisher artifact: ${File}: $($sig.Status)"
    }
    if ($RequireTimestamp -and $null -eq $sig.TimeStamperCertificate) {
        throw "RFC 3161 timestamp missing: $File"
    }
    $tool = Get-Command 'signtool.exe' -ErrorAction SilentlyContinue
    if ($RequireTimestamp -and $null -eq $tool) { throw 'SignTool required for strict Windows release verification.' }
    if ($null -ne $tool) {
        & $tool.Source verify /pa /all /tw $File | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "SignTool chain/policy verification failed: $File" }
    }
    Write-Host "AUTHENTICODE PASS: $([IO.Path]::GetFileName($File))"
}
foreach ($file in $binaries) { Assert-AuthenticatedBinary $file.FullName }
# Quick Support's executable is transported inside an archive. Revalidate
# its actual archived bytes, not only the separately distributed EXE.
$archives = @($files | Where-Object { $_.Name -like '*Portable.zip' })
foreach ($archive in $archives) {
    $zip = [IO.Compression.ZipFile]::OpenRead($archive.FullName)
    try {
        if ($zip.Entries.Count -ne 1) { throw "Portable ZIP must contain exactly one executable: $($archive.Name)" }
        $entry = $zip.Entries[0]
        if ($entry.Name -ne $entry.FullName -or $entry.Name -notlike '*.exe' -or $entry.Length -gt 134217728) {
            throw "Unsafe portable executable archive entry: $($archive.Name)"
        }
        $temp = Join-Path ([IO.Path]::GetTempPath()) ('aegis-verify-' + [Guid]::NewGuid().ToString('N') + '.exe')
        try {
            [IO.Compression.ZipFileExtensions]::ExtractToFile($entry,$temp,$false)
            Assert-AuthenticatedBinary $temp
        } finally { Remove-Item -LiteralPath $temp -Force -ErrorAction SilentlyContinue }
    } finally { $zip.Dispose() }
}
Write-Host "PUBLISHER VERIFIED: $($binaries.Count) Windows binaries and $($archives.Count) portable archives; no private/debug release files"
