# M20 strict compile preflight for TWO separate managed editions.
# Deliberately NON-EXECUTABLE placeholders, no real binaries, never published.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$MakeNsisPath)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$script = Join-Path $PSScriptRoot 'AEGIS-Engineering-Setup.nsi'
$smoke = Join-Path $PSScriptRoot '.nsis-compile-smoke'
$source = Get-Content -LiteralPath $script -Raw -ErrorAction Stop
if ($source -notmatch 'AEGIS_M19_NSIS_LANG1033_RESOURCE_FIX_V2') {
    throw 'Required English-1033 NSIS version metadata missing.'
}
$keys = [regex]::Matches($source, '(?m)^VIAddVersionKey\s+/LANG=1033\s+"[^"\r\n]+"\s+"[^"\r\n]+"\r?$')
if ($keys.Count -ne 8) { throw "Expected 8 English-1033 Windows version fields; got $($keys.Count)." }
if (Test-Path -LiteralPath $smoke) { throw "Stale preflight folder: $smoke. Inspect before removing." }
New-Item -ItemType Directory -Path $smoke -Force | Out-Null
try {
    foreach ($name in @('aegis-service.exe','aegis-tray.exe','aegis-remote.exe','aegis-host.exe')) {
        [IO.File]::WriteAllText((Join-Path $smoke $name), 'AEGIS NONDEPLOYABLE NSIS COMPILER TEST PLACEHOLDER', [Text.Encoding]::ASCII)
    }
    Push-Location $PSScriptRoot
    try {
        foreach ($edition in @('Full','Host')) {
            $flag = if ($edition -eq 'Full') { '/DAEGIS_FULL' } else { '/DAEGIS_HOST' }
            $filename = "AEGIS-$edition-NONDEPLOYABLE.exe"
            & $MakeNsisPath '/V2' '/WX' $flag '/DBUILD_DIR=.nsis-compile-smoke' "/DOUTPUT_EXE=.nsis-compile-smoke\$filename" 'AEGIS-Engineering-Setup.nsi'
            if ($LASTEXITCODE -ne 0) { throw "NSIS $edition strict compile failed before Cargo build." }
            $compiled = Join-Path $smoke $filename
            if (-not (Test-Path -LiteralPath $compiled -PathType Leaf)) { throw "$edition NSIS output missing." }
            $version = [Diagnostics.FileVersionInfo]::GetVersionInfo($compiled)
            if ($version.LegalCopyright -ne 'Copyright (C) 2026 The Palace Tech. All rights reserved.') {
                throw "NSIS $edition Windows VERSIONINFO English-1033 LegalCopyright missing/wrong."
            }
            if ($version.FileVersion -ne '3.6.0.66') { throw "NSIS $edition FileVersion mismatch." }
            if ($version.FileDescription -ne "AEGIS $edition M66 remote support - engineering build") {
                throw "NSIS $edition FileDescription mismatch."
            }
            Write-Host "PASS: $edition edition NSIS /WX compiler and 1033 VERSIONINFO."
        }
    } finally { Pop-Location }
} finally {
    if (Test-Path -LiteralPath $smoke) { Remove-Item -LiteralPath $smoke -Recurse -Force }
}
