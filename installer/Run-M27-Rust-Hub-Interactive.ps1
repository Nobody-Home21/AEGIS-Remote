#requires -Version 7.0
[CmdletBinding()]
param([string]$Executable = '', [Parameter(Mandatory)][string]$Config)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
if (-not $Executable) {
    $exeName = if ($IsWindows) { 'aegis-hub.exe' } else { 'aegis-hub' }
    $Executable = Join-Path $root "dist/M27-Rust-Hub-Engineering/$exeName"
}
$incomplete = Join-Path (Split-Path $Executable -Parent) 'BUILD_NOT_VALIDATED.txt'
if (Test-Path -LiteralPath $incomplete -PathType Leaf) {
    throw "The Hub build never passed its quality gates: $incomplete"
}
if (-not (Test-Path -LiteralPath $Executable -PathType Leaf)) {
    throw 'Build the Rust server first via Build-Hub.cmd (Cargo, no Go).'
}
if (-not (Test-Path -LiteralPath $Config -PathType Leaf)) { throw 'Server configuration missing' }
& $Executable serve -config ([IO.Path]::GetFullPath($Config))
exit $LASTEXITCODE
