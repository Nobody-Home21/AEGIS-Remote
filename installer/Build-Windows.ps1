# M20: independent AEGIS editions. No combined EXE installer and no WiX.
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
& (Join-Path $PSScriptRoot 'Build-Editions.ps1') -Edition $Edition `
    -PackageOnly:$PackageOnly -PreflightOnly:$PreflightOnly -Strict:$Strict `
    -Production:$Production -SecureCandidate:$SecureCandidate -GenerateDevelopmentLockfile:$GenerateDevelopmentLockfile `
    -ApplyFormatting:$ApplyFormatting -ExistingBuildRoot $ExistingBuildRoot `
    -BinaryDirectory $BinaryDirectory -SignThumbprint $SignThumbprint -MakeNsisPath $MakeNsisPath
