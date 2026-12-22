#requires -Version 5.1
[CmdletBinding()]
param([string]$Path = (Join-Path $env:LOCALAPPDATA 'AEGIS-personal.setup'))
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'Run under the Windows user who will open AEGIS.' }
Add-Type -AssemblyName System.Security
$absolute = [IO.Path]::GetFullPath($Path)
if ([IO.File]::Exists($absolute)) { throw 'Use a new setup file.' }
$secret = Read-Host 'New device password (15-128 characters)' -AsSecureString
$repeat = Read-Host 'Confirm device password' -AsSecureString
function Get-SecretBytes([Security.SecureString]$Value) {
    $ptr = [Runtime.InteropServices.Marshal]::SecureStringToGlobalAllocUnicode($Value)
    $chars = New-Object char[] $Value.Length
    try {
        [Runtime.InteropServices.Marshal]::Copy($ptr,$chars,0,$chars.Length)
        return ,([Text.Encoding]::UTF8.GetBytes($chars))
    } finally {
        [Array]::Clear($chars,0,$chars.Length)
        [Runtime.InteropServices.Marshal]::ZeroFreeGlobalAllocUnicode($ptr)
    }
}
try {
    if ($secret.Length -lt 15 -or $secret.Length -gt 128) {throw 'Use 15-128 characters.'}
    $raw = Get-SecretBytes $secret
    $check = Get-SecretBytes $repeat
    if ($check.Length -ne $raw.Length) {throw 'The passwords differ.'}
    $different = 0
    for ($i=0; $i -lt $raw.Length; $i++) { $different = $different -bor ($check[$i] -bxor $raw[$i]) }
    if ($different) {throw 'The passwords differ.'}
    $sealed = [Security.Cryptography.ProtectedData]::Protect($raw,[Text.Encoding]::ASCII.GetBytes('AEGIS-PERSONAL-SETUP-1'),[Security.Cryptography.DataProtectionScope]::CurrentUser)
    $file = [IO.File]::Open($absolute,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try { $file.Write($sealed,0,$sealed.Length) } finally { $file.Dispose() }
    Write-Output "Created $absolute for this user on this PC. Delete it after setup."
} finally {
    if ($raw) { [Array]::Clear($raw,0,$raw.Length) }
    if ($check) { [Array]::Clear($check,0,$check.Length) }
    $secret.Dispose()
    $repeat.Dispose()
}
