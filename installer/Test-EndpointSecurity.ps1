#requires -Version 7.2
<#
    Read-only deployment acceptance for managed AEGIS Windows endpoints.
    Does not install code, alter Windows policy, deprotect client keys, or
    replace enforcement by Windows App Control for Business.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ProgramDirectory,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{40}$')][string]$PublisherThumbprint,
    [string]$IdentityDirectory = '',
    [switch]$AllowLegacyPem
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $IsWindows) { throw 'This endpoint-security audit requires Windows.' }
& (Join-Path $PSScriptRoot 'Verify-ReleaseAuthenticode.ps1') `
  -ArtifactDirectory $ProgramDirectory -PublisherThumbprint $PublisherThumbprint -RequireTimestamp
if (-not $IdentityDirectory) {
    Write-Host 'Publisher signature audit passed. No enrolled client identity was supplied for review.'
    return
}
if (-not [IO.Path]::IsPathFullyQualified($IdentityDirectory)) { throw 'Use an absolute identity directory path.' }
$root = (Resolve-Path -LiteralPath $IdentityDirectory -ErrorAction Stop).ProviderPath
if ((Get-Item -LiteralPath $root -Force).Attributes.HasFlag([IO.FileAttributes]::ReparsePoint)) {
    throw 'Identity directory is a link.'
}
$configPath = Join-Path $root 'client.json'
$config = Get-Content -LiteralPath $configPath -Raw -Encoding UTF8 | ConvertFrom-Json -AsHashtable
if (@($config.Keys | Sort-Object) -join ',' -cne 'ca,cert,key,server_url') {
    throw 'Unexpected client configuration fields.'
}
$origin = $null
if (-not [Uri]::TryCreate([string]$config.server_url,[UriKind]::Absolute,[ref]$origin) -or
    $origin.Scheme -cne 'https' -or $origin.Port -ne 443 -or $origin.Query -or $origin.Fragment -or
    $origin.UserInfo -or $origin.AbsolutePath -cne '/') {
    throw 'Client origin must be HTTPS/443 without credentials or extra URI components.'
}
$rootPrefix = [IO.Path]::GetFullPath($root).TrimEnd([IO.Path]::DirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
foreach ($entry in @($configPath,$config.key,$config.cert,$config.ca)) {
    if (-not [IO.Path]::IsPathFullyQualified([string]$entry)) { throw 'Credential path must be absolute.' }
    $path = (Resolve-Path -LiteralPath ([string]$entry) -ErrorAction Stop).ProviderPath
    if (-not $path.StartsWith($rootPrefix,[StringComparison]::OrdinalIgnoreCase)) {
        throw 'Credential escapes the enrolled user identity directory.'
    }
    $item = Get-Item -LiteralPath $path -Force
    if ($item.Attributes.HasFlag([IO.FileAttributes]::ReparsePoint) -or $item.Length -gt 65536) {
        throw 'Linked or oversized identity file.'
    }
    $acl = Get-Acl -LiteralPath $path
    foreach ($rule in $acl.Access) {
        if ($rule.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow) { continue }
        # Names are mapped to SIDs to avoid locale and group-name ambiguity.
        $sid = $rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
        $ownerSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        if ($sid -notin @($ownerSid,'S-1-5-18')) {
            throw "Unexpected principal with access to private identity material: $sid"
        }
    }
}
$key = [string]$config.key
if ($key.EndsWith('.dpapi',[StringComparison]::OrdinalIgnoreCase)) {
    $bytes = [IO.File]::ReadAllBytes($key)
    $prefix = [Text.Encoding]::UTF8.GetBytes('AEGIS-DPAPI-CLIENTKEY-v1' + [char]0)
    if ($bytes.Length -lt ($prefix.Length + 32)) { throw 'Encrypted key envelope too short.' }
    for ($i=0; $i -lt $prefix.Length; $i++) {
        if ($bytes[$i] -ne $prefix[$i]) { throw 'Unsupported Windows user-scope key envelope.' }
    }
    if (Test-Path -LiteralPath (Join-Path $root 'client-key.pem')) {
        throw 'Plaintext client key exists beside the DPAPI-protected profile.'
    }
    Write-Host 'DPAPI identity envelope and ACL audit passed.'
} elseif (-not $AllowLegacyPem) {
    throw 'Unencrypted legacy private key rejected. Re-enroll using DPAPI or approve an explicit legacy exception.'
} else {
    Write-Warning 'Legacy plaintext PEM identity accepted by explicit exception; replace with DPAPI enrollment.'
}
Write-Host 'ENDPOINT SECURITY AUDIT PASS: signed program, TLS origin and enrolled credential storage.'
