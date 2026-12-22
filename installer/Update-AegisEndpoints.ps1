#requires -Version 7.2
<#
Apply an OFFLINE signed endpoint policy to a current user's AEGIS identity.
The private signing key must never be distributed to endpoints or the Hub.
Deploy this script through your trusted management channel, scheduled at user logon.
#>
[CmdletBinding(SupportsShouldProcess=$true)]
param(
    [Parameter(Mandatory)][string]$Manifest,
    [Parameter(Mandatory)][string]$Signature,
    [Parameter(Mandatory)][string]$TrustedPublicKey,
    [Parameter(Mandatory)][string]$PostQuantumSignature,
    [Parameter(Mandatory)][string]$PostQuantumPublicKey,
    [Parameter(Mandatory)][string]$OpenSslExe,
    [string[]]$ClientConfigs = @((Join-Path $env:LOCALAPPDATA 'AEGISRemote\HubIdentity\client.json'))
)
$ErrorActionPreference = 'Stop'
# Keep approved OpenSSL 3.5+ at an administrator-controlled absolute path.
# Avoid searching PATH or invoking an executable supplied by the update itself.
$openssl = (Resolve-Path -LiteralPath $OpenSslExe).ProviderPath
if (-not [IO.Path]::IsPathFullyQualified($openssl) -or
    -not (Test-Path -LiteralPath $openssl -PathType Leaf) -or
    (Get-Item -LiteralPath $openssl).Attributes.HasFlag([IO.FileAttributes]::ReparsePoint)) {
    throw 'Approved OpenSSL must be an existing, nonlinked, absolute executable'
}
$versionOutput = (& $openssl version) | Out-String
if ($LASTEXITCODE -ne 0 -or $versionOutput -notmatch '^OpenSSL\s+(\d+)\.(\d+)\.(\d+)') {
    throw 'OpenSSL version check failed'
}
if ([version]::new([int]$Matches[1],[int]$Matches[2],[int]$Matches[3]) -lt [version]'3.5.0') {
    throw 'OpenSSL 3.5+ is mandatory for ML-DSA-87 endpoint verification'
}
$pqSignaturePath = (Resolve-Path -LiteralPath $PostQuantumSignature).ProviderPath
$pqPublicKeyPath = (Resolve-Path -LiteralPath $PostQuantumPublicKey).ProviderPath
$pqKeyInfo = (& $openssl pkey -pubin -in $pqPublicKeyPath -text_pub -noout) | Out-String
if ($LASTEXITCODE -ne 0 -or $pqKeyInfo -notmatch 'ML-DSA-87') {
    throw 'Verified post-quantum trust anchor must be ML-DSA-87'
}
$manifestPath = (Resolve-Path -LiteralPath $Manifest).ProviderPath
$raw = [IO.File]::ReadAllBytes($manifestPath)
if ($raw.Length -gt 16384) { throw 'Policy exceeds 16 KiB' }
# Verify a private copy of the *same* bytes later consumed by .NET RSA and
# the JSON parser, rather than rereading a path mutable between checks.
$tmpManifest = Join-Path ([IO.Path]::GetTempPath()) ('aegis-endpoints-' + [guid]::NewGuid().ToString('N') + '.json')
try {
    [IO.File]::WriteAllBytes($tmpManifest, $raw)
    & $openssl pkeyutl -verify -rawin -pubin -inkey $pqPublicKeyPath -in $tmpManifest -sigfile $pqSignaturePath | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'ML-DSA-87 endpoint policy signature verification failed' }
} finally { Remove-Item -LiteralPath $tmpManifest -Force -ErrorAction SilentlyContinue }
if ($raw.Length -gt 16384) { throw 'Policy exceeds 16 KiB' }
$sig = [IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $Signature).ProviderPath)
$key = [IO.File]::ReadAllText((Resolve-Path -LiteralPath $TrustedPublicKey).ProviderPath)
$rsa = [Security.Cryptography.RSA]::Create()
try {
    $rsa.ImportFromPem($key)
    if ($rsa.KeySize -lt 3072) { throw 'Endpoint policy signature requires an RSA key of at least 3072 bits' }
    if (-not $rsa.VerifyData($raw,$sig,[Security.Cryptography.HashAlgorithmName]::SHA256,[Security.Cryptography.RSASignaturePadding]::Pkcs1)) {
        throw 'Endpoint policy signature failed verification'
    }
} finally { $rsa.Dispose() }
$policy = [Text.Encoding]::UTF8.GetString($raw) | ConvertFrom-Json -AsHashtable
if (@($policy.Keys | Sort-Object) -join ',' -cne 'endpoints,revision,schema') { throw 'Unknown policy fields' }
if ($policy.schema -cne 'aegis-endpoints-v1' -or $policy.revision -isnot [long] -and $policy.revision -isnot [int] -or $policy.revision -lt 1) { throw 'Invalid policy version' }
if ($policy.endpoints -isnot [array] -or $policy.endpoints.Count -lt 1 -or $policy.endpoints.Count -gt 8) { throw 'Expected 1 to 8 HTTPS endpoints' }
$origins = @()
foreach ($entry in $policy.endpoints) {
    if ($entry -isnot [string] -or $entry.Length -gt 253) { throw 'Invalid endpoint' }
    $parsed = $null
    if (-not [uri]::TryCreate($entry,[UriKind]::Absolute,[ref]$parsed) -or $parsed.Scheme -cne 'https' -or $parsed.UserInfo -or $parsed.Query -or $parsed.Fragment -or $parsed.AbsolutePath -cne '/' -or $parsed.Port -ne 443 -or $parsed.HostNameType -ne 'Dns') { throw "Not a valid HTTPS/443 origin: $entry" }
    $origin = $parsed.GetLeftPart([UriPartial]::Authority)
    if ($origin -cne $entry.TrimEnd('/')) { throw 'Endpoint must be canonical, without trailing slash or nonstandard port' }
    if ($origins -contains $origin) { throw 'Duplicate endpoint' }
    $origins += $origin
}
foreach ($file in $ClientConfigs) {
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { Write-Warning "Missing client identity: $file"; continue }
    $item = Get-Item -LiteralPath $file -Force
    if ($item.Attributes.HasFlag([IO.FileAttributes]::ReparsePoint)) { throw "Symlinked config refused: $file" }
    $path = $item.FullName
    $revisionPath = "$path.endpoint-policy.json"
    $current = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json -AsHashtable
    if (@($current.Keys | Sort-Object) -join ',' -cne 'ca,cert,key,server_url') { throw "Unexpected client config fields: $path" }
    $previous = 0
    if (Test-Path -LiteralPath $revisionPath) {
        $prev = Get-Content -LiteralPath $revisionPath -Raw | ConvertFrom-Json -AsHashtable
        if ($prev.revision -isnot [int] -and $prev.revision -isnot [long]) { throw 'Corrupt policy revision marker' }
        $previous = $prev.revision
    }
    if ($policy.revision -lt $previous) { throw "Endpoint policy rollback refused: $path" }
    if ($policy.revision -eq $previous -and $current.server_url -cne $origins[0]) { throw "Same-revision policy conflict: $path" }
    if ($PSCmdlet.ShouldProcess($path,"Set Hub origin to $($origins[0]) at policy revision $($policy.revision)")) {
        $current.server_url = $origins[0]
        $payload = @{ revision = $policy.revision; endpoints = $origins; schema = 'aegis-endpoints-v1' }
        # Use replace-by-rename in same directory and retain existing identity material.
        $tmp = "$path.$([guid]::NewGuid().ToString('N')).tmp"
        $rtmp = "$revisionPath.$([guid]::NewGuid().ToString('N')).tmp"
        try {
            [IO.File]::WriteAllText($tmp,($current | ConvertTo-Json -Depth 5),[Text.UTF8Encoding]::new($false))
            [IO.File]::WriteAllText($rtmp,($payload | ConvertTo-Json -Depth 5),[Text.UTF8Encoding]::new($false))
            if (Test-Path -LiteralPath $revisionPath) { [IO.File]::Move($rtmp,$revisionPath,$true) } else { [IO.File]::Move($rtmp,$revisionPath) }
            [IO.File]::Move($tmp,$path,$true)
        } finally { Remove-Item -LiteralPath $tmp,$rtmp -Force -ErrorAction SilentlyContinue }
        Write-Host "Updated $path to $($origins[0]) (revision $($policy.revision)); reconnect client to take effect"
    }
}
