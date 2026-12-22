#requires -Version 7.2
# AEGIS M26: import an independently enrolled mTLS Host or Technician identity
# into the current Windows user's ACL-protected profile. No CA private key.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$SourceDirectory,
    [Parameter(Mandatory=$true)][string]$ServerUrl,
    [ValidateSet('DpapiCurrentUser','LegacyPem')][string]$KeyProtection = 'DpapiCurrentUser',
    [string]$Destination = (Join-Path $env:LOCALAPPDATA 'AEGISRemote\HubIdentity')
)
$ErrorActionPreference = 'Stop'
if (-not $IsWindows) { throw 'Install the identity on the Windows endpoint as the interactive user.' }
if (-not [IO.Path]::IsPathFullyQualified($Destination)) { throw 'Choose an absolute path for the user identity directory.' }
$Destination = [IO.Path]::GetFullPath($Destination)
$source = (Resolve-Path -LiteralPath $SourceDirectory).ProviderPath
if (Test-Path (Join-Path $source 'ca-key.pem')) { throw 'CA signing key must never be present in an endpoint identity package.' }
$uri = $null
if (-not [Uri]::TryCreate($ServerUrl,[UriKind]::Absolute,[ref]$uri) -or $uri.Scheme -ne 'https' -or
    $uri.UserInfo -or $uri.Query -or $uri.Fragment -or $uri.AbsolutePath -ne '/') {
    throw 'ServerUrl must be an HTTPS origin with no embedded credentials or query string.'
}
foreach ($item in @('client-cert.pem','client-key.pem','ca.pem')) {
    $file = Join-Path $source $item
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw "Missing enrollment credential: $item" }
    if ((Get-Item -LiteralPath $file -Force).Attributes.HasFlag([IO.FileAttributes]::ReparsePoint)) { throw "Links are not accepted in the credential bundle: $item" }
    if ((Get-Item -LiteralPath $file).Length -gt 32768) { throw "Oversized credential: $item" }
}
if (Test-Path -LiteralPath $Destination) { throw 'Destination exists. Refusing silent certificate/key overwrite; rotate and archive credentials explicitly.' }
$parent = Split-Path $Destination -Parent
[IO.Directory]::CreateDirectory($parent) | Out-Null
$staged = Join-Path $parent ('enrollment-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $staged -ErrorAction Stop | Out-Null
try {
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true,$false)
    $inherit = [Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'
    $none = [Security.AccessControl.PropagationFlags]::None
    $allow = [Security.AccessControl.AccessControlType]::Allow
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,[Security.AccessControl.FileSystemRights]::FullControl,$inherit,$none,$allow))
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new('S-1-5-18'),[Security.AccessControl.FileSystemRights]::FullControl,$inherit,$none,$allow))
    Set-Acl -LiteralPath $staged -AclObject $acl
    # Validate the source enrollment before sealing, while the PEM key is still
    # available. Do not write an intermediate plaintext key into staged output.
    $leaf = [Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPemFile(
        (Join-Path $source 'client-cert.pem'),(Join-Path $source 'client-key.pem'))
    try {
        if (-not $leaf.HasPrivateKey -or $leaf.NotAfter -le (Get-Date) -or $leaf.NotBefore -gt (Get-Date)) {
            throw 'The client certificate has no matching private key or is outside its validity window.'
        }
        $ca = [Security.Cryptography.X509Certificates.X509Certificate2]::new((Join-Path $source 'ca.pem'))
        try {
            $chain = [Security.Cryptography.X509Certificates.X509Chain]::new()
            try {
                $chain.ChainPolicy.TrustMode = [Security.Cryptography.X509Certificates.X509ChainTrustMode]::CustomRootTrust
                [void]$chain.ChainPolicy.CustomTrustStore.Add($ca)
                $chain.ChainPolicy.DisableCertificateDownloads = $true
                # Enrollment disablement is enforced against the Hub registry.
                $chain.ChainPolicy.RevocationMode = [Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck
                [void]$chain.ChainPolicy.ApplicationPolicy.Add([Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.2'))
                if (-not $chain.Build($leaf)) { throw 'The client certificate cannot be verified against the supplied Hub CA.' }
            } finally { $chain.Dispose() }
        } finally { $ca.Dispose() }
    } finally { $leaf.Dispose() }
    foreach ($item in @('client-cert.pem','ca.pem')) {
        Copy-Item -LiteralPath (Join-Path $source $item) -Destination (Join-Path $staged $item) -ErrorAction Stop
    }
    $keyName = 'client-key.pem'
    if ($KeyProtection -eq 'DpapiCurrentUser') {
        $keyName = 'client-key.dpapi'
        $clear = [IO.File]::ReadAllBytes((Join-Path $source 'client-key.pem'))
        $sealed = $null
        try {
            # Rust client_key.rs uses the same exact DPAPI entropy and envelope.
            $entropy = [Text.Encoding]::UTF8.GetBytes('AEGIS-CLIENT-KEY-DPAPI-v1')
            $sealed = [Security.Cryptography.ProtectedData]::Protect(
                $clear, $entropy, [Security.Cryptography.DataProtectionScope]::CurrentUser)
        } finally {
            [Array]::Clear($clear,0,$clear.Length)
        }
        if (-not $sealed -or $sealed.Length -gt 60000) { throw 'DPAPI user-scope sealing failed' }
        $header = [Text.Encoding]::UTF8.GetBytes('AEGIS-DPAPI-CLIENTKEY-v1' + [char]0)
        $envelope = New-Object byte[] ($header.Length + $sealed.Length)
        [Array]::Copy($header,0,$envelope,0,$header.Length)
        [Array]::Copy($sealed,0,$envelope,$header.Length,$sealed.Length)
        [IO.File]::WriteAllBytes((Join-Path $staged $keyName),$envelope)
        [Array]::Clear($sealed,0,$sealed.Length)
    } else {
        # Compatibility with existing PEM deployments; NOT recommended for a
        # hardened client. The endpoint directory is still protected by ACLs.
        Copy-Item -LiteralPath (Join-Path $source 'client-key.pem') -Destination (Join-Path $staged $keyName) -ErrorAction Stop
    }
    $client = [ordered]@{
        server_url = $uri.GetLeftPart([UriPartial]::Authority)
        cert = (Join-Path $Destination 'client-cert.pem')
        key = (Join-Path $Destination $keyName)
        ca = (Join-Path $Destination 'ca.pem')
    }
    $cfg = Join-Path $staged 'client.json'
    [System.IO.File]::WriteAllText($cfg, ($client | ConvertTo-Json -Depth 3), [Text.UTF8Encoding]::new($false))
    foreach ($item in @('client-cert.pem',$keyName,'ca.pem','client.json')) {
        $file = Join-Path $staged $item
        $fAcl = [Security.AccessControl.FileSecurity]::new()
        $fAcl.SetAccessRuleProtection($true,$false)
        $fAcl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,[Security.AccessControl.FileSystemRights]::FullControl,$allow))
        $fAcl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new('S-1-5-18'),[Security.AccessControl.FileSystemRights]::FullControl,$allow))
        Set-Acl -LiteralPath $file -AclObject $fAcl
    }
    # Confirm no plaintext key was staged in the preferred DPAPI mode.
    if ($KeyProtection -eq 'DpapiCurrentUser' -and (Test-Path -LiteralPath (Join-Path $staged 'client-key.pem'))) {
        throw 'Unexpected plaintext key material in hardened enrollment stage'
    }
    [IO.Directory]::Move($staged,$Destination)
} finally {
    if (Test-Path -LiteralPath $staged) { Remove-Item -LiteralPath $staged -Recurse -Force }
}
$cfg = Join-Path $Destination 'client.json'
Write-Host "AEGIS mTLS identity imported with $KeyProtection protection and per-user / SYSTEM-only ACLs." -ForegroundColor Green
Write-Host "Client config: $cfg"
Write-Host 'Use aegis-link.exe status -config <client.json> to verify the remote Hub identity.'
Write-Warning 'Protect original enrollment exports. DPAPI raises the cost of offline key theft but does not protect against compromise of the enrolling user. Revocation/rotation must occur on the offline Hub enrollment authority.'
