#requires -Version 7.2
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$')]
    [string]$DnsName,
    [ValidateRange(1,65535)][int]$Port = 443
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
# One ordinary TLS handshake per address returned by the OS. No browser cookies,
# altered trust policy, HTTP payload, DNS reconfiguration, or external resolvers.
$addresses = @([System.Net.Dns]::GetHostAddresses($DnsName) | Sort-Object IPAddressToString -Unique)
if (!$addresses.Count) { throw "No OS address records for $DnsName" }
$failures = 0
foreach ($addr in $addresses) {
    $client = [System.Net.Sockets.TcpClient]::new($addr.AddressFamily)
    $tls = $null
    $result = [ordered]@{
        UTC = [DateTime]::UtcNow.ToString('o')
        DNS = $DnsName
        Address = $addr.IPAddressToString
        Port = $Port
        Stage = 'TCP'
    }
    try {
        $client.ConnectAsync($addr,$Port).WaitAsync([TimeSpan]::FromSeconds(8)).GetAwaiter().GetResult() | Out-Null
        $result.Stage = 'TLS'
        $tls = [System.Net.Security.SslStream]::new($client.GetStream(),$false)
        $tls.AuthenticateAsClientAsync($DnsName).WaitAsync([TimeSpan]::FromSeconds(10)).GetAwaiter().GetResult() | Out-Null
        $cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($tls.RemoteCertificate)
        try {
            $result.Protocol = $tls.SslProtocol.ToString()
            $result.Issuer = $cert.Issuer
            $result.ExpiryUTC = $cert.NotAfter.ToUniversalTime().ToString('o')
            $result.CertificateSHA256 = $cert.GetCertHashString([System.Security.Cryptography.HashAlgorithmName]::SHA256)
            $result.Stage = 'Validated'
        } finally { $cert.Dispose() }
    } catch {
        $failures++
        $result.Error = $_.Exception.GetBaseException().Message
    } finally {
        if ($tls) { $tls.Dispose() }
        $client.Dispose()
    }
    [pscustomobject]$result | ConvertTo-Json -Compress
}
if ($failures) { throw "$failures endpoint checks failed. See the stage and error above." }
