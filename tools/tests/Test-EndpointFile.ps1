#requires -Version 7.2
[CmdletBinding(DefaultParameterSetName='Compare')]
param(
    [Parameter(Mandatory, ParameterSetName='Generate')][switch]$Generate,
    [Parameter(Mandatory, ParameterSetName='Compare')][ValidatePattern('^[a-fA-F0-9]{64}$')][string]$ExpectedSHA256,
    [Parameter(Mandatory)][string]$File,
    [switch]$Smoke
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$location = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($File)
$length = if ($Smoke) { [long]1049601 } else { [long]5000000000 }
$timer = [Diagnostics.Stopwatch]::StartNew()
if ($Generate) {
    $buffer = [byte[]]::new(4MB)
    $sum = [Security.Cryptography.IncrementalHash]::CreateHash('SHA256')
    $created = $false
    try {
        $stream = [IO.File]::Open($location, 'CreateNew', 'Write', 'None')
        $created = $true
        try {
            for ($remaining=$length; $remaining -gt 0; $remaining-=$n) {
                $n = [int][math]::Min([long]$buffer.Length, $remaining)
                [Security.Cryptography.RandomNumberGenerator]::Fill($buffer)
                $stream.Write($buffer,0,$n)
                $sum.AppendData($buffer,0,$n)
            }
            $stream.Flush($true)
            $ExpectedSHA256 = [Convert]::ToHexString($sum.GetHashAndReset())
        } finally { $stream.Dispose() }
    } catch {
        if ($created) { [IO.File]::Delete($location) }
        throw
    } finally { $sum.Dispose() }
}
$stream = [IO.File]::Open($location,'Open','Read','Read')
try {
    if ($stream.Length -ne $length) { throw 'Unexpected file length.' }
    $actual = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($stream))
    if ($actual -ne $ExpectedSHA256) { throw 'File hash mismatch.' }
} finally { $stream.Dispose() }
[pscustomobject]@{
    Mode = if ($Generate) { 'Source' } else { 'Received' }
    Bytes = $length
    SHA256 = $actual
    FileCheckSeconds = [math]::Round($timer.Elapsed.TotalSeconds,2)
    UTC = [datetime]::UtcNow.ToString('o')
    SmokeTest = [bool]$Smoke
} | ConvertTo-Json
