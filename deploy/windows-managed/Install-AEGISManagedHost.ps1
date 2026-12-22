#requires -Version 5.1
#requires -RunAsAdministrator
<#
AEGIS M44 Windows Host managed enrollment (engineering pilot).
The enrollment API key exists ONLY in a protected input JSON file, never in
powershell argv, process environment or an NSIS command-line argument.
Usage: pwsh -NoProfile -File .\Install-AEGISManagedHost.ps1 `
  -SetupExe 'C:\Secure\AEGIS-Host-Setup.exe' -EnrollmentConfig 'C:\Secure\host.json'
The JSON contains schema, alias, server_url, enrollment_key, ca_file, ca_sha256.
All source material must come from an authenticated administrative channel.
#>
[CmdletBinding()]
param(
    [string]$SetupExe,
    [Parameter(Mandatory)] [string]$EnrollmentConfig,
    [switch]$AllowUnsignedEngineeringBuild,
    [switch]$SkipSetupForInstalledService,
    [switch]$StageOnly
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Assert-NotLink([string]$Path) {
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw 'Symbolic links, junctions and reparse points are not allowed in the deployment path.'
    }
    return $item
}
function Restrict-ManagedDirectory([string]$Path) {
    $null = New-Item -ItemType Directory -Path $Path -Force -ErrorAction Stop
    $null = Assert-NotLink $Path
    $acl = [System.Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sidText in @('S-1-5-18','S-1-5-19','S-1-5-32-544')) {
        $sid = [Security.Principal.SecurityIdentifier]::new($sidText)
        $rule = [System.Security.AccessControl.FileSystemAccessRule]::new(
            $sid, [System.Security.AccessControl.FileSystemRights]::FullControl,
            ([System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor
             [System.Security.AccessControl.InheritanceFlags]::ObjectInherit),
            [System.Security.AccessControl.PropagationFlags]::None,
            [System.Security.AccessControl.AccessControlType]::Allow)
        $acl.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $Path -AclObject $acl -ErrorAction Stop
    $check = Get-Acl -LiteralPath $Path -ErrorAction Stop
    if (-not $check.AreAccessRulesProtected) {throw 'NTFS inheritance removal failed.'}
    foreach ($rule in $check.Access) {
        $principal = $rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
        if ($principal -notin @('S-1-5-18','S-1-5-19','S-1-5-32-544')) {
            throw 'Unexpected NTFS principal on the private managed Host directory.'
        }
    }
}
function Write-PrivateFile([string]$Path, [string]$Value) {
    if (Test-Path -LiteralPath $Path) {throw 'Existing managed enrollment material will not be overwritten.'}
    $buffer = [Text.UTF8Encoding]::new($false).GetBytes($Value)
    try {
        $handle = [IO.File]::Open($Path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        try { $handle.Write($buffer,0,$buffer.Length); $handle.Flush($true) }
        finally { $handle.Dispose() }
        # The parent has protected DACLs; still explicitly remove any inheritance.
        $acl = Get-Acl -LiteralPath $Path
        $acl.SetAccessRuleProtection($true,$true)
        Set-Acl -LiteralPath $Path -AclObject $acl
    } finally {
        [Array]::Clear($buffer,0,$buffer.Length)
    }
}

$installer = ''
if (-not $StageOnly) {
    if (-not $SetupExe) {throw 'SetupExe required unless StageOnly is specified.'}
    $installer = (Assert-NotLink $SetupExe).FullName
    if ([IO.Path]::GetExtension($installer) -ne '.exe') {throw 'A Windows EXE installer is required.'}
    if ((Get-Item -LiteralPath $installer).Length -gt 250MB) {throw 'Oversized installer rejected.'}
    $signature = Get-AuthenticodeSignature -FilePath $installer
    if ($signature.Status -ne 'Valid' -and -not $AllowUnsignedEngineeringBuild) {
        throw 'Installer Authenticode signature is not trusted. Refusing unsigned installation.'
    }
}
$configFile = (Assert-NotLink $EnrollmentConfig).FullName
if ((Get-Item -LiteralPath $configFile).Length -gt 4096) {throw 'Enrollment file exceeds 4 KB.'}
$config = Get-Content -LiteralPath $configFile -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
$expected = @('schema','alias','server_url','enrollment_key','ca_file','ca_sha256')
$actual = @($config.PSObject.Properties.Name)
if (@($actual | Where-Object {$_ -notin $expected}).Count -gt 0 -or
    @($expected | Where-Object {$_ -notin $actual}).Count -gt 0) {
    throw 'Managed Host enrollment JSON schema mismatch.'
}
if ($config.schema -cne 'aegis.managed.host.deployment.v1' -or
    $config.alias -cnotmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$' -or
    $config.server_url -cne 'https://aegis.securegatewaylabs.com' -or
    $config.enrollment_key -cnotmatch '^ae1\.[0-9a-f]{32}\.[0-9a-f]{64}$' -or
    $config.ca_sha256 -notmatch '^[0-9a-fA-F]{64}$') {
    throw 'Managed Host enrollment fields are invalid.'
}
$ca = (Assert-NotLink ([string]$config.ca_file)).FullName
$caHash = (Get-FileHash -LiteralPath $ca -Algorithm SHA256).Hash
if ($caHash -ine $config.ca_sha256) {throw 'Hub CA fingerprint mismatch.'}
if ($SkipSetupForInstalledService) {
    if ($StageOnly) {throw 'StageOnly and SkipSetupForInstalledService are mutually exclusive.'}
    if (-not (Get-Service -Name AegisRemoteService -ErrorAction SilentlyContinue)) {
        throw 'SkipSetupForInstalledService requires a pre-existing AEGIS service.'
    }
} elseif (Get-Service -Name AegisRemoteService -ErrorAction SilentlyContinue) {
    throw 'An AEGIS service already exists. Refusing to change its identity in place.'
}
$programData = [Environment]::GetFolderPath('CommonApplicationData')
$parent = Join-Path $programData 'AEGISRemote'
$target = Join-Path $parent 'ManagedHost'
if (Test-Path -LiteralPath $target) {throw 'Managed Host state already exists. No overwrite permitted.'}
$null = New-Item -ItemType Directory -Path $parent -Force
$null = Assert-NotLink $parent
$staged = $false
try {
    Restrict-ManagedDirectory $target
    Restrict-ManagedDirectory (Join-Path $target 'identity')
    $staged = $true
    # The plaintext token is short-lived and stays inside this LocalService-only directory.
    Write-PrivateFile (Join-Path $target 'enrollment.token') ([string]$config.enrollment_key)
    Write-PrivateFile (Join-Path $target 'ca.pem') ([IO.File]::ReadAllText($ca))
    $deployment = [ordered]@{
        schema='aegis.managed.host.v1'
        server_url=[string]$config.server_url
        alias=[string]$config.alias
    } | ConvertTo-Json -Compress
    Write-PrivateFile (Join-Path $target 'deployment.json') $deployment
    if (-not $SkipSetupForInstalledService -and -not $StageOnly) {
        $process = Start-Process -FilePath $installer -ArgumentList '/S' -PassThru -Wait -NoNewWindow
        if ($process.ExitCode -ne 0) {throw "AEGIS Host setup failed with exit code $($process.ExitCode)."}
    }
    # Status-only diagnostic: remote control is NEVER enabled by this command.
    Write-Output 'AEGIS managed Host staged. Enrollment will be performed by LocalService.'
    Write-Output 'Query the local service at http://127.0.0.1:34918/managed/status.'
    Write-Output 'A new ID requires M44-compiled binaries and an M43-enabled Rust Hub.'
} catch {
    # If installation failed before the service exists, remove staged secrets.
    if ($staged -and -not (Get-Service -Name AegisRemoteService -ErrorAction SilentlyContinue)) {
        Remove-Item -LiteralPath $target -Recurse -Force -ErrorAction SilentlyContinue
    }
    throw
}
