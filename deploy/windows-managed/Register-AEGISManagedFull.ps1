#requires -Version 7.2
<#
M44 managed Full first-run bootstrap. Run as the actual interactive Windows user
who will run AEGIS Full; DPAPI CurrentUser binds the resulting device identity.
The tenant enrollment key remains in the JSON input file, never command-line args.
#>
[CmdletBinding()]
param([Parameter(Mandatory)][string]$EnrollmentConfig)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$source = Get-Item -LiteralPath $EnrollmentConfig -Force
if (($source.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or $source.Length -gt 4096) {
    throw 'Invalid or linked Full enrollment profile.'
}
$data = Get-Content -LiteralPath $source.FullName -Raw -Encoding UTF8 | ConvertFrom-Json
$expected = @('schema','alias','server_url','enrollment_key','ca_file','ca_sha256')
$actual=@($data.PSObject.Properties.Name)
if (@($actual|Where-Object {$_ -notin $expected}).Count -gt 0 -or
    @($expected|Where-Object {$_ -notin $actual}).Count -gt 0) {throw 'Unexpected Full enrollment configuration properties.'}
if ($data.schema -cne 'aegis.managed.full.deployment.v1' -or
    $data.alias -cnotmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$' -or
    $data.server_url -cne 'https://aegis.securegatewaylabs.com' -or
    $data.enrollment_key -cnotmatch '^ae1\.[0-9a-f]{32}\.[0-9a-f]{64}$' -or
    $data.ca_sha256 -notmatch '^[0-9a-fA-F]{64}$') {throw 'Invalid Full tenant enrollment profile.'}
$ca=Get-Item -LiteralPath ([string]$data.ca_file) -Force
if (($ca.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {throw 'Linked CA file forbidden.'}
if ((Get-FileHash -LiteralPath $ca.FullName -Algorithm SHA256).Hash -ine $data.ca_sha256) {throw 'Hub CA fingerprint mismatch.'}
$base=Join-Path $env:LOCALAPPDATA 'AEGISRemote\ManagedFull'
if (Test-Path -LiteralPath $base) {throw 'An existing managed Full identity cannot be replaced by enrollment.'}
$parent=Split-Path -Parent $base
$null=New-Item -ItemType Directory -Path $parent -Force
$null=New-Item -ItemType Directory -Path $base -ErrorAction Stop
try {
    $identity=Join-Path $base 'identity'
    $null=New-Item -ItemType Directory -Path $identity
    $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User
    $allowed=@($sid.Value,'S-1-5-18','S-1-5-32-544')
    foreach($directory in @($base,$identity)) {
        $acl=[System.Security.AccessControl.DirectorySecurity]::new()
        $acl.SetAccessRuleProtection($true,$false)
        foreach($who in $allowed) {
            $rule=[System.Security.AccessControl.FileSystemAccessRule]::new(
                [Security.Principal.SecurityIdentifier]::new($who),
                [System.Security.AccessControl.FileSystemRights]::FullControl,
                ([System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit),
                [System.Security.AccessControl.PropagationFlags]::None,
                [System.Security.AccessControl.AccessControlType]::Allow)
            $acl.AddAccessRule($rule)
        }
        Set-Acl -LiteralPath $directory -AclObject $acl
        $verify=Get-Acl -LiteralPath $directory
        if (-not $verify.AreAccessRulesProtected) {throw 'Private directory ACL not protected.'}
        foreach($rule in $verify.Access) {
            if ($rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -notin $allowed) {
                throw 'Unexpected principal has access to identity directory.'
            }
        }
    }
    [IO.File]::WriteAllText((Join-Path $base 'enrollment.token'),[string]$data.enrollment_key,[Text.UTF8Encoding]::new($false))
    [IO.File]::Copy($ca.FullName,(Join-Path $base 'ca.pem'))
    $out=[ordered]@{schema='aegis.managed.full.v1';server_url=[string]$data.server_url;alias=[string]$data.alias} | ConvertTo-Json -Compress
    [IO.File]::WriteAllText((Join-Path $base 'deployment.json'),$out,[Text.UTF8Encoding]::new($false))
    Write-Output 'Full enrollment staged securely in the current user profile. Launch AEGIS Full to enroll.'
} catch {
    # Do not delete an active managed identity, even if another process created one meanwhile.
    if (-not (Test-Path -LiteralPath (Join-Path $base 'identity\managed-client.json'))) {
        Remove-Item -LiteralPath $base -Recurse -Force -ErrorAction SilentlyContinue
    }
    throw
}
