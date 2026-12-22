# This file is NEVER executed automatically by an installer or the app.
# Opt-in Windows Firewall rules for a disposable lab or explicitly approved LAN.
# The browser, system service and Web edition are not covered by these rules.
[CmdletBinding(SupportsShouldProcess=$true, ConfirmImpact='High')]
param(
    [Parameter(Mandatory)][ValidateSet('Enable','Disable')][string]$Action,
    [string]$Executable = '',
    [switch]$ConfirmPrivateLanRisk
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$names = @('AEGIS M25 Attended LAN TCP (private subnet only)', 'AEGIS M25 Attended LAN UDP Discovery (private subnet only)')
$admin = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $admin.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Elevated PowerShell required.' }
if ($Action -eq 'Enable') {
    if (-not $ConfirmPrivateLanRisk) { throw 'Explicit -ConfirmPrivateLanRisk is required. Enable only on a trusted, isolated LAN.' }
    if ([string]::IsNullOrWhiteSpace($Executable)) { throw 'Provide -Executable with the signed Full or Host executable absolute path.' }
    if (-not [IO.Path]::IsPathFullyQualified($Executable)) { throw 'Executable path must be absolute.' }
    $path = (Resolve-Path -LiteralPath $Executable).Path
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw 'No executable at specified path.' }
    if ([IO.Path]::GetFileName($path) -notin @('aegis-remote.exe','aegis-host.exe')) {
        throw 'Only the installed interactive Full/Host executables may receive these rules.'
    }
    foreach ($protocol in @('TCP','UDP')) {
        $name = if ($protocol -eq 'TCP') { $names[0] } else { $names[1] }
        if (Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue) { throw "Rule already exists: $name. Disable it first and review ownership." }
        if ($PSCmdlet.ShouldProcess("$path, LocalSubnet, Domain/Private, $protocol 34920-34927", 'Create AEGIS attended-LAN rule')) {
            New-NetFirewallRule -DisplayName $name -Direction Inbound -Action Allow -Program $path `
                -Protocol $protocol -LocalPort '34920-34927' -RemoteAddress 'LocalSubnet' `
                -Profile @('Domain','Private') -Enabled True -Description 'M25 foreground attended private LAN only. Never unattended or public.' | Out-Null
        }
    }
} else {
    foreach ($name in $names) {
        if ($PSCmdlet.ShouldProcess($name, 'Remove AEGIS attended-LAN rule')) {
            Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction Stop
        }
    }
}
