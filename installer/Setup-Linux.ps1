#requires -Version 7.0
<#
Explicit WSL2 Debian/Ubuntu bootstrap. Never runs in ordinary build mode.
OS packages and Rustup are installed only after the user invokes this tool.
#>
[CmdletBinding()]
param(
    [ValidatePattern('^[A-Za-z0-9_.-]{1,64}$')]
    [string]$LinuxDistro = 'Debian',
    [switch]$AllowUpstreamRustup,
    [switch]$CheckOnly
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $IsWindows) { throw 'Use deploy/web-linux/setup-ubuntu-debian.sh on native Linux.' }
$project = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).ProviderPath
# Source integrity: the user must provide the HF4 trusted source ZIP separately.
& (Join-Path $project 'Verify-Full-Product.ps1') -Root $project
$wsl = Get-Command wsl.exe -ErrorAction Stop
$argsPrefix = @('--distribution', $LinuxDistro)
$script = if ($CheckOnly) { 'deploy/web-linux/build-wsl.sh' } else { 'deploy/web-linux/setup-ubuntu-debian.sh' }
$path = Join-Path $project $script
$runner = (& $wsl.Source @argsPrefix --exec wslpath -a -u $path | Out-String).Trim()
if ($LASTEXITCODE -ne 0 -or -not $runner.StartsWith('/')) {
    throw 'WSL2 cannot access the Linux setup script through the mounted Windows filesystem.'
}
$call = @($argsPrefix) + @('--exec', 'bash', $runner)
if ($CheckOnly) { $call += '--preflight' }
elseif ($AllowUpstreamRustup) { $call += '--allow-upstream-rustup' }
& $wsl.Source @call
if ($LASTEXITCODE -ne 0) {
    throw 'Linux prerequisite setup/check failed. Review the first ERROR printed by Debian/Ubuntu above.'
}
Write-Host 'PASS: WSL Linux prerequisite setup/check completed.' -ForegroundColor Green
