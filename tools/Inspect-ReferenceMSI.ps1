# Read-only Windows Installer metadata inventory for a user-provided reference MSI.
# No execution, install, driver extraction, MSI modification, or proprietary
# binary redistribution. Only metadata table names, feature descriptions,
# service names and shortcut labels are exported.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$MsiPath,
    [string]$OutputPath = ''
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$source = (Resolve-Path -LiteralPath $MsiPath -ErrorAction Stop).Path
if ([IO.Path]::GetExtension($source) -ine '.msi') { throw 'A read-only .msi path is required.' }
if (-not $OutputPath) { $OutputPath = Join-Path (Get-Location).Path 'Reference-MSI-Inventory.json' }
if (([IO.Path]::GetFullPath($OutputPath)) -eq $source) { throw 'The report cannot overwrite the reference MSI.' }
$installer = New-Object -ComObject WindowsInstaller.Installer
# OpenDatabase mode 0 means read-only. Never call InstallProduct or ApplyPatch.
$db = $installer.OpenDatabase($source, 0)
function Get-ReferenceRows([object]$Database,[string]$Sql,[int]$Fields) {
    try {
        $view = $Database.OpenView($Sql)
        $view.Execute()
        $rows = [System.Collections.Generic.List[object]]::new()
        while ($null -ne ($record = $view.Fetch())) {
            $values = @()
            for ($i = 1; $i -le $Fields; $i++) {
                $values += [string]$record.StringData($i)
            }
            $rows.Add($values)
        }
        return @($rows)
    } catch {
        # Optional tables differ among MSI vendors/versions.
        return @()
    }
}
$properties = Get-ReferenceRows $db 'SELECT `Property`, `Value` FROM `Property`' 2
$featureRows = Get-ReferenceRows $db 'SELECT `Feature`, `Title`, `Description` FROM `Feature`' 3
$serviceRows = Get-ReferenceRows $db 'SELECT `Name`, `DisplayName` FROM `ServiceInstall`' 2
$shortcutRows = Get-ReferenceRows $db 'SELECT `Name`, `Directory_` FROM `Shortcut`' 2
$propertyNames = @($properties | ForEach-Object { $_[0] } | Sort-Object -Unique)
# Do not export property values: properties may carry tokens, passwords, or
# account assignments. The reference MSI bytes remain where the user put them.
$inventory = [ordered]@{
    schema = 'aegis.reference-msi.readonly.v1'
    input_sha256 = (Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash
    read_only = $true
    proprietary_payload_extracted = $false
    table_counts = [ordered]@{ properties=$properties.Count; features=$featureRows.Count; services=$serviceRows.Count; shortcuts=$shortcutRows.Count }
    property_names = $propertyNames
    feature_metadata = @($featureRows)
    service_metadata = @($serviceRows)
    shortcut_metadata = @($shortcutRows)
    note = 'This is a structural reference only. No vendor UI assets, binaries or protocols are imported by AEGIS.'
}
$inventory | ConvertTo-Json -Depth 7 | Set-Content -LiteralPath $OutputPath -Encoding UTF8
Write-Host "Read-only MSI reference inventory written to: $OutputPath"
