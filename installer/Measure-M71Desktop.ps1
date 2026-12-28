#requires -Version 7.2
<#
   Run in an isolated interactive desktop. Nothing is uploaded.
   Supply the trusted Windows-PE.json from this candidate's Evidence directory.
   -VerifyOnly checks SHA-256 identity without launching the application.
#>
[CmdletBinding(DefaultParameterSetName='Inspect')]
param(
    [Parameter(Mandatory)][ValidateSet('Full','Host','QuickSupport')][string]$Edition,
    [Parameter(Mandatory)][string]$Executable,
    [Parameter(Mandatory)][string]$Inventory,
    [Parameter(Mandatory,ParameterSetName='Inspect')][switch]$VerifyOnly,
    [Parameter(Mandatory,ParameterSetName='Capture')][switch]$ConfirmInteractiveDesktop,
    [Parameter(Mandatory,ParameterSetName='Capture')][string]$EvidenceDirectory
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$payload = @{Full='aegis-remote.exe';Host='aegis-host.exe';QuickSupport='aegis-quicksupport.exe'}[$Edition]
$file = Get-Item -LiteralPath $Executable -Force
if ($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) {throw 'Use an ordinary executable file.'}
$inventoryItems = @(Get-Content -LiteralPath $Inventory -Raw | ConvertFrom-Json -Depth 6)
$match = @($inventoryItems | Where-Object { $_.role -ceq 'payload' -and $_.file -ceq $payload })
if ($match.Count -ne 1 -or $match[0].machine -ne '0x8664' -or $match[0].bytes -ne $file.Length) {
    throw 'One matching x64 payload with the same byte count is required.'
}
$digest = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash
if ($match[0].sha256 -ne $digest) {throw 'Executable hash differs from the candidate inventory.'}
if ($VerifyOnly) {
    Write-Output "PASS $Edition matches the candidate inventory. Execution and signature checks are separate."
    return
}
if (!$IsWindows -or !$ConfirmInteractiveDesktop -or ![Environment]::UserInteractive) {throw 'An isolated interactive Windows desktop is required.'}
$dest = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($EvidenceDirectory)
if (Test-Path -LiteralPath $dest) {throw 'Choose a new private directory outside the kit.'}
$pages = @{Full=@('Home','Computers','Settings');Host=@('Home','Settings');QuickSupport=@('Home')}[$Edition]
$record = [ordered]@{edition=$Edition;sha256=$digest;visual_review='PENDING';os=[Environment]::OSVersion.VersionString;pages=@()}
$null = New-Item -ItemType Directory -Path $dest -ErrorAction Stop
foreach ($page in $pages) {
    $folder = Join-Path $dest $page
    if ((Get-FileHash -LiteralPath $file.FullName).Hash -ne $digest) { throw 'Executable changed before capture.' }
    & (Join-Path $PSScriptRoot 'Capture-UI-Visual-Acceptance.ps1') -Executable $file.FullName -Edition $Edition -Page $page -ConfirmInteractiveDesktop -EvidenceDirectory $folder
    $proof = Get-Content -LiteralPath (Join-Path $folder 'visual-evidence.json') -Raw | ConvertFrom-Json -Depth 8
    if ($proof.status -ne 'CAPTURED_REVIEW_REQUIRED' -or $proof.page -ne $page -or
        $proof.edition -ne $Edition -or $proof.executable_sha256 -ne $digest -or !$proof.captures.Count) {
        throw 'Incomplete Windows capture evidence.'
    }
    foreach ($capture in $proof.captures) {
        $image = Get-Item -LiteralPath $capture.file
        if ($image.DirectoryName -ne $folder -or $image.Extension -ne '.png' -or
           ($image.Attributes -band [IO.FileAttributes]::ReparsePoint) -or (Get-FileHash -LiteralPath $image.FullName).Hash -ne $capture.sha256) {
            throw 'Incomplete or changed capture.'
        }
    }
    $record.pages += [ordered]@{page=$page;count=$proof.captures.Count;dpi=@($proof.captures.dpi | Sort-Object -Unique)}
}
$record | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $dest 'summary.json') -Encoding utf8
Write-Output 'Capture collection complete. Manual review, tray and session checks remain open.'
