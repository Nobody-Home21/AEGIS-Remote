#requires -Version 7.0
# Run from the project root. Uses disposable files in the system temporary directory.
$ErrorActionPreference = "Stop"
$errors = @()
Get-ChildItem . -Filter '*.ps1' -Recurse -File | ForEach-Object {
 $tokens = $null
 $parseErrors = $null
 $null = [Management.Automation.Language.Parser]::ParseFile($_.FullName,[ref]$tokens,[ref]$parseErrors)
 foreach ($e in $parseErrors) { $errors += "$($_.Name) $($e.Extent.StartLineNumber) $($e.Message)" }
}
if ($errors) { $errors }
Write-Host "Checked $(@(Get-ChildItem . -Filter '*.ps1' -Recurse -File).Count) PowerShell scripts. Parse errors $($errors.Count)"
. ./installer/Publish-VerifiedBuild.ps1
$work=Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString('N'))
$src=Join-Path $work 'source'
$dst=Join-Path $work 'destination'
$null=New-Item -ItemType Directory -Path (Join-Path $src 'One/Two') -Force
$null=New-Item -ItemType Directory -Path $dst
try {
 'abc'|Set-Content -LiteralPath (Join-Path $src 'One/Two/three')
 'marker'|Set-Content -LiteralPath (Join-Path $src 'File')
 Publish-AegisBuild -Source $src -Destination $dst -Entries @('File','One')
 if((Get-Content (Join-Path $dst 'One/Two/three'))-ne 'abc'){throw 'copy failed'}
 'new'|Set-Content -LiteralPath (Join-Path $src 'New')
 $fail=$false
 try{Publish-AegisBuild -Source $src -Destination $dst -Entries @('New','One')}catch{$fail=$true}
 if(!$fail -or (Test-Path (Join-Path $dst 'New'))){throw 'failed collision safety'}
 if ((Get-ChildItem -Force $dst).Count -ne 2) {throw 'staging cleanup failed'}
 Write-Host 'PASS publish hashes, collision rejection, cleanup'
} finally {Remove-Item -LiteralPath $work -Recurse -Force}
if ($errors) {exit 1}
