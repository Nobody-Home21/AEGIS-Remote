# Build the attended reference application in an isolated Windows x64 Python environment.
[CmdletBinding()]
param([string]$Python = 'python.exe',[string]$MakeNsis = 'makensis.exe')
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$project = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$stage = Join-Path $project ('dist\assist-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $stage -Force
function Invoke-CheckedProcess([string]$Tool,[string[]]$Arguments) {
    & $Tool @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Tool exited with $LASTEXITCODE. No release was approved." }
}
if (-not (Get-Command $MakeNsis -ErrorAction SilentlyContinue)) {
    $MakeNsis = Join-Path ${env:ProgramFiles(x86)} 'NSIS\makensis.exe'
}
if (-not (Get-Command $MakeNsis -ErrorAction SilentlyContinue)) { throw 'NSIS 3 is required.' }
Push-Location $project
try {
    Invoke-CheckedProcess $Python @('-c','import sys,struct; assert sys.platform=="win32" and sys.version_info[:2]==(3,12) and struct.calcsize("P")==8')
    Invoke-CheckedProcess $Python @('-B','assist\run_checks.py')
    $spec = @('-m','PyInstaller','--noconfirm','--clean','--onefile','--console','--name','AEGIS-Assist',
        '--icon','crates\aegis-ui\assets\aegis.ico','--distpath',$stage,'--specpath',$stage,
        '--workpath',(Join-Path $stage 'build'),'--paths',(Join-Path $project 'assist'),
        '--add-data',((Join-Path $project 'assist\web')+';web'),'--hidden-import','PIL.JpegImagePlugin',
        '--hidden-import','PIL.ImageGrab','--collect-data','aiohttp',(Join-Path $project 'assist\application.py'))
    Invoke-CheckedProcess $Python $spec
    $app=Join-Path $stage 'AEGIS-Assist.exe'
    Invoke-CheckedProcess $app @('--help')
    Invoke-CheckedProcess $MakeNsis @('/WX','/V3',"/DSTAGE=$stage",(Join-Path $PSScriptRoot 'Assist.nsi'))
    $setup = Join-Path $stage 'AEGIS-Assist-M66-Setup.exe'
    if (-not (Test-Path -LiteralPath $setup -PathType Leaf)) { throw 'Installer was not produced.' }
    Get-FileHash -LiteralPath $setup,$app -Algorithm SHA256
    Write-Host "Unsigned evaluation binaries in $stage"
} finally { Pop-Location }
