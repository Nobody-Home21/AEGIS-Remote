#requires -Version 7.0
# Copy into a private, per-run folder on the destination volume. Verify the
# entire set before publishing. Never replace output from an earlier build.
function Publish-AegisBuild {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Source,
        [Parameter(Mandatory)][string]$Destination,
        [Parameter(Mandatory)][string[]]$Entries
    )
    $ErrorActionPreference = 'Stop'
    $pending = Join-Path $Destination ('.publish-' + [Guid]::NewGuid().ToString('N'))
    $committed = [Collections.Generic.List[string]]::new()
    $ready = $false
    New-Item -ItemType Directory -Path $pending -ErrorAction Stop | Out-Null
    try {
        foreach ($name in $Entries) {
            if ([IO.Path]::GetFileName($name) -ne $name -or $name -in @('', '.', '..') -or $name.Contains(':')) {
                throw "Invalid product name $name"
            }
            $item = Get-Item -LiteralPath (Join-Path $Source $name) -Force
            $output = Join-Path $Destination $name
            if (Test-Path -LiteralPath $output) { throw "Existing product output $output" }
            if ($item.Attributes.HasFlag([IO.FileAttributes]::ReparsePoint)) { throw "Unexpected link $item" }
            $files = if ($item.PSIsContainer) {
                Get-ChildItem -LiteralPath $item.FullName -Recurse -Force | ForEach-Object {
                    if ($_.Attributes.HasFlag([IO.FileAttributes]::ReparsePoint)) { throw "Unexpected link $_" }
                    if (-not $_.PSIsContainer) { $_ }
                }
            } else { $item }
            if (-not $files) { throw "Empty product $name" }
            foreach ($file in $files) {
                $rel = [IO.Path]::GetRelativePath($Source, $file.FullName)
                $copy = Join-Path $pending $rel
                [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($copy)) | Out-Null
                [IO.File]::Copy($file.FullName, $copy, $false)
                if ((Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash -ne
                    (Get-FileHash -LiteralPath $copy -Algorithm SHA256).Hash) {
                    throw "Output copy does not match $rel"
                }
            }
        }
        foreach ($name in $Entries) {
            $from = Join-Path $pending $name
            $to = Join-Path $Destination $name
            if ([IO.Directory]::Exists($from)) { [IO.Directory]::Move($from,$to) }
            else { [IO.File]::Move($from,$to) }
            $committed.Add($name)
        }
        $ready = $true
    } finally {
        if (-not $ready) {
            foreach ($name in $committed) {
                $from = Join-Path $Destination $name
                $to = Join-Path $pending $name
                if ([IO.Directory]::Exists($from)) { [IO.Directory]::Move($from,$to) }
                else { [IO.File]::Move($from,$to) }
            }
        }
        Remove-Item -LiteralPath $pending -Recurse -Force -ErrorAction SilentlyContinue
    }
}
