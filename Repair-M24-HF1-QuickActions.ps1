# In-place repair for the two exact M24 HF1 strict Clippy errors.
# Preserves Cargo.lock and makes a timestamped backup before modifying Rust source.
[CmdletBinding()]
param([switch]$RunChecks)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath $PSScriptRoot).Path
$src = Join-Path $root 'crates\aegis-ui\src\lib.rs'
if (-not (Test-Path -LiteralPath $src -PathType Leaf)) { throw "Missing M24 UI source: $src" }
$text = [IO.File]::ReadAllText($src)
$normalized = $text.Replace("`r`n", "`n")
$blocks = @(
    @{
        Predicate = 'add computer'
        Old = @'
                if needle.is_empty() || "add computer".contains(&needle) {
                    if ui.add_sized([ui.available_width(), 32.0], egui::Button::new("Add computer")).clicked() {
                        add = true;
                    }
                }
'@
        New = @'
                if (needle.is_empty() || "add computer".contains(&needle))
                    && ui.add_sized([ui.available_width(), 32.0], egui::Button::new("Add computer")).clicked()
                {
                    add = true;
                }
'@
    },
    @{
        Predicate = 'library tools backup import'
        Old = @'
                if needle.is_empty() || "library tools backup import".contains(&needle) {
                    if ui.add_sized([ui.available_width(), 32.0], egui::Button::new("Library tools / backup")).clicked() {
                        tools = true;
                    }
                }
'@
        New = @'
                if (needle.is_empty() || "library tools backup import".contains(&needle))
                    && ui.add_sized([ui.available_width(), 32.0], egui::Button::new("Library tools / backup")).clicked()
                {
                    tools = true;
                }
'@
    }
)
$changed = 0
foreach ($item in $blocks) {
    if ($normalized.Contains($item.Old)) {
        $normalized = $normalized.Replace($item.Old, $item.New)
        $changed++
    } else {
        # Rustfmt may reflow the corrected if condition onto different lines.
        $condition = 'if (needle.is_empty() || "' + $item.Predicate + '".contains(&needle))'
        $combined = [regex]::Escape($condition) + '\s*&&\s*ui\.add_sized'
        if (-not [regex]::IsMatch($normalized, $combined)) {
            throw 'Source differs from the known HF1/HF2 pattern. No changes made. Use the full HF2 archive.'
        }
    }
}
if ($changed -gt 0) {
    $backup = $src + '.pre-M24-HF2-' + (Get-Date -Format 'yyyyMMddHHmmss') + '.bak'
    Copy-Item -LiteralPath $src -Destination $backup -ErrorAction Stop
    $out = if ($text.Contains("`r`n")) { $normalized.Replace("`n", "`r`n") } else { $normalized }
    [IO.File]::WriteAllText($src, $out, [Text.UTF8Encoding]::new($false))
    Write-Host "Repaired $changed Clippy block(s). Original backed up to: $backup"
} else {
    Write-Host 'Both quick-action branches are already corrected; nothing changed.'
}
& (Join-Path $root 'installer\Invoke-QuickActionsClippyPreflight.ps1')
if ($RunChecks) {
    Push-Location $root
    try {
        & cargo.exe fmt --all
        if ($LASTEXITCODE -ne 0) { throw 'cargo fmt failed' }
        & cargo.exe check --locked -p aegis-ui --all-targets
        if ($LASTEXITCODE -ne 0) { throw 'cargo check -p aegis-ui failed' }
        & cargo.exe clippy --locked -p aegis-ui --all-targets -- -D warnings
        if ($LASTEXITCODE -ne 0) { throw 'aegis-ui strict Clippy failed' }
    } finally { Pop-Location }
}
