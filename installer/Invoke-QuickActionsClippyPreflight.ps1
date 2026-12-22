# Source regression guard for two known M24 quick-action Clippy errors.
# Native Rust Clippy remains the authoritative warnings-as-errors gate.
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$source = Join-Path $PSScriptRoot '..\crates\aegis-ui\src\lib.rs'
if (-not (Test-Path -LiteralPath $source -PathType Leaf)) { throw "Missing UI source: $source" }
$text = [IO.File]::ReadAllText((Resolve-Path -LiteralPath $source).Path)
foreach ($label in @('add computer', 'library tools backup import')) {
    $escaped = [regex]::Escape($label)
    $pattern = '(?s)if\s+needle\.is_empty\(\)\s*\|\|\s*"' + $escaped + '"\.contains\(&needle\)\s*\{\s*if\s+ui\s*\.add_sized'
    if ([regex]::IsMatch($text, $pattern)) {
        throw "Quick-action nested if triggers strict Clippy collapsible_if for '$label'. Fix it before Cargo starts."
    }
}
# M25: the categorized Tools loop must not wrap a single clicked()
# expression in a redundant outer if. This failed strict Clippy in M25.
$commandPalettePattern = '(?s)for\s*\(label,\s*desc\)\s+in\s+commands\s*\{\s*if\s+needle\.is_empty\(\)\s*\|\|\s*format!\(\s*"\{label\} \{desc\}"\s*\)\s*\.to_lowercase\(\)\s*\.contains\(&needle\)\s*\{\s*if\s+ui\s*\.add_sized'
if ([regex]::IsMatch($text, $commandPalettePattern)) {
    throw 'M25 Quick Actions Tools loop still has a collapsible nested if. Fix before strict Clippy.'
}
# M25: orphaned async LAN helper caused dead_code under -D warnings.
$lanSource = Join-Path $PSScriptRoot '..\crates\aegis-ui\src\lan_ui.rs'
if (-not (Test-Path -LiteralPath $lanSource -PathType Leaf)) { throw "Missing LAN UI source: $lanSource" }
$lanText = [IO.File]::ReadAllText((Resolve-Path -LiteralPath $lanSource).Path)
if ([regex]::IsMatch($lanText, '(?m)^\s*pub\s+fn\s+start_lookup\s*\(')) {
    throw 'M25 unused lan_ui::start_lookup triggers dead_code. The active probe_endpoint already performs discovery.'
}
Write-Host '[preflight] PASS: M24/M25 quick-action and orphaned LAN helper checks (real Clippy still required).'
