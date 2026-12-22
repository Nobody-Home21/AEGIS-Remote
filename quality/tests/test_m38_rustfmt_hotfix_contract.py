"""Source contract only; NOT a substitute for running rustfmt and strict Clippy."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

def test_fmt_is_an_early_real_windows_ci_gate():
    workflow = (ROOT / 'docs/history/m57/input/.github/workflows/windows-engineering.yml.original').read_text()
    assert workflow.count('cargo fmt --all -- --check') == 2  # Windows and Linux jobs
    assert workflow.index('cargo fmt --all -- --check') < workflow.index('cargo clippy ')
    assert 'cargo clippy --keep-going --locked --workspace --exclude aegis-web --all-targets -- -D warnings' in workflow

def test_native_builder_retains_fmt_and_clippy_gates():
    builder = (ROOT / 'installer/Build-Editions.ps1').read_text()
    assert 'cargo.exe fmt --all -- --check' in builder
    assert 'cargo.exe clippy --locked --workspace --exclude aegis-web --all-targets -- -D warnings' in builder
    assert builder.index('cargo.exe fmt --all -- --check') < builder.index('cargo.exe clippy --locked --workspace')


def test_security_guard_accepts_rustfmt_layout_and_rejects_downgrade():
    from quality.rust_hub_clippy_preflight import hybrid_group_filter_count
    source = (ROOT / 'crates/aegis-hub/src/client.rs').read_text()
    assert hybrid_group_filter_count(source) == 2
    older_layout = "provider.kx_groups.retain(|group| {\n group.name() == rustls::NamedGroup::X25519MLKEM768\n});"
    assert hybrid_group_filter_count(older_layout) == 1
    assert hybrid_group_filter_count(older_layout.replace('X25519MLKEM768', 'X25519')) == 0
    assert hybrid_group_filter_count(source.replace('.retain(', '.retain_disabled(')) == 0
