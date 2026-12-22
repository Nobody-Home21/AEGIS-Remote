"""Offline HF4 Linux prerequisite and trust-boundary contract tests."""
from pathlib import Path
import subprocess
ROOT = Path(__file__).resolve().parents[2]
WEB = ROOT / 'deploy/web-linux'


def test_linux_setup_requires_explicit_command_and_records_opt_in():
    ps = (ROOT / 'installer/Setup-Linux.ps1').read_text()
    cmd = (ROOT / 'Setup-Linux.cmd').read_text()
    shell = (WEB / 'setup-ubuntu-debian.sh').read_text()
    assert 'Verify-Full-Product.ps1' in ps and 'wslpath' in ps
    assert 'AllowUpstreamRustup' in ps and '--allow-upstream-rustup' in ps
    assert 'pwsh.exe' in cmd and 'where powershell.exe' not in cmd and '-File' in cmd
    assert 'apt-get install' in shell and 'sudo -v' in shell
    assert 'sh "$scratch/rustup-init.sh"' in shell
    assert 'if apt-cache show rustup' in shell
    assert 'curl --proto' in shell and 'https://sh.rustup.rs' in shell
    assert 'rustup target add x86_64-unknown-linux-musl wasm32-unknown-unknown' in shell
    assert 'cargo install wasm-bindgen-cli --version "$required" --locked --force' in shell
    # Installing packages must never happen during Build-Linux.cmd or preflight.
    assert 'apt-get' not in (WEB / 'preflight.sh').read_text()
    assert 'apt-get' not in (WEB / 'build-wsl.sh').read_text()
    assert 'apt-get' not in (WEB / 'build.sh').read_text()


def test_every_noninteractive_shell_build_loads_user_cargo_path():
    for name in ('preflight.sh','build-wsl.sh','build.sh'):
        script = (WEB/name).read_text()
        assert 'export PATH="$HOME/.cargo/bin:$PATH"' in script


def test_shell_scripts_pass_syntax_validation():
    subprocess.run(['bash', '-n', *[str(WEB/name) for name in
        ('setup-ubuntu-debian.sh','preflight.sh','build-wsl.sh','build.sh')]], check=True)


def test_help_is_safe_and_does_not_install_dependencies():
    result = subprocess.run(['bash', str(WEB/'setup-ubuntu-debian.sh'), '--help'],
                            check=True, text=True, capture_output=True)
    assert 'allow-upstream-rustup' in result.stdout
    assert 'apt-get update' not in result.stdout
    invalid = subprocess.run(['bash', str(WEB/'setup-ubuntu-debian.sh'), '--unknown'],
                             text=True, capture_output=True)
    assert invalid.returncode != 0 and 'Unknown setup argument' in invalid.stderr
