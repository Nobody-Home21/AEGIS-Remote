"""R4 WASM-only compiler regression contracts, not native compiler evidence."""
from pathlib import Path
import re
import tomllib

ROOT = Path(__file__).resolve().parents[2]
BROWSER = ROOT / "crates/aegis-browser-session/src/lib.rs"
PAIRING = ROOT / "crates/aegis-pairing/src/lib.rs"
CRYPTO = ROOT / "crates/aegis-crypto/src/lib.rs"
RUNNER = ROOT / "installer/Invoke-M18-ConsolidatedQuality.ps1"
CI = ROOT / "docs/history/m57/input/.github/workflows/windows-engineering.yml.original"


def test_browser_proof_is_an_explicit_zeroizing_array_then_byte_slice():
    browser = BROWSER.read_text("utf-8")
    assert "let proof: Zeroizing<[u8; 48]> =" in browser
    assert "Zeroizing::new(pairing_proof(&self.pairing_code, &binding).map_err(err)?)" in browser
    assert "let proof_bytes: &[u8] = &proof[..];" in browser
    assert "keys.seal(proof_bytes).map_err(err)?" in browser
    assert "keys.seal(&proof)" not in browser
    assert "self.pairing_code.zeroize();" in browser


def test_proof_and_aead_api_have_explicitly_compatible_byte_contracts():
    pairing = PAIRING.read_text("utf-8")
    crypto = CRYPTO.read_text("utf-8")
    assert re.search(r"pub fn pairing_proof\(.*?\) -> Result<\[u8; 48\], PairError>", pairing)
    assert "pub fn seal(&mut self, plaintext: &[u8]) -> Result<Frame, CryptoError>" in crypto


def test_browser_wasm_test_is_typechecked_by_all_targets_gate():
    browser = BROWSER.read_text("utf-8")
    runner = RUNNER.read_text("utf-8")
    assert "fn protected_pairing_proof_produces_an_exact_byte_slice()" in browser
    assert "let bytes: &[u8] = &protected[..];" in browser
    assert "'WASM-cryptography-and-browser-check'" in runner
    assert "'-p','aegis-browser-session','-p','aegis-web','--all-targets'" in runner
    assert "'WASM-strict-Clippy'" in runner
    assert "'--','-D','warnings'" in runner


def test_ci_enforces_browser_wasm_only_compilation_and_lints():
    ci = CI.read_text("utf-8")
    assert "cargo check --locked -p aegis-browser-session --target wasm32-unknown-unknown --all-targets" in ci
    assert "components: clippy" in ci
    assert "Strict WASM Clippy including browser-only code" in ci
    assert "-p aegis-browser-session -p aegis-web --all-targets -- -D warnings" in ci


def test_wasm_csprng_configuration_retained_unchanged():
    cfg = tomllib.loads((ROOT / "crates/aegis-crypto/Cargo.toml").read_text("utf-8"))
    versions = cfg["target"]["cfg(target_arch = \"wasm32\")"]["dependencies"]
    assert versions["getrandom_legacy"]["features"] == ["js"]
    assert versions["getrandom_next"]["features"] == ["wasm_js"]


def test_protected_wasm_proof_is_never_passed_by_wrapper_reference():
    src = BROWSER.read_text("utf-8")
    assert not re.search(r"\.seal\s*\(\s*&proof\s*\)", src)
    # The native attended-host proof is a raw [u8; 48] (not Zeroizing),
    # so its direct borrow is valid and it is explicitly zeroized afterward.
    native = (ROOT / "crates/aegis-attended/src/lib.rs").read_text("utf-8")
    assert "let mut proof = pairing_proof(secret, transcript).map_err(wrap)?;" in native
    assert "let frame = keys.seal(&proof).map_err(wrap)?;" in native
    assert "proof.zeroize();" in native
