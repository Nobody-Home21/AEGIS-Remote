"""Static API regression. Rust compile/test remains mandatory on Windows."""
from pathlib import Path
from quality.rust_contract import read_contract_text

CRATE = Path(__file__).resolve().parents[2] / 'crates/aegis-crypto/src/lib.rs'

def test_ml_kem_037_checked_constructor():
    s = read_contract_text(CRATE, encoding='utf-8')
    assert 'EncapsulationKey1024::new(&encoded)' in s
    assert 'EncapsulationKey1024::try_from_bytes' not in s
    assert 'map_err(|_| CryptoError::InvalidPeerKey)?' in s
    assert 'rejects_noncanonical_ml_kem_public_key' in s

def test_generic_array_deprecations_removed_from_aegis_crypto():
    s = read_contract_text(CRATE, encoding='utf-8')
    assert 'Nonce::from_slice' not in s
    assert 'raw_secret_bytes().as_slice()' not in s
    assert 'TryKeyInit' not in s
    assert s.count('nonce.copy_from_slice(&nonce_bytes)') == 2
