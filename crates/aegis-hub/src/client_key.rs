//! Enrolled client private-key loader.
//!
//! On Windows, new enrollments use DPAPI CurrentUser protection. DPAPI binds
//! the sealed key to the enrolling Windows user, not to a static application
//! secret. The key is unsealed only in the consuming process and is immediately
//! passed to rustls/reqwest. It is *not* TPM/nonexportable-key protection:
//! malware executing as that user can still request decryption or inspect RAM.
use crate::ledger::private_read;
use anyhow::{bail, ensure, Result};
use std::path::Path;
use zeroize::Zeroizing;

pub(crate) const DPAPI_MAGIC: &[u8] = b"AEGIS-DPAPI-CLIENTKEY-v1\0";

pub(crate) fn load_client_key(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    let contents = Zeroizing::new(private_read(path, 65_536)?);
    if let Some(sealed) = contents.strip_prefix(DPAPI_MAGIC) {
        #[cfg(windows)]
        {
            return dpapi::unprotect_current_user(sealed);
        }
        #[cfg(not(windows))]
        {
            let _ = sealed;
            bail!("DPAPI-encrypted client identities require the enrolled Windows user");
        }
    }
    ensure!(
        contents.starts_with(b"-----BEGIN ") && contents.len() < 65_536,
        "client key must be a PEM private key or recognized protected-key envelope"
    );
    Ok(contents)
}

#[cfg(windows)]
mod dpapi {
    use super::*;
    use std::ffi::c_void;
    use std::ptr;

    #[repr(C)]
    struct DataBlob {
        cb_data: u32,
        pb_data: *mut u8,
    }

    #[link(name = "crypt32")]
    unsafe extern "system" {
        fn CryptUnprotectData(
            input: *const DataBlob,
            description: *mut *mut u16,
            entropy: *const DataBlob,
            reserved: *mut c_void,
            prompt: *mut c_void,
            flags: u32,
            output: *mut DataBlob,
        ) -> i32;
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LocalFree(pointer: *mut c_void) -> *mut c_void;
    }

    // Must match the independent enrollment script exactly (UTF-8 bytes).
    const ENTROPY: &[u8] = b"AEGIS-CLIENT-KEY-DPAPI-v1";
    const CRYPTPROTECT_UI_FORBIDDEN: u32 = 1;

    pub(super) fn unprotect_current_user(sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        ensure!(
            !sealed.is_empty() && sealed.len() < 65_536,
            "invalid protected key size"
        );
        let input = DataBlob {
            cb_data: u32::try_from(sealed.len())?,
            pb_data: sealed.as_ptr().cast_mut(),
        };
        let entropy = DataBlob {
            cb_data: u32::try_from(ENTROPY.len())?,
            pb_data: ENTROPY.as_ptr().cast_mut(),
        };
        let mut output = DataBlob {
            cb_data: 0,
            pb_data: ptr::null_mut(),
        };
        // SAFETY: DPAPI receives valid, bounded byte slices; returns a LocalAlloc
        // allocation that is zeroed and released on every successful call.
        let ok = unsafe {
            CryptUnprotectData(
                &input,
                ptr::null_mut(),
                &entropy,
                ptr::null_mut(),
                ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        };
        if ok == 0 {
            bail!("Windows user DPAPI could not unseal the enrolled client key");
        }
        let length = output.cb_data as usize;
        let result = if length > 0 && length <= 65_536 && !output.pb_data.is_null() {
            // SAFETY: DPAPI returned an allocation of cb_data bytes.
            let bytes = unsafe { std::slice::from_raw_parts(output.pb_data, length) };
            Some(Zeroizing::new(bytes.to_vec()))
        } else {
            None
        };
        // DPAPI owns a second plaintext allocation; volatile writes avoid
        // leaving the buffer intact before LocalFree.
        if !output.pb_data.is_null() {
            for idx in 0..length {
                // SAFETY: output.cb_data bytes were allocated by DPAPI.
                unsafe { ptr::write_volatile(output.pb_data.add(idx), 0) };
            }
            // SAFETY: must use LocalFree for CryptUnprotectData output.
            unsafe { LocalFree(output.pb_data.cast()) };
        }
        let result = result.ok_or_else(|| anyhow::anyhow!("invalid unsealed client-key length"))?;
        ensure!(
            result.starts_with(b"-----BEGIN "),
            "unsealed private key format invalid"
        );
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelope_has_versioned_prefix() {
        assert!(DPAPI_MAGIC.starts_with(b"AEGIS-DPAPI-CLIENTKEY-v1"));
        assert_eq!(DPAPI_MAGIC.last(), Some(&0));
    }
}
