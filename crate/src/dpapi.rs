use std::ffi::c_void;
use std::ptr;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{LocalFree, HLOCAL};
use windows::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
};
use zeroize::{Zeroize, Zeroizing};

const DPAPI_DESCRIPTION: &str = "api-gate-vault-v2";

/// Wraps `plaintext` with Windows DPAPI (CurrentUser scope, machine + user bound).
pub fn protect(plaintext: &[u8]) -> Result<Vec<u8>, String> {
    let mut input_copy = Zeroizing::new(plaintext.to_vec());
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(input_copy.len())
            .map_err(|_| "DPAPI input exceeds u32 length.".to_string())?,
        pbData: input_copy.as_mut_ptr(),
    };

    let mut desc_utf16: Vec<u16> = DPAPI_DESCRIPTION
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };

    // SAFETY: All pointers are valid for the duration of the FFI call.
    // `CryptProtectData` allocates `out_blob.pbData` with LocalAlloc, which we free below.
    let res = unsafe {
        CryptProtectData(
            &in_blob,
            PCWSTR::from_raw(desc_utf16.as_mut_ptr()),
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };

    if let Err(err) = res {
        return Err(format!("DPAPI CryptProtectData failed: {err}"));
    }

    if out_blob.pbData.is_null() {
        return Err("DPAPI CryptProtectData returned null buffer.".to_string());
    }

    let result = unsafe {
        let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
        let owned = slice.to_vec();
        let _ = LocalFree(HLOCAL(out_blob.pbData as *mut c_void));
        owned
    };

    Ok(result)
}

/// Unwraps a Windows DPAPI blob produced by `protect`.
pub fn unprotect(ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut input_copy = ciphertext.to_vec();
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(input_copy.len())
            .map_err(|_| "DPAPI ciphertext exceeds u32 length.".to_string())?,
        pbData: input_copy.as_mut_ptr(),
    };

    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };

    // SAFETY: `in_blob` points to valid memory; `out_blob.pbData` is freed with LocalFree after
    // copying and zeroizing its contents.
    let res = unsafe {
        CryptUnprotectData(
            &in_blob,
            None,
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };

    if let Err(err) = res {
        return Err(format!(
            "DPAPI CryptUnprotectData failed (wrong Windows user/machine or corrupted vault): {err}"
        ));
    }

    if out_blob.pbData.is_null() {
        return Err("DPAPI CryptUnprotectData returned null buffer.".to_string());
    }

    let result = unsafe {
        let slice = std::slice::from_raw_parts_mut(out_blob.pbData, out_blob.cbData as usize);
        let owned = Zeroizing::new(slice.to_vec());
        slice.zeroize();
        let _ = LocalFree(HLOCAL(out_blob.pbData as *mut c_void));
        owned
    };

    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dpapi_roundtrip() {
        let secret = b"dpapi-test-secret-payload";
        let wrapped = protect(secret).expect("DPAPI protect should succeed");
        assert_ne!(wrapped.as_slice(), secret);

        let unwrapped = unprotect(&wrapped).expect("DPAPI unprotect should succeed");
        assert_eq!(unwrapped.as_slice(), secret);
    }

    #[test]
    fn dpapi_rejects_corrupted_blob() {
        let res = unprotect(b"not-a-valid-dpapi-blob");
        assert!(res.is_err());
    }
}
