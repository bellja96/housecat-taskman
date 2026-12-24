//! Authenticated AES-256-GCM encryption, CSPRNG random bytes, and write-locked
//! file handles via Windows CNG (`bcrypt.dll`) and Win32 file APIs.

use std::fs::File;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::FromRawHandle;
use std::path::Path;

use windows::Win32::Security::Cryptography::{
    BCRYPT_ALG_HANDLE, BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO,
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO_VERSION, BCRYPT_CHAIN_MODE_GCM, BCRYPT_CHAINING_MODE,
    BCRYPT_KEY_HANDLE, BCRYPT_OPEN_ALGORITHM_PROVIDER_FLAGS, BCRYPT_USE_SYSTEM_PREFERRED_RNG,
    BCryptCloseAlgorithmProvider, BCryptDecrypt, BCryptDestroyKey, BCryptEncrypt,
    BCryptGenRandom, BCryptGenerateSymmetricKey, BCryptOpenAlgorithmProvider, BCryptSetProperty,
    BCRYPT_AES_ALGORITHM, BCRYPT_FLAGS,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_READ, FILE_SHARE_READ, OPEN_EXISTING,
};
use windows::core::PCWSTR;

use crate::{Error, Result};

struct AlgHandle(BCRYPT_ALG_HANDLE);

impl Drop for AlgHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: `self.0` was opened by `BCryptOpenAlgorithmProvider`.
            unsafe {
                let _ = BCryptCloseAlgorithmProvider(self.0, 0);
            }
        }
    }
}

struct KeyHandle(BCRYPT_KEY_HANDLE);

impl Drop for KeyHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: `self.0` was created by `BCryptGenerateSymmetricKey`.
            unsafe {
                let _ = BCryptDestroyKey(self.0);
            }
        }
    }
}

/// Fills `buf` with cryptographically secure random bytes from the OS CSPRNG.
pub fn random_bytes(buf: &mut [u8]) -> Result<()> {
    if buf.is_empty() {
        return Ok(());
    }
    // SAFETY: `buf` is a valid mutable byte slice and `BCRYPT_USE_SYSTEM_PREFERRED_RNG`
    // requires no algorithm handle.
    let status =
        unsafe { BCryptGenRandom(None, buf, BCRYPT_USE_SYSTEM_PREFERRED_RNG) };
    status.ok().map_err(Error::from)
}

fn open_aes_gcm_key(key: &[u8; 32]) -> Result<(AlgHandle, KeyHandle)> {
    let mut alg = BCRYPT_ALG_HANDLE::default();
    // SAFETY: `BCRYPT_AES_ALGORITHM` is a valid static wide string constant.
    unsafe {
        BCryptOpenAlgorithmProvider(
            &mut alg,
            BCRYPT_AES_ALGORITHM,
            PCWSTR::null(),
            BCRYPT_OPEN_ALGORITHM_PROVIDER_FLAGS(0),
        )
        .ok()?;
    }
    let alg = AlgHandle(alg);

    // Set chaining mode to GCM (`BCRYPT_CHAIN_MODE_GCM` is UTF-16 NUL-terminated).
    // SAFETY: `BCRYPT_CHAIN_MODE_GCM` is a static wide string constant from windows-rs.
    let mode_bytes: &[u8] = unsafe {
        let len_units = BCRYPT_CHAIN_MODE_GCM.len() + 1;
        std::slice::from_raw_parts(BCRYPT_CHAIN_MODE_GCM.as_ptr().cast::<u8>(), len_units * 2)
    };
    // SAFETY: `alg.0` is a valid AES algorithm handle and `mode_bytes` points to live UTF-16 data.
    unsafe {
        BCryptSetProperty(alg.0.into(), BCRYPT_CHAINING_MODE, mode_bytes, 0).ok()?;
    }

    let mut kh = BCRYPT_KEY_HANDLE::default();
    // SAFETY: `alg.0` is configured for AES-GCM and `key` is a 32-byte (256-bit) slice.
    unsafe {
        BCryptGenerateSymmetricKey(alg.0, &mut kh, None, key, 0).ok()?;
    }
    Ok((alg, KeyHandle(kh)))
}

/// Encrypts `plaintext` with AES-256-GCM using `key`, 96-bit `nonce`, and
/// authenticated `aad`, returning `(ciphertext, 16-byte tag)`.
pub fn aes256_gcm_encrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, [u8; 16])> {
    let (_alg, kh) = open_aes_gcm_key(key)?;
    let mut tag = [0u8; 16];
    let mut auth = BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO {
        cbSize: size_of::<BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO>() as u32,
        dwInfoVersion: BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO_VERSION,
        pbNonce: nonce.as_ptr().cast_mut(),
        cbNonce: nonce.len() as u32,
        pbAuthData: if aad.is_empty() {
            std::ptr::null_mut()
        } else {
            aad.as_ptr().cast_mut()
        },
        cbAuthData: aad.len() as u32,
        pbTag: tag.as_mut_ptr(),
        cbTag: tag.len() as u32,
        ..Default::default()
    };

    let mut ciphertext = vec![0u8; plaintext.len()];
    let mut written = 0u32;
    // SAFETY: All pointers in `auth` (`nonce`, `aad`, `tag`) outlive `BCryptEncrypt`;
    // in GCM mode ciphertext length equals plaintext length.
    unsafe {
        BCryptEncrypt(
            kh.0,
            Some(plaintext),
            Some((&raw mut auth).cast()),
            None,
            Some(ciphertext.as_mut_slice()),
            &mut written,
            BCRYPT_FLAGS(0),
        )
        .ok()?;
    }
    ciphertext.truncate(written as usize);
    Ok((ciphertext, tag))
}

/// Decrypts and authenticates `ciphertext` with AES-256-GCM. Returns an error
/// if `key`, `nonce`, `aad`, `ciphertext`, or `tag` has been modified.
pub fn aes256_gcm_decrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; 16],
) -> Result<Vec<u8>> {
    let (_alg, kh) = open_aes_gcm_key(key)?;
    let mut tag_copy = *tag;
    let mut auth = BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO {
        cbSize: size_of::<BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO>() as u32,
        dwInfoVersion: BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO_VERSION,
        pbNonce: nonce.as_ptr().cast_mut(),
        cbNonce: nonce.len() as u32,
        pbAuthData: if aad.is_empty() {
            std::ptr::null_mut()
        } else {
            aad.as_ptr().cast_mut()
        },
        cbAuthData: aad.len() as u32,
        pbTag: tag_copy.as_mut_ptr(),
        cbTag: tag_copy.len() as u32,
        ..Default::default()
    };

    let mut plaintext = vec![0u8; ciphertext.len()];
    let mut written = 0u32;
    // SAFETY: All pointers in `auth` outlive `BCryptDecrypt`; tag mismatch returns
    // `STATUS_AUTH_TAG_MISMATCH` without trusting unauthenticated plaintext.
    unsafe {
        BCryptDecrypt(
            kh.0,
            Some(ciphertext),
            Some((&raw mut auth).cast()),
            None,
            Some(plaintext.as_mut_slice()),
            &mut written,
            BCRYPT_FLAGS(0),
        )
        .ok()?;
    }
    plaintext.truncate(written as usize);
    Ok(plaintext)
}

/// Opens an existing file for reading while denying concurrent writes and
/// deletes (`FILE_SHARE_READ` only). While the returned [`File`] remains open,
/// no other process can modify, replace, or delete `path` on disk (preventing
/// TOCTOU races during installer/quarantine verification), while readers such
/// as `WinVerifyTrust` and `msiexec.exe` can still read it.
pub fn open_read_locked(path: &Path) -> Result<File> {
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: `wide` is NUL-terminated UTF-16; on success we wrap the handle in `File`.
    let handle = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            FILE_GENERIC_READ.0,
            FILE_SHARE_READ,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )?
    };
    // SAFETY: `CreateFileW` returned a valid owned file handle.
    Ok(unsafe { File::from_raw_handle(handle.0) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn aes256_gcm_round_trips_and_rejects_tampering() {
        let mut key = [0u8; 32];
        let mut nonce = [0u8; 12];
        random_bytes(&mut key).unwrap();
        random_bytes(&mut nonce).unwrap();
        assert_ne!(key, [0u8; 32]);

        let aad = b"item-id:sha256";
        let msg = b"quarantined payload bytes 1234567890";
        let (mut ct, mut tag) = aes256_gcm_encrypt(&key, &nonce, aad, msg).unwrap();
        assert_ne!(ct.as_slice(), msg);

        let pt = aes256_gcm_decrypt(&key, &nonce, aad, &ct, &tag).unwrap();
        assert_eq!(pt, msg);

        // Wrong AAD fails authentication.
        assert!(aes256_gcm_decrypt(&key, &nonce, b"wrong-aad", &ct, &tag).is_err());

        // Tampered ciphertext fails authentication.
        ct[0] ^= 0x01;
        assert!(aes256_gcm_decrypt(&key, &nonce, aad, &ct, &tag).is_err());
        ct[0] ^= 0x01;

        // Tampered tag fails authentication.
        tag[15] ^= 0x80;
        assert!(aes256_gcm_decrypt(&key, &nonce, aad, &ct, &tag).is_err());

        // Empty plaintext also authenticates cleanly.
        let (empty_ct, empty_tag) = aes256_gcm_encrypt(&key, &nonce, aad, b"").unwrap();
        assert!(empty_ct.is_empty());
        assert_eq!(
            aes256_gcm_decrypt(&key, &nonce, aad, &empty_ct, &empty_tag).unwrap(),
            b""
        );
    }

    #[test]
    fn open_read_locked_blocks_concurrent_writes_but_allows_reads() {
        let path = std::env::temp_dir().join(format!("hck-readlock-{}.bin", std::process::id()));
        std::fs::write(&path, b"hello").unwrap();
        {
            let _locked = open_read_locked(&path).unwrap();
            // Concurrent readers succeed.
            assert_eq!(std::fs::read(&path).unwrap(), b"hello");
            // Concurrent writers are denied while the lock is held.
            assert!(
                std::fs::OpenOptions::new()
                    .write(true)
                    .open(&path)
                    .and_then(|mut f| f.write_all(b"tamper"))
                    .is_err()
            );
        }
        let _ = std::fs::remove_file(&path);
    }
}
