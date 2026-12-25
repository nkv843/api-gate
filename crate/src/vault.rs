use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use zeroize::{Zeroize, Zeroizing};

use crate::dpapi;

const VAULT_VERSION: u32 = 2;
const VAULT_ALG: &str = "aes-256-gcm";
const VAULT_KDF: &str = "argon2id";
const ARGON2_M_COST_KIB: u32 = 65_536; // 64 MiB
const ARGON2_T_COST: u32 = 3;
const ARGON2_P_COST: u32 = 1;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const KEY_LEN: usize = 32;

#[derive(Debug)]
pub enum VaultError {
    NotFound(String),
    WrongPassphrase,
    Dpapi(String),
    Corrupted(String),
    Io(String),
}

impl std::fmt::Display for VaultError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound(msg) => write!(f, "{msg}"),
            Self::WrongPassphrase => write!(f, "Incorrect vault passphrase."),
            Self::Dpapi(msg) => write!(f, "{msg}"),
            Self::Corrupted(msg) => write!(f, "{msg}"),
            Self::Io(msg) => write!(f, "{msg}"),
        }
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct VaultData {
    pub tokens: BTreeMap<String, String>,
}

impl Drop for VaultData {
    fn drop(&mut self) {
        for value in self.tokens.values_mut() {
            value.zeroize();
        }
        self.tokens.clear();
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct VaultEnvelope {
    v: u32,
    alg: String,
    kdf: String,
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
    salt_b64: String,
    nonce_b64: String,
    ct_b64: String,
}

fn build_aad(env: &VaultEnvelope) -> String {
    format!(
        "api-gate:v{}:{}:{}:{}:{}:{}:{}",
        env.v, env.alg, env.kdf, env.m_cost, env.t_cost, env.p_cost, env.salt_b64
    )
}

fn derive_key(
    passphrase: &str,
    salt: &[u8],
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<Zeroizing<[u8; KEY_LEN]>, VaultError> {
    let params = Params::new(m_cost, t_cost, p_cost, Some(KEY_LEN))
        .map_err(|err| VaultError::Corrupted(format!("Invalid Argon2id parameters: {err}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, key.as_mut())
        .map_err(|err| VaultError::Corrupted(format!("Argon2id derivation failed: {err}")))?;
    Ok(key)
}

pub fn save_vault(path: &Path, data: &VaultData, passphrase: &str) -> Result<(), VaultError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|err| VaultError::Io(format!("Failed to create vault directory: {err}")))?;
    }

    let mut salt = [0u8; SALT_LEN];
    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce_bytes);

    let salt_b64 = B64.encode(salt);
    let nonce_b64 = B64.encode(nonce_bytes);
    let key = derive_key(
        passphrase,
        &salt,
        ARGON2_M_COST_KIB,
        ARGON2_T_COST,
        ARGON2_P_COST,
    )?;

    let plaintext = Zeroizing::new(
        serde_json::to_vec(data)
            .map_err(|err| VaultError::Corrupted(format!("Failed to serialize vault: {err}")))?,
    );

    let mut envelope = VaultEnvelope {
        v: VAULT_VERSION,
        alg: VAULT_ALG.to_string(),
        kdf: VAULT_KDF.to_string(),
        m_cost: ARGON2_M_COST_KIB,
        t_cost: ARGON2_T_COST,
        p_cost: ARGON2_P_COST,
        salt_b64,
        nonce_b64,
        ct_b64: String::new(),
    };
    let aad = build_aad(&envelope);

    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key.as_ref()));
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext.as_slice(),
                aad: aad.as_bytes(),
            },
        )
        .map_err(|err| VaultError::Corrupted(format!("AES-256-GCM encryption failed: {err}")))?;

    envelope.ct_b64 = B64.encode(&ciphertext);

    let envelope_bytes = Zeroizing::new(
        serde_json::to_vec(&envelope)
            .map_err(|err| VaultError::Corrupted(format!("Failed to serialize envelope: {err}")))?,
    );

    let dpapi_blob = dpapi::protect(&envelope_bytes).map_err(VaultError::Dpapi)?;

    let tmp_path = path.with_extension("enc.tmp");
    {
        let mut file = File::create(&tmp_path)
            .map_err(|err| VaultError::Io(format!("Failed to create temp vault file: {err}")))?;
        file.write_all(&dpapi_blob)
            .map_err(|err| VaultError::Io(format!("Failed to write temp vault file: {err}")))?;
        file.sync_all()
            .map_err(|err| VaultError::Io(format!("Failed to sync temp vault file: {err}")))?;
    }

    fs::rename(&tmp_path, path)
        .map_err(|err| VaultError::Io(format!("Failed to atomically replace vault file: {err}")))?;

    Ok(())
}

pub fn load_vault(path: &Path, passphrase: &str) -> Result<VaultData, VaultError> {
    if !path.exists() {
        return Err(VaultError::NotFound(format!(
            "Vault not found at {}",
            path.display()
        )));
    }

    let raw_blob = fs::read(path)
        .map_err(|err| VaultError::Io(format!("Failed to read vault file: {err}")))?;

    let envelope_bytes = dpapi::unprotect(&raw_blob).map_err(VaultError::Dpapi)?;
    let envelope: VaultEnvelope = serde_json::from_slice(&envelope_bytes).map_err(|err| {
        VaultError::Corrupted(format!("Corrupted vault envelope JSON: {err}"))
    })?;

    if envelope.v != VAULT_VERSION || envelope.alg != VAULT_ALG || envelope.kdf != VAULT_KDF {
        return Err(VaultError::Corrupted(
            "Unsupported vault version or algorithm.".to_string(),
        ));
    }

    let salt = B64
        .decode(&envelope.salt_b64)
        .map_err(|err| VaultError::Corrupted(format!("Invalid vault salt encoding: {err}")))?;
    let nonce_bytes = B64
        .decode(&envelope.nonce_b64)
        .map_err(|err| VaultError::Corrupted(format!("Invalid vault nonce encoding: {err}")))?;
    if nonce_bytes.len() != NONCE_LEN {
        return Err(VaultError::Corrupted(
            "Invalid vault nonce length.".to_string(),
        ));
    }
    let ciphertext = B64
        .decode(&envelope.ct_b64)
        .map_err(|err| VaultError::Corrupted(format!("Invalid vault ciphertext encoding: {err}")))?;

    let aad = build_aad(&envelope);
    let key = derive_key(
        passphrase,
        &salt,
        envelope.m_cost,
        envelope.t_cost,
        envelope.p_cost,
    )?;

    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key.as_ref()));
    let nonce = Nonce::from_slice(&nonce_bytes);
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ciphertext.as_slice(),
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| VaultError::WrongPassphrase)?,
    );

    let data: VaultData = serde_json::from_slice(&plaintext).map_err(|err| {
        VaultError::Corrupted(format!("Decrypted vault JSON is invalid: {err}"))
    })?;

    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_vault_path(name: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("api-gate-test-{name}-{nanos}.enc"))
    }

    #[test]
    fn vault_roundtrip_and_wrong_passphrase() {
        let path = temp_vault_path("roundtrip");
        let mut data = VaultData::default();
        data.tokens
            .insert("cloudflare".to_string(), "cf_super_secret_token_123".to_string());

        save_vault(&path, &data, "correct-pass-42").expect("save_vault should succeed");

        let wrong = load_vault(&path, "wrong-pass");
        assert!(matches!(wrong, Err(VaultError::WrongPassphrase)));

        let loaded = load_vault(&path, "correct-pass-42").expect("load_vault should succeed");
        assert_eq!(
            loaded.tokens.get("cloudflare").map(String::as_str),
            Some("cf_super_secret_token_123")
        );

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn dpapi_unwrap_alone_exposes_no_plaintext_token() {
        let path = temp_vault_path("dpapi-only");
        let mut data = VaultData::default();
        data.tokens
            .insert("polar".to_string(), "polar_live_secret_987654".to_string());

        save_vault(&path, &data, "vault-secret-pin").expect("save_vault should succeed");

        let raw = fs::read(&path).expect("read vault.enc");
        let dpapi_unwrapped = dpapi::unprotect(&raw).expect("same-user DPAPI unwrap");
        let unwrapped_str = String::from_utf8_lossy(&dpapi_unwrapped);

        assert!(!unwrapped_str.contains("polar_live_secret_987654"));
        assert!(unwrapped_str.contains("argon2id"));
        assert!(unwrapped_str.contains("aes-256-gcm"));

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn save_rotates_salt_and_nonce_every_write() {
        let path = temp_vault_path("rotate-nonce");
        let mut data = VaultData::default();
        data.tokens.insert("github".to_string(), "ghp_abc".to_string());

        save_vault(&path, &data, "pw1234").expect("first save");
        let env1: VaultEnvelope =
            serde_json::from_slice(&dpapi::unprotect(&fs::read(&path).unwrap()).unwrap()).unwrap();

        save_vault(&path, &data, "pw1234").expect("second save");
        let env2: VaultEnvelope =
            serde_json::from_slice(&dpapi::unprotect(&fs::read(&path).unwrap()).unwrap()).unwrap();

        assert_ne!(env1.salt_b64, env2.salt_b64);
        assert_ne!(env1.nonce_b64, env2.nonce_b64);

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn aad_detects_kdf_parameter_tampering() {
        let path = temp_vault_path("aad-tamper");
        let mut data = VaultData::default();
        data.tokens.insert("resend".to_string(), "re_secret".to_string());

        save_vault(&path, &data, "pw1234").expect("save");
        let raw = fs::read(&path).unwrap();
        let mut env: VaultEnvelope =
            serde_json::from_slice(&dpapi::unprotect(&raw).unwrap()).unwrap();
        env.t_cost = 1;
        let tampered_dpapi = dpapi::protect(&serde_json::to_vec(&env).unwrap()).unwrap();
        fs::write(&path, tampered_dpapi).unwrap();

        let res = load_vault(&path, "pw1234");
        assert!(matches!(res, Err(VaultError::WrongPassphrase)));

        let _ = fs::remove_file(&path);
    }
}
