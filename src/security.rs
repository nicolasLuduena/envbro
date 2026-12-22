//! The vault key, and how a passphrase protects it.
//!
//! A vault has one random [`VaultKey`], which encrypts every entry. The passphrase never encrypts
//! an entry: it only opens the [`SealedKey`], the form in which the vault key is stored.

use aes_gcm::{
    aead::{rand_core::RngCore, Aead, AeadCore, KeyInit, OsRng, Payload},
    Aes256Gcm, Nonce,
};
use anyhow::{anyhow, bail, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

const NONCE_LEN: usize = 12;
const SEALED_KEY_CONTEXT: &[u8] = b"envbro vault key";

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    OsRng.fill_bytes(&mut bytes);
    bytes
}

/// An AES-256-GCM key, wiped from memory when dropped.
pub struct VaultKey(Zeroizing<[u8; 32]>);

impl VaultKey {
    pub fn generate() -> Self {
        Self(Zeroizing::new(random_bytes()))
    }

    /// Returns [NONCE (12) | CIPHERTEXT + TAG]. Decrypting needs the same `context`, which is
    /// authenticated but not stored.
    pub fn encrypt(&self, data: &[u8], context: &[u8]) -> Result<Vec<u8>> {
        let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
        let payload = Payload {
            msg: data,
            aad: context,
        };
        let ciphertext = self
            .cipher()
            .encrypt(&nonce, payload)
            .map_err(|e| anyhow!("Encryption failure: {e}"))?;
        Ok([nonce.as_slice(), &ciphertext].concat())
    }

    pub fn decrypt(&self, data: &[u8], context: &[u8]) -> Result<Vec<u8>> {
        if data.len() < NONCE_LEN {
            bail!("Data too short to contain a nonce");
        }
        let (nonce, ciphertext) = data.split_at(NONCE_LEN);
        let payload = Payload {
            msg: ciphertext,
            aad: context,
        };
        self.cipher()
            .decrypt(Nonce::from_slice(nonce), payload)
            .map_err(|_| anyhow!("Decryption failed (wrong key or changed data)"))
    }

    fn cipher(&self) -> Aes256Gcm {
        Aes256Gcm::new(self.0.as_slice().into())
    }
}

/// The vault key encrypted with a passphrase, safe to store.
#[derive(Clone, Serialize, Deserialize)]
pub struct SealedKey {
    /// Stored, so that a vault still opens if the defaults change.
    argon2id: Argon2Cost,
    #[serde(with = "hex")]
    salt: [u8; 16],
    #[serde(with = "hex")]
    key: Vec<u8>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Argon2Cost {
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
}

impl SealedKey {
    pub fn seal(key: &VaultKey, passphrase: &SecretString) -> Result<Self> {
        let argon2id = Argon2Cost {
            memory_kib: Params::DEFAULT_M_COST,
            iterations: Params::DEFAULT_T_COST,
            parallelism: Params::DEFAULT_P_COST,
        };
        let salt = random_bytes();
        let sealed =
            derive_key(passphrase, &salt, &argon2id)?.encrypt(&*key.0, SEALED_KEY_CONTEXT)?;
        Ok(Self {
            argon2id,
            salt,
            key: sealed,
        })
    }

    pub fn open(&self, passphrase: &SecretString) -> Result<VaultKey> {
        let key = derive_key(passphrase, &self.salt, &self.argon2id)?
            .decrypt(&self.key, SEALED_KEY_CONTEXT)
            .map(Zeroizing::new)
            .map_err(|_| anyhow!("Wrong passphrase: it doesn't open this vault"))?;
        let mut bytes = Zeroizing::new([0u8; 32]);
        if key.len() != bytes.len() {
            bail!("The vault key has the wrong length");
        }
        bytes.copy_from_slice(&key);
        Ok(VaultKey(bytes))
    }
}

/// The key that seals the vault key.
fn derive_key(passphrase: &SecretString, salt: &[u8], cost: &Argon2Cost) -> Result<VaultKey> {
    let params = Params::new(cost.memory_kib, cost.iterations, cost.parallelism, Some(32))
        .map_err(|e| anyhow!("Invalid Argon2 parameters: {e}"))?;
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(passphrase.expose_secret().as_bytes(), salt, &mut *key)
        .map_err(|e| anyhow!("Argon2 error: {e}"))?;
    Ok(VaultKey(key))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_opens_only_with_its_key_and_context() {
        let key = VaultKey::generate();
        let encrypted = key.encrypt(b"secret data", b"here").unwrap();

        assert_eq!(key.decrypt(&encrypted, b"here").unwrap(), b"secret data");
        assert!(key.decrypt(&encrypted, b"there").is_err());
        assert!(VaultKey::generate().decrypt(&encrypted, b"here").is_err());
        assert!(key.decrypt(b"short", b"here").is_err());
    }

    #[test]
    fn sealed_key_opens_only_with_its_passphrase() {
        let key = VaultKey::generate();
        let encrypted = key.encrypt(b"secret data", b"").unwrap();
        let sealed = SealedKey::seal(&key, &SecretString::from("i'm batman")).unwrap();

        // Through its stored form, as a later envbro process sees it.
        let stored = serde_json::to_string(&sealed).unwrap();
        let sealed: SealedKey = serde_json::from_str(&stored).unwrap();

        let opened = sealed.open(&SecretString::from("i'm batman")).unwrap();
        assert_eq!(opened.decrypt(&encrypted, b"").unwrap(), b"secret data");
        assert!(sealed.open(&SecretString::from("i'm batmam")).is_err());
    }
}
