//! The vault key, and how a passphrase protects it.
//!
//! A vault has one random [`VaultKey`], which encrypts every entry. The passphrase never encrypts
//! an entry: it only opens a [`SealedKey`], the form in which the vault key is stored.

use aes_gcm::{
    aead::{rand_core::RngCore, Aead, AeadCore, AeadInPlace, KeyInit, OsRng, Payload},
    Aes256Gcm, Nonce, Tag,
};
use anyhow::{anyhow, bail, Context, Result};
use argon2::{Algorithm, Argon2, Block, Params, Version};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

const NONCE_LEN: usize = 12;
const KEY_LEN: usize = 32;
const TAG_LEN: usize = 16;
/// Far above any sensible cost, but low enough that a tampered vault can't exhaust the machine.
const MAX_MEMORY_KIB: u32 = 1024 * 1024;
const MAX_ITERATIONS: u32 = 64;
const MAX_PARALLELISM: u32 = 64;
const MAX_COST: u64 = MAX_MEMORY_KIB as u64 * MAX_ITERATIONS as u64;
const UNREASONABLE_COST: &str =
    "The vault asks for an unreasonable Argon2 cost, so it may have been tampered with";
/// Each one is an Argon2 run for a wrong passphrase. Together they may cost as much as one.
const MAX_SEALED_KEYS: usize = 8;
const SEALED_KEY_CONTEXT: &[u8] = b"envbro vault key, version 2";
/// In a version 1 vault anybody can change the names. With a context of its own, the key of a
/// newer vault doesn't open in a file that claims to be version 1.
const SEALED_KEY_CONTEXT_V1: &[u8] = b"envbro vault key";

const WRONG_PASSPHRASE: &str = "Wrong passphrase: it doesn't open this vault";

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    OsRng.fill_bytes(&mut bytes);
    bytes
}

/// An AES-256-GCM key. Its bytes are wiped when it is dropped, and so are the AES round keys after
/// each use. The authentication key derived from it is not: `polyval` can't do that on x86.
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

/// The vault key encrypted with a passphrase, safe to store. A vault can have several, and any of
/// their passphrases opens it.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct SealedKey {
    /// Stored, so that a vault still opens if the defaults change.
    argon2id: Argon2Cost,
    #[serde(with = "hex")]
    salt: [u8; 16],
    #[serde(with = "hex")]
    key: Vec<u8>,
    /// What a newer envbro says about it, kept as it is.
    #[serde(flatten)]
    other: serde_json::Map<String, serde_json::Value>,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
struct Argon2Cost {
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
}

impl Argon2Cost {
    fn total(&self) -> u64 {
        u64::from(self.memory_kib) * u64::from(self.iterations)
    }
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
            other: Default::default(),
        })
    }

    /// The vault key from the first of these that the passphrase opens.
    pub fn open_any(sealed: &[Self], passphrase: &SecretString) -> Result<VaultKey> {
        if sealed.len() > MAX_SEALED_KEYS {
            bail!("The vault has too many sealed keys, so it may have been tampered with");
        }
        let costs = sealed.iter().map(|sealed| sealed.argon2id.total());
        if costs.fold(0, u64::saturating_add) > MAX_COST {
            bail!(UNREASONABLE_COST);
        }
        for sealed in sealed {
            let sealing_key = derive_key(passphrase, &sealed.salt, &sealed.argon2id)?;
            if let Some(key) = sealed.open_with(&sealing_key, SEALED_KEY_CONTEXT)? {
                return Ok(key);
            }
        }
        bail!(WRONG_PASSPHRASE)
    }

    /// Opens the sealed key of a version 1 vault, and seals it as newer vaults have it.
    pub fn upgrade_v1(&self, passphrase: &SecretString) -> Result<(VaultKey, Self)> {
        let sealing_key = derive_key(passphrase, &self.salt, &self.argon2id)?;
        let key = self.open_with(&sealing_key, SEALED_KEY_CONTEXT_V1)?;
        let key = key.context(WRONG_PASSPHRASE)?;
        let sealed = Self {
            key: sealing_key.encrypt(&*key.0, SEALED_KEY_CONTEXT)?,
            ..self.clone()
        };
        Ok((key, sealed))
    }

    /// `None` if it is another passphrase.
    fn open_with(&self, sealing_key: &VaultKey, context: &[u8]) -> Result<Option<VaultKey>> {
        if self.key.len() != NONCE_LEN + KEY_LEN + TAG_LEN {
            bail!("The vault key has the wrong length");
        }
        let (nonce, rest) = self.key.split_at(NONCE_LEN);
        let (ciphertext, tag) = rest.split_at(KEY_LEN);
        // In place, so that the key never gets into other memory than the caller's stack.
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        key.copy_from_slice(ciphertext);
        let opened = sealing_key.cipher().decrypt_in_place_detached(
            Nonce::from_slice(nonce),
            context,
            &mut *key,
            Tag::from_slice(tag),
        );
        Ok(opened.is_ok().then_some(VaultKey(key)))
    }
}

/// The key that seals the vault key.
fn derive_key(passphrase: &SecretString, salt: &[u8], cost: &Argon2Cost) -> Result<VaultKey> {
    if cost.memory_kib > MAX_MEMORY_KIB
        || cost.iterations > MAX_ITERATIONS
        || cost.parallelism > MAX_PARALLELISM
    {
        bail!(UNREASONABLE_COST);
    }
    let params = Params::new(cost.memory_kib, cost.iterations, cost.parallelism, Some(32))
        .map_err(|e| anyhow!("Invalid Argon2 parameters: {e}"))?;
    let mut key = Zeroizing::new([0u8; 32]);
    // Our own memory, because Argon2 doesn't wipe what it allocates itself.
    let mut memory = Zeroizing::new(vec![Block::default(); params.block_count()]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into_with_memory(
            passphrase.expose_secret().as_bytes(),
            salt,
            &mut *key,
            memory.as_mut_slice(),
        )
        .map_err(|e| anyhow!("Argon2 error: {e}"))?;
    Ok(VaultKey(key))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::slice::from_ref;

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

        let right = SecretString::from("i'm batman");
        let opened = SealedKey::open_any(from_ref(&sealed), &right).unwrap();
        assert_eq!(opened.decrypt(&encrypted, b"").unwrap(), b"secret data");
        assert!(sealed.upgrade_v1(&right).is_err());
        assert!(SealedKey::open_any(from_ref(&sealed), &"i'm batmam".into()).is_err());
        assert!(SealedKey::open_any(&vec![sealed; 9], &right).is_err());
    }

    #[test]
    fn several_sealed_keys_may_not_cost_more_than_one() {
        let pass = SecretString::from("x");
        let mut sealed = SealedKey::seal(&VaultKey::generate(), &pass).unwrap();
        sealed.argon2id.memory_kib = MAX_MEMORY_KIB;
        sealed.argon2id.iterations = MAX_ITERATIONS / 2;
        let error = SealedKey::open_any(&vec![sealed; 3], &pass).err().unwrap();
        assert!(error.to_string().contains("Argon2 cost"), "{error}");
    }
}
