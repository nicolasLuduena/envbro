//! The vault key, and how a passphrase and a recovery key protect it.
//!
//! A vault has one random [`VaultKey`], which encrypts every entry. The passphrase never encrypts
//! an entry: it only opens a [`SealedKey`], the form in which the vault key is stored. The recovery
//! key opens another one of them.

use crate::recovery::RecoveryKey;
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
/// With a context of its own, a recovery key doesn't work as a passphrase, nor the other way round.
const RECOVERY_CONTEXT: &[u8] = b"envbro vault key for the recovery key";
const MARK_CONTEXT: &str = "envbro recovery key";

const WRONG_PASSPHRASE: &str = "Wrong passphrase: it doesn't open this vault";
const WRONG_RECOVERY_KEY: &str = "This recovery key doesn't open this vault";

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

/// What a person can open a vault with.
#[derive(Clone, Copy)]
pub enum Secret<'a> {
    Passphrase(&'a SecretString),
    RecoveryKey(&'a RecoveryKey),
}

impl Secret<'_> {
    fn bytes(&self) -> &[u8] {
        match self {
            Self::Passphrase(passphrase) => passphrase.expose_secret().as_bytes(),
            Self::RecoveryKey(key) => key.as_bytes(),
        }
    }

    fn context(&self) -> &'static [u8] {
        match self {
            Self::Passphrase(_) => SEALED_KEY_CONTEXT,
            Self::RecoveryKey(_) => RECOVERY_CONTEXT,
        }
    }

    fn wrong(&self) -> &'static str {
        match self {
            Self::Passphrase(_) => WRONG_PASSPHRASE,
            Self::RecoveryKey(_) => WRONG_RECOVERY_KEY,
        }
    }
}

/// The vault key encrypted with a passphrase or a recovery key, safe to store.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct SealedKey {
    /// Stored, so that a vault still opens if the defaults change.
    argon2id: Argon2Cost,
    #[serde(with = "hex")]
    salt: [u8; 16],
    #[serde(with = "hex")]
    key: Vec<u8>,
    /// Only the one of the recovery key has this mark. Anybody can write to the file, so it counts
    /// only if it is the one that [`SealedKeys::mark`] makes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    recovery: Option<String>,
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
    pub fn seal(key: &VaultKey, secret: Secret<'_>) -> Result<Self> {
        let argon2id = Argon2Cost {
            memory_kib: Params::DEFAULT_M_COST,
            iterations: Params::DEFAULT_T_COST,
            parallelism: Params::DEFAULT_P_COST,
        };
        let salt = random_bytes();
        let sealed = derive_key(secret, &salt, &argon2id)?.encrypt(&*key.0, secret.context())?;
        Ok(Self {
            argon2id,
            salt,
            key: sealed,
            recovery: None,
            other: Default::default(),
        })
    }

    /// As [`Self::seal`], but keeps what a newer envbro says about this one.
    pub fn seal_again(&self, key: &VaultKey, secret: Secret<'_>) -> Result<Self> {
        Ok(Self {
            other: self.other.clone(),
            ..Self::seal(key, secret)?
        })
    }

    /// Opens the sealed key of a version 1 vault, and seals it as newer vaults have it.
    pub fn upgrade_v1(&self, passphrase: &SecretString) -> Result<(VaultKey, Self)> {
        let secret = Secret::Passphrase(passphrase);
        let sealing_key = derive_key(secret, &self.salt, &self.argon2id)?;
        let key = self.open_with(&sealing_key, SEALED_KEY_CONTEXT_V1)?;
        let key = key.context(WRONG_PASSPHRASE)?;
        let sealed = Self {
            key: sealing_key.encrypt(&*key.0, SEALED_KEY_CONTEXT)?,
            ..self.clone()
        };
        Ok((key, sealed))
    }

    /// `None` if it is another passphrase or recovery key.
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

/// All sealed keys of a vault. Any of them gives the vault key.
///
/// What envbro writes is the one of the passphrase, and after it the one of the recovery key if there
/// is any. But somebody else may have changed the file, so opening goes by what is typed and never by
/// the marks, and [`Self::recovery_key`] is for what may stay when the passphrase changes.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SealedKeys(Vec<SealedKey>);

impl SealedKeys {
    /// These, and no others.
    pub fn new(
        key: &VaultKey,
        passphrase: SealedKey,
        recovery_key: Option<SealedKey>,
    ) -> Result<Self> {
        let mut all = Self(vec![passphrase]);
        if let Some(recovery_key) = recovery_key {
            all.0.push(recovery_key);
            let mark = key.encrypt(&[], &all.mark(&all.0[1])?)?;
            all.0[1].recovery = Some(hex::encode(mark));
        }
        Ok(all)
    }

    /// The vault key, and the first one of these that the secret opens.
    pub fn open(&self, secret: Secret<'_>) -> Result<(VaultKey, &SealedKey)> {
        if self.0.len() > MAX_SEALED_KEYS {
            bail!("The vault has too many sealed keys, so it may have been tampered with");
        }
        let costs = self.0.iter().map(|sealed| sealed.argon2id.total());
        if costs.fold(0, u64::saturating_add) > MAX_COST {
            bail!(UNREASONABLE_COST);
        }
        for sealed in &self.0 {
            let sealing_key = derive_key(secret, &sealed.salt, &sealed.argon2id)?;
            if let Some(key) = sealed.open_with(&sealing_key, secret.context())? {
                return Ok((key, sealed));
            }
        }
        bail!(secret.wrong())
    }

    /// Whether one of these may be of a recovery key. Without the vault key, that isn't certain.
    pub fn may_have_recovery_key(&self) -> bool {
        self.0.len() > 1 || self.0.iter().any(|sealed| sealed.recovery.is_some())
    }

    /// The one of the recovery key, if these are the sealed keys that envbro has written together.
    pub fn recovery_key(&self, key: &VaultKey) -> Option<&SealedKey> {
        self.0.iter().find(|sealed| {
            let mark = sealed.recovery.as_ref().and_then(|m| hex::decode(m).ok());
            let context = self.mark(sealed);
            matches!((mark, context), (Some(m), Ok(c)) if key.decrypt(&m, &c).is_ok())
        })
    }

    /// What the mark of the recovery key says, as the context of an empty text that is encrypted with
    /// the vault key. So nobody without that key can pass the sealed key of an old passphrase off as
    /// this one, or add one to the others or exchange it.
    fn mark(&self, recovery_key: &SealedKey) -> Result<Vec<u8>> {
        let content = |sealed: &SealedKey| {
            let SealedKey {
                argon2id: cost,
                salt,
                key,
                ..
            } = sealed;
            let cost = (cost.memory_kib, cost.iterations, cost.parallelism);
            (cost, hex::encode(salt), hex::encode(key))
        };
        let all: Vec<_> = self.0.iter().map(content).collect();
        Ok(serde_json::to_vec(&(
            MARK_CONTEXT,
            content(recovery_key),
            all,
        ))?)
    }
}

/// The key that seals the vault key.
fn derive_key(secret: Secret<'_>, salt: &[u8], cost: &Argon2Cost) -> Result<VaultKey> {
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
        .hash_password_into_with_memory(secret.bytes(), salt, &mut *key, memory.as_mut_slice())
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

    fn stored(keys: &SealedKeys) -> SealedKeys {
        serde_json::from_str(&serde_json::to_string(keys).unwrap()).unwrap()
    }

    #[test]
    fn sealed_key_opens_only_with_its_passphrase() {
        let key = VaultKey::generate();
        let encrypted = key.encrypt(b"secret data", b"").unwrap();
        let right = SecretString::from("i'm batman");
        let sealed = SealedKey::seal(&key, Secret::Passphrase(&right)).unwrap();
        assert!(sealed.upgrade_v1(&right).is_err());

        // Through its stored form, as a later envbro process sees it.
        let keys = stored(&SealedKeys::new(&key, sealed.clone(), None).unwrap());
        let (opened, _) = keys.open(Secret::Passphrase(&right)).unwrap();
        assert_eq!(opened.decrypt(&encrypted, b"").unwrap(), b"secret data");
        let wrong = SecretString::from("i'm batmam");
        assert!(keys.open(Secret::Passphrase(&wrong)).is_err());
        let too_many = SealedKeys(vec![sealed; 9]);
        assert!(too_many.open(Secret::Passphrase(&right)).is_err());
    }

    #[test]
    fn several_sealed_keys_may_not_cost_more_than_one() {
        let pass = SecretString::from("x");
        let mut sealed = SealedKey::seal(&VaultKey::generate(), Secret::Passphrase(&pass)).unwrap();
        sealed.argon2id.memory_kib = MAX_MEMORY_KIB;
        sealed.argon2id.iterations = MAX_ITERATIONS / 2;
        let keys = SealedKeys(vec![sealed; 3]);
        let error = keys.open(Secret::Passphrase(&pass)).err().unwrap();
        assert!(error.to_string().contains("Argon2 cost"), "{error}");
    }

    #[test]
    fn a_recovery_key_and_a_passphrase_are_never_mixed_up() {
        let key = VaultKey::generate();
        let code = RecoveryKey::generate();
        let same = SecretString::from(std::str::from_utf8(code.as_bytes()).unwrap());
        for (seal, other) in [
            (Secret::RecoveryKey(&code), Secret::Passphrase(&same)),
            (Secret::Passphrase(&same), Secret::RecoveryKey(&code)),
        ] {
            let keys = SealedKeys(vec![SealedKey::seal(&key, seal).unwrap()]);
            assert!(keys.open(seal).is_ok());
            assert!(keys.open(other).is_err());
        }
    }

    /// Whoever can write to the file can also have an older one.
    #[test]
    fn only_the_latest_recovery_key_is_genuine() {
        let key = VaultKey::generate();
        let pass = SecretString::from("x");
        let passphrase = || SealedKey::seal(&key, Secret::Passphrase(&pass)).unwrap();
        let recovery = || {
            let code = RecoveryKey::generate();
            SealedKey::seal(&key, Secret::RecoveryKey(&code)).unwrap()
        };
        let new = |pass, recovery| stored(&SealedKeys::new(&key, pass, Some(recovery)).unwrap());

        let old = new(passphrase(), recovery());
        let latest = new(passphrase(), recovery());
        let genuine = latest.recovery_key(&key);
        assert!(genuine == Some(&latest.0[1]));
        assert!(latest.recovery_key(&VaultKey::generate()).is_none());

        let marked = |sealed: &SealedKey, mark: &SealedKey| SealedKey {
            recovery: mark.recovery.clone(),
            ..sealed.clone()
        };
        let [old_pass, old_recovery] = &old.0[..] else {
            panic!()
        };
        let [pass, recovery] = &latest.0[..] else {
            panic!()
        };
        for (what, keys) in [
            ("old one", vec![pass, old_recovery]),
            ("old one added", vec![pass, recovery, old_recovery]),
            ("old passphrase added", vec![pass, recovery, old_pass]),
            ("other mark", vec![pass, &marked(recovery, old_recovery)]),
            (
                "old one, new mark",
                vec![pass, &marked(old_recovery, recovery)],
            ),
            ("no mark", vec![pass, &marked(recovery, pass)]),
        ] {
            let keys = SealedKeys(keys.into_iter().cloned().collect());
            assert!(keys.recovery_key(&key).is_none(), "{what}");
            assert!(keys.may_have_recovery_key(), "{what}");
        }
        let both = SealedKeys(vec![marked(pass, recovery), recovery.clone()]);
        assert!(both.recovery_key(&key) == Some(recovery));
    }
}
