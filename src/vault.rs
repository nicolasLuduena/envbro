//! The vault: a folder of encrypted files that several processes can use at once.
//!
//! ```text
//! vault.json      the vault key, sealed for the passphrase and for the recovery key if there is
//!                 one, and the encrypted index: which file holds which entry, and what is
//!                 known about its keys
//! entries/<id>    one encrypted env file each, never changed once written
//! lock            locked for the moment it takes to read or write an entry
//! ```
//!
//! `vault.json` is only ever replaced as a whole, and that is the moment a change happens: before
//! it the old entries are in place, after it the new ones. So with the lock held, any file in
//! `entries` that `vault.json` doesn't mention is a leftover, from a replaced or removed entry or
//! from an interrupted write.
//!
//! A new vault key is no exception. All entries are first written again as new files, so replacing
//! `vault.json` is also the moment at which the old key and the old files are out of use.
//!
//! In version 1 the index had only names, which weren't encrypted. Unlocking such a vault upgrades
//! it. Nothing proves that those names are genuine, so a vault can't go back to version 1: its key
//! is sealed in another way since.

use crate::env_file::{self, Variable};
use crate::escape::{escape, tell};
use crate::info::{InfoChange, KeyInfo};
use crate::name::{Key, Name};
use crate::recovery::RecoveryKey;
use crate::security::{random_bytes, SealedKey, SealedKeys, Secret, VaultKey};
use anyhow::{anyhow, bail, Context, Error, Result};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use tracing::{info, warn};
use zeroize::Zeroizing;

const VAULT_FILE: &str = "vault.json";
const VAULT_TMP_FILE: &str = "vault.json.tmp";
const ENTRIES_DIR: &str = "entries";
const LOCK_FILE: &str = "lock";
/// Where envbro kept its data when it was built on Iroh.
const IROH_DATA_DIR: &str = "iroh-data";
const FORMAT_VERSION: u32 = 2;
const INDEX_CONTEXT: &[u8] = b"envbro index";
/// What `set` writes when the entry didn't come from a file.
const DEFAULT_FILENAME: &str = ".env";
pub const NO_RECOVERY_KEY: &str = "This vault has no recovery key, so only the passphrase opens it";

/// The content of `vault.json`. Saving would drop anything that this envbro doesn't know, here and
/// in the index, so it refuses a vault that has such a thing.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct VaultFile {
    version: u32,
    keys: SealedKeys,
    #[serde(with = "hex")]
    index: Vec<u8>,
}

/// The content of `vault.json` in version 1.
#[derive(Deserialize)]
struct VaultFileV1 {
    key: SealedKey,
    projects: BTreeMap<String, BTreeMap<String, EntryRefV1>>,
}

/// Has no keys. If there seem to be some, somebody without the passphrase wrote them.
#[derive(Deserialize)]
struct EntryRefV1 {
    filename: String,
    id: String,
}

/// What `vault.json` gives without the passphrase.
enum LockedVault {
    Current(VaultFile),
    V1(VaultFileV1),
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Index {
    // Project -> Env -> EntryRef
    projects: BTreeMap<String, BTreeMap<String, EntryRef>>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EntryRef {
    filename: String,
    /// Name of the file in `entries`.
    id: String,
    /// Empty as well if the entry isn't an env file or was damaged when the vault was upgraded.
    keys: Keys,
}

/// What is known after `vault.json` was replaced.
enum Saved {
    /// It stays that way, whatever happens.
    ForGood,
    /// After a power loss, the old one may be back, and needs the files that belong to it.
    UntilPowerLoss(Error),
}

/// `vault.json` with the vault key.
struct OpenedIndex {
    index: Index,
    /// To save with it. Another process may have changed them since this one unlocked the vault.
    sealed_keys: SealedKeys,
    /// Entries of a version 1 vault whose keys may only become known later.
    unread: Vec<Unread>,
    /// The files of genuine entries of a version 1 vault whose names aren't valid any more.
    misnamed: Vec<PathBuf>,
}

struct Unread {
    project: String,
    env: String,
    /// If not, somebody may have made it up, and the entry isn't in the index.
    has_valid_name: bool,
    error: Error,
}

/// The keys of an entry. Those from a version 1 vault have no info until somebody adds it.
pub type Keys = BTreeMap<Key, Option<KeyInfo>>;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct EnvFile {
    pub filename: String,
    #[serde(with = "hex")]
    pub content: Vec<u8>,
}

impl EnvFile {
    pub fn text(&self) -> Result<&str> {
        std::str::from_utf8(&self.content).context("The env file is not valid UTF-8")
    }

    /// Fails if it has lines that aren't `KEY=value`.
    pub fn variables(&self) -> Result<Vec<Variable>> {
        env_file::parse(self.text()?)
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct StoredEntry {
    /// Changes each time the entry is stored.
    pub id: String,
    pub file: EnvFile,
}

/// The error, or its context, when what is stored for an entry is lost for good.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LostEntry {
    name: String,
}

impl std::fmt::Display for LostEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "The stored data of {} is damaged or missing", self.name)
    }
}

/// The error when the vault has another key than it had when it was unlocked.
#[derive(Debug)]
pub struct Replaced;

impl std::fmt::Display for Replaced {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("The vault was replaced since it was unlocked, so nothing was done. Try again")
    }
}

impl std::error::Error for Replaced {}

/// The error when the vault is from a newer envbro.
#[derive(Debug)]
pub struct Newer {
    path: PathBuf,
    version: u32,
}

impl std::fmt::Display for Newer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} has format version {}, but this envbro only knows versions up to \
             {FORMAT_VERSION}. Try a newer envbro",
            self.path.display(),
            self.version
        )
    }
}

impl std::error::Error for Newer {}

/// What has to be stored for a change to go ahead. Another process may have changed it since the
/// user was shown something and asked to confirm.
#[derive(Clone, Copy, Serialize, Deserialize)]
pub enum Expect<'a> {
    Anything,
    Nothing,
    /// The entry with this id.
    Entry(&'a str),
}

/// A vault without its key, which gives away nothing but how many entries it has and their size.
#[derive(Clone)]
pub struct Vault {
    root: PathBuf,
}

/// A vault with its key, which only the right passphrase or recovery key gives.
pub struct UnlockedVault {
    vault: Vault,
    key: VaultKey,
    /// As `vault.json` had them, or as it will have them after the upgrade.
    sealed_keys: SealedKeys,
    /// The one of these that gave `key`.
    opened: SealedKey,
    /// Whether that is the one of the recovery key.
    is_recovered: bool,
    /// What `key` came from if the vault had version 1.
    v1_key: Option<SealedKey>,
}

impl Vault {
    /// The vault in `ENVBRO_ROOT`, or else in `~/.envbro`.
    pub fn from_env() -> Result<Self> {
        if let Some(root) = std::env::var_os("ENVBRO_ROOT").filter(|root| !root.is_empty()) {
            return Ok(Self::at(root));
        }
        let home = dirs::home_dir().context("Could not find home directory")?;
        Ok(Self::at(home.join(".envbro")))
    }

    pub fn at(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn exists(&self) -> Result<bool> {
        Ok(self.load()?.is_some())
    }

    /// What to tell the user if this folder holds a vault from when envbro was built on Iroh.
    pub fn old_vault_notice(&self) -> Option<String> {
        self.root.join(IROH_DATA_DIR).exists().then(|| {
            format!(
                "{} holds a vault from an older envbro, which this version can't open. \
                 Register its env files again with `envbro register`. The old files (iroh-data \
                 and manifest.json, which lists the environments) are left as they are: delete \
                 them once you don't need them",
                self.root.display()
            )
        })
    }

    /// Whether there may be a recovery key. Only the vault key could tell for certain.
    pub fn may_have_recovery_key(&self) -> Result<bool> {
        Ok(match self.load_existing()? {
            LockedVault::Current(file) => file.keys.may_have_recovery_key(),
            LockedVault::V1(_) => false,
        })
    }

    pub fn unlock(&self, passphrase: &SecretString) -> Result<UnlockedVault> {
        self.unlock_with(Secret::Passphrase(passphrase))
    }

    pub fn unlock_with(&self, secret: Secret<'_>) -> Result<UnlockedVault> {
        let (key, sealed_keys, opened, v1_key) = match (self.load_existing()?, secret) {
            (LockedVault::Current(VaultFile { keys, .. }), _) => {
                let (key, opened) = keys.open(secret)?;
                let opened = opened.clone();
                (key, keys, opened, None)
            }
            (LockedVault::V1(VaultFileV1 { key: sealed, .. }), Secret::Passphrase(passphrase)) => {
                let (key, upgraded) = sealed.upgrade_v1(passphrase)?;
                let sealed_keys = SealedKeys::new(&key, upgraded.clone(), None)?;
                (key, sealed_keys, upgraded, Some(sealed))
            }
            (LockedVault::V1(_), Secret::RecoveryKey(_)) => bail!(NO_RECOVERY_KEY),
        };
        let unlocked = UnlockedVault {
            vault: self.clone(),
            key,
            sealed_keys,
            opened,
            is_recovered: matches!(secret, Secret::RecoveryKey(_)),
            v1_key,
        };
        if unlocked.v1_key.is_some() {
            // Any change saves the vault in the current version.
            match unlocked.update(|_| Ok(())) {
                Ok(()) => info!(
                    "Encrypted the names in this vault. Older versions of envbro can't open it now"
                ),
                // It may be read-only.
                Err(e) => warn!("Failed to encrypt the names in this vault: {e:#}"),
            }
        }
        Ok(unlocked)
    }

    /// Unlocks the vault, or creates it with this passphrase if there is none.
    pub fn unlock_or_create(&self, passphrase: &SecretString) -> Result<UnlockedVault> {
        if self.exists()? {
            return self.unlock(passphrase);
        }
        if passphrase.expose_secret().is_empty() {
            bail!("A new vault needs a passphrase, and this one is empty");
        }

        let new = UnlockedVault::with_new_key(self, passphrase, None)?;
        create_private_dir(&self.root)?;
        let lock = self.lock_exclusive()?;
        if self.exists()? {
            // Another process was faster, so its passphrase counts.
            drop(lock);
            return self.unlock(passphrase);
        }
        if let Saved::UntilPowerLoss(e) = new.save(&Index::default(), new.sealed_keys.clone())? {
            return Err(e);
        }
        info!("Created a new vault in {}", self.root.display());
        Ok(new)
    }

    fn load(&self) -> Result<Option<LockedVault>> {
        #[derive(Deserialize)]
        struct Version {
            version: u32,
        }

        let path = self.root.join(VAULT_FILE);
        // Checked first: `entries` is only ever created after `vault.json`, maybe right now.
        let has_entries = self.root.join(ENTRIES_DIR).exists();
        let bytes = match read_file(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                // Without the key in vault.json these are lost. Starting over would delete them.
                if has_entries {
                    bail!(
                        "{} is missing, and the entries next to it can't be opened without it. \
                         Restore the whole folder from a copy. Don't restore only an older \
                         vault.json: envbro would delete the entries it doesn't list",
                        path.display()
                    );
                }
                return Ok(None);
            }
            Err(e) => {
                return Err(e).with_context(|| format!("Failed to read {}", path.display()));
            }
        };

        let unreadable = |e: serde_json::Error| {
            // Not `e` itself: it may quote what somebody without the passphrase has written.
            let (line, column) = (e.line(), e.column());
            anyhow!("It has something unexpected at line {line}, column {column}")
                .context(format!("{} is damaged", path.display()))
        };
        let Version { version } = serde_json::from_slice(&bytes).map_err(unreadable)?;
        let locked = match version {
            FORMAT_VERSION => serde_json::from_slice(&bytes).map(LockedVault::Current),
            1 => serde_json::from_slice(&bytes).map(LockedVault::V1),
            _ => bail!(Newer { path, version }),
        };
        locked.map(Some).map_err(unreadable)
    }

    fn load_existing(&self) -> Result<LockedVault> {
        self.load()?
            .with_context(|| format!("There is no vault in {}", self.root.display()))
    }

    /// Replaces `vault.json` in one step, or fails and leaves it as it was. Needs the exclusive lock.
    fn save(&self, file: &VaultFile) -> Result<Saved> {
        let path = self.root.join(VAULT_FILE);
        let tmp = self.root.join(VAULT_TMP_FILE);
        let bytes = serde_json::to_vec_pretty(file)?;
        match fs::remove_file(&tmp) {
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            removed => removed.context("Failed to remove the old vault.json.tmp")?,
        }
        let written = write_new_file(&tmp, &bytes)
            .and_then(|()| fs::rename(&tmp, &path))
            .and_then(|()| sync_dir(&self.root));
        let Err(e) = written else {
            return Ok(Saved::ForGood);
        };
        // If it is still there, it may have a sealed key that the user will never hear of.
        let _ = fs::remove_file(&tmp);
        let e = Error::from(e).context("Failed to write vault.json");
        // Not by which step failed: over a network, a rename may fail and be done all the same.
        match read_file(&path) {
            Ok(now) if now == bytes => Ok(Saved::UntilPowerLoss(e)),
            _ => Err(e),
        }
    }

    /// Removes all files of entries, except those with these ids. Needs the exclusive lock.
    fn remove_leftovers(&self, used: &HashSet<&str>) -> Result<()> {
        let Some(dir) = self.entries_dir()? else {
            return Ok(());
        };
        // After a power loss, an older `vault.json` that needs these files must not be back.
        sync_dir(&self.root)?;
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let name = entry.file_name();
            // Anything else isn't envbro's.
            let Some(id) = name.to_str().filter(|name| is_entry_id(name)) else {
                continue;
            };
            if used.contains(id) {
                continue;
            }
            if let Err(e) = fs::remove_file(entry.path()) {
                warn!("Failed to remove {}: {e}", entry.path().display());
            }
        }
        Ok(())
    }

    /// The `entries` folder if there is one. Never a symlink, because envbro deletes files in it.
    fn entries_dir(&self) -> Result<Option<PathBuf>> {
        let dir = self.root.join(ENTRIES_DIR);
        match fs::symlink_metadata(&dir) {
            Ok(meta) if meta.is_dir() => Ok(Some(dir)),
            Ok(_) => bail!("{} is not a folder", dir.display()),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("Failed to read {}", dir.display())),
        }
    }

    fn lock_exclusive(&self) -> Result<File> {
        let file = self.open_lock_file(private_options().create(true))?;
        file.lock().context("Failed to lock the vault")?;
        Ok(file)
    }

    /// Works in a read-only vault too.
    fn lock_shared(&self) -> Result<File> {
        let file = if self.root.join(LOCK_FILE).exists() {
            self.open_lock_file(OpenOptions::new().read(true))?
        } else {
            self.open_lock_file(private_options().create(true))?
        };
        file.lock_shared().context("Failed to lock the vault")?;
        Ok(file)
    }

    fn open_lock_file(&self, options: &OpenOptions) -> Result<File> {
        let path = self.root.join(LOCK_FILE);
        // Following a symlink could create a file elsewhere, and opening a pipe could hang.
        if fs::symlink_metadata(&path).is_ok_and(|meta| !meta.is_file()) {
            bail!("{} is not a regular file", path.display());
        }
        options
            .open(&path)
            .with_context(|| format!("Failed to open {}", path.display()))
    }
}

impl Index {
    fn entries(&self) -> impl Iterator<Item = &EntryRef> {
        self.projects.values().flat_map(|envs| envs.values())
    }

    fn get(&self, project: &str, env: &str) -> Option<&EntryRef> {
        self.projects.get(project)?.get(env)
    }

    fn named_entries(&mut self) -> impl Iterator<Item = (&str, &str, &mut EntryRef)> {
        self.projects.iter_mut().flat_map(|(project, envs)| {
            let envs = envs.iter_mut();
            envs.map(move |(env, entry)| (project.as_str(), env.as_str(), entry))
        })
    }

    fn check(&self, project: &str, env: &str, expect: Expect<'_>) -> Result<()> {
        let as_expected = match (expect, self.get(project, env)) {
            (Expect::Anything, _) | (Expect::Nothing, None) => true,
            (Expect::Entry(id), Some(entry)) => entry.id == id,
            _ => false,
        };
        if !as_expected {
            bail!("Another process changed {project}/{env} in the meantime, so nothing was done. Try again");
        }
        Ok(())
    }
}

impl UnlockedVault {
    /// Projects, their environments, and the keys in those. Reads no values.
    pub fn list(&self) -> Result<BTreeMap<String, BTreeMap<String, Keys>>> {
        let _lock = self.vault.lock_shared()?;
        let projects = self.load_index()?.index.projects.into_iter();
        Ok(projects
            .map(|(project, envs)| {
                let envs = envs.into_iter().map(|(env, entry)| (env, entry.keys));
                (project, envs.collect())
            })
            .collect())
    }

    pub fn get(&self, project: &str, env: &str) -> Result<Option<StoredEntry>> {
        // So that a writer can't remove the entry between the two reads.
        let _lock = self.vault.lock_shared()?;
        let index = self.load_index()?.index;
        let Some(entry) = index.get(project, env) else {
            return Ok(None);
        };
        Ok(Some(StoredEntry {
            id: entry.id.clone(),
            file: self.read_entry(project, env, entry)?,
        }))
    }

    /// Fails if what is stored for an entry can't be read.
    pub fn check(&self, project: &str, env: &str) -> Result<()> {
        self.get(project, env).map(|_| ())
    }

    /// Fails as well if it has lines that aren't `KEY=value`.
    pub fn check_env_file(&self, project: &str, env: &str) -> Result<()> {
        let stored = self.get(project, env)?;
        stored.map_or(Ok(()), |stored| stored.file.variables().map(|_| ()))
    }

    /// What is known about the keys of an entry, even if its values are lost.
    pub fn keys(&self, project: &str, env: &str) -> Result<Option<Keys>> {
        let _lock = self.vault.lock_shared()?;
        let index = self.load_index()?.index;
        Ok(index.get(project, env).map(|entry| entry.keys.clone()))
    }

    /// Stores a whole env file. Each key needs a description in `changes`, unless the entry
    /// already has the key. Keys that the file no longer has are forgotten.
    pub fn put(
        &self,
        project: &str,
        env: &str,
        env_file: &EnvFile,
        changes: &BTreeMap<Key, InfoChange>,
        expect: Expect<'_>,
    ) -> Result<()> {
        self.update(|index| {
            index.check(project, env, expect)?;
            self.write_entry(index, project, env, env_file, changes)
        })
    }

    /// Stores one key, next to the ones that the entry has.
    pub fn put_key(
        &self,
        project: &str,
        env: &str,
        key: &Key,
        value: &str,
        change: InfoChange,
        replace: bool,
    ) -> Result<()> {
        self.update(|index| {
            let old = match index.get(project, env) {
                Some(entry) => self.read_entry(project, env, entry)?,
                None => EnvFile {
                    filename: DEFAULT_FILENAME.into(),
                    content: vec![],
                },
            };
            let text = old.text()?;
            if !replace && env_file::parse(text)?.iter().any(|v| v.key == *key) {
                bail!("{project}/{env} already has a value for {key}");
            }
            let new = EnvFile {
                content: env_file::with_variable(text, key, value)?.into(),
                filename: old.filename,
            };
            let changes = BTreeMap::from([(key.clone(), change)]);
            self.write_entry(index, project, env, &new, &changes)
        })
    }

    /// Changes what is known about a key, but not its value.
    pub fn describe(&self, project: &str, env: &str, key: &Key, change: &InfoChange) -> Result<()> {
        self.update(|index| {
            let envs = index.projects.get_mut(project);
            let entry = envs.and_then(|envs| envs.get_mut(env));
            let entry = entry.context("Environment not found")?;
            let info = entry.keys.get_mut(key);
            let info = info.with_context(|| format!("{project}/{env} has no key {key}"))?;
            *info = Some(change.apply(info.as_ref())?);
            Ok(())
        })
    }

    pub fn delete(&self, project: &str, env: &str, expect: Expect<'_>) -> Result<()> {
        self.update_giving_up(Some((project, env)), |index| {
            index.check(project, env, expect)?;
            let envs = index.projects.get_mut(project);
            let Some(envs) = envs.filter(|envs| envs.contains_key(env)) else {
                bail!("Environment not found");
            };
            envs.remove(env);
            if envs.is_empty() {
                index.projects.remove(project);
            }
            Ok(())
        })
    }

    /// As [`Vault::may_have_recovery_key`]. Goes by what the vault had when it was unlocked, and so
    /// does every change of who can open it.
    pub fn may_have_recovery_key(&self) -> bool {
        self.sealed_keys.may_have_recovery_key()
    }

    /// Whether there is one for certain. If there only may be one, something else than envbro has
    /// changed `vault.json`, and [`Self::change_passphrase`] doesn't keep it.
    pub fn has_recovery_key(&self) -> bool {
        self.recovery_key().is_some()
    }

    fn recovery_key(&self) -> Option<&SealedKey> {
        if self.is_recovered {
            // The user has just typed it.
            return Some(&self.opened);
        }
        self.sealed_keys.recovery_key(&self.key)
    }

    /// Fails if [`Self::change_passphrase`] and [`Self::change_recovery_key`] would, as far as that
    /// can be known before the user answers questions.
    pub fn check_changeable(&self) -> Result<()> {
        let _lock = self.vault.lock_shared()?;
        self.load_to_change_keys().map(|_| ())
    }

    /// As [`Self::check_changeable`], but for [`Self::change_vault_key`], which has to read all entries.
    pub fn check_readable(&self) -> Result<()> {
        let _lock = self.vault.lock_shared()?;
        let mut index = self.load_to_change_keys()?;
        for (project, env, entry) in index.named_entries() {
            self.read_entry_to_encrypt(project, env, entry)?;
        }
        Ok(())
    }

    /// From then on only the new passphrase opens the vault, and the recovery key if there is one.
    /// Processes that have unlocked the vault before can still use it.
    pub fn change_passphrase(&self, new: &SecretString) -> Result<()> {
        let passphrase = SealedKey::seal(&self.key, Secret::Passphrase(new))?;
        let recovery_key = self.recovery_key().cloned();
        self.change_keys(SealedKeys::new(&self.key, passphrase, recovery_key)?)
    }

    /// From then on only this recovery key opens the vault, and the passphrase that it was unlocked
    /// with.
    pub fn change_recovery_key(&self, new: &RecoveryKey) -> Result<()> {
        let recovery_key = SealedKey::seal(&self.key, Secret::RecoveryKey(new))?;
        let passphrase = self.opened.clone();
        self.change_keys(SealedKeys::new(&self.key, passphrase, Some(recovery_key))?)
    }

    /// Whether the vault opened with this passphrase when it was unlocked.
    pub fn has_passphrase(&self, passphrase: &SecretString) -> bool {
        self.sealed_keys
            .open(Secret::Passphrase(passphrase))
            .is_ok()
    }

    fn change_keys(&self, sealed_keys: SealedKeys) -> Result<()> {
        let _lock = self.vault.lock_exclusive()?;
        let index = self.load_to_change_keys()?;
        match self.save(&index, sealed_keys)? {
            Saved::ForGood => self.clean_up(),
            Saved::UntilPowerLoss(e) => warn_about_power_loss(&e),
        }
        Ok(())
    }

    /// Encrypts everything again with a new vault key, which only this passphrase and this recovery
    /// key open. Processes that have unlocked the vault before can't use it any more.
    pub fn change_vault_key(
        &self,
        passphrase: &SecretString,
        recovery_key: Option<&RecoveryKey>,
    ) -> Result<()> {
        let new = UnlockedVault::with_new_key(&self.vault, passphrase, recovery_key)?;
        let _lock = self.vault.lock_exclusive()?;
        let index = self.load_to_change_keys()?;
        // An interrupted attempt may have left as much as the vault has.
        self.clean_up();
        match self.encrypt_again(index, &new) {
            Ok(Saved::ForGood) => new.clean_up(),
            Ok(Saved::UntilPowerLoss(e)) => warn_about_power_loss(&e),
            Err(e) => {
                self.clean_up();
                return Err(e);
            }
        }
        Ok(())
    }

    /// Needs the exclusive lock.
    fn encrypt_again(&self, mut index: Index, new: &UnlockedVault) -> Result<Saved> {
        for (project, env, entry) in index.named_entries() {
            let content = self.read_entry_to_encrypt(project, env, entry)?;
            entry.id = new.write_file(project, env, &entry.filename, &content)?;
        }
        new.save(&index, new.sealed_keys.clone())
    }

    fn read_entry_to_encrypt(
        &self,
        project: &str,
        env: &str,
        entry: &EntryRef,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let file = self.read_entry(project, env, entry).with_context(|| {
            let (project, env) = (escape(project), escape(env));
            format!(
                "Nothing was changed, because {project}/{env} can't be read. Restore its file from \
                 a copy of the vault, or give it up with `envbro rm --force {project} {env}`"
            )
        })?;
        Ok(Zeroizing::new(file.content))
    }

    /// The index, if nobody has changed who can open the vault since this process has unlocked it.
    /// Needs a lock.
    fn load_to_change_keys(&self) -> Result<Index> {
        let OpenedIndex {
            index,
            sealed_keys,
            unread,
            misnamed,
        } = self.load_index()?;
        check_nothing_is_lost(None, unread, &misnamed)?;
        if sealed_keys != self.sealed_keys {
            bail!(
                "Another process changed the passphrase or the recovery key in the meantime, so \
                 nothing was done. Try again"
            );
        }
        Ok(index)
    }

    fn with_new_key(
        vault: &Vault,
        passphrase: &SecretString,
        recovery_key: Option<&RecoveryKey>,
    ) -> Result<Self> {
        let key = VaultKey::generate();
        let opened = SealedKey::seal(&key, Secret::Passphrase(passphrase))?;
        let recovery_key = recovery_key
            .map(|code| SealedKey::seal(&key, Secret::RecoveryKey(code)))
            .transpose()?;
        Ok(Self {
            vault: vault.clone(),
            sealed_keys: SealedKeys::new(&key, opened.clone(), recovery_key)?,
            key,
            opened,
            is_recovered: false,
            v1_key: None,
        })
    }

    /// Runs `change` on the index with other processes locked out, then removes leftovers.
    fn update(&self, change: impl FnOnce(&mut Index) -> Result<()>) -> Result<()> {
        self.update_giving_up(None, change)
    }

    /// As `update`, but the content of this entry may be lost.
    fn update_giving_up(
        &self,
        entry: Option<(&str, &str)>,
        change: impl FnOnce(&mut Index) -> Result<()>,
    ) -> Result<()> {
        let _lock = self.vault.lock_exclusive()?;
        let OpenedIndex {
            mut index,
            sealed_keys,
            unread,
            misnamed,
        } = self.load_index()?;
        // Before `change`, which may write a file.
        check_nothing_is_lost(entry, unread, &misnamed)?;
        let saved = change(&mut index).and_then(|()| self.save(&index, sealed_keys));
        if let Ok(Saved::UntilPowerLoss(e)) = saved {
            return Err(e);
        }
        // Also after a failure, which may be about a full disk.
        self.clean_up();
        saved.map(|_| ())
    }

    /// Needs the exclusive lock.
    fn clean_up(&self) {
        if let Err(e) = self.remove_leftovers() {
            warn!("Failed to clean up the vault: {e:#}");
        }
    }

    /// Needs the exclusive lock.
    fn remove_leftovers(&self) -> Result<()> {
        // Read again, because a failed save may or may not have replaced it.
        if matches!(self.vault.load_existing()?, LockedVault::V1(_)) {
            // Its index may lack entries that `vault.json` has. The next change that is saved
            // upgrades the vault and cleans up.
            return Ok(());
        }
        let index = self.load_index()?.index;
        let used = index.entries().map(|entry| entry.id.as_str()).collect();
        self.vault.remove_leftovers(&used)
    }

    /// Needs a lock.
    fn load_index(&self) -> Result<OpenedIndex> {
        let damaged = || format!("{} is damaged", self.vault.root.join(VAULT_FILE).display());
        Ok(match self.vault.load_existing()? {
            LockedVault::Current(VaultFile { keys, index, .. }) => {
                let json = match self.key.decrypt(&index, INDEX_CONTEXT) {
                    Err(e) if keys == self.sealed_keys => Err(e).with_context(damaged)?,
                    // An entry encrypted with the key of another vault could never be opened.
                    decrypted => decrypted.context(Replaced)?,
                };
                let mut index: Index = serde_json::from_slice(&json).with_context(damaged)?;
                for (project, envs) in &mut index.projects {
                    let envs = envs.iter_mut();
                    // The file may be back since the upgrade.
                    for (env, entry) in envs.filter(|(_, entry)| entry.keys.is_empty()) {
                        entry.keys = self.read_keys(project, env, entry).unwrap_or_default();
                    }
                }
                OpenedIndex {
                    index,
                    sealed_keys: keys,
                    unread: vec![],
                    misnamed: vec![],
                }
            }
            LockedVault::V1(file) if Some(&file.key) == self.v1_key.as_ref() => {
                let mut entries = file.projects.values().flat_map(|envs| envs.values());
                // They become file names.
                if !entries.all(|entry| is_entry_id(&entry.id)) {
                    bail!(damaged());
                }
                self.convert_v1(file)
            }
            LockedVault::V1(_) => bail!(Replaced),
        })
    }

    /// Finds out which keys the entries have. The names may be made up, but then the entries don't
    /// open. Invalid ones could be messages to an agent, so only genuine ones get any further.
    fn convert_v1(&self, file: VaultFileV1) -> OpenedIndex {
        let mut index = Index::default();
        let mut unread = vec![];
        let mut misnamed = vec![];
        for (project, envs) in file.projects {
            for (env, EntryRefV1 { filename, id }) in envs {
                let mut entry = EntryRef {
                    filename,
                    id,
                    keys: Keys::new(),
                };
                let has_valid_name = project.parse::<Name>().is_ok() && env.parse::<Name>().is_ok();
                match self.read_keys(&project, &env, &entry) {
                    Ok(keys) => {
                        entry.keys = keys;
                        if !has_valid_name {
                            misnamed.push(self.entry_path(&entry.id));
                        }
                    }
                    Err(e) if e.is::<LostEntry>() => {
                        if !has_valid_name {
                            let id = &entry.id;
                            warn!("Ignored entry {id}, which has an invalid name and doesn't open");
                            continue;
                        }
                    }
                    Err(error) => {
                        unread.push(Unread {
                            project: project.clone(),
                            env: env.clone(),
                            has_valid_name,
                            error,
                        });
                        if !has_valid_name {
                            continue;
                        }
                    }
                }
                let envs = index.projects.entry(project.clone()).or_default();
                envs.insert(env, entry);
            }
        }
        OpenedIndex {
            index,
            sealed_keys: self.sealed_keys.clone(),
            unread,
            misnamed,
        }
    }

    fn entry_path(&self, id: &str) -> PathBuf {
        self.vault.root.join(ENTRIES_DIR).join(id)
    }

    /// The keys that the file of an entry has. None if it isn't an env file, which was possible in
    /// a version 1 vault. Needs a lock.
    fn read_keys(&self, project: &str, env: &str, entry: &EntryRef) -> Result<Keys> {
        let file = self.read_entry(project, env, entry)?;
        let variables = file.variables().unwrap_or_default();
        Ok(variables.into_iter().map(|v| (v.key, None)).collect())
    }

    /// Needs the exclusive lock.
    fn save(&self, index: &Index, sealed_keys: SealedKeys) -> Result<Saved> {
        self.vault.save(&VaultFile {
            version: FORMAT_VERSION,
            keys: sealed_keys,
            index: self
                .key
                .encrypt(&serde_json::to_vec(index)?, INDEX_CONTEXT)?,
        })
    }

    /// Needs a lock.
    fn read_entry(&self, project: &str, env: &str, entry: &EntryRef) -> Result<EnvFile> {
        let EntryRef { filename, id, .. } = entry;
        let lost = || LostEntry {
            name: format!("{}/{}", escape(project), escape(env)),
        };
        self.vault.entries_dir()?;
        let path = self.entry_path(id);
        let encrypted = match read_file(&path) {
            Err(e) if e.kind() == ErrorKind::NotFound => Err(e).with_context(lost)?,
            read => read.with_context(|| format!("Failed to read {}", path.display()))?,
        };
        let content = self
            .key
            .decrypt(&encrypted, &entry_context(project, env, filename)?)
            .with_context(lost)?;
        Ok(EnvFile {
            filename: filename.clone(),
            content,
        })
    }

    /// Writes the entry to a new file and adds that to the index. Needs the exclusive lock.
    fn write_entry(
        &self,
        index: &mut Index,
        project: &str,
        env: &str,
        file: &EnvFile,
        changes: &BTreeMap<Key, InfoChange>,
    ) -> Result<()> {
        let old = index.get(project, env).map(|entry| &entry.keys);
        let mut keys = Keys::new();
        for Variable { key, .. } in file.variables()? {
            let old = old.and_then(|keys| keys.get(&key));
            let info = match (changes.get(&key), old) {
                (None, Some(info)) => info.clone(),
                (change, old) => {
                    let change = change.unwrap_or(&InfoChange::default()).clone();
                    let info = change.apply(old.and_then(Option::as_ref));
                    Some(info.with_context(|| format!("Can't store {key}"))?)
                }
            };
            keys.insert(key, info);
        }

        let id = self.write_file(project, env, &file.filename, &file.content)?;
        let envs = index.projects.entry(project.to_owned()).or_default();
        envs.insert(
            env.to_owned(),
            EntryRef {
                filename: file.filename.clone(),
                id,
                keys,
            },
        );
        Ok(())
    }

    /// Returns the id of the new file. Needs the exclusive lock.
    fn write_file(
        &self,
        project: &str,
        env: &str,
        filename: &str,
        content: &[u8],
    ) -> Result<String> {
        let id = hex::encode(random_bytes::<16>());
        let context = entry_context(project, env, filename)?;
        let encrypted = self.key.encrypt(content, &context)?;
        let dir = self.vault.root.join(ENTRIES_DIR);
        if self.vault.entries_dir()?.is_none() {
            create_private_dir(&dir)?;
        }
        write_new_file(&dir.join(&id), &encrypted)
            .and_then(|()| sync_dir(&dir))
            .context("Failed to write the entry")?;
        Ok(id)
    }
}

/// Fails if saving the index of a version 1 vault would lose something other than the entry
/// `given_up`. The error names files, and no entries: somebody without the passphrase may have made
/// those up.
fn check_nothing_is_lost(
    given_up: Option<(&str, &str)>,
    mut unread: Vec<Unread>,
    misnamed: &[PathBuf],
) -> Result<()> {
    unread.retain(|u| !u.has_valid_name || given_up != Some((&u.project, &u.env)));
    if !unread.is_empty() {
        let errors: Vec<_> = unread.iter().map(|u| format!("{:#}", u.error)).collect();
        bail!(
            "Nothing was changed, because this vault is from an older envbro and some of its \
             files can't be read. Make them readable, or delete them to give up what they hold: {}",
            errors.join("; ")
        );
    }
    if !misnamed.is_empty() {
        let files: Vec<_> = misnamed.iter().map(|f| f.display().to_string()).collect();
        bail!(
            "Nothing was changed, because this vault is from an older envbro and has entries with \
             names that aren't valid any more. Use the older envbro to register them under \
             another name and to remove them under the old one. `envbro list` shows the names, \
             and these are the files: {}",
            files.join("; ")
        );
    }
    Ok(())
}

/// Ties the encrypted content to its names: an entry whose file was swapped with another one no
/// longer opens, nor do names that somebody changed in a version 1 vault. An older file of the same
/// entry still does, because nothing in the folder can prove which one is the latest.
fn entry_context(project: &str, env: &str, filename: &str) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(&(
        "envbro entry",
        project,
        env,
        filename,
    ))?)
}

fn is_entry_id(name: &str) -> bool {
    name.len() == 32 && name.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Reads a regular file. Reading a pipe or a device might never end.
fn read_file(path: &Path) -> std::io::Result<Vec<u8>> {
    if !fs::metadata(path)?.is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    fs::read(path)
}

/// For writing. A file that gets created is for its owner only.
fn private_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.write(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
}

/// Never writes through a symlink or into a file that is already there.
fn write_new_file(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let mut file = private_options().create_new(true).open(path)?;
    file.write_all(data)?;
    file.sync_all()
}

fn create_private_dir(path: &Path) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder
        .create(path)
        .with_context(|| format!("Failed to create {}", path.display()))
}

/// The user has to know which passphrase works now. Not a log message, which `RUST_LOG` could hide.
fn warn_about_power_loss(e: &Error) {
    tell(&format!(
        "Warning: the change is done, but a power loss could undo it now, so keep the old \
         passphrase and recovery key for a while: {e:#}"
    ));
}

/// Makes new and renamed files in `dir` survive a power loss, as far as the file system can do that.
#[cfg(unix)]
fn sync_dir(dir: &Path) -> std::io::Result<()> {
    // How systems say that it can't. To fail then would be to fail always.
    const UNSUPPORTED: [i32; 5] = [
        libc::EINVAL,
        libc::ENOSYS,
        libc::ENOTSUP,
        libc::EOPNOTSUPP,
        libc::ENOTTY,
    ];
    match File::open(dir)?.sync_all() {
        Err(e) if e.raw_os_error().is_some_and(|e| UNSUPPORTED.contains(&e)) => Ok(()),
        synced => synced,
    }
}

#[cfg(not(unix))]
fn sync_dir(_: &Path) -> std::io::Result<()> {
    Ok(())
}
