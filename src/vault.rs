//! The vault: a folder of encrypted files that several processes can use at once.
//!
//! ```text
//! vault.json      the sealed vault key and the encrypted index: which file holds which entry, and
//!                 what is known about its keys
//! entries/<id>    one encrypted env file each, never changed once written
//! lock            locked for the moment it takes to read or write an entry
//! ```
//!
//! `vault.json` is only ever replaced as a whole, and that is the moment a change happens: before
//! it the old entries are in place, after it the new ones. So with the lock held, any file in
//! `entries` that `vault.json` doesn't mention is a leftover, from a replaced or removed entry or
//! from an interrupted write.
//!
//! In version 1 the index had only names, which weren't encrypted. Unlocking such a vault upgrades
//! it.

use crate::env_file::{self, Variable};
use crate::escape::escape;
use crate::info::{InfoChange, KeyInfo};
use crate::name::Key;
use crate::security::{random_bytes, SealedKey, VaultKey};
use anyhow::{bail, Context, Result};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use tracing::{info, warn};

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

/// The content of `vault.json`.
#[derive(Serialize, Deserialize)]
struct VaultFile {
    version: u32,
    key: SealedKey,
    #[serde(with = "hex")]
    index: Vec<u8>,
}

/// The content of `vault.json` in version 1.
#[derive(Deserialize)]
struct VaultFileV1 {
    key: SealedKey,
    #[serde(flatten)]
    index: Index,
}

/// What `vault.json` gives without the passphrase.
struct LockedVault {
    key: SealedKey,
    index: LockedIndex,
}

enum LockedIndex {
    Encrypted(Vec<u8>),
    /// From version 1.
    Plain(Index),
}

#[derive(Default, Serialize, Deserialize)]
struct Index {
    // Project -> Env -> EntryRef
    projects: BTreeMap<String, BTreeMap<String, EntryRef>>,
}

#[derive(Clone, Serialize, Deserialize)]
struct EntryRef {
    filename: String,
    /// Name of the file in `entries`.
    id: String,
    #[serde(default)]
    keys: Keys,
}

/// The keys of an entry. Those from a version 1 vault have no info until somebody adds it.
pub type Keys = BTreeMap<Key, Option<KeyInfo>>;

#[derive(Debug, PartialEq)]
pub struct EnvFile {
    pub filename: String,
    pub content: Vec<u8>,
}

impl EnvFile {
    pub fn text(&self) -> Result<&str> {
        std::str::from_utf8(&self.content).context("The env file is not valid UTF-8")
    }
}

#[derive(Debug)]
pub struct StoredEntry {
    /// Changes each time the entry is stored.
    pub id: String,
    pub file: EnvFile,
}

/// The error, or its context, when what is stored for an entry is lost for good.
#[derive(Debug)]
pub struct LostEntry {
    name: String,
}

impl std::fmt::Display for LostEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "The stored data of {} is damaged or missing", self.name)
    }
}

/// What has to be stored for a change to go ahead. Another process may have changed it since the
/// user was shown something and asked to confirm.
#[derive(Clone, Copy)]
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

/// A vault with its key, which only the right passphrase gives.
pub struct UnlockedVault {
    vault: Vault,
    key: VaultKey,
    /// What `key` came from, to notice when the vault is no longer the same.
    sealed_key: SealedKey,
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

    pub fn unlock(&self, passphrase: &SecretString) -> Result<UnlockedVault> {
        let LockedVault { key, index } = self.load_existing()?;
        let unlocked = UnlockedVault {
            vault: self.clone(),
            key: key.open(passphrase)?,
            sealed_key: key,
        };
        if matches!(index, LockedIndex::Plain(_)) {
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

        let key = VaultKey::generate();
        let new = UnlockedVault {
            vault: self.clone(),
            sealed_key: SealedKey::seal(&key, passphrase)?,
            key,
        };
        create_private_dir(&self.root)?;
        let lock = self.lock_exclusive()?;
        if self.exists()? {
            // Another process was faster, so its passphrase counts.
            drop(lock);
            return self.unlock(passphrase);
        }
        new.save(&Index::default())?;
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

        let unreadable = || format!("{} is damaged", path.display());
        let Version { version } = serde_json::from_slice(&bytes).with_context(unreadable)?;
        let locked = match version {
            FORMAT_VERSION => serde_json::from_slice(&bytes).map(|file: VaultFile| LockedVault {
                key: file.key,
                index: LockedIndex::Encrypted(file.index),
            }),
            1 => serde_json::from_slice(&bytes).map(|file: VaultFileV1| LockedVault {
                key: file.key,
                index: LockedIndex::Plain(file.index),
            }),
            _ => bail!(
                "{} has format version {version}, but this envbro only knows versions up to \
                 {FORMAT_VERSION}. Try a newer envbro",
                path.display()
            ),
        };
        locked.map(Some).with_context(unreadable)
    }

    fn load_existing(&self) -> Result<LockedVault> {
        self.load()?
            .with_context(|| format!("There is no vault in {}", self.root.display()))
    }

    /// Replaces `vault.json` in one step. Needs the exclusive lock.
    fn save(&self, file: &VaultFile) -> Result<()> {
        let tmp = self.root.join(VAULT_TMP_FILE);
        match fs::remove_file(&tmp) {
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            removed => removed.context("Failed to remove the old vault.json.tmp")?,
        }
        write_new_file(&tmp, &serde_json::to_vec_pretty(file)?)
            .and_then(|()| fs::rename(&tmp, self.root.join(VAULT_FILE)))
            .and_then(|()| sync_dir(&self.root))
            .context("Failed to write vault.json")
    }

    /// Removes all files of entries, except those with these ids. Needs the exclusive lock.
    fn remove_leftovers(&self, used: &HashSet<&str>) -> Result<()> {
        let Some(dir) = self.entries_dir()? else {
            return Ok(());
        };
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
        let projects = self.load_index()?.projects.into_iter();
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
        let index = self.load_index()?;
        let Some(entry) = index.get(project, env) else {
            return Ok(None);
        };
        Ok(Some(StoredEntry {
            id: entry.id.clone(),
            file: self.read_entry(project, env, entry)?,
        }))
    }

    /// What is known about the keys of an entry, even if its values are lost.
    pub fn keys(&self, project: &str, env: &str) -> Result<Option<Keys>> {
        let _lock = self.vault.lock_shared()?;
        let index = self.load_index()?;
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
        self.update(|index| {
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

    /// Runs `change` on the index with other processes locked out, then removes leftovers.
    fn update(&self, change: impl FnOnce(&mut Index) -> Result<()>) -> Result<()> {
        let _lock = self.vault.lock_exclusive()?;
        let mut index = self.load_index()?;
        let result = change(&mut index).and_then(|()| self.save(&index));
        // Also after a failure, which may be about a full disk.
        if let Err(e) = self.remove_leftovers() {
            warn!("Failed to clean up the vault: {e:#}");
        }
        result
    }

    /// Needs the exclusive lock.
    fn remove_leftovers(&self) -> Result<()> {
        // Read again, because a failed save may or may not have replaced it.
        let index = self.load_index()?;
        let used = index.entries().map(|entry| entry.id.as_str()).collect();
        self.vault.remove_leftovers(&used)
    }

    /// Needs a lock.
    fn load_index(&self) -> Result<Index> {
        let LockedVault { key, index } = self.vault.load_existing()?;
        // An entry encrypted with the key of another vault could never be opened.
        if key != self.sealed_key {
            bail!("The vault was replaced since it was unlocked, so nothing was done. Try again");
        }
        let damaged = || format!("{} is damaged", self.vault.root.join(VAULT_FILE).display());
        let (mut index, upgrade) = match index {
            LockedIndex::Plain(index) => (index, true),
            LockedIndex::Encrypted(index) => {
                let json = self.key.decrypt(&index, INDEX_CONTEXT);
                let index = serde_json::from_slice(&json.with_context(damaged)?);
                (index.with_context(damaged)?, false)
            }
        };
        // They become file names.
        if !index.entries().all(|entry| is_entry_id(&entry.id)) {
            bail!(damaged());
        }
        if upgrade {
            self.add_keys(&mut index);
        }
        Ok(index)
    }

    /// Finds out which keys the entries of a version 1 vault have.
    fn add_keys(&self, index: &mut Index) {
        for (project, envs) in &mut index.projects {
            for (env, entry) in envs {
                let file = self.read_entry(project, env, entry);
                match file.and_then(|file| env_file::parse(file.text()?)) {
                    Ok(variables) => {
                        entry.keys = variables.into_iter().map(|v| (v.key, None)).collect();
                    }
                    // The entry itself still works as before, as far as it did.
                    Err(e) => warn!(
                        "`envbro find` won't know the keys of {}/{}: {e:#}",
                        escape(project),
                        escape(env)
                    ),
                }
            }
        }
    }

    /// Needs the exclusive lock.
    fn save(&self, index: &Index) -> Result<()> {
        self.vault.save(&VaultFile {
            version: FORMAT_VERSION,
            key: self.sealed_key.clone(),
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
        let path = self.vault.root.join(ENTRIES_DIR).join(id);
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
        for Variable { key, .. } in env_file::parse(file.text()?)? {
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

        let id = hex::encode(random_bytes::<16>());
        let encrypted = self
            .key
            .encrypt(&file.content, &entry_context(project, env, &file.filename)?)?;
        let dir = self.vault.root.join(ENTRIES_DIR);
        if self.vault.entries_dir()?.is_none() {
            create_private_dir(&dir)?;
        }
        write_new_file(&dir.join(&id), &encrypted)
            .and_then(|()| sync_dir(&dir))
            .context("Failed to write the entry")?;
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
}

/// Ties the encrypted content to its names: an entry whose file was swapped with another one no
/// longer opens, nor do names that somebody changed in a version 1 vault. An older file of the same entry still does, because nothing
/// in the folder can prove which one is the latest.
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

/// Makes new and renamed files in `dir` survive a power loss.
fn sync_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}
