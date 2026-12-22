//! The vault: a folder of encrypted files that several processes can use at once.
//!
//! ```text
//! vault.json      the sealed vault key, and which file holds which entry
//! entries/<id>    one encrypted env file each, never changed once written
//! lock            locked for the moment it takes to read or write an entry
//! ```
//!
//! `vault.json` is only ever replaced as a whole, and that is the moment a change happens: before
//! it the old entries are in place, after it the new ones. So with the lock held, any file in
//! `entries` that `vault.json` doesn't mention is a leftover, from a replaced or removed entry or
//! from an interrupted write.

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
const FORMAT_VERSION: u32 = 1;

/// The content of `vault.json`.
#[derive(Serialize, Deserialize)]
struct VaultFile {
    version: u32,
    key: SealedKey,
    // Project -> Env -> EntryRef
    projects: BTreeMap<String, BTreeMap<String, EntryRef>>,
}

#[derive(Clone, Serialize, Deserialize)]
struct EntryRef {
    filename: String,
    /// Name of the file in `entries`.
    id: String,
}

#[derive(Debug, PartialEq)]
pub struct EnvFile {
    pub filename: String,
    pub content: Vec<u8>,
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

/// A vault without its key: only names can be read.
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

    /// Environment names by project.
    pub fn list(&self) -> Result<BTreeMap<String, Vec<String>>> {
        let projects = self.load()?.map(|file| file.projects).unwrap_or_default();
        Ok(projects
            .into_iter()
            .map(|(project, envs)| (project, envs.into_keys().collect()))
            .collect())
    }

    pub fn unlock(&self, passphrase: &SecretString) -> Result<UnlockedVault> {
        let file = self.load_existing()?;
        Ok(UnlockedVault {
            vault: self.clone(),
            key: file.key.open(passphrase)?,
            sealed_key: file.key,
        })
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
        let file = VaultFile {
            version: FORMAT_VERSION,
            key: SealedKey::seal(&key, passphrase)?,
            projects: BTreeMap::new(),
        };
        create_private_dir(&self.root)?;
        let lock = self.lock_exclusive()?;
        if self.exists()? {
            // Another process was faster, so its passphrase counts.
            drop(lock);
            return self.unlock(passphrase);
        }
        self.save(&file)?;
        info!("Created a new vault in {}", self.root.display());

        Ok(UnlockedVault {
            vault: self.clone(),
            key,
            sealed_key: file.key,
        })
    }

    fn load(&self) -> Result<Option<VaultFile>> {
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
        if version != FORMAT_VERSION {
            bail!(
                "{} has format version {version}, but this envbro only knows {FORMAT_VERSION}. \
                 Try a newer envbro",
                path.display()
            );
        }
        let file: VaultFile = serde_json::from_slice(&bytes).with_context(unreadable)?;
        // They become file names.
        if !file.entries().all(|entry| is_entry_id(&entry.id)) {
            bail!(unreadable());
        }
        Ok(Some(file))
    }

    fn load_existing(&self) -> Result<VaultFile> {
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

    /// Needs the exclusive lock.
    fn remove_leftovers(&self) -> Result<()> {
        // Read again, because a failed save may or may not have replaced it.
        let file = self.load_existing()?;
        let used: HashSet<&str> = file.entries().map(|entry| entry.id.as_str()).collect();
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

impl VaultFile {
    fn entries(&self) -> impl Iterator<Item = &EntryRef> {
        self.projects.values().flat_map(|envs| envs.values())
    }

    fn check(&self, project: &str, env: &str, expect: Expect<'_>) -> Result<()> {
        let stored = self.projects.get(project).and_then(|envs| envs.get(env));
        let as_expected = match (expect, stored) {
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
    pub fn get(&self, project: &str, env: &str) -> Result<Option<StoredEntry>> {
        let lost = || LostEntry {
            name: format!("{project}/{env}"),
        };
        let (EntryRef { filename, id }, encrypted) = {
            // So that a writer can't remove the entry between the two reads.
            let _lock = self.vault.lock_shared()?;
            let mut file = self.load_same_vault()?;
            let Some(entry) = file
                .projects
                .get_mut(project)
                .and_then(|envs| envs.remove(env))
            else {
                return Ok(None);
            };
            self.vault.entries_dir()?;
            let path = self.vault.root.join(ENTRIES_DIR).join(&entry.id);
            let encrypted = match read_file(&path) {
                Err(e) if e.kind() == ErrorKind::NotFound => Err(e).with_context(lost)?,
                read => read.with_context(|| format!("Failed to read {}", path.display()))?,
            };
            (entry, encrypted)
        };
        let content = self
            .key
            .decrypt(&encrypted, &entry_context(project, env, &filename)?)
            .with_context(lost)?;
        Ok(Some(StoredEntry {
            id,
            file: EnvFile { filename, content },
        }))
    }

    pub fn put(
        &self,
        project: &str,
        env: &str,
        env_file: &EnvFile,
        expect: Expect<'_>,
    ) -> Result<()> {
        let EnvFile { filename, content } = env_file;
        let encrypted = self
            .key
            .encrypt(content, &entry_context(project, env, filename)?)?;

        self.update(|file| {
            file.check(project, env, expect)?;
            let id = hex::encode(random_bytes::<16>());
            let dir = self.vault.root.join(ENTRIES_DIR);
            if self.vault.entries_dir()?.is_none() {
                create_private_dir(&dir)?;
            }
            write_new_file(&dir.join(&id), &encrypted)
                .and_then(|()| sync_dir(&dir))
                .context("Failed to write the entry")?;
            file.projects.entry(project.to_owned()).or_default().insert(
                env.to_owned(),
                EntryRef {
                    filename: filename.clone(),
                    id,
                },
            );
            Ok(())
        })
    }

    pub fn delete(&self, project: &str, env: &str, expect: Expect<'_>) -> Result<()> {
        self.update(|file| {
            file.check(project, env, expect)?;
            let envs = file.projects.get_mut(project);
            let Some(envs) = envs.filter(|envs| envs.contains_key(env)) else {
                bail!("Environment not found");
            };
            envs.remove(env);
            if envs.is_empty() {
                file.projects.remove(project);
            }
            Ok(())
        })
    }

    /// Runs `change` on `vault.json` with other processes locked out, then removes leftovers.
    fn update(&self, change: impl FnOnce(&mut VaultFile) -> Result<()>) -> Result<()> {
        let _lock = self.vault.lock_exclusive()?;
        let mut file = self.load_same_vault()?;
        let result = change(&mut file).and_then(|()| self.vault.save(&file));
        // Also after a failure, which may be about a full disk.
        if let Err(e) = self.vault.remove_leftovers() {
            warn!("Failed to clean up the vault: {e:#}");
        }
        result
    }

    /// An entry encrypted with the key of another vault could never be opened.
    fn load_same_vault(&self) -> Result<VaultFile> {
        let file = self.vault.load_existing()?;
        if file.key != self.sealed_key {
            bail!("The vault was replaced since it was unlocked, so nothing was done. Try again");
        }
        Ok(file)
    }
}

/// Ties the encrypted content to its names, which are stored unencrypted: an entry whose names or
/// file were swapped no longer opens. An older file of the same entry still does, because nothing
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
