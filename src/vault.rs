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

/// A stored env file.
#[derive(Debug, PartialEq)]
pub struct EnvFile {
    pub filename: String,
    pub content: Vec<u8>,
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
}

impl Vault {
    /// The vault in `ENVBRO_ROOT`, or else in `~/.envbro`.
    pub fn from_env() -> Result<Self> {
        if let Ok(root) = std::env::var("ENVBRO_ROOT") {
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
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                // Without the key in vault.json these are lost. Starting over would delete them.
                if has_entries {
                    bail!(
                        "{} is missing, and the entries next to it can't be opened without it. \
                         Restore it from a copy of the vault",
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
        serde_json::from_slice(&bytes)
            .map(Some)
            .with_context(unreadable)
    }

    fn load_existing(&self) -> Result<VaultFile> {
        self.load()?
            .with_context(|| format!("There is no vault in {}", self.root.display()))
    }

    /// Replaces `vault.json` in one step. Needs the exclusive lock.
    fn save(&self, file: &VaultFile) -> Result<()> {
        let tmp = self.root.join(VAULT_TMP_FILE);
        write_private(&tmp, &serde_json::to_vec_pretty(file)?)
            .and_then(|()| fs::rename(&tmp, self.root.join(VAULT_FILE)))
            .and_then(|()| sync_dir(&self.root))
            .context("Failed to write vault.json")
    }

    /// Runs `change` on `vault.json` with other processes locked out, then removes leftovers.
    fn update(&self, change: impl FnOnce(&mut VaultFile) -> Result<()>) -> Result<()> {
        let _lock = self.lock_exclusive()?;
        let mut file = self.load_existing()?;
        let result = change(&mut file).and_then(|()| self.save(&file));
        // Also after a failure, which may be about a full disk.
        if let Err(e) = self.remove_leftovers() {
            warn!("Failed to clean up the vault: {e:#}");
        }
        result
    }

    /// Needs the exclusive lock.
    fn remove_leftovers(&self) -> Result<()> {
        // Read again, because a failed save may or may not have replaced it.
        let file = self.load_existing()?;
        let used: HashSet<&str> = file
            .projects
            .values()
            .flat_map(|envs| envs.values())
            .map(|entry| entry.id.as_str())
            .collect();
        let entries = match fs::read_dir(self.root.join(ENTRIES_DIR)) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
            entries => entries?,
        };
        for entry in entries {
            let entry = entry?;
            if !entry.file_name().to_str().is_some_and(|n| used.contains(n)) {
                fs::remove_file(entry.path())?;
            }
        }
        Ok(())
    }

    fn lock_exclusive(&self) -> Result<File> {
        let file = self.open_lock_file()?;
        file.lock().context("Failed to lock the vault")?;
        Ok(file)
    }

    fn lock_shared(&self) -> Result<File> {
        let file = self.open_lock_file()?;
        file.lock_shared().context("Failed to lock the vault")?;
        Ok(file)
    }

    fn open_lock_file(&self) -> Result<File> {
        private_options()
            .open(self.root.join(LOCK_FILE))
            .context("Failed to open the vault's lock file")
    }
}

impl UnlockedVault {
    pub fn get(&self, project: &str, env: &str) -> Result<Option<EnvFile>> {
        let (filename, encrypted) = {
            // So that a writer can't remove the entry between the two reads.
            let _lock = self.vault.lock_shared()?;
            let mut file = self.vault.load_existing()?;
            let Some(entry) = file
                .projects
                .get_mut(project)
                .and_then(|envs| envs.remove(env))
            else {
                return Ok(None);
            };
            let path = self.vault.root.join(ENTRIES_DIR).join(&entry.id);
            let encrypted =
                fs::read(&path).with_context(|| format!("Failed to read {}", path.display()))?;
            (entry.filename, encrypted)
        };
        let content = self
            .key
            .decrypt(&encrypted, &entry_context(project, env, &filename)?)
            .with_context(|| format!("The stored data of {project}/{env} is damaged"))?;
        Ok(Some(EnvFile { filename, content }))
    }

    pub fn put(&self, project: &str, env: &str, env_file: &EnvFile) -> Result<()> {
        let EnvFile { filename, content } = env_file;
        let encrypted = self
            .key
            .encrypt(content, &entry_context(project, env, filename)?)?;

        self.vault.update(|file| {
            let id = hex::encode(random_bytes::<16>());
            let dir = self.vault.root.join(ENTRIES_DIR);
            create_private_dir(&dir)?;
            write_private(&dir.join(&id), &encrypted)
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

    pub fn delete(&self, project: &str, env: &str) -> Result<()> {
        self.vault.update(|file| {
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
}

/// Ties the encrypted content to its names, which are stored unencrypted: an entry whose names or
/// file were swapped no longer opens.
fn entry_context(project: &str, env: &str, filename: &str) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(&(
        "envbro entry",
        project,
        env,
        filename,
    ))?)
}

/// Opens a file for writing, creating it for its owner only.
fn private_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(false);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
}

fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let mut file = private_options().truncate(true).open(path)?;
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
