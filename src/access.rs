//! What commands do with an unlocked vault, whether this process holds its key or the background
//! process of `envbro unlock`.

use crate::info::InfoChange;
use crate::keeper::Client;
use crate::name::{Key, SecretName};
use crate::vault::{EnvFile, Expect, Keys, StoredEntry, UnlockedVault};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// What a command needs the vault for. The user approves this, and the background process does
/// nothing else for it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum Purpose {
    /// Names and descriptions, no values.
    Find,
    Use(SecretName),
    Show(SecretName),
    Set(SecretName),
    Add(SecretName, Key),
    Describe(SecretName, Key),
    /// Without `force`, the command also shows what is stored now.
    Register {
        secret: SecretName,
        force: bool,
    },
    Remove {
        secret: SecretName,
        force: bool,
    },
}

/// One step of a command, as the background process gets it.
#[derive(Serialize, Deserialize)]
pub enum Step<'a> {
    List,
    Keys(SecretName),
    Check(SecretName),
    CheckEnvFile(SecretName),
    Get(SecretName),
    Put {
        secret: SecretName,
        file: EnvFile,
        changes: BTreeMap<Key, InfoChange>,
        #[serde(borrow)]
        expect: Expect<'a>,
    },
    PutKey {
        secret: SecretName,
        key: Key,
        value: String,
        change: InfoChange,
        replace: bool,
    },
    Describe {
        secret: SecretName,
        key: Key,
        change: InfoChange,
    },
    Delete {
        secret: SecretName,
        #[serde(borrow)]
        expect: Expect<'a>,
    },
}

/// A vault that is ready to use. See [`UnlockedVault`] for what the methods do.
pub enum OpenVault {
    Here(Box<UnlockedVault>),
    InBackground(Client),
}

use OpenVault::{Here, InBackground};

impl OpenVault {
    pub fn list(&self) -> Result<BTreeMap<String, BTreeMap<String, Keys>>> {
        match self {
            Here(vault) => vault.list(),
            InBackground(client) => client.ask(&Step::List),
        }
    }

    pub fn keys(&self, project: &str, env: &str) -> Result<Option<Keys>> {
        match self {
            Here(vault) => vault.keys(project, env),
            InBackground(client) => client.ask(&Step::Keys(secret(project, env)?)),
        }
    }

    pub fn check(&self, project: &str, env: &str) -> Result<()> {
        match self {
            Here(vault) => vault.check(project, env),
            InBackground(client) => client.ask(&Step::Check(secret(project, env)?)),
        }
    }

    pub fn check_env_file(&self, project: &str, env: &str) -> Result<()> {
        match self {
            Here(vault) => vault.check_env_file(project, env),
            InBackground(client) => client.ask(&Step::CheckEnvFile(secret(project, env)?)),
        }
    }

    pub fn get(&self, project: &str, env: &str) -> Result<Option<StoredEntry>> {
        match self {
            Here(vault) => vault.get(project, env),
            InBackground(client) => client.ask(&Step::Get(secret(project, env)?)),
        }
    }

    pub fn put(
        &self,
        project: &str,
        env: &str,
        file: &EnvFile,
        changes: BTreeMap<Key, InfoChange>,
        expect: Expect<'_>,
    ) -> Result<()> {
        match self {
            Here(vault) => vault.put(project, env, file, &changes, expect),
            InBackground(client) => client.ask(&Step::Put {
                secret: secret(project, env)?,
                file: file.clone(),
                changes,
                expect,
            }),
        }
    }

    pub fn put_key(
        &self,
        project: &str,
        env: &str,
        key: &Key,
        value: &str,
        change: InfoChange,
        replace: bool,
    ) -> Result<()> {
        match self {
            Here(vault) => vault.put_key(project, env, key, value, change, replace),
            InBackground(client) => client.ask(&Step::PutKey {
                secret: secret(project, env)?,
                key: key.clone(),
                value: value.to_owned(),
                change,
                replace,
            }),
        }
    }

    pub fn describe(&self, project: &str, env: &str, key: &Key, change: InfoChange) -> Result<()> {
        match self {
            Here(vault) => vault.describe(project, env, key, &change),
            InBackground(client) => client.ask(&Step::Describe {
                secret: secret(project, env)?,
                key: key.clone(),
                change,
            }),
        }
    }

    pub fn delete(&self, project: &str, env: &str, expect: Expect<'_>) -> Result<()> {
        match self {
            Here(vault) => vault.delete(project, env, expect),
            InBackground(client) => client.ask(&Step::Delete {
                secret: secret(project, env)?,
                expect,
            }),
        }
    }
}

fn secret(project: &str, env: &str) -> Result<SecretName> {
    Ok(SecretName {
        project: project.parse()?,
        env: env.parse()?,
    })
}
