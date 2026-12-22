//! What envbro lets its users call things.

use anyhow::{bail, Context, Error, Result};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::ops::Deref;
use std::str::FromStr;

const MAX_LEN: usize = 64;

/// A valid name of a project or an environment, exactly as the user gave it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Name(String);

impl FromStr for Name {
    type Err = Error;

    /// The error doesn't repeat the name, which may hold terminal escape codes.
    fn from_str(name: &str) -> Result<Self> {
        let allowed = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-');
        if name.is_empty()
            || name.len() > MAX_LEN
            || name.starts_with(['.', '-'])
            || !name.chars().all(allowed)
        {
            bail!(
                "a name has 1 to {MAX_LEN} characters, which can be ASCII letters, digits, \
                 '.', '_' and '-', and doesn't start with '.' or '-'"
            );
        }
        Ok(Self(name.to_owned()))
    }
}

impl Deref for Name {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

/// `project/env`, which is how `find` shows a secret and `run` takes it.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct SecretName {
    pub project: Name,
    pub env: Name,
}

impl FromStr for SecretName {
    type Err = Error;

    fn from_str(name: &str) -> Result<Self> {
        let (project, env) = name
            .split_once('/')
            .context("a secret is given as <project>/<environment>")?;
        Ok(Self {
            project: project.parse()?,
            env: env.parse()?,
        })
    }
}

impl fmt::Display for SecretName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.project.0, self.env.0)
    }
}

impl TryFrom<String> for SecretName {
    type Error = Error;

    fn try_from(name: String) -> Result<Self> {
        name.parse()
    }
}

impl From<SecretName> for String {
    fn from(name: SecretName) -> Self {
        name.to_string()
    }
}

/// The name of a variable in an env file.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct Key(String);

impl FromStr for Key {
    type Err = Error;

    /// The error doesn't repeat the key, which may be part of a value in a malformed file.
    fn from_str(key: &str) -> Result<Self> {
        let allowed = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-');
        if !key.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            || !key.chars().all(allowed)
        {
            bail!(
                "a key has ASCII letters, digits, '_', '.' and '-', and starts with a letter or '_'"
            );
        }
        Ok(Self(key.to_owned()))
    }
}

impl TryFrom<String> for Key {
    type Error = Error;

    fn try_from(key: String) -> Result<Self> {
        key.parse()
    }
}

impl Deref for Key {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
