//! What envbro lets its users call things.

use anyhow::{bail, Error, Result};
use std::ops::Deref;
use std::str::FromStr;

const MAX_LEN: usize = 64;

/// A valid name of a project or an environment, exactly as the user gave it.
#[derive(Clone, Debug)]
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
