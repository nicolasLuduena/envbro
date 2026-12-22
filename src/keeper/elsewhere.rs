//! What there is of this on other systems: nothing.

use crate::access::{Purpose, Step};
use crate::vault::Vault;
use anyhow::{bail, Result};

const ONLY_LINUX: &str =
    "Unlocking with a fingerprint only works on Linux. Set ENVBRO_PASSPHRASE, \
     or type the passphrase when envbro asks for it";

pub enum Client {}

impl Client {
    pub fn ask<T>(&self, _: &Step<'_>) -> Result<T> {
        match *self {}
    }
}

pub fn connect(_: &Vault, _: &Purpose) -> Result<Option<Client>> {
    Ok(None)
}

pub fn is_running() -> bool {
    false
}

pub fn is_set_up() -> bool {
    false
}

pub fn setup(_undo: bool) -> Result<()> {
    bail!(ONLY_LINUX)
}

pub fn unlock(_: &Vault, _reuse_minutes: Option<u8>) -> Result<()> {
    bail!(ONLY_LINUX)
}

pub fn lock() -> Result<()> {
    bail!(ONLY_LINUX)
}

pub fn stop_running() -> Result<bool> {
    Ok(false)
}

pub fn run_background() -> Result<()> {
    bail!(ONLY_LINUX)
}
