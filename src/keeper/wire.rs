//! What goes over the socket: one JSON value on each line. A client sends a [`Request`] and then
//! its steps, and gets a [`Reply`] to each of them.

use crate::access::Purpose;
use crate::vault::LostEntry;
use anyhow::{anyhow, bail, Context, Error, Result};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;

/// To raise when an older background process would misunderstand a newer client.
pub const PROTOCOL: u32 = 1;
/// More than any env file needs. Without a limit, a client could use up the memory.
const MAX_LINE: u64 = 64 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
pub struct Request {
    pub protocol: u32,
    /// The vault that the client means.
    pub root: PathBuf,
    pub purpose: Purpose,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
pub enum Access {
    Approved,
    /// The background process holds the key of another vault.
    OtherVault,
}

pub type Reply<T> = Result<T, Failure>;

/// An [`Error`] that can be sent.
#[derive(Debug, Serialize, Deserialize)]
pub struct Failure {
    /// The error, and what caused it.
    chain: Vec<String>,
    /// Which of them is this one, because commands look for it.
    lost: Option<LostEntry>,
}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Self {
            chain: error.chain().map(ToString::to_string).collect(),
            lost: error.downcast_ref().cloned(),
        }
    }
}

impl From<Failure> for Error {
    fn from(Failure { chain, lost }: Failure) -> Self {
        let mut chain = chain.into_iter().rev();
        let cause = anyhow!(chain.next().unwrap_or_default());
        chain.fold(cause, |cause, text| match &lost {
            Some(lost) if lost.to_string() == text => cause.context(lost.clone()),
            _ => cause.context(text),
        })
    }
}

/// `$XDG_RUNTIME_DIR` is in memory, only for this user, and gone after the last logout.
pub fn runtime_dir() -> Result<PathBuf> {
    let dir = std::env::var_os("XDG_RUNTIME_DIR").filter(|dir| !dir.is_empty());
    dir.map(PathBuf::from)
        .context("XDG_RUNTIME_DIR is not set, so there is no place for the background process")
}

pub fn socket_path() -> Result<PathBuf> {
    Ok(runtime_dir()?.join("envbro.sock"))
}

pub fn send(mut to: impl Write, value: &impl Serialize) -> Result<()> {
    let mut line = serde_json::to_vec(value)?;
    line.push(b'\n');
    Ok(to.write_all(&line)?)
}

/// The next line, or `None` at the end.
pub fn receive_line(from: &mut BufReader<impl Read>) -> Result<Option<String>> {
    let mut line = String::new();
    from.take(MAX_LINE).read_line(&mut line)?;
    if line.is_empty() {
        return Ok(None);
    }
    if !line.ends_with('\n') {
        bail!("The message is not complete, or too long");
    }
    Ok(Some(line))
}

pub fn receive<T: DeserializeOwned>(from: &mut BufReader<impl Read>) -> Result<Option<T>> {
    let line = receive_line(from)?;
    Ok(line.map(|line| serde_json::from_str(&line)).transpose()?)
}

/// Who opened the other end of the socket, as the kernel says.
pub fn peer(socket: &UnixStream) -> Result<rustix::net::UCred> {
    let peer = rustix::net::sockopt::socket_peercred(socket)?;
    if peer.uid != rustix::process::getuid() {
        bail!("Another user is on the other end of the socket");
    }
    Ok(peer)
}
