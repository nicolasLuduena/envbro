//! What goes over the socket: one JSON value on each line. A client sends a [`Request`] and then
//! its steps, and gets a [`Reply`] to each of them.

use crate::access::Purpose;
use crate::vault::LostEntry;
use anyhow::{anyhow, bail, Context, Error, Result};
use rustix::net::{socket_with, AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
use rustix::process::{getuid, Pid, Uid};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::io::{self, BufRead, BufReader, ErrorKind, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// To raise when an older background process would misunderstand a newer client.
pub const PROTOCOL: u32 = 1;
/// In bytes. Without limits, clients could use up the memory. An env file takes twice its size.
pub const MAX_MESSAGE: usize = 64 * 1024 * 1024;
/// For the first message, before the user has approved anything.
pub const MAX_REQUEST: usize = 64 * 1024;
/// The background process takes connections right away.
const CONNECT_WITHIN: Duration = Duration::from_secs(1);
const TOO_LONG: &str =
    "This is too much for the background process of `envbro unlock`, which takes \
     env files of up to 32 MB. With ENVBRO_PASSPHRASE there is no such limit";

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

/// Where commands reach the background process.
pub fn socket_path() -> Result<PathBuf> {
    Ok(runtime_dir()?.join("envbro.sock"))
}

/// Fails without sending anything if it is too long.
pub fn send(to: impl Write, value: &impl Serialize) -> Result<()> {
    Ok(send_line(to, &to_line(value)?)?)
}

pub fn to_line(value: &impl Serialize) -> Result<Vec<u8>> {
    let mut line = serde_json::to_vec(value)?;
    line.push(b'\n');
    if line.len() > MAX_MESSAGE {
        bail!(TOO_LONG);
    }
    Ok(line)
}

pub fn send_line(mut to: impl Write, line: &[u8]) -> io::Result<()> {
    to.write_all(line)
}

/// The next line, or `None` at the end.
pub fn receive_line(from: &mut BufReader<impl Read>, max: usize) -> Result<Option<String>> {
    let mut line = String::new();
    from.take(max as u64).read_line(&mut line)?;
    if line.is_empty() {
        return Ok(None);
    }
    if line.len() == max && !line.ends_with('\n') {
        bail!(TOO_LONG);
    }
    if !line.ends_with('\n') {
        bail!("The message is not complete");
    }
    Ok(Some(line))
}

pub fn receive<T: DeserializeOwned>(
    from: &mut BufReader<impl Read>,
    max: usize,
) -> Result<Option<T>> {
    let line = receive_line(from, max)?;
    Ok(line.map(|line| serde_json::from_str(&line)).transpose()?)
}

/// A socket that may be used until then, however slowly the other end sends or reads.
pub struct Until<'a> {
    pub socket: &'a UnixStream,
    pub end: Instant,
}

impl Until<'_> {
    fn left(&self) -> io::Result<Option<Duration>> {
        let left = self.end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(ErrorKind::TimedOut.into());
        }
        Ok(Some(left))
    }
}

impl Read for Until<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.socket.set_read_timeout(self.left()?)?;
        self.socket.read(buffer)
    }
}

impl Write for Until<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.socket.set_write_timeout(self.left()?)?;
        self.socket.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The process at the other end of a socket, as the kernel says. When it was listening, that is the
/// one that started to.
pub struct Peer {
    /// `None` for a process that this one can't see, because it runs outside this container.
    pub pid: Option<Pid>,
    pub uid: Uid,
}

impl Peer {
    // Not with rustix, whose `Pid` can't be 0, which is what the kernel says for `None`.
    pub fn of(socket: &UnixStream) -> io::Result<Self> {
        let mut peer = libc::ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let mut size = size_of_val(&peer) as libc::socklen_t;
        // SAFETY: the kernel writes no more than `size` bytes, and any bytes are a valid `ucred`.
        let result = unsafe {
            libc::getsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                std::ptr::from_mut(&mut peer).cast(),
                &mut size,
            )
        };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            pid: Pid::from_raw(peer.pid),
            uid: Uid::from_raw(peer.uid),
        })
    }

    pub fn is_me(&self) -> bool {
        self.uid == getuid()
    }
}

/// Connects to whatever is at the path. That can be a socket that nobody takes connections from.
pub fn connect(path: &Path) -> io::Result<UnixStream> {
    let socket = socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC,
        None,
    )?;
    let socket = UnixStream::from(socket);
    // Also counts for connecting.
    socket.set_write_timeout(Some(CONNECT_WITHIN))?;
    rustix::net::connect(&socket, &SocketAddrUnix::new(path)?)?;
    socket.set_write_timeout(None)?;
    Ok(socket)
}
