//! The background process: holds the key, and serves other envbro processes.

use super::approval::{connect_to_bus, Approvals, Stored};
use super::wire::{peer, receive, receive_line, runtime_dir, send, socket_path, Until};
use super::wire::{Access, Failure, Reply, Request, MAX_MESSAGE, MAX_REQUEST, PROTOCOL};
use super::{events, memory};
use crate::access::{Purpose, Step};
use crate::vault::{Expect, Newer, Replaced, UnlockedVault, Vault};
use anyhow::{anyhow, bail, Context, Result};
use rustix::event::{poll, PollFd, PollFlags};
use rustix::process::{pidfd_open, pidfd_send_signal, Pid, PidfdFlags, Signal};
use rustix::time::Timespec;
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use signal_hook::consts::SIGTERM;
use signal_hook::iterator::Signals;
use std::fs::{self, OpenOptions, Permissions};
use std::io::{stdin, stdout, BufReader, ErrorKind};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::exit;
use std::sync::mpsc::{channel, Sender};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

/// A client says right away what it wants, and reads the answer right away.
const TALK_WITHIN: Duration = Duration::from_secs(5);
/// Enough for many agents at once, and few enough that they can't use up the machine.
const MAX_CLIENTS: usize = 64;
/// How long wiping the key may take. It waits while the vault is read or written.
const FORGET_WITHIN: Duration = Duration::from_millis(500);

/// What `envbro unlock` tells the background process on stdin.
#[derive(Serialize, Deserialize)]
pub struct Start {
    pub root: PathBuf,
    pub passphrase: String,
    pub reuse_minutes: Option<u8>,
}

/// What it answers once the vault is unlocked.
#[derive(Serialize, Deserialize)]
pub struct Started {
    /// Whether the compositor says when the screen is locked.
    pub watches_compositor: bool,
}

/// For the thread that has the key.
enum Job {
    /// What there is now of what a client wants. Fails if the vault was replaced.
    Look(Purpose, Sender<Reply<Stored>>),
    /// The next step of a client, and whether it was the last one.
    Do(
        String,
        Arc<Approved>,
        Sender<(Reply<serde_json::Value>, bool)>,
    ),
    Forget,
}

/// What the user has said yes to.
struct Approved {
    purpose: Purpose,
    /// What the prompt said about it.
    stored: Stored,
}

/// The client may be of another version.
const UNKNOWN_REQUEST: &str =
    "The background process of envbro doesn't understand this request. If \
     envbro was updated, the user has to run `envbro unlock` again";

/// Runs until the vault has to be locked.
pub fn run() -> Result<()> {
    // Before there is anything to protect.
    memory::harden()?;
    // Whatever goes wrong, it must not go on without the part that would lock the vault.
    std::panic::set_hook(Box::new(|_| exit(1)));
    let start = receive(&mut BufReader::new(stdin().lock()), MAX_REQUEST);
    let start = start?.context("This is a part of `envbro unlock`, and doesn't run on its own")?;
    // Away from the terminal, so that closing it doesn't end this process.
    rustix::process::setsid().context("Failed to leave the terminal")?;

    match unlock(start) {
        Ok((background, listener, started)) => {
            // Until here the terminal shows what this process says, for example about the vault.
            let nowhere = OpenOptions::new().write(true).open("/dev/null")?;
            rustix::stdio::dup2_stderr(nowhere)?;
            send(stdout().lock(), &Reply::Ok(started))?;
            background.serve(listener)
        }
        Err(e) => send(stdout().lock(), &Reply::<Started>::Err(e.into())),
    }
}

fn unlock(start: Start) -> Result<(Background, UnixListener, Started)> {
    let vault = Vault::at(&start.root);
    let (jobs, queue) = channel();
    let forget = || {
        let jobs = jobs.clone();
        move || forget(&jobs)
    };

    // Everything that can lock the vault is there before the key is.
    let mut signals = Signals::new([SIGTERM])?;
    let on_signal = forget();
    thread::spawn(move || {
        signals.forever().next();
        on_signal()
    });
    let bus = connect_to_bus()?;
    let inhibitor = events::watch_logind(&bus, forget())?;
    let watches_compositor = events::watch_compositor(forget());

    let (unlocked, result) = channel();
    let passphrase = SecretString::from(start.passphrase);
    memory::spawn_with_locked_stack(move |locked| {
        let vault = locked.and_then(|()| vault.unlock(&passphrase));
        drop(passphrase);
        match vault {
            Ok(vault) => {
                let _ = unlocked.send(Ok(()));
                keep(vault, queue)
            }
            Err(e) => {
                let _ = unlocked.send(Err(e));
            }
        }
    })?;
    result.recv()??;

    // Only now, so that a typo doesn't lock a vault that was unlocked before.
    take_place()?;
    let path = socket_path()?;
    let _ = fs::remove_file(&path);
    let listener = UnixListener::bind(&path)
        .and_then(|listener| {
            fs::set_permissions(&path, Permissions::from_mode(0o600))?;
            Ok(listener)
        })
        .with_context(|| format!("Failed to open {}", path.display()))?;
    let background = Background {
        root: start.root,
        jobs,
        approvals: Approvals::new(bus, start.reuse_minutes),
        _inhibitor: inhibitor,
    };
    Ok((background, listener, Started { watches_compositor }))
}

/// Has the key on its stack, and does one job after the other with it.
fn keep(vault: UnlockedVault, queue: impl IntoIterator<Item = Job>) {
    for job in queue {
        let is_useless = match job {
            Job::Forget => break,
            Job::Look(purpose, reply) => {
                let (stored, is_useless) = check_key(look(&vault, &purpose));
                let _ = reply.send(stored.map_err(Failure::from));
                is_useless
            }
            Job::Do(step, approved, reply) => {
                let (done, is_last) = take_step(&vault, &step, &approved);
                let (done, is_useless) = check_key(done);
                let _ = reply.send((done.map_err(Failure::from), is_last));
                is_useless
            }
        };
        if is_useless {
            drop(vault);
            // For the client to get its error.
            thread::sleep(FORGET_WITHIN);
            end()
        }
    }
    // Wipes the key.
    drop(vault);
    end()
}

/// Whether the key is of no use any more, and a better error for that.
fn check_key<T>(result: Result<T>) -> (Result<T>, bool) {
    let again = "The user has to run `envbro unlock` in a terminal and type the passphrase again";
    match result {
        Err(e) if e.is::<Replaced>() => (
            Err(anyhow!(
                "The vault was replaced or has a new key since it was unlocked, so nothing was \
                 done. {again}"
            )),
            true,
        ),
        // The one that runs `unlock` then may be newer than this process.
        Err(e) if e.is::<Newer>() => (
            Err(anyhow!("A newer envbro has changed the vault. {again}")),
            true,
        ),
        result => (result, false),
    }
}

fn look(vault: &UnlockedVault, purpose: &Purpose) -> Result<Stored> {
    let (secret, key) = match purpose {
        // Only for the check of the vault.
        Purpose::Find => return vault.list().map(|_| Stored::Nothing),
        Purpose::Use(secret)
        | Purpose::Show(secret)
        | Purpose::Set(secret)
        | Purpose::Register { secret, .. }
        | Purpose::Remove { secret, .. } => (secret, None),
        Purpose::Add(secret, key) | Purpose::Describe(secret, key) => (secret, Some(key)),
    };
    Ok(match vault.keys(&secret.project, &secret.env)? {
        None => Stored::Nothing,
        Some(keys) if key.is_some_and(|key| keys.contains_key(key)) => Stored::Key,
        Some(_) => Stored::Secret,
    })
}

/// Does a step of a command, if it is a part of what the user has approved. Returns whether it was
/// the last one: the user has approved one change, not as many as fit into the time.
fn take_step(
    vault: &UnlockedVault,
    step: &str,
    approved: &Approved,
) -> (Result<serde_json::Value>, bool) {
    let step = match serde_json::from_str(step) {
        Ok(step) if is_part_of(&step, &approved.purpose) => step,
        Ok(_) => return (Err(anyhow!("This is not what the user has approved")), true),
        Err(e) => return (Err(anyhow!(e).context(UNKNOWN_REQUEST)), true),
    };
    let is_change = match step {
        Step::List | Step::Keys(_) | Step::Check(_) | Step::CheckEnvFile(_) | Step::Get(_) => false,
        Step::Put { .. } | Step::PutKey { .. } | Step::Describe { .. } | Step::Delete { .. } => {
            true
        }
    };
    (do_step(vault, step, approved.stored), is_change)
}

fn do_step(vault: &UnlockedVault, step: Step, stored: Stored) -> Result<serde_json::Value> {
    match step {
        Step::List => json(vault.list()?),
        Step::Keys(s) => json(vault.keys(&s.project, &s.env)?),
        Step::Check(s) => json(vault.check(&s.project, &s.env)?),
        Step::CheckEnvFile(s) => json(vault.check_env_file(&s.project, &s.env)?),
        // The prompt may not have said that something gets read.
        Step::Get(_) if stored == Stored::Nothing => Ok(serde_json::Value::Null),
        Step::Get(s) => json(vault.get(&s.project, &s.env)?),
        Step::Put {
            secret: s,
            file,
            changes,
            expect,
        } => {
            // `envbro set` writes a file with this name into the current folder.
            if Path::new(&file.filename).file_name() != Some(file.filename.as_ref()) {
                bail!("The name of the env file is not valid");
            }
            // The prompt didn't say that something gets lost.
            let expect = match stored {
                Stored::Nothing => Expect::Nothing,
                _ => expect,
            };
            json(vault.put(&s.project, &s.env, &file, &changes, expect)?)
        }
        Step::PutKey {
            secret: s,
            key,
            value,
            change,
            replace,
        } => {
            let replace = replace && stored == Stored::Key;
            json(vault.put_key(&s.project, &s.env, &key, &value, change, replace)?)
        }
        Step::Describe {
            secret: s,
            key,
            change,
        } => json(vault.describe(&s.project, &s.env, &key, &change)?),
        Step::Delete { secret: s, expect } => json(vault.delete(&s.project, &s.env, expect)?),
    }
}

fn json(value: impl Serialize) -> Result<serde_json::Value> {
    Ok(serde_json::to_value(value)?)
}

/// Every step that a purpose allows. A value only leaves this process through `Get`.
fn is_part_of(step: &Step, purpose: &Purpose) -> bool {
    match (purpose, step) {
        (Purpose::Find, Step::List | Step::Check(_) | Step::CheckEnvFile(_)) => true,
        (
            Purpose::Use(approved) | Purpose::Show(approved) | Purpose::Set(approved),
            Step::Get(secret) | Step::Keys(secret),
        ) => secret == approved,
        (Purpose::Add(approved, _), Step::Keys(secret)) => secret == approved,
        (Purpose::Add(approved, approved_key), Step::PutKey { secret, key, .. }) => {
            (secret, key) == (approved, approved_key)
        }
        (
            Purpose::Describe(approved, _),
            Step::Keys(secret) | Step::Check(secret) | Step::CheckEnvFile(secret),
        ) => secret == approved,
        (Purpose::Describe(approved, approved_key), Step::Describe { secret, key, .. }) => {
            (secret, key) == (approved, approved_key)
        }
        (
            Purpose::Register {
                secret: approved, ..
            },
            Step::Keys(secret) | Step::Check(secret) | Step::Put { secret, .. },
        ) => secret == approved,
        (
            Purpose::Remove {
                secret: approved, ..
            },
            Step::Delete { secret, .. },
        ) => secret == approved,
        (
            Purpose::Register {
                secret: approved,
                force: false,
            }
            | Purpose::Remove {
                secret: approved,
                force: false,
            },
            Step::Get(secret),
        ) => secret == approved,
        _ => false,
    }
}

/// Wipes the key and ends the process. Ends it as well if the key is in use for too long: the
/// kernel gives a process's memory to nobody else before it is wiped.
fn forget(jobs: &Sender<Job>) {
    let _ = jobs.send(Job::Forget);
    thread::sleep(FORGET_WITHIN);
    end()
}

fn end() -> ! {
    exit(0)
}

struct Background {
    root: PathBuf,
    jobs: Sender<Job>,
    approvals: Approvals,
    /// Delays the sleep until the process ends.
    _inhibitor: zbus::zvariant::OwnedFd,
}

impl Background {
    fn serve(self, listener: UnixListener) -> Result<()> {
        // Every client's thread has a copy.
        let background = Arc::new(self);
        for client in listener.incoming() {
            let Ok(client) = client else {
                // Too many open files, for example, which may pass.
                thread::sleep(Duration::from_millis(100));
                continue;
            };
            if Arc::strong_count(&background) > MAX_CLIENTS {
                refuse(&client, anyhow!("envbro has too many requests at once"));
                continue;
            }
            let background = background.clone();
            thread::spawn(move || {
                if let Err(e) = background.serve_client(&client) {
                    refuse(&client, e);
                }
            });
        }
        Ok(())
    }

    fn serve_client(&self, client: &UnixStream) -> Result<()> {
        let peer = peer(client)?;
        let mut messages = BufReader::new(soon(client));
        let request = receive(&mut messages, MAX_REQUEST).context(UNKNOWN_REQUEST)?;
        let Some(Request {
            protocol,
            root,
            purpose,
        }) = request
        else {
            return Ok(());
        };
        if protocol != PROTOCOL {
            bail!(UNKNOWN_REQUEST);
        }
        if root != self.root {
            return send(soon(client), &Reply::Ok(Access::OtherVault));
        }

        // Before asking: a key that is of no use can't be approved, and the prompt has to say what
        // will happen.
        let (reply, stored) = channel();
        self.jobs.send(Job::Look(purpose.clone(), reply))?;
        let stored = stored.recv()?.map_err(anyhow::Error::from)?;
        let is_gone = || is_gone(client);
        let until = self.approvals.get(&purpose, stored, peer.pid, is_gone)?;
        send(soon(client), &Reply::Ok(Access::Approved))?;

        let approved = Arc::new(Approved { purpose, stored });
        messages.get_mut().end = until;
        loop {
            let step = match receive_line(&mut messages, MAX_MESSAGE) {
                Ok(Some(_)) | Err(_) if Instant::now() >= until => {
                    bail!("The user's approval is too long ago. Try again")
                }
                Ok(None) => return Ok(()),
                step => step?.unwrap_or_default(),
            };
            let (reply, done) = channel();
            self.jobs.send(Job::Do(step, approved.clone(), reply))?;
            let (reply, is_last) = done.recv()?;
            send(soon(client), &reply)?;
            if is_last {
                return Ok(());
            }
        }
    }
}

/// For the next message.
fn soon(socket: &UnixStream) -> Until<'_> {
    Until {
        socket,
        end: Instant::now() + TALK_WITHIN,
    }
}

fn refuse(client: &UnixStream, error: anyhow::Error) {
    let _ = send(soon(client), &Reply::<()>::Err(error.into()));
}

/// Whether the other end is closed.
fn is_gone(client: &UnixStream) -> bool {
    let mut fds = [PollFd::new(client, PollFlags::RDHUP)];
    let now = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    poll(&mut fds, Some(&now)).is_ok_and(|ready| ready > 0)
}

// Only one of them at a time.

/// Taken by the background process for as long as it runs. This is a name that is in no folder, so
/// nobody can remove it or put something else in its place, and the kernel says whose it is.
fn place() -> Result<SocketAddr> {
    let dir = fs::canonicalize(runtime_dir()?).context("Can't find XDG_RUNTIME_DIR")?;
    let name = [b"envbro:", dir.as_os_str().as_bytes()].concat();
    SocketAddr::from_abstract_name(name).context("The path in XDG_RUNTIME_DIR is too long")
}

fn take_place() -> Result<()> {
    let place = place()?;
    for _ in 0..10 {
        stop_running()?;
        match UnixListener::bind_addr(&place) {
            Ok(listener) => {
                // Being connected says enough.
                thread::spawn(move || listener.incoming().for_each(drop));
                return Ok(());
            }
            Err(e) if e.kind() == ErrorKind::AddrInUse => {}
            Err(e) => return Err(e).context("Failed to show that the vault is unlocked"),
        }
    }
    bail!("Another `envbro unlock` is running")
}

/// Ends the background process, if there is one. When this returns, it is gone and its key too.
pub fn stop_running() -> Result<()> {
    let place = place()?;
    for _ in 0..10 {
        let Some(pid) = holder(&place)? else {
            return Ok(());
        };
        let failed = || {
            let pid = pid.as_raw_nonzero();
            format!("Failed to end process {pid}, which has the vault's key")
        };
        let process = match pidfd_open(pid, PidfdFlags::empty()) {
            Err(rustix::io::Errno::SRCH) => continue,
            process => process.with_context(failed)?,
        };
        // Otherwise it has ended in the meantime, and another process may have its number.
        if holder(&place)? != Some(pid) {
            continue;
        }
        // Whatever it is busy with, it can't ignore the second one.
        let has_ended = |signal| -> Result<bool> {
            match pidfd_send_signal(&process, signal) {
                Err(rustix::io::Errno::SRCH) => return Ok(true),
                sent => sent.with_context(failed)?,
            }
            let mut ended = [PollFd::new(&process, PollFlags::IN)];
            let patience = Timespec::try_from(4 * FORGET_WITHIN)?;
            Ok(poll(&mut ended, Some(&patience))? > 0)
        };
        if !has_ended(Signal::TERM)? && !has_ended(Signal::KILL)? {
            bail!(failed());
        }
    }
    bail!("Something keeps starting background processes, so the vault may still be unlocked")
}

/// The process that has the key. Also asks at the socket that commands use, in case that one was
/// started where the names of sockets are kept apart, as in a container.
fn holder(place: &SocketAddr) -> Result<Option<Pid>> {
    for socket in [
        UnixStream::connect_addr(place),
        UnixStream::connect(socket_path()?),
    ] {
        match socket {
            Ok(socket) => return Ok(Some(peer(&socket)?.pid)),
            Err(e) if [ErrorKind::NotFound, ErrorKind::ConnectionRefused].contains(&e.kind()) => {}
            Err(e) => return Err(e).context("Can't tell whether the vault is unlocked"),
        }
    }
    Ok(None)
}
