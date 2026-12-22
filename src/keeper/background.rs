//! The background process: holds the key, and serves other envbro processes.

use super::approval::{connect_to_bus, Approvals};
use super::wire::{peer, receive, receive_line, runtime_dir, send, socket_path};
use super::wire::{Access, Failure, Reply, Request, PROTOCOL};
use super::{events, memory};
use crate::access::{Purpose, Step};
use crate::vault::{Replaced, UnlockedVault, Vault};
use anyhow::{anyhow, bail, Context, Result};
use rustix::event::{poll, PollFd, PollFlags};
use rustix::fs::{fcntl_lock, FlockOperation};
use rustix::process::{
    fcntl_getlk, pidfd_open, pidfd_send_signal, Flock, FlockType, PidfdFlags, Signal,
};
use rustix::time::Timespec;
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use signal_hook::consts::SIGTERM;
use signal_hook::iterator::Signals;
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{stdin, stdout, BufReader, ErrorKind};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::exit;
use std::sync::mpsc::{channel, Sender};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

/// A client says right away what it wants.
const REQUEST_WITHIN: Duration = Duration::from_secs(5);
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
    Do {
        step: String,
        reply: Sender<Reply<serde_json::Value>>,
    },
    /// Fails if the vault was replaced.
    Check(Sender<Reply<()>>),
    Forget,
}

/// Runs until the vault has to be locked.
pub fn run() -> Result<()> {
    // Before there is anything to protect.
    memory::harden()?;
    // Whatever goes wrong, it must not go on without the part that would lock the vault.
    std::panic::set_hook(Box::new(|_| exit(1)));
    let start = receive(&mut BufReader::new(stdin().lock()));
    let start = start?.context("This is a part of `envbro unlock`, and doesn't run on its own")?;
    // Away from the terminal, so that closing it doesn't end this process.
    rustix::process::setsid().context("Failed to leave the terminal")?;

    match unlock(start) {
        Ok((background, listener, started)) => {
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
    let watches_compositor = events::watch_compositor(forget()).is_ok();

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
    let place = take_place()?;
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
        _held: (inhibitor, place),
    };
    Ok((background, listener, Started { watches_compositor }))
}

/// Has the key on its stack, and does one job after the other with it.
fn keep(vault: UnlockedVault, queue: impl IntoIterator<Item = Job>) {
    for job in queue {
        let failed = match job {
            Job::Forget => break,
            Job::Check(reply) => {
                let (checked, was_replaced) = is_replaced(vault.list().map(|_| ()));
                let _ = reply.send(checked.map_err(Failure::from));
                was_replaced
            }
            Job::Do { step, reply } => {
                let (done, was_replaced) = is_replaced(take_step(&vault, &step));
                let _ = reply.send(done.map_err(Failure::from));
                was_replaced
            }
        };
        if failed {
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
fn is_replaced<T>(result: Result<T>) -> (Result<T>, bool) {
    match result {
        Err(e) if e.is::<Replaced>() => (
            Err(anyhow!(
                "The vault was replaced or has a new key since it was unlocked, so nothing was \
                 done. The user has to run `envbro unlock` in a terminal and type the passphrase \
                 again"
            )),
            true,
        ),
        result => (result, false),
    }
}

/// Does a step of a command. The caller has checked that the user has approved it.
fn take_step(vault: &UnlockedVault, step: &str) -> Result<serde_json::Value> {
    let step: Step = serde_json::from_str(step)?;
    match step {
        Step::List => json(vault.list()?),
        Step::Keys(s) => json(vault.keys(&s.project, &s.env)?),
        Step::Check(s) => json(vault.check(&s.project, &s.env)?),
        Step::CheckEnvFile(s) => json(vault.check_env_file(&s.project, &s.env)?),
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
            json(vault.put(&s.project, &s.env, &file, &changes, expect)?)
        }
        Step::PutKey {
            secret: s,
            key,
            value,
            change,
            replace,
        } => json(vault.put_key(&s.project, &s.env, &key, &value, change, replace)?),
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

fn is_change(step: &Step) -> bool {
    match step {
        Step::List | Step::Keys(_) | Step::Check(_) | Step::CheckEnvFile(_) | Step::Get(_) => false,
        Step::Put { .. } | Step::PutKey { .. } | Step::Describe { .. } | Step::Delete { .. } => {
            true
        }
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
    /// Closed when the process ends: what delays the sleep, and what shows that it runs.
    _held: (zbus::zvariant::OwnedFd, File),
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
                let _ = send(
                    &client,
                    &refusal(anyhow!("envbro has too many requests at once")),
                );
                continue;
            }
            let background = background.clone();
            thread::spawn(move || {
                if let Err(e) = background.serve_client(&client) {
                    let _ = send(&client, &refusal(e));
                }
            });
        }
        Ok(())
    }

    fn serve_client(&self, client: &UnixStream) -> Result<()> {
        let peer = peer(client)?;
        client.set_read_timeout(Some(REQUEST_WITHIN))?;
        client.set_write_timeout(Some(REQUEST_WITHIN))?;
        let mut messages = BufReader::new(client);
        let unknown =
            "The background process of envbro doesn't understand this request. If envbro \
             was updated, the user has to run `envbro unlock` again";
        let request = receive(&mut messages).context(unknown)?;
        let Some(Request {
            protocol,
            root,
            purpose,
        }) = request
        else {
            return Ok(());
        };
        if protocol != PROTOCOL {
            bail!(unknown);
        }
        if root != self.root {
            return send(client, &Reply::Ok(Access::OtherVault));
        }

        // Nobody has to approve what can't be done anyway.
        let (reply, checked) = channel();
        self.jobs.send(Job::Check(reply))?;
        checked.recv()?.map_err(anyhow::Error::from)?;
        let pid = peer.pid.as_raw_nonzero().get() as u32;
        let until = self.approvals.get(&purpose, pid, || is_gone(client))?;
        send(client, &Reply::Ok(Access::Approved))?;

        loop {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                bail!("The user's approval is too long ago. Try again");
            }
            client.set_read_timeout(Some(left))?;
            let step = match receive_line(&mut messages) {
                Ok(Some(step)) if Instant::now() < until => step,
                Ok(None) => return Ok(()),
                // The time is up, or the client sends something strange.
                _ => bail!("The user's approval is too long ago. Try again"),
            };
            let parsed: Step = serde_json::from_str(&step).context(unknown)?;
            if !is_part_of(&parsed, &purpose) {
                bail!("This is not what the user has approved");
            }
            let is_change = is_change(&parsed);
            let (reply, done) = channel();
            self.jobs.send(Job::Do { step, reply })?;
            send(client, &done.recv()?)?;
            if is_change {
                // The user has approved one, not as many as fit into the time.
                return Ok(());
            }
        }
    }
}

fn refusal(error: anyhow::Error) -> Reply<()> {
    Err(error.into())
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

/// Locked by the background process for as long as it runs, so the kernel knows which one that is.
fn lock_file() -> Result<File> {
    let path = runtime_dir()?.join("envbro.lock");
    let mut options = OpenOptions::new();
    let options = options.read(true).write(true).create(true).mode(0o600);
    let file = options.open(&path);
    file.with_context(|| format!("Failed to open {}", path.display()))
}

fn take_place() -> Result<File> {
    // It is released as soon as any file of this process that is open on it gets closed.
    let file = lock_file()?;
    for _ in 0..10 {
        stop(&file)?;
        match fcntl_lock(&file, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => return Ok(file),
            Err(e) if [ErrorKind::WouldBlock, ErrorKind::PermissionDenied].contains(&e.kind()) => {}
            Err(e) => return Err(e).context("Failed to lock envbro.lock"),
        }
    }
    bail!("Another `envbro unlock` is running")
}

/// Ends the background process, if there is one. When this returns, it is gone and its key too.
pub fn stop_running() -> Result<()> {
    stop(&lock_file()?)
}

fn stop(lock: &File) -> Result<()> {
    let holder = || -> Result<_> {
        let held = fcntl_getlk(lock, &Flock::from(FlockType::WriteLock))?;
        Ok(held.filter(|held| held.typ != FlockType::Unlocked))
    };
    let Some(held) = holder()? else {
        return Ok(());
    };
    let pid = held
        .pid
        .context("Can't tell which process has the vault's key")?;
    let failed = || {
        format!(
            "Failed to end process {}, which has the vault's key",
            pid.as_raw_nonzero()
        )
    };
    let process = match pidfd_open(pid, PidfdFlags::empty()) {
        Err(rustix::io::Errno::SRCH) => return Ok(()),
        process => process.with_context(failed)?,
    };
    // Otherwise it has ended in the meantime, and another process may have its number.
    if holder()?.is_some_and(|held| held.pid == Some(pid)) {
        // Whatever it is busy with, it can't ignore the second one.
        for signal in [Signal::TERM, Signal::KILL] {
            match pidfd_send_signal(&process, signal) {
                Err(rustix::io::Errno::SRCH) => return Ok(()),
                sent => sent.with_context(failed)?,
            }
            let mut ended = [PollFd::new(&process, PollFlags::IN)];
            let patience = Timespec::try_from(4 * FORGET_WITHIN)?;
            if poll(&mut ended, Some(&patience))? > 0 {
                return Ok(());
            }
        }
        bail!(failed());
    }
    Ok(())
}
