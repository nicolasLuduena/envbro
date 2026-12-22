//! The background process: holds the key, and serves other envbro processes.

use super::approval::{connect_to_bus, Approvals, Stored};
use super::wire::{self, receive, receive_line, runtime_dir, send, socket_path, Until};
use super::wire::{Access, Failure, Peer, Reply, Request, MAX_MESSAGE, MAX_REQUEST, PROTOCOL};
use super::{events, memory};
use crate::access::{Purpose, Step};
use crate::vault::{Expect, Newer, Replaced, UnlockedVault, Vault};
use anyhow::{anyhow, bail, Context, Result};
use rustix::event::{poll, PollFd, PollFlags};
use rustix::fs::{flock, FlockOperation, Mode, OFlags};
use rustix::io::Errno;
use rustix::process::{getpid, getuid, pidfd_open, pidfd_send_signal, Pid, PidfdFlags, Signal};
use rustix::thread::set_name;
use rustix::time::Timespec;
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use signal_hook::consts::SIGTERM;
use signal_hook::iterator::Signals;
use std::ffi::CString;
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{stdin, stdout, BufReader, ErrorKind};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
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

const NOW: Timespec = Timespec {
    tv_sec: 0,
    tv_nsec: 0,
};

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

    // Everything that can lock the vault is there before the key is. `envbro lock` goes by the name.
    let dir = open_runtime_dir()?;
    set_name(&CString::new(process_name(&dir)?)?).context("Failed to name the process")?;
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
    let listener = take_place(&dir)?;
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
        let peer = Peer::of(client)?;
        if !peer.is_me() {
            bail!("The vault belongs to another user");
        }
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
        let pid = peer.pid.context(
            "Can't tell which command asks, because the background process of envbro runs in a \
             container and the command doesn't",
        )?;
        let is_gone = || is_gone(client);
        let until = self.approvals.get(&purpose, stored, pid, is_gone)?;
        send(soon(client), &Reply::Ok(Access::Approved))?;

        let (max, patience) = limits(&purpose);
        let approved = Arc::new(Approved { purpose, stored });
        loop {
            messages.get_mut().end =
                patience.map_or(until, |time| until.min(Instant::now() + time));
            let step = match receive_line(&mut messages, max) {
                Ok(Some(_)) | Err(_) if Instant::now() >= until => {
                    bail!("The user's approval is too long ago. Try again")
                }
                Err(_) if Instant::now() >= messages.get_ref().end => {
                    bail!("The command took too long to say what it needs. Try again")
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

/// How long the steps may be, and how much time there is for each. Every client that is connected can
/// take that much memory, and a place that others may need. `None` is as long as it is approved.
fn limits(purpose: &Purpose) -> (usize, Option<Duration>) {
    match purpose {
        // The person may have to answer questions first.
        Purpose::Add(..) | Purpose::Register { .. } => (MAX_MESSAGE, None),
        Purpose::Describe(..) | Purpose::Remove { .. } => (MAX_REQUEST, None),
        Purpose::Find | Purpose::Use(_) | Purpose::Show(_) | Purpose::Set(_) => {
            (MAX_REQUEST, Some(TALK_WITHIN))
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
    poll(&mut fds, Some(&NOW)).is_ok_and(|ready| ready > 0)
}

// Only one of them at a time, and `envbro lock` has to find it whatever other programs do to the socket.
// So the process shows by its name which runtime folder it belongs to. Nobody else can change that.

/// The name of the background process that belongs to this runtime folder. Linux allows 15 bytes.
fn process_name(dir: &File) -> Result<String> {
    let dir = dir.metadata()?;
    // The same however the path is written, and inside of containers that share the folder.
    let id = dir.dev().rotate_left(16) ^ dir.ino();
    Ok(format!("envbro-{:08x}", id as u32 ^ (id >> 32) as u32))
}

fn open_runtime_dir() -> Result<File> {
    let dir = runtime_dir()?;
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let opened = rustix::fs::open(&dir, flags, Mode::empty());
    let opened = opened.with_context(|| format!("Failed to open {}", dir.display()))?;
    Ok(File::from(opened))
}

/// Makes this the one background process, and opens its socket.
fn take_place(dir: &File) -> Result<UnixListener> {
    // For as long as `dir` is open, so that two of them don't end each other.
    let until = Instant::now() + TALK_WITHIN;
    while let Err(e) = flock(dir, FlockOperation::NonBlockingLockExclusive) {
        if e != Errno::WOULDBLOCK {
            return Err(e).context("Failed to lock XDG_RUNTIME_DIR");
        }
        if Instant::now() >= until {
            bail!(
                "Another `envbro unlock` is running, or another program has locked XDG_RUNTIME_DIR"
            );
        }
        thread::sleep(Duration::from_millis(50));
    }
    end_running(dir)?;

    let path = socket_path()?;
    match fs::remove_file(&path) {
        Err(e) if e.kind() != ErrorKind::NotFound => {
            return Err(e).with_context(|| format!("Failed to remove {}", path.display()));
        }
        _ => {}
    }
    UnixListener::bind(&path)
        .and_then(|listener| {
            fs::set_permissions(&path, Permissions::from_mode(0o600))?;
            Ok(listener)
        })
        .with_context(|| format!("Failed to open {}", path.display()))
}

/// Ends the background process and returns whether there was one. When this returns, it is gone and its
/// key too.
pub fn stop_running() -> Result<bool> {
    end_running(&open_runtime_dir()?)
}

/// Whether [`stop_running`] can find this process. `/proc` may be set up to hide it, because its memory
/// is protected.
pub fn is_visible(process: u32) -> Result<bool> {
    let running = find_running(&process_name(&open_runtime_dir()?)?)?;
    let mut pids = running.iter().map(|(pid, _)| pid.as_raw_nonzero().get());
    Ok(pids.any(|pid| pid.unsigned_abs() == process))
}

fn end_running(dir: &File) -> Result<bool> {
    let name = process_name(dir)?;
    // Whatever it is busy with, it can't ignore the second one.
    let mut signals = &[Signal::TERM, Signal::KILL][..];
    // One more may have started in the meantime.
    for round in 0..10 {
        let running = find_running(&name).context("Can't tell whether the vault is unlocked")?;
        if running.is_empty() {
            return check_for_hidden().map(|()| round > 0);
        }
        for signal in signals {
            for (pid, process) in &running {
                match pidfd_send_signal(process, *signal) {
                    Ok(()) | Err(Errno::SRCH) => {}
                    Err(e) => return Err(e).with_context(|| failed_to_end(*pid)),
                }
            }
            let until = Instant::now() + 4 * FORGET_WITHIN;
            while running.iter().any(|(_, process)| !has_ended(process)) && Instant::now() < until {
                thread::sleep(Duration::from_millis(10));
            }
        }
        if let Some((pid, _)) = running.iter().find(|(_, process)| !has_ended(process)) {
            bail!(failed_to_end(*pid));
        }
        // So that this doesn't take long, however many follow.
        signals = &[Signal::KILL];
    }
    bail!("Something keeps starting background processes, so the vault may still be unlocked")
}

fn failed_to_end(pid: Pid) -> String {
    let pid = pid.as_raw_nonzero();
    format!("Failed to end process {pid}, which has the vault's key")
}

/// This user's other processes with this name. If a program that isn't envbro has it, it has chosen that
/// itself.
fn find_running(name: &str) -> Result<Vec<(Pid, OwnedFd)>> {
    // In a container, it may show the processes outside, whose numbers mean others here.
    if fs::read_link("/proc/self")? != Path::new(&getpid().as_raw_nonzero().to_string()) {
        bail!("/proc doesn't show the processes of this container");
    }
    let mut running = vec![];
    for entry in fs::read_dir("/proc")? {
        let pid = entry?.file_name().to_string_lossy().parse().ok();
        let Some(pid) = pid.and_then(Pid::from_raw).filter(|pid| *pid != getpid()) else {
            continue;
        };
        match open_if_named(pid, name) {
            Ok(process) => running.extend(process.map(|process| (pid, process))),
            // It has ended.
            Err(Errno::NOENT | Errno::SRCH) => {}
            // The others get their turn once these are gone.
            Err(Errno::MFILE) if !running.is_empty() => break,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(running)
}

fn open_if_named(pid: Pid, name: &str) -> rustix::io::Result<Option<OwnedFd>> {
    if !is_named(pid, name)? {
        return Ok(None);
    }
    let process = pidfd_open(pid, PidfdFlags::empty())?;
    // Or else another process has the number now.
    let is_same = is_named(pid, name)? && !has_ended(&process);
    Ok(is_same.then_some(process))
}

fn is_named(pid: Pid, name: &str) -> rustix::io::Result<bool> {
    let status = fs::read(format!("/proc/{}/status", pid.as_raw_nonzero()));
    let status = status.map_err(|e| Errno::from_io_error(&e).unwrap_or(Errno::IO))?;
    let status = String::from_utf8_lossy(&status);
    let field = |name| {
        let mut lines = status.lines();
        lines.find_map(|line| line.strip_prefix(name)?.split_whitespace().next())
    };
    let uid = getuid().as_raw().to_string();
    Ok(field("Name:") == Some(name) && field("Uid:") == Some(&uid))
}

fn has_ended(process: &OwnedFd) -> bool {
    let mut ended = [PollFd::new(process, PollFlags::IN)];
    poll(&mut ended, Some(&NOW)).is_ok_and(|ready| ready > 0)
}

/// From inside a container, a background process outside can only be noticed at its socket. The same goes
/// for one that `/proc` hides.
fn check_for_hidden() -> Result<()> {
    let path = socket_path()?;
    // If nothing answers, or a process that this one can see, it isn't the background process.
    let Ok(socket) = wire::connect(&path) else {
        return Ok(());
    };
    let peer = Peer::of(&socket)?;
    if !peer.is_me() {
        return Ok(());
    }
    let Some(pid) = peer.pid else {
        bail!(
            "The vault may still be unlocked: the process at {} runs outside this container. Run \
             `envbro lock` there",
            path.display()
        );
    };
    let is_shown = fs::exists(format!("/proc/{}", pid.as_raw_nonzero()))?;
    // It may also have ended, and left the socket to another one.
    if !is_shown && pidfd_open(pid, PidfdFlags::empty()).is_ok() {
        bail!(
            "The vault may still be unlocked: /proc hides process {}, which is at {}. That is what \
             its option hidepid does",
            pid.as_raw_nonzero(),
            path.display()
        );
    }
    Ok(())
}
