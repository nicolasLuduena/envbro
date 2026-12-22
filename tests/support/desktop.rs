//! A desktop for the tests of ticket #24: a private bus with a simulated polkit and logind, a
//! simulated compositor and a stand-in for sudo. Nothing in here reaches the real ones.
//!
//! polkit knows the actions of the policy files in the sandbox, so removing the file unregisters
//! the action. A test sees each prompt as a [`Prompt`] and answers it.
#![allow(dead_code)]

use crate::support::terminal::Terminal;
use crate::support::{assert_no_values, files, Sandbox, BIN, PASS};
use rustix::event::{poll, PollFd, PollFlags};
use rustix::process::{pidfd_open, pidfd_send_signal, Pid, PidfdFlags, Signal};
use std::collections::{BTreeMap, HashMap};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::Shutdown;
use std::os::fd::OwnedFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use std::{fs, io, thread};
use zbus::blocking::{connection, Connection, MessageIterator};
use zbus::message::{Message, Type};
use zbus::zvariant::{DynamicType, Fd, ObjectPath, OwnedValue, Value};

type Strings = HashMap<String, String>;

/// The values of the key `TOKEN` in the two secrets of the vault.
pub const DEV: &str = "canary-dev-value";
pub const PROD: &str = "canary-prod-value";
/// What every command gets on stdin.
pub const FED: &str = "canary-fed-value";

/// Generous on purpose: only something that hangs should ever get here.
pub const PATIENCE: Duration = Duration::from_secs(60);
/// Longer than `PATIENCE`, so that no time limit ends in tests that aren't about one.
const LONG_MINUTE: &str = "600000";

pub const SESSION: &str = "/org/freedesktop/login1/session/c7";
pub const OTHER_SESSION: &str = "/org/freedesktop/login1/session/c8";
const SESSION_ID: &str = "c7";
/// The detail of polkit with the id of a temporary authorization.
const KEPT: &str = "polkit.temporary_authorization_id";
const LOGIN: &str = "/org/freedesktop/login1";

pub fn uid() -> u32 {
    rustix::process::getuid().as_raw()
}

pub fn action() -> String {
    format!("io.github.nicolasluduena.envbro.u{}.approve", uid())
}

/// How polkit takes requests.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Polkit {
    Asks,
    /// As with `auth_self_keep`: no prompt after an approval, until that is revoked.
    AsksAndKeeps,
    HasNoAgent,
    /// Rules on this machine that decide without asking.
    AlwaysYes,
    AlwaysNo,
}

#[derive(Clone, Copy, Debug)]
pub enum Answer {
    Approve,
    Dismiss,
    /// The wrong finger, too often.
    Fail,
}

pub struct Desktop {
    pub sb: Sandbox,
    /// The whole environment of every envbro process, apart from the vault and the home.
    pub env: BTreeMap<&'static str, String>,
    pub sim: Arc<Simulation>,
    daemon: Child,
    prompts: Receiver<Prompt>,
    pub cancelled: Receiver<()>,
    pub inhibitors: Receiver<Inhibitor>,
}

impl Desktop {
    /// With the setup done, and the secrets web/dev and web/prod in the vault.
    pub fn new() -> Self {
        // Setup itself has its own tests, so once is enough.
        static POLICY: OnceLock<Vec<u8>> = OnceLock::new();
        let policy = POLICY.get_or_init(|| {
            let d = Self::without_setup();
            let (status, printed) = d.answer(&["setup"], "y");
            assert!(status.success(), "setup: {printed}");
            fs::read(d.policy()).unwrap()
        });
        let d = Self::without_setup();
        fs::write(d.policy(), policy).unwrap();
        d
    }

    pub fn without_setup() -> Self {
        let sb = Sandbox::new();
        let root = sb.vault().parent().unwrap().to_owned();
        fs::create_dir(root.join("bin")).unwrap();
        let at = |sub: &str| root.join(sub).to_str().unwrap().to_owned();
        assert!(at("run/envbro.sock").len() < 100, "TMPDIR is too long");
        script(&root.join("bin/sudo"), SUDO);

        let (daemon, address) = start_bus(&root);
        let (prompts, prompts_) = channel();
        let (cancelled, cancelled_) = channel();
        let (inhibitors, inhibitors_) = channel();
        let sim = Arc::new(Simulation {
            bus: connection::Builder::address(address.as_str())
                .unwrap()
                .build()
                .unwrap(),
            actions: root.join("actions"),
            polkit: Mutex::new(Polkit::Asks),
            has_session: Mutex::new(true),
            leader: Mutex::new(start_leader()),
            kept: Mutex::default(),
            waiting: Mutex::default(),
            callers: Mutex::default(),
            prompts,
            cancelled,
            inhibitors,
        });
        let calls = MessageIterator::from(&sim.bus);
        let server = sim.clone();
        thread::spawn(move || {
            for call in calls.map_while(Result::ok) {
                if call.message_type() == Type::MethodCall {
                    let _ = server.handle(call);
                }
            }
        });
        sim.bus.request_name("org.freedesktop.PolicyKit1").unwrap();
        sim.start_logind();

        // In case envbro looks for the usual buses instead of the simulated one.
        let nowhere = format!("unix:path={}", at("no-bus"));
        let env = BTreeMap::from([
            ("PATH", format!("{}:/usr/bin:/bin", at("bin"))),
            ("TERM", "xterm-256color".to_owned()),
            ("XDG_RUNTIME_DIR", at("run")),
            ("DBUS_SYSTEM_BUS_ADDRESS", nowhere.clone()),
            ("DBUS_SESSION_BUS_ADDRESS", nowhere),
            ("ENVBRO_TEST_SYSTEM_BUS", address),
            ("ENVBRO_TEST_POLICY_DIR", at("actions")),
            ("ENVBRO_TEST_MINUTE_MS", LONG_MINUTE.to_owned()),
        ]);
        let d = Self {
            sb,
            env,
            sim,
            daemon,
            prompts: prompts_,
            cancelled: cancelled_,
            inhibitors: inhibitors_,
        };
        for (secret, value) in [("web/dev", DEV), ("web/prod", PROD)] {
            let args = ["add", secret, "TOKEN", "--description", "reading issues"];
            let out = spawn(d.command_with_passphrase(&args), value).finish();
            assert!(out.status.success(), "{out:?}");
        }
        d
    }

    /// With minutes this short.
    pub fn with_minute(minute: Duration) -> Self {
        let mut d = Self::new();
        d.env
            .insert("ENVBRO_TEST_MINUTE_MS", minute.as_millis().to_string());
        d
    }

    pub fn path(&self, sub: &str) -> PathBuf {
        self.sb.vault().parent().unwrap().join(sub)
    }

    pub fn socket(&self) -> PathBuf {
        self.path("run/envbro.sock")
    }

    pub fn policy(&self) -> PathBuf {
        let name = format!("io.github.nicolasluduena.envbro.u{}.policy", uid());
        self.path("actions").join(name)
    }

    /// The arguments of every call to sudo so far, one on each line.
    pub fn sudo_log(&self) -> String {
        fs::read_to_string(self.path("bin/sudo.log")).unwrap_or_default()
    }

    // Commands without a terminal.

    /// Takes away everything the real session has in its environment.
    fn isolate(&self, cmd: &mut Command) {
        cmd.env_clear()
            .envs(self.sb.envs(""))
            .env_remove("ENVBRO_PASSPHRASE")
            .envs(&self.env)
            .current_dir(self.path("src"));
    }

    pub fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(BIN);
        self.isolate(&mut cmd);
        cmd.args(args);
        cmd
    }

    fn command_with_passphrase(&self, args: &[&str]) -> Command {
        let mut cmd = self.command(args);
        cmd.env("ENVBRO_PASSPHRASE", PASS);
        cmd
    }

    pub fn with_passphrase(&self, args: &[&str]) -> Output {
        spawn(self.command_with_passphrase(args), FED).finish()
    }

    pub fn start(&self, args: &[&str]) -> Running {
        spawn(self.command(args), FED)
    }

    /// The prompt that this command has to lead to.
    #[track_caller]
    pub fn prompt(&self, running: &mut Running) -> Prompt {
        match self.prompt_or(|| running.is_done()) {
            Some(prompt) => prompt,
            None => panic!("ended without a prompt: {:?}", running.out),
        }
    }

    /// The next prompt, or `None` if there is none when the command has ended.
    #[track_caller]
    pub fn prompt_or(&self, mut ended: impl FnMut() -> bool) -> Option<Prompt> {
        let started = Instant::now();
        loop {
            let over = ended();
            if let Ok(prompt) = self.prompts.recv_timeout(Duration::from_millis(20)) {
                return Some(prompt);
            }
            if over {
                return None;
            }
            assert!(started.elapsed() < PATIENCE, "neither a prompt nor an end");
        }
    }

    /// Runs a command that has to ask exactly once. Returns the text of the prompt too.
    #[track_caller]
    pub fn ask(&self, args: &[&str], answer: Answer) -> (String, Output) {
        self.ask_for(self.command(args), answer)
    }

    #[track_caller]
    pub fn ask_for(&self, cmd: Command, answer: Answer) -> (String, Output) {
        let mut running = spawn(cmd, FED);
        let prompt = self.prompt(&mut running);
        let text = prompt.text.clone();
        prompt.answer(answer);
        let again = self.prompt_or(|| running.is_done());
        assert!(
            again.is_none(),
            "a second prompt: {:?}",
            again.unwrap().text
        );
        (text, running.finish())
    }

    /// Runs a command, and approves whatever it asks. Returns how often it asked.
    #[track_caller]
    pub fn approve(&self, args: &[&str]) -> (usize, Output) {
        let mut running = self.start(args);
        let mut asked = 0;
        while let Some(prompt) = self.prompt_or(|| running.is_done()) {
            prompt.answer(Answer::Approve);
            asked += 1;
        }
        (asked, running.finish())
    }

    /// Whether a command, which has to work, asks once or not at all.
    #[track_caller]
    pub fn asks(&self, args: &[&str]) -> bool {
        let (asked, out) = self.approve(args);
        assert!(out.status.success(), "{args:?}: {out:?}");
        assert!(asked < 2, "{args:?} asked {asked} times");
        asked == 1
    }

    /// Fails unless commands say that the vault is locked, without asking for a touch.
    #[track_caller]
    pub fn assert_locked(&self) {
        for args in [&["find"][..], &["run", "web/dev", "--", "touch", "ran"]] {
            let (asked, out) = self.approve(args);
            assert_eq!(asked, 0, "{args:?} asked");
            assert_refused(&out, "The vault is locked");
            assert_refused(&out, "envbro unlock");
        }
        assert!(!self.path("src/ran").exists());
    }

    // Commands at a terminal.

    pub fn terminal(&self, args: &[&str]) -> Terminal {
        self.terminal_with(args, |_| ())
    }

    pub fn terminal_with(&self, args: &[&str], change: impl FnOnce(&mut Command)) -> Terminal {
        Terminal::start_with(&self.sb, None, &self.path("src"), args, |cmd| {
            self.isolate(cmd);
            change(cmd);
        })
    }

    /// Gives this answer to every question.
    #[track_caller]
    pub fn answer(&self, args: &[&str], line: &str) -> (ExitStatus, String) {
        let mut terminal = self.terminal(args);
        for _ in 0..5 {
            if !terminal.waits() {
                break;
            }
            terminal.enter(line);
        }
        terminal.exit()
    }

    /// `envbro unlock` with the right passphrase. Returns the process it leaves behind.
    #[track_caller]
    pub fn unlock(&self, options: &[&str]) -> Background {
        self.unlock_printing(options).0
    }

    #[track_caller]
    pub fn unlock_printing(&self, options: &[&str]) -> (Background, String) {
        let mut terminal = self.terminal(&[&["unlock"], options].concat());
        assert!(terminal.waits(), "{:?}", terminal.seen());
        assert!(
            terminal.question().contains("assphrase"),
            "{:?}",
            terminal.seen()
        );
        terminal.enter(PASS);
        let (status, printed) = terminal.exit();
        assert!(status.success(), "unlock: {printed}");
        assert!(!printed.contains(PASS), "{printed}");
        match self.background() {
            Some(background) => (background, printed),
            None => panic!("unlocked, but nothing delays the sleep: {printed}"),
        }
    }

    /// The process that holds a delay inhibitor since the last call.
    pub fn background(&self) -> Option<Background> {
        let held = |i: &Inhibitor| !i.is_released(Duration::ZERO);
        let inhibitor = self.inhibitors.try_iter().filter(held).last()?;
        let pid = self.sim.pid_of(&inhibitor.sender)?;
        Some(Background {
            process: Process::of(pid)?,
            inhibitor,
        })
    }

    /// Ends the bus, and with it polkit and logind.
    pub fn stop_bus(&mut self) {
        let _ = self.daemon.kill();
        let _ = self.daemon.wait();
    }
}

impl Drop for Desktop {
    /// Leaves no process behind, whatever went wrong.
    fn drop(&mut self) {
        self.stop_bus();
        self.sim.log_out();
        let mut left = std::mem::take(&mut *self.sim.callers.lock().unwrap());
        left.extend(UnixStream::connect(self.socket()).ok().and_then(|socket| {
            let peer = rustix::net::sockopt::socket_peercred(socket).ok()?;
            Process::of(peer.pid.as_raw_nonzero().get())
        }));
        // Whatever else has this sandbox in its environment, if it lets us read that.
        let root = self.path("");
        let root = root.to_str().unwrap().as_bytes();
        for entry in fs::read_dir("/proc").unwrap().flatten() {
            let pid = entry.file_name().to_string_lossy().parse().ok();
            let Some(process) = pid.and_then(Process::of) else {
                continue;
            };
            let env = fs::read(entry.path().join("environ")).unwrap_or_default();
            if env.windows(root.len()).any(|w| w == root) {
                left.push(process);
            }
        }
        for process in left {
            if process.pid != std::process::id() as i32 {
                process.kill();
            }
        }
    }
}

/// Does what it is told, but not as root and not outside of the sandbox. Fails like a wrong
/// password if there is a file `sudo.fails`.
const SUDO: &str = r#"#!/bin/sh
printf '%s\n' "$@" >> "$0.log"
if [ -e "$0.fails" ]; then exit 1; fi
case "$*" in */usr/share/*) exit 1 ;; esac
while [ "${1#-}" != "$1" ]; do shift; done
exec env -i PATH=/usr/bin:/bin "$@"
"#;

/// Written by another process: a file that this one has just had open for writing may be busy when
/// it is run, because of what other tests start meanwhile.
pub fn script(path: &Path, content: &str) {
    let mut cmd = Command::new("sh");
    cmd.args(["-c", r#"cat > "$0" && chmod +x "$0""#]).arg(path);
    let out = spawn(cmd, content).finish();
    assert!(out.status.success(), "{out:?}");
}

/// Fails unless a command failed the way it has to: with this in its error, and without a value.
#[track_caller]
pub fn assert_refused(out: &Output, error: &str) {
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(out.stdout.is_empty(), "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stderr.trim().is_empty(), "no error");
    assert!(stderr.contains(error), "no {error:?} in: {stderr}");
    assert_no_values(out, &[PASS, DEV, PROD, FED]);
}

/// A command without a terminal.
pub struct Running {
    process: Process,
    done: Receiver<Output>,
    pub out: Option<Output>,
}

pub fn spawn(mut cmd: Command, input: &str) -> Running {
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let process = Process::of(child.id() as i32).unwrap();
    // Fails if the command doesn't read it.
    let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
    let (sender, done) = channel();
    thread::spawn(move || sender.send(child.wait_with_output().unwrap()));
    Running {
        process,
        done,
        out: None,
    }
}

impl Running {
    pub fn is_done(&mut self) -> bool {
        self.out = self.out.take().or_else(|| self.done.try_recv().ok());
        self.out.is_some()
    }

    #[track_caller]
    pub fn finish(mut self) -> Output {
        let out = self.out.take();
        out.unwrap_or_else(|| self.done.recv_timeout(PATIENCE).expect("envbro hung"))
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = pidfd_send_signal(&self.process.fd, Signal::KILL);
    }
}

/// Any process. Stays the same one when its number is used again.
pub struct Process {
    pub pid: i32,
    fd: OwnedFd,
}

impl Process {
    pub fn of(pid: i32) -> Option<Self> {
        let fd = pidfd_open(Pid::from_raw(pid)?, PidfdFlags::empty()).ok()?;
        Some(Self { pid, fd })
    }

    pub fn is_gone(&self, within: Duration) -> bool {
        is_ready(&self.fd, within)
    }

    pub fn kill(&self) {
        let _ = pidfd_send_signal(&self.fd, Signal::KILL);
        self.is_gone(PATIENCE);
    }

    /// A file of the process in `/proc`.
    pub fn read(&self, file: &str) -> io::Result<String> {
        let bytes = fs::read(format!("/proc/{}/{file}", self.pid))?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }
}

fn is_ready(fd: &OwnedFd, within: Duration) -> bool {
    let mut fds = [PollFd::new(fd, PollFlags::IN)];
    let until = Instant::now() + within;
    loop {
        let left = until.saturating_duration_since(Instant::now());
        match poll(&mut fds, Some(&left.try_into().unwrap())) {
            Err(rustix::io::Errno::INTR) => (),
            ready => return ready.unwrap() > 0,
        }
    }
}

pub struct Background {
    pub process: Process,
    pub inhibitor: Inhibitor,
}

impl Background {
    /// Until it no longer delays the sleep, by which time the vault has to be locked.
    #[track_caller]
    pub fn wait_until_locked(&self) {
        let released = self.inhibitor.is_released(PATIENCE);
        assert!(released, "still holds the inhibitor");
    }
}

pub struct Inhibitor {
    sender: String,
    ours: OwnedFd,
}

impl Inhibitor {
    pub fn is_released(&self, within: Duration) -> bool {
        is_ready(&self.ours, within)
    }
}

pub struct Prompt {
    /// As polkit shows it.
    pub text: String,
    sim: Arc<Simulation>,
    serial: String,
    subject: String,
}

impl Prompt {
    /// Too late if it was cancelled or the bus is gone, which is fine.
    pub fn answer(self, answer: Answer) {
        let mut waiting = self.sim.waiting.lock().unwrap();
        let Some(call) = waiting.remove(&self.serial) else {
            return;
        };
        let _ = match answer {
            Answer::Approve => self.sim.approve(&call, self.subject),
            Answer::Dismiss => {
                let dismissed = [("polkit.dismissed", "true")];
                self.sim.decide(&call, (false, false), &dismissed)
            }
            Answer::Fail => self.sim.decide(&call, (false, false), &[]),
        };
    }
}

/// polkit and logind.
pub struct Simulation {
    pub bus: Connection,
    actions: PathBuf,
    pub polkit: Mutex<Polkit>,
    /// Whether the user has a session with a screen.
    pub has_session: Mutex<bool>,
    /// The process whose end is the logout.
    leader: Mutex<Child>,
    /// Temporary authorizations: the subject of each, by id.
    kept: Mutex<BTreeMap<String, String>>,
    /// The calls that wait for an answer to a prompt, by sender and cancellation id.
    waiting: Mutex<HashMap<String, Message>>,
    callers: Mutex<Vec<Process>>,
    prompts: Sender<Prompt>,
    cancelled: Sender<()>,
    inhibitors: Sender<Inhibitor>,
}

impl Simulation {
    pub fn set(&self, polkit: Polkit) {
        *self.polkit.lock().unwrap() = polkit;
    }

    /// A signal of logind.
    pub fn emit(
        &self,
        path: &str,
        interface: &str,
        name: &str,
        body: &(impl serde::Serialize + DynamicType),
    ) {
        self.bus
            .emit_signal(None::<&str>, path, interface, name, body)
            .unwrap();
    }

    pub fn prepare_for_sleep(&self, starts: bool) {
        let manager = "org.freedesktop.login1.Manager";
        self.emit(LOGIN, manager, "PrepareForSleep", &starts);
    }

    pub fn remove_session(&self, path: &str) {
        let id = path.rsplit('/').next().unwrap();
        let removed = (id, ObjectPath::try_from(path).unwrap());
        let manager = "org.freedesktop.login1.Manager";
        self.emit(LOGIN, manager, "SessionRemoved", &removed);
    }

    /// As systemd 262 does it if it doesn't kill the user's processes: the leader of the session
    /// is gone and its state is "closing", and nothing tells so on the bus. `SessionRemoved` would
    /// only come once envbro's own process is gone as well.
    pub fn log_out(&self) {
        let mut leader = self.leader.lock().unwrap();
        let _ = leader.kill();
        let _ = leader.wait();
    }

    /// The session has a leader again, after `log_out`.
    pub fn log_in(&self) {
        *self.leader.lock().unwrap() = start_leader();
    }

    /// logind leaves the bus, where polkit stays.
    pub fn stop_logind(&self) {
        assert!(self.bus.release_name("org.freedesktop.login1").unwrap());
    }

    pub fn start_logind(&self) {
        self.bus.request_name("org.freedesktop.login1").unwrap();
    }

    pub fn lock_session(&self, path: &str) {
        self.emit(path, "org.freedesktop.login1.Session", "Lock", &());
    }

    pub fn hint(&self, path: &str, locked: bool) {
        let changed = HashMap::from([("LockedHint", Value::from(locked))]);
        let body = (
            "org.freedesktop.login1.Session",
            changed,
            Vec::<&str>::new(),
        );
        let properties = "org.freedesktop.DBus.Properties";
        self.emit(path, properties, "PropertiesChanged", &body);
    }

    /// The process that opened this connection to the bus.
    fn pid_of(&self, sender: &str) -> Option<i32> {
        let bus = "org.freedesktop.DBus";
        let name = "GetConnectionUnixProcessID";
        let path = "/org/freedesktop/DBus";
        let reply = self
            .bus
            .call_method(Some(bus), path, Some(bus), name, &sender);
        Some(reply.ok()?.body().deserialize::<u32>().ok()? as i32)
    }

    fn handle(self: &Arc<Self>, call: Message) -> zbus::Result<()> {
        let header = call.header();
        let sender = header.sender().unwrap().to_string();
        let caller = self.pid_of(&sender).and_then(Process::of);
        self.callers.lock().unwrap().extend(caller);

        let body = call.body();
        let path = header.path().unwrap().as_str();
        let interface = header.interface().map_or("", |i| i.as_str());
        let user = format!("{LOGIN}/user/_{}", uid());
        match (interface, header.member().unwrap().as_str()) {
            ("org.freedesktop.PolicyKit1.Authority", "CheckAuthorization") => {
                self.check(&call, &sender)
            }
            ("org.freedesktop.PolicyKit1.Authority", "CancelCheckAuthorization") => {
                let id: String = body.deserialize()?;
                let waiting = self.waiting.lock().unwrap().remove(&(sender + &id));
                if let Some(waiting) = waiting {
                    self.refuse(&waiting, "Cancelled", "The check was cancelled")?;
                    let _ = self.cancelled.send(());
                }
                self.bus.reply(&header, &())
            }
            ("org.freedesktop.PolicyKit1.Authority", "RevokeTemporaryAuthorizationById") => {
                let id: String = body.deserialize()?;
                if self.kept.lock().unwrap().remove(&id).is_none() {
                    let error = format!("No such authorization with id `{id}'");
                    return self.refuse(&call, "Failed", &error);
                }
                self.bus.reply(&header, &())
            }
            ("org.freedesktop.login1.Manager", "Inhibit") => {
                let (what, _, _, mode): (String, String, String, String) = body.deserialize()?;
                if (what.as_str(), mode.as_str()) != ("sleep", "delay") {
                    return self.unknown(&call);
                }
                let flags = rustix::pipe::PipeFlags::CLOEXEC;
                let (ours, theirs) = rustix::pipe::pipe_with(flags).unwrap();
                let _ = self.inhibitors.send(Inhibitor { sender, ours });
                self.bus.reply(&header, &Fd::from(theirs))
            }
            ("org.freedesktop.login1.Manager", "GetUser")
                if body.deserialize::<u32>()? == uid() =>
            {
                self.bus
                    .reply(&header, &ObjectPath::try_from(user).unwrap())
            }
            ("org.freedesktop.DBus.Properties", member) => {
                let properties = if path == user {
                    let (id, path) = match *self.has_session.lock().unwrap() {
                        true => (SESSION_ID, SESSION),
                        false => ("", "/"),
                    };
                    let session = (id, ObjectPath::try_from(path).unwrap());
                    HashMap::from([("Display", Value::new(session))])
                } else if path == SESSION {
                    let mut leader = self.leader.lock().unwrap();
                    let state = match leader.try_wait().unwrap() {
                        None => "active",
                        Some(_) => "closing",
                    };
                    HashMap::from([
                        ("Leader", Value::from(leader.id())),
                        ("State", Value::from(state)),
                        ("Id", Value::from(SESSION_ID)),
                        ("LockedHint", Value::from(false)),
                    ])
                } else {
                    HashMap::new()
                };
                if member == "GetAll" {
                    return self.bus.reply(&header, &properties);
                }
                let (_, name): (String, String) = body.deserialize()?;
                match properties.get(name.as_str()) {
                    Some(value) => self.bus.reply(&header, value),
                    None => self.unknown(&call),
                }
            }
            _ => self.unknown(&call),
        }
    }

    fn check(self: &Arc<Self>, call: &Message, sender: &str) -> zbus::Result<()> {
        type Subject = (String, BTreeMap<String, OwnedValue>);
        let body = call.body();
        let (subject, action, details, flags, id): (Subject, String, Strings, u32, String) =
            body.deserialize()?;
        let mut policies = files(&self.actions)
            .into_iter()
            .filter(|path| path.extension().is_some_and(|e| e == "policy"))
            .map(|path| fs::read_to_string(path).unwrap().replace('\'', "\""));
        let registered = format!("<action id=\"{action}\"");
        let policy = policies.find(|policy| policy.contains(&registered));
        let Some(policy) = policy else {
            let error = format!("Action {action} is not registered");
            return self.refuse(call, "Failed", &error);
        };
        if !details.is_empty() && !policy.contains(&format!("unix-user:{}<", uid())) {
            let error = "Only trusted callers (e.g. uid 0 or an action owner) can use \
                         CheckAuthorization() and pass details";
            return self.refuse(call, "NotAuthorized", error);
        }

        let by = format!("{subject:?}");
        let kept = self.kept.lock().unwrap().clone();
        if let Some((id, _)) = kept.iter().find(|(_, subject)| **subject == by) {
            return self.decide(call, (true, false), &[(KEPT, id)]);
        }
        // The agent belongs to the session with the screen.
        let elsewhere = subject.0 == "unix-session"
            && subject
                .1
                .get("session-id")
                .and_then(|id| id.downcast_ref::<&str>().ok())
                != Some(SESSION_ID);
        match *self.polkit.lock().unwrap() {
            Polkit::AlwaysYes => return self.decide(call, (true, false), &[]),
            Polkit::AlwaysNo => return self.decide(call, (false, false), &[]),
            Polkit::Asks | Polkit::AsksAndKeeps if flags & 1 == 1 && !elsewhere => (),
            Polkit::AsksAndKeeps => {
                let retains = ("polkit.retains_authorization_after_challenge", "1");
                let result = ("polkit.result", "auth_self_keep");
                return self.decide(call, (false, true), &[result, retains]);
            }
            _ => return self.decide(call, (false, true), &[("polkit.result", "auth_self")]),
        }
        let serial = sender.to_owned() + &id;
        let mut waiting = self.waiting.lock().unwrap();
        if id.is_empty() {
            let error = "The tests need a cancellation id to tell the prompts apart";
            return self.refuse(call, "Failed", error);
        }
        if waiting.contains_key(&serial) {
            let error = format!("Given cancellation_id {id} is already in use for name {sender}");
            return self.refuse(call, "CancellationIdNotUnique", &error);
        }
        waiting.insert(serial.clone(), call.clone());
        let message = details.get("polkit.message").map_or("", String::as_str);
        let _ = self.prompts.send(Prompt {
            text: expand(message, &details),
            sim: self.clone(),
            serial,
            subject: by,
        });
        Ok(())
    }

    fn approve(&self, call: &Message, subject: String) -> zbus::Result<()> {
        if *self.polkit.lock().unwrap() != Polkit::AsksAndKeeps {
            return self.decide(call, (true, false), &[]);
        }
        // Like the ids of polkit, never the same twice.
        let id = format!("tmpauthz{}", call.primary_header().serial_num());
        self.kept.lock().unwrap().insert(id.clone(), subject);
        self.decide(call, (true, false), &[(KEPT, &id)])
    }

    fn decide(
        &self,
        call: &Message,
        (is_authorized, is_challenge): (bool, bool),
        details: &[(&str, &str)],
    ) -> zbus::Result<()> {
        let details: HashMap<_, _> = details.iter().copied().collect();
        self.bus
            .reply(&call.header(), &((is_authorized, is_challenge, details),))
    }

    fn refuse(&self, call: &Message, error: &str, text: &str) -> zbus::Result<()> {
        let error = format!("org.freedesktop.PolicyKit1.Error.{error}");
        self.bus.reply_error(&call.header(), error, &text)
    }

    fn unknown(&self, call: &Message) -> zbus::Result<()> {
        let error = "org.freedesktop.DBus.Error.UnknownMethod";
        let text = format!("The simulation doesn't know this: {call:?}");
        self.bus.reply_error(&call.header(), error, &text)
    }
}

/// Replaces each `$(name)` with that detail, once, as polkit does. What it can't replace stays, so
/// that the tests notice it.
pub fn expand(message: &str, details: &Strings) -> String {
    let mut text = String::new();
    let mut rest = message;
    while let Some((before, (name, after))) = rest
        .split_once("$(")
        .and_then(|(before, rest)| Some((before, rest.split_once(')')?)))
    {
        text += before;
        match details.get(name) {
            Some(value) => text += value,
            None => text += &format!("$({name})"),
        }
        rest = after;
    }
    text + rest
}

fn start_bus(root: &Path) -> (Child, String) {
    let config = root.join("bus.conf");
    let socket = root.join("bus").display().to_string();
    fs::write(
        &config,
        format!(
            r#"<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>system</type>
  <listen>unix:path={socket}</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <allow user="*"/>
    <allow own="*"/>
    <allow send_type="method_call"/>
    <allow send_type="signal"/>
    <allow send_requested_reply="true" send_type="method_return"/>
    <allow send_requested_reply="true" send_type="error"/>
    <allow receive_type="method_call"/>
    <allow receive_type="signal"/>
    <allow receive_type="method_return"/>
    <allow receive_type="error"/>
  </policy>
</busconfig>"#
        ),
    )
    .unwrap();
    let mut cmd = Command::new("dbus-daemon");
    cmd.args([
        "--nofork",
        "--nopidfile",
        "--print-address",
        "--config-file",
    ])
    .arg(config)
    .stdin(Stdio::null())
    .stdout(Stdio::piped());
    let mut daemon = spawn_helper(cmd);
    let mut address = String::new();
    BufReader::new(daemon.stdout.take().unwrap())
        .read_line(&mut address)
        .unwrap();
    assert!(!address.is_empty(), "dbus-daemon didn't start");
    (daemon, address.trim().to_owned())
}

fn start_leader() -> Child {
    let mut cmd = Command::new("sleep");
    cmd.arg("infinity").env_clear().stdout(Stdio::null());
    spawn_helper(cmd)
}

/// A process that ends with the test, also when that is killed.
fn spawn_helper(mut cmd: Command) -> Child {
    unsafe {
        cmd.pre_exec(|| {
            rustix::process::set_parent_process_death_signal(Some(Signal::KILL))?;
            Ok(())
        })
    };
    cmd.spawn().unwrap()
}

/// A Wayland compositor that only tells its clients about the lock screen, if it offers that.
pub struct Compositor {
    listener: UnixListener,
    socket: PathBuf,
    clients: Arc<Mutex<Vec<UnixStream>>>,
    notifications: Arc<Mutex<Vec<(UnixStream, u32)>>>,
}

impl Compositor {
    /// envbro finds it if `WAYLAND_DISPLAY` has this name.
    pub fn start(d: &Desktop, name: &str, offers_lock_notifier: bool) -> Self {
        let socket = d.path("run").join(name);
        let new = Self {
            listener: UnixListener::bind(&socket).unwrap(),
            socket,
            clients: Arc::default(),
            notifications: Arc::default(),
        };
        let listener = new.listener.try_clone().unwrap();
        let clients = new.clients.clone();
        let notifications = new.notifications.clone();
        thread::spawn(move || {
            for client in listener.incoming().map_while(Result::ok) {
                clients.lock().unwrap().push(client.try_clone().unwrap());
                let notifications = notifications.clone();
                thread::spawn(move || serve(client, offers_lock_notifier, &notifications));
            }
        });
        new
    }

    /// Ends it, as in a crash: every connection is closed. Returns how many there were.
    pub fn stop(&self) -> usize {
        fs::remove_file(&self.socket).unwrap();
        rustix::net::shutdown(&self.listener, rustix::net::Shutdown::Both).unwrap();
        let clients = self.clients.lock().unwrap();
        // Fails for those that are gone already.
        let closed = clients.iter().map(|c| c.shutdown(Shutdown::Both));
        closed.filter(Result::is_ok).count()
    }

    /// Tells every client that asked for it. Returns how many there are.
    pub fn lock(&self) -> usize {
        let mut notifications = self.notifications.lock().unwrap();
        for (client, id) in notifications.iter_mut() {
            let _ = send(client, *id, 0, &[]);
        }
        notifications.len()
    }
}

/// Speaks just enough of the Wayland protocol, until the client is gone.
fn serve(
    mut client: UnixStream,
    offers_lock_notifier: bool,
    notifications: &Mutex<Vec<(UnixStream, u32)>>,
) -> io::Result<()> {
    const DISPLAY: u32 = 1;
    let (mut registry, mut notifier) = (0, 0);
    loop {
        let mut header = [0; 8];
        client.read_exact(&mut header)?;
        let [object, size_and_opcode] = [0, 4].map(|at| {
            let word = header[at..at + 4].try_into().unwrap();
            u32::from_ne_bytes(word)
        });
        let mut args = vec![0; (size_and_opcode >> 16) as usize - 8];
        client.read_exact(&mut args)?;
        // The new object, which is the last argument of every request that has one.
        let new = args.last_chunk().map_or(0, |id| u32::from_ne_bytes(*id));
        match (object, size_and_opcode & 0xffff) {
            // sync: the callback is done, and its id is free.
            (DISPLAY, 0) => {
                send(&mut client, new, 0, &0u32.to_ne_bytes())?;
                send(&mut client, DISPLAY, 1, &new.to_ne_bytes())?;
            }
            // get_registry
            (DISPLAY, 1) => {
                registry = new;
                let globals = [("wl_compositor", 6u32), ("hyprland_lock_notifier_v1", 1)];
                let offered = if offers_lock_notifier { 2 } else { 1 };
                for (n, (name, version)) in (1u32..).zip(globals).take(offered) {
                    let mut global = n.to_ne_bytes().to_vec();
                    global.extend((name.len() as u32 + 1).to_ne_bytes());
                    global.extend(name.as_bytes());
                    global.resize(8 + (name.len() + 1).next_multiple_of(4), 0);
                    global.extend(version.to_ne_bytes());
                    send(&mut client, registry, 0, &global)?;
                }
            }
            // bind
            (object, 0) if object == registry => {
                if args.starts_with(&2u32.to_ne_bytes()) {
                    notifier = new;
                }
            }
            // get_lock_notification
            (object, 1) if object == notifier => {
                let mut notifications = notifications.lock().unwrap();
                notifications.push((client.try_clone()?, new));
            }
            // destroy
            _ => send(&mut client, DISPLAY, 1, &object.to_ne_bytes())?,
        }
    }
}

fn send(client: &mut UnixStream, object: u32, opcode: u32, args: &[u8]) -> io::Result<()> {
    let mut event = object.to_ne_bytes().to_vec();
    event.extend(((args.len() as u32 + 8) << 16 | opcode).to_ne_bytes());
    event.extend(args);
    client.write_all(&event)
}
