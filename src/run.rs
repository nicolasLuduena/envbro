//! Runs a command with secrets in its environment, and masks them in what it prints.
//!
//! At a terminal, the command gets a pseudo-terminal of its own, with envbro in between. Everywhere
//! else its output goes through one pipe for stdout and one for stderr.

use crate::escape::escape;
use crate::mask::{Masker, Patterns};
use anyhow::{Context, Result};
use rustix::event::{poll, PollFd, PollFlags, Timespec};
use rustix::fs::{Mode, OFlags};
use rustix::io::{Errno, FdFlags};
use rustix::process::{getpgrp, kill_process, kill_process_group, Pid, Signal};
use rustix::pty::OpenptFlags;
use rustix::termios::{OptionalActions, Termios};
use signal_hook::consts::{SIGCHLD, SIGHUP, SIGINT, SIGQUIT, SIGTERM, SIGWINCH};
use signal_hook::iterator::{backend::SignalDelivery, exfiltrator::SignalOnly};
use std::ffi::OsString;
use std::fs::File;
use std::io::{ErrorKind, IsTerminal, Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::Arc;

/// How long the output may stop in the middle of a word before a person sees the start of it.
const PEEK_AFTER: Timespec = Timespec {
    tv_sec: 0,
    tv_nsec: 50_000_000,
};
/// After the command has ended. More than a terminal can hold, but others may keep writing to it.
const MAX_READS_AT_END: usize = 64;

/// Returns the exit code of the command, or 128 + N if signal N ended it, as shells do.
pub fn run(command: &[OsString], variables: &[(String, String)]) -> Result<u8> {
    let (program, args) = command.split_first().context("No command to run")?;
    let values = variables.iter().map(|(_, value)| value.as_str());
    let patterns = Arc::new(Patterns::new(values));
    let mut command = Command::new(program);
    command
        .args(args)
        .envs(variables.iter().map(|(key, value)| (key, value)))
        // Last, so that nothing stored can bring it back.
        .env_remove("ENVBRO_PASSPHRASE");

    // Before the command starts, so that none is missed.
    let (read, write) = UnixStream::pair()?;
    let watched = [SIGCHLD, SIGHUP, SIGINT, SIGQUIT, SIGTERM, SIGWINCH];
    let mut signals = SignalDelivery::with_pipe(read, write, SignalOnly, watched)?;

    let at_terminal = is_at_terminal();
    let mut session = if at_terminal {
        Session::at_terminal(command, &patterns)
    } else {
        Session::with_pipes(command, &patterns)
    }
    .with_context(|| format!("Failed to run {}", escape(&program.to_string_lossy())))?;
    let _raw = at_terminal.then(RawMode::start).transpose()?;

    let status = loop {
        session.wait(signals.get_read())?;
        for signal in signals.pending() {
            session.pass_on_signal(signal);
        }
        if let Some(status) = session.finished()? {
            break status;
        }
    };
    let code = status.code().or(status.signal().map(|signal| 128 + signal));
    Ok(code.and_then(|code| u8::try_from(code).ok()).unwrap_or(1))
}

/// Whether a person sees the output and types the input. Not for a job in the background, which
/// may not change the settings of the terminal.
fn is_at_terminal() -> bool {
    let stdin = std::io::stdin();
    stdin.is_terminal()
        && std::io::stdout().is_terminal()
        && rustix::termios::tcgetpgrp(&stdin).is_ok_and(|group| group == getpgrp())
}

/// A running command and what connects it to the outside.
struct Session {
    child: Child,
    /// Known once it has ended.
    status: Option<ExitStatus>,
    /// The first one is stdout.
    outputs: Vec<Output>,
    /// Whether it has a terminal of its own.
    own_terminal: bool,
    /// Leads to that terminal, until it is hung up.
    keyboard: Option<Keyboard>,
}

impl Session {
    fn with_pipes(mut command: Command, patterns: &Arc<Patterns>) -> Result<Self> {
        let mut child = command
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let stdout = child.stdout.take().context("No stdout")?;
        let stderr = child.stderr.take().context("No stderr")?;
        Ok(Self {
            child,
            status: None,
            outputs: vec![
                Output::new(stdout.into(), std::io::stdout(), patterns)?,
                Output::new(stderr.into(), std::io::stderr(), patterns)?,
            ],
            own_terminal: false,
            keyboard: None,
        })
    }

    fn at_terminal(mut command: Command, patterns: &Arc<Patterns>) -> Result<Self> {
        let (ours, theirs) = open_terminal()?;
        let stdin = theirs.try_clone()?;
        // If it is redirected, it stays apart.
        let stderr = if std::io::stderr().is_terminal() {
            theirs.try_clone()?.into()
        } else {
            Stdio::piped()
        };
        command.stdin(stdin).stdout(theirs).stderr(stderr);
        // SAFETY: only makes system calls, which are allowed between fork and exec.
        unsafe {
            command.pre_exec(|| {
                rustix::process::setsid()?;
                rustix::process::ioctl_tiocsctty(rustix::stdio::stdin())?;
                Ok(())
            });
        }
        let mut child = command.spawn()?;
        // Closes our copies of its side. The output doesn't end as long as one is open.
        drop(command);

        let mut outputs = vec![Output::new(ours.try_clone()?, std::io::stdout(), patterns)?];
        if let Some(stderr) = child.stderr.take() {
            outputs.push(Output::new(stderr.into(), std::io::stderr(), patterns)?);
        }
        Ok(Self {
            child,
            status: None,
            outputs,
            own_terminal: true,
            keyboard: Some(Keyboard {
                terminal: ours.into(),
                typed: vec![],
                ended: false,
            }),
        })
    }

    /// Waits until something happens, and passes input and output on.
    fn wait(&mut self, signals: impl AsFd) -> Result<()> {
        let stdin = std::io::stdin();
        let mut fds = vec![PollFd::new(&signals, PollFlags::IN)];
        for source in self.outputs.iter().filter_map(|o| o.source.as_ref()) {
            fds.push(PollFd::new(source, PollFlags::IN));
        }
        let input = fds.len();
        match &self.keyboard {
            // Nothing new is read before the terminal took the last input.
            Some(k) if !k.typed.is_empty() => fds.push(PollFd::new(&k.terminal, PollFlags::OUT)),
            Some(k) if !k.ended => fds.push(PollFd::new(&stdin, PollFlags::IN)),
            _ => {}
        }
        let peek = self.own_terminal && self.outputs.iter().any(|o| o.peek);
        let count = match poll(&mut fds, peek.then_some(&PEEK_AFTER)) {
            Err(Errno::INTR) => return Ok(()),
            count => count?,
        };
        let ready: Vec<bool> = fds.iter().map(|fd| !fd.revents().is_empty()).collect();

        if count == 0 {
            self.outputs.iter_mut().for_each(Output::peek);
        }
        let open = self.outputs.iter_mut().filter(|o| o.source.is_some());
        for (output, ready) in open.zip(&ready[1..input]) {
            if *ready {
                output.pass_on();
            }
        }
        if ready.get(input) == Some(&true) {
            self.keyboard.iter_mut().for_each(Keyboard::pass_on);
        }
        if self.outputs[0].unwanted {
            self.keyboard = None;
        }
        Ok(())
    }

    fn pass_on_signal(&mut self, signal: i32) {
        let signal = match signal {
            SIGWINCH => {
                if let Some(keyboard) = &self.keyboard {
                    // The command can do without.
                    let _ = copy_size(&keyboard.terminal);
                }
                return;
            }
            // A terminal sends the signals of Ctrl-C and Ctrl-\ to the command as well.
            SIGINT | SIGQUIT if !self.own_terminal && File::open("/dev/tty").is_ok() => return,
            SIGHUP => Signal::HUP,
            SIGINT => Signal::INT,
            SIGQUIT => Signal::QUIT,
            SIGTERM => Signal::TERM,
            _ => return,
        };
        // Once it was waited for, another process may have its id.
        if self.status.is_some() {
            return;
        }
        let pid = Pid::from_child(&self.child);
        // Fails if it has just ended, which is fine.
        let _ = if self.own_terminal {
            kill_process_group(pid, signal)
        } else {
            kill_process(pid, signal)
        };
    }

    /// The status, once the command has ended and all of its output was passed on.
    fn finished(&mut self) -> Result<Option<ExitStatus>> {
        if self.status.is_none() {
            self.status = self.child.try_wait()?;
        }
        if self.status.is_some() && self.own_terminal {
            // As at any terminal, don't wait for processes it left in the background.
            for output in &mut self.outputs {
                let _ = (0..MAX_READS_AT_END).try_for_each(|_| output.pass_on().then_some(()));
                output.end();
            }
        }
        let ended = self.outputs.iter().all(|o| o.source.is_none());
        Ok(self.status.filter(|_| ended))
    }
}

/// One stream of the command.
struct Output {
    /// Never blocks. `None` once it has ended.
    source: Option<File>,
    sink: Box<dyn Write>,
    masker: Masker,
    /// Whether to look at what the masker holds back if nothing more arrives.
    peek: bool,
    /// Whether nobody takes it any more.
    unwanted: bool,
}

impl Output {
    fn new(source: OwnedFd, sink: impl Write + 'static, patterns: &Arc<Patterns>) -> Result<Self> {
        rustix::io::ioctl_fionbio(&source, true)?;
        Ok(Self {
            source: Some(source.into()),
            sink: Box::new(sink),
            masker: Masker::new(patterns.clone()),
            peek: false,
            unwanted: false,
        })
    }

    /// Returns whether there was anything.
    fn pass_on(&mut self) -> bool {
        let Some(source) = &mut self.source else {
            return false;
        };
        let mut buffer = [0; 64 * 1024];
        match source.read(&mut buffer) {
            Ok(n @ 1..) => {
                let printable = self.masker.push(&buffer[..n]);
                self.peek = true;
                self.print(&printable);
                true
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => false,
            // Linux reports an error when a pseudo-terminal ends.
            Ok(0) | Err(_) => {
                self.end();
                false
            }
        }
    }

    fn peek(&mut self) {
        self.peek = false;
        let printable = self.masker.peek();
        self.print(&printable);
    }

    fn end(&mut self) {
        self.source = None;
        let printable = self.masker.finish();
        self.print(&printable);
    }

    fn print(&mut self, text: &[u8]) {
        if text.is_empty() || self.unwanted {
            return;
        }
        let printed = self.sink.write_all(text).and_then(|()| self.sink.flush());
        if printed.is_err() {
            // The command finds out when it writes again, as it would without envbro.
            self.unwanted = true;
            self.source = None;
        }
    }
}

/// Takes what a person types to the command's terminal.
struct Keyboard {
    /// Never blocks, because it is the same as the source of the output.
    terminal: File,
    /// Not yet taken by the terminal.
    typed: Vec<u8>,
    ended: bool,
}

impl Keyboard {
    fn pass_on(&mut self) {
        if self.typed.is_empty() {
            let mut buffer = [0; 4096];
            match rustix::io::read(std::io::stdin(), &mut buffer) {
                Ok(n @ 1..) => self.typed.extend(&buffer[..n]),
                Err(Errno::INTR | Errno::AGAIN) => {}
                Ok(0) | Err(_) => self.ended = true,
            }
            return;
        }
        match self.terminal.write(&self.typed) {
            Ok(n) => drop(self.typed.drain(..n)),
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {}
            Err(_) => {
                self.typed.clear();
                self.ended = true;
            }
        }
    }
}

/// A new pseudo-terminal that looks like the one envbro runs at: our side and the command's side.
fn open_terminal() -> Result<(OwnedFd, OwnedFd)> {
    let ours = rustix::pty::openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY)?;
    rustix::io::fcntl_setfd(&ours, FdFlags::CLOEXEC)?;
    rustix::pty::grantpt(&ours)?;
    rustix::pty::unlockpt(&ours)?;
    let theirs = rustix::fs::open(
        rustix::pty::ptsname(&ours, vec![])?,
        OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let settings = rustix::termios::tcgetattr(std::io::stdin())?;
    rustix::termios::tcsetattr(&theirs, OptionalActions::Now, &settings)?;
    copy_size(&theirs)?;
    Ok((ours, theirs))
}

fn copy_size(terminal: impl AsFd) -> rustix::io::Result<()> {
    let size = rustix::termios::tcgetwinsize(std::io::stdin())?;
    rustix::termios::tcsetwinsize(terminal, size)
}

/// As long as this lives, the person's terminal hands over every key as it is. The command's own
/// terminal is the one that shows what is typed and turns Ctrl-C into a signal.
struct RawMode {
    before: Termios,
}

impl RawMode {
    fn start() -> Result<Self> {
        let before = rustix::termios::tcgetattr(std::io::stdin())?;
        let mut raw = before.clone();
        raw.make_raw();
        rustix::termios::tcsetattr(std::io::stdin(), OptionalActions::Drain, &raw)?;
        Ok(Self { before })
    }
}

impl Drop for RawMode {
    fn drop(&mut self) {
        let _ = rustix::termios::tcsetattr(std::io::stdin(), OptionalActions::Drain, &self.before);
    }
}
