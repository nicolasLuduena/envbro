//! Runs a command with secrets in its environment, and masks them in what it prints.
//!
//! At a terminal, the command gets a pseudo-terminal of its own, with envbro in between. Everywhere
//! else its output goes through one pipe for stdout and one for stderr.

use crate::core_dumps;
use crate::escape::{escape, tell};
use crate::mask::{Masker, Patterns};
use anyhow::{Context, Result};
use rustix::event::{PollFlags, Timespec};
use rustix::fs::{Mode, OFlags};
use rustix::io::{Errno, FdFlags};
use rustix::pipe::PIPE_BUF;
use rustix::process::{
    getpgrp, kill_current_process_group, kill_process, kill_process_group, waitid, Pid, Signal,
    WaitId, WaitIdOptions,
};
use rustix::pty::OpenptFlags;
use rustix::termios::{OptionalActions, Termios};
use signal_hook::consts::{SIGCHLD, SIGHUP, SIGINT, SIGQUIT, SIGTERM, SIGWINCH};
use signal_hook::iterator::{backend::SignalDelivery, exfiltrator::WithRawSiginfo};
use std::collections::VecDeque;
use std::ffi::OsString;
use std::fs::File;
use std::io::{ErrorKind, IsTerminal, Read, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// How long the output may stop in the middle of a word before a person sees the start of it.
const PEEK_AFTER: Duration = Duration::from_millis(50);
/// How long the last output may wait for its reader once a signal has asked envbro to end.
const GIVE_UP_AFTER: Duration = Duration::from_secs(1);
/// How long what the command left in the background may go on printing after such a signal. The
/// command may have told it to end, too.
const GRACE: Duration = Duration::from_secs(3);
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
    core_dumps::leave_as_before(&mut command);

    // Before the command starts, so that none is missed.
    let (read, write) = UnixStream::pair()?;
    let ending = [SIGHUP, SIGINT, SIGQUIT, SIGTERM];
    // Those that are ignored, as after `nohup`, stay that way for envbro and the command.
    let ending = ending.into_iter().filter(|signal| !is_ignored(*signal));
    let watched = ending.chain([SIGCHLD, SIGWINCH]);
    let mut signals = SignalDelivery::with_pipe(read, write, WithRawSiginfo, watched)?;

    let at_terminal = is_at_terminal();
    let session = if at_terminal {
        Session::at_terminal(command, &patterns)
    } else {
        Session::with_pipes(command, &patterns)
    };
    let failed = || format!("Failed to run {}", escape(&program.to_string_lossy()));
    let mut session = match session.with_context(failed) {
        Ok(session) => session,
        // Only starting the command gives this kind of error.
        Err(e) => match e.downcast_ref::<std::io::Error>().map(|e| e.kind()) {
            Some(kind) => {
                tell(&format!("Error: {e:#}"));
                let not_found = kind == ErrorKind::NotFound;
                return Ok(if not_found { 127 } else { 126 });
            }
            None => return Err(e),
        },
    };
    let mut raw = at_terminal.then(RawMode::start).transpose()?;

    // The command can end between `try_wait` in `update_status` and `pending`, which then takes the
    // SIGCHLD. Nothing else may wake envbro after that if another process holds the output open, so
    // it would wait forever. Then this is true, and the next round checks before it waits.
    let mut look_again = false;
    loop {
        if !look_again {
            session.wait(signals.get_read())?;
        }
        // Before the signals: if one of them went to the command as well and ended it, envbro has
        // it by now. So only those of a later round came after the end.
        let had_ended = session.status.is_some();
        session.update_status()?;
        look_again = false;
        for signal in signals.pending() {
            look_again |= signal.si_signo == SIGCHLD && session.status.is_none();
            session.receive(&signal, had_ended);
        }
        if session.has_stopped() {
            // Then the shell notices, and the person can use the terminal until `fg`. All of the job
            // has to stop for that, such as a script that waits for envbro.
            drop(raw.take());
            kill_current_process_group(Signal::STOP)?;
            raw = Some(RawMode::start()?);
            session.go_on();
        }
        if let Some(code) = session.finished() {
            return Ok(code);
        }
    }
}

pub(crate) fn is_ignored(signal: i32) -> bool {
    // SAFETY: all zeros are valid for this struct, and without a new action this only reads.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        libc::sigaction(signal, std::ptr::null(), &mut action) == 0
            && action.sa_sigaction == libc::SIG_IGN
    }
}

/// Whether a terminal sent this signal because of Ctrl-C or Ctrl-\, and not a process.
#[cfg(not(target_os = "macos"))]
fn was_typed(info: &libc::siginfo_t) -> bool {
    !matches!(info.si_code, libc::SI_USER | libc::SI_QUEUE)
}

/// The same for macOS, where `si_code` is 0 for both. The sender of what was typed is the program
/// that shows the terminal, which runs in another session. If another program there sends a signal
/// to a job in the foreground, that looks the same.
#[cfg(target_os = "macos")]
fn was_typed(info: &libc::siginfo_t) -> bool {
    use rustix::process::getsid;
    // Opening it can block otherwise.
    let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC;
    let in_foreground = rustix::fs::open("/dev/tty", flags, Mode::empty())
        .is_ok_and(|tty| rustix::termios::tcgetpgrp(tty).is_ok_and(|group| group == getpgrp()));
    // It has no session any more if it has ended, as the `kill` command has. 0 means that macOS
    // doesn't know: it keeps only the latest sender of all signals, and none while envbro is
    // stopped. Then it counts as typed, because a person can send a signal that got lost again, but
    // many commands lose data after a second Ctrl-C.
    let from_outside = Pid::from_raw(info.si_pid)
        .is_none_or(|sender| getsid(Some(sender)).is_ok_and(|session| Ok(session) != getsid(None)));
    in_foreground && from_outside
}

/// Whether a person sees the output and types the input. Not for a job in the background, which
/// may not change the settings of the terminal.
fn is_at_terminal() -> bool {
    let stdin = std::io::stdin();
    stdin.is_terminal()
        && std::io::stdout().is_terminal()
        && rustix::termios::tcgetpgrp(&stdin).is_ok_and(|group| group == getpgrp())
}

/// Waits until some of these are ready, and tells which. None are if the time is up.
#[cfg(not(target_os = "macos"))]
fn wait_for(
    fds: &[(BorrowedFd<'_>, PollFlags)],
    timeout: Option<&Timespec>,
) -> rustix::io::Result<Vec<bool>> {
    use rustix::event::{poll, PollFd};
    let fds = fds.iter();
    let mut fds: Vec<_> = fds
        .map(|(fd, flags)| PollFd::from_borrowed_fd(*fd, *flags))
        .collect();
    poll(&mut fds, timeout)?;
    Ok(fds.iter().map(|fd| !fd.revents().is_empty()).collect())
}

/// The same for macOS, where `poll` can't wait for `/dev/tty`.
#[cfg(target_os = "macos")]
fn wait_for(
    fds: &[(BorrowedFd<'_>, PollFlags)],
    timeout: Option<&Timespec>,
) -> rustix::io::Result<Vec<bool>> {
    use rustix::event::{fd_set_insert, fd_set_num_elements, select, FdSetElement, FdSetIter};
    use std::os::fd::AsRawFd;
    let bound = fds.iter().map(|(fd, _)| fd.as_raw_fd() + 1).max();
    let bound = bound.unwrap_or_default();
    let mut to_read = vec![FdSetElement::default(); fd_set_num_elements(fds.len(), bound)];
    let mut to_write = to_read.clone();
    for (fd, flags) in fds {
        let set = if flags.contains(PollFlags::OUT) {
            &mut to_write
        } else {
            &mut to_read
        };
        fd_set_insert(set, fd.as_raw_fd());
    }
    let timeout = timeout.map(whole_milliseconds);
    // SAFETY: all of them are open, because they are borrowed.
    unsafe {
        select(
            bound,
            Some(&mut to_read),
            Some(&mut to_write),
            None,
            timeout.as_ref(),
        )?
    };
    let is_ready = |(fd, flags): &(BorrowedFd<'_>, PollFlags)| {
        let set = if flags.contains(PollFlags::OUT) {
            &to_write
        } else {
            &to_read
        };
        FdSetIter::new(set).any(|ready| ready == fd.as_raw_fd())
    };
    Ok(fds.iter().map(is_ready).collect())
}

/// Rounds up. With more than 999 999 microseconds, `select` fails on macOS, and rustix rounds up to
/// 1 000 000 of them.
#[cfg(any(target_os = "macos", test))]
fn whole_milliseconds(time: &Timespec) -> Timespec {
    let milliseconds = (time.tv_nsec + 999_999) / 1_000_000;
    Timespec {
        tv_sec: time.tv_sec + i64::from(milliseconds == 1000),
        tv_nsec: milliseconds % 1000 * 1_000_000,
    }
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
    /// Whether the command is stopped, and envbro has yet to stop too.
    stopped: bool,
    /// The signal that has asked envbro to end.
    ending: Option<i32>,
    /// Until when others may print after the command has ended, if such a signal has arrived.
    deadline: Option<Instant>,
    /// Whether that signal, and not the command, decides on the exit code.
    interrupted: bool,
}

/// What there is to do.
enum Event {
    Signal,
    /// The output with this index has more, or its reader takes more.
    Output(usize),
    Reader(usize),
    Keyboard,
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
                Output::new(stdout.into(), rustix::stdio::stdout(), patterns)?,
                Output::new(stderr.into(), rustix::stdio::stderr(), patterns)?,
            ],
            own_terminal: false,
            keyboard: None,
            stopped: false,
            ending: None,
            deadline: None,
            interrupted: false,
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

        let stdout = rustix::stdio::stdout();
        let mut outputs = vec![Output::new(ours.try_clone()?, stdout, patterns)?];
        if let Some(stderr) = child.stderr.take() {
            let to = rustix::stdio::stderr();
            outputs.push(Output::new(stderr.into(), to, patterns)?);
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
            stopped: false,
            ending: None,
            deadline: None,
            interrupted: false,
        })
    }

    /// Waits until something happens, and passes input and output on.
    fn wait(&mut self, signals: impl AsFd) -> Result<()> {
        let stdin = std::io::stdin();
        let mut events = vec![Event::Signal];
        let mut fds = vec![(signals.as_fd(), PollFlags::IN)];
        for (i, output) in self.outputs.iter().enumerate() {
            // Nothing new is read before the reader took the last piece.
            if !output.pending.is_empty() {
                events.push(Event::Reader(i));
                fds.push((output.reader, PollFlags::OUT));
            } else if let Some(source) = &output.source {
                events.push(Event::Output(i));
                fds.push((source.as_fd(), PollFlags::IN));
            }
        }
        match &self.keyboard {
            // As with the output.
            Some(k) if !k.typed.is_empty() => {
                events.push(Event::Keyboard);
                fds.push((k.terminal.as_fd(), PollFlags::OUT));
            }
            Some(k) if !k.ended => {
                events.push(Event::Keyboard);
                fds.push((stdin.as_fd(), PollFlags::IN));
            }
            _ => {}
        }

        let peek = self.own_terminal && self.outputs.iter().any(|o| o.peek);
        let ended = self.outputs.iter().all(|o| o.source.is_none());
        let giving_up = ended && self.status.is_some() && self.ending.is_some();
        let timeout = if giving_up {
            Some(GIVE_UP_AFTER)
        } else if let Some(deadline) = self.deadline {
            Some(deadline.saturating_duration_since(Instant::now()))
        } else {
            peek.then_some(PEEK_AFTER)
        };
        let timeout = timeout.map(Timespec::try_from).transpose()?;
        let ready = match wait_for(&fds, timeout.as_ref()) {
            Err(Errno::INTR) => return Ok(()),
            ready => ready?,
        };
        if !ready.contains(&true) {
            if giving_up {
                // Exit code 0 would mean that all of it is there.
                self.interrupted = true;
                self.outputs.iter_mut().for_each(Output::give_up);
            }
            if self.own_terminal {
                self.outputs.iter_mut().for_each(Output::peek);
            }
        }
        for (event, _) in events.iter().zip(ready).filter(|(_, ready)| *ready) {
            match event {
                Event::Signal => {}
                Event::Output(i) => drop(self.outputs[*i].read()),
                Event::Reader(i) => self.outputs[*i].write(),
                Event::Keyboard => self.keyboard.iter_mut().for_each(Keyboard::pass_on),
            }
        }
        if self.outputs[0].unwanted {
            self.keyboard = None;
        }
        Ok(())
    }

    /// Handles a signal. `had_ended` tells whether the command had ended before.
    fn receive(&mut self, info: &libc::siginfo_t, had_ended: bool) {
        let signal = info.si_signo;
        let passed_on = match signal {
            SIGWINCH => {
                self.copy_size();
                return;
            }
            SIGHUP => Signal::HUP,
            SIGINT => Signal::INT,
            SIGQUIT => Signal::QUIT,
            SIGTERM => Signal::TERM,
            _ => return,
        };
        // Once it was waited for, another process may have its id.
        if self.status.is_some() {
            if !had_ended && matches!(signal, SIGINT | SIGQUIT) {
                // It was for the command, which has handled it and ended in the meantime.
                return;
            }
            self.ending = Some(signal);
            self.interrupted |= had_ended;
            self.deadline.get_or_insert_with(|| Instant::now() + GRACE);
            return;
        }
        // Commands often go on after a Ctrl-C.
        if matches!(signal, SIGHUP | SIGTERM) {
            self.ending = Some(signal);
        }
        // Then the command has it as well.
        if matches!(signal, SIGINT | SIGQUIT) && !self.own_terminal && was_typed(info) {
            return;
        }
        self.kill(passed_on);
    }

    fn kill(&self, signal: Signal) {
        let pid = Pid::from_child(&self.child);
        // Fails if it has just ended, which is fine.
        let _ = if self.own_terminal {
            kill_process_group(pid, signal)
        } else {
            kill_process(pid, signal)
        };
    }

    fn copy_size(&self) {
        if let Some(keyboard) = &self.keyboard {
            // The command can do without.
            let _ = copy_size(&keyboard.terminal);
        }
    }

    /// Whether the command was stopped, as with SIGSTOP, and all it printed was passed on. Without a
    /// terminal of its own it is in the same job as envbro, and whoever runs that takes care of it.
    fn has_stopped(&mut self) -> bool {
        if !self.own_terminal || self.status.is_some() {
            return false;
        }
        let pid = Pid::from_child(&self.child);
        let options = WaitIdOptions::STOPPED | WaitIdOptions::NOHANG;
        // Tells it only once.
        self.stopped |= waitid(WaitId::Pid(pid), options).is_ok_and(|stopped| stopped.is_some());
        self.stopped
            && self
                .outputs
                .iter_mut()
                .all(|output| output.pending.is_empty() && !output.read())
    }

    /// After envbro was stopped together with the command.
    fn go_on(&mut self) {
        self.stopped = false;
        self.copy_size();
        self.kill(Signal::CONT);
    }

    fn update_status(&mut self) -> Result<()> {
        if self.status.is_none() {
            self.status = self.child.try_wait()?;
            let signal = self.status.and_then(|status| status.signal());
            if let Some(signal @ (SIGINT | SIGQUIT)) = signal {
                self.ending = Some(signal);
            }
            if self.status.is_some() && self.ending.is_some() {
                self.deadline = Some(Instant::now() + GRACE);
            }
        }
        Ok(())
    }

    /// The exit code, once the command has ended and all of its output was passed on.
    fn finished(&mut self) -> Option<u8> {
        let status = self.status?;
        // Processes in the background may still use its output. With pipes, envbro waits for them,
        // as `| cat` would. A terminal doesn't.
        let too_late = self.deadline.is_some_and(|d| d <= Instant::now());
        if self.own_terminal || self.interrupted || too_late {
            for output in &mut self.outputs {
                let _ = (0..MAX_READS_AT_END).try_for_each(|_| output.read().then_some(()));
                // Exit code 0 would mean that nobody had more to print.
                self.interrupted |= too_late && output.source.is_some();
                output.end();
            }
        }
        let passed_on = |o: &Output| o.source.is_none() && o.pending.is_empty();
        if !self.outputs.iter().all(passed_on) {
            return None;
        }
        let interrupted = self.ending.filter(|_| self.interrupted);
        let signal = interrupted.or(status.signal());
        let code = signal.map(|signal| 128 + signal).or(status.code());
        Some(code.and_then(|c| u8::try_from(c).ok()).unwrap_or(1))
    }
}

/// One stream of the command.
struct Output {
    /// Never blocks. `None` once it has ended.
    source: Option<File>,
    /// May block, or not: others can use it too, so envbro doesn't change that.
    reader: BorrowedFd<'static>,
    masker: Masker,
    /// Not yet taken by the reader.
    pending: VecDeque<u8>,
    /// Whether to look at what the masker holds back if nothing more arrives.
    peek: bool,
    /// Whether nobody reads it any more.
    unwanted: bool,
}

impl Output {
    fn new(source: OwnedFd, reader: BorrowedFd<'static>, patterns: &Arc<Patterns>) -> Result<Self> {
        rustix::io::ioctl_fionbio(&source, true)?;
        Ok(Self {
            source: Some(source.into()),
            reader,
            masker: Masker::new(patterns.clone()),
            pending: VecDeque::new(),
            peek: false,
            unwanted: false,
        })
    }

    /// Returns whether there was anything.
    fn read(&mut self) -> bool {
        let Some(source) = &mut self.source else {
            return false;
        };
        let mut buffer = [0; 64 * 1024];
        match source.read(&mut buffer) {
            Ok(n @ 1..) => {
                self.pending.extend(self.masker.push(&buffer[..n]));
                self.peek = true;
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
        self.pending.extend(self.masker.peek());
    }

    fn end(&mut self) {
        if self.source.take().is_some() {
            self.pending.extend(self.masker.finish());
        }
    }

    /// If the reader is ready, a pipe takes this many bytes without blocking.
    fn write(&mut self) {
        // The other output may lead to the same pipe, and may just have filled it.
        let reader = [(self.reader, PollFlags::OUT)];
        if !wait_for(&reader, Some(&Timespec::default())).is_ok_and(|ready| ready[0]) {
            return;
        }
        let (piece, _) = self.pending.as_slices();
        match rustix::io::write(self.reader, &piece[..piece.len().min(PIPE_BUF)]) {
            Ok(n) => drop(self.pending.drain(..n)),
            Err(Errno::INTR | Errno::AGAIN) => {}
            // The command finds out when it writes again, as it would without envbro.
            Err(_) => {
                self.unwanted = true;
                self.give_up();
            }
        }
    }

    fn give_up(&mut self) {
        self.source = None;
        self.pending.clear();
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timeouts_are_rounded_up_to_milliseconds() {
        for (tv_nsec, expected) in [
            (0, (2, 0)),
            (1, (2, 1_000_000)),
            (999_000_000, (2, 999_000_000)),
            (999_000_001, (3, 0)),
            (999_999_999, (3, 0)),
        ] {
            let rounded = whole_milliseconds(&Timespec { tv_sec: 2, tv_nsec });
            assert_eq!((rounded.tv_sec, rounded.tv_nsec), expected, "{tv_nsec}");
        }
    }
}
