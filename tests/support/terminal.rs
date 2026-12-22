//! envbro at a (pseudo-)terminal of its own, for the tests of ticket #23.

use super::{Sandbox, BIN};
use rustix::pty::{grantpt, ioctl_tiocgptpeer, openpt, unlockpt, OpenptFlags};
use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Child, Command, ExitStatus};
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

/// Generous on purpose: only a process that hangs should ever get here.
const PATIENCE: Duration = Duration::from_secs(60);
/// envbro is taken to wait for an answer when it printed something and then nothing for this long.
const QUIET: Duration = Duration::from_secs(1);

pub struct Terminal {
    pub child: Child,
    keyboard: File,
    screen: Receiver<Vec<u8>>,
    /// Our own handle, so that the terminal and its settings outlive envbro.
    inside: Option<File>,
    settings: String,
    seen: Vec<u8>,
    /// Up to where `wait_for` and `waits` have looked, and up to where the last `waits` had before.
    looked: usize,
    before: usize,
}

impl Terminal {
    /// Starts envbro with this passphrase in its environment, or without any.
    pub fn start(sb: &Sandbox, pass: Option<&str>, cwd: &Path, args: &[&str]) -> Self {
        Self::start_with(sb, pass, cwd, args, |_| ())
    }

    /// `change` can point stdout or stderr elsewhere. `setsid` replaces itself with envbro.
    pub fn start_with(
        sb: &Sandbox,
        pass: Option<&str>,
        cwd: &Path,
        args: &[&str],
        change: impl FnOnce(&mut Command),
    ) -> Self {
        let flags = OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC;
        let ours = openpt(flags).unwrap();
        grantpt(&ours).unwrap();
        unlockpt(&ours).unwrap();
        let theirs = File::from(ioctl_tiocgptpeer(&ours, flags).unwrap());
        stty(&theirs, &["rows", "33", "cols", "101"]);

        // With a session of its own, envbro can't reach the terminal the tests run in.
        let mut cmd = Command::new("setsid");
        cmd.args(["-c", BIN])
            .args(args)
            .current_dir(cwd)
            .envs(sb.envs(pass.unwrap_or_default()))
            .env("TERM", "xterm-256color")
            .env_remove("RUST_LOG")
            .env_remove("NO_COLOR")
            .env_remove("CLICOLOR")
            .stdin(theirs.try_clone().unwrap())
            .stdout(theirs.try_clone().unwrap())
            .stderr(theirs.try_clone().unwrap());
        if pass.is_none() {
            cmd.env_remove("ENVBRO_PASSPHRASE");
        }
        change(&mut cmd);
        let child = cmd.spawn().unwrap();
        drop(cmd);

        let keyboard = File::from(ours);
        let mut output = keyboard.try_clone().unwrap();
        // Holds nothing back: while nobody looks at the screen, envbro has to wait to print more.
        let (sender, screen) = sync_channel(0);
        thread::spawn(move || {
            let mut buffer = [0; 4096];
            // Fails once nobody has the terminal open any more.
            while let Ok(n @ 1..) = output.read(&mut buffer) {
                if sender.send(buffer[..n].to_vec()).is_err() {
                    break;
                }
            }
        });
        Self {
            child,
            keyboard,
            screen,
            settings: stty(&theirs, &["-g"]),
            inside: Some(theirs),
            seen: vec![],
            looked: 0,
            before: 0,
        }
    }

    /// Everything on the screen so far.
    pub fn seen(&self) -> String {
        String::from_utf8_lossy(&self.seen).into_owned()
    }

    fn unread(&self) -> String {
        String::from_utf8_lossy(&self.seen[self.looked..]).into_owned()
    }

    /// Whether there was more within this time.
    fn look(&mut self, time: Duration) -> bool {
        match self.screen.recv_timeout(time) {
            Ok(more) => {
                self.seen.extend(more);
                true
            }
            Err(_) => false,
        }
    }

    /// Everything else that was printed, once envbro has exited.
    fn rest(&mut self) {
        if let Some(inside) = self.inside.take() {
            self.settings = stty(&inside, &["-g"]);
        }
        let started = Instant::now();
        while started.elapsed() < PATIENCE {
            match self.screen.recv_timeout(PATIENCE) {
                Ok(more) => self.seen.extend(more),
                Err(RecvTimeoutError::Disconnected) => return,
                Err(RecvTimeoutError::Timeout) => break,
            }
        }
        panic!("something still uses the terminal: {:?}", self.seen());
    }

    /// Waits until the screen shows `text`, which has to be new since the last call.
    #[track_caller]
    pub fn wait_for(&mut self, text: &str) {
        let started = Instant::now();
        while !self.unread().contains(text) {
            let exited = self.child.try_wait().unwrap();
            let more = self.look(Duration::from_millis(500));
            assert!(
                (more || exited.is_none()) && started.elapsed() < PATIENCE,
                "no {text:?} on the screen, exit {exited:?}: {:?}",
                self.seen()
            );
        }
        self.looked = self.seen.len();
    }

    /// Waits until envbro has exited (`false`) or seems to wait for an answer (`true`). It has to
    /// have printed something since the last call for that, unless it stays silent for long.
    pub fn waits(&mut self) -> bool {
        let started = Instant::now();
        let mut last = Instant::now();
        self.before = self.looked;
        loop {
            if self.look(Duration::from_millis(50)) {
                last = Instant::now();
            }
            if self.child.try_wait().unwrap().is_some() {
                return false;
            }
            let printed = self.seen.len() > self.looked;
            if last.elapsed() > QUIET && (printed || started.elapsed() > 5 * QUIET) {
                self.looked = self.seen.len();
                return true;
            }
            assert!(started.elapsed() < PATIENCE, "hung: {:?}", self.seen());
        }
    }

    /// What was printed while the last `waits` waited.
    pub fn question(&self) -> String {
        String::from_utf8_lossy(&self.seen[self.before..]).into_owned()
    }

    pub fn press(&mut self, keys: &str) {
        self.keyboard.write_all(keys.as_bytes()).unwrap();
    }

    /// Types a line and presses Enter.
    pub fn enter(&mut self, line: &str) {
        self.press(&format!("{line}\r"));
    }

    /// The settings of the terminal, such as whether it echoes: before envbro started, or as it
    /// left them after `exit`.
    pub fn settings(&self) -> String {
        self.settings.clone()
    }

    /// Waits for envbro to end by itself. Returns its status and everything it printed.
    #[track_caller]
    pub fn exit(&mut self) -> (ExitStatus, String) {
        let started = Instant::now();
        let status = loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                break status;
            }
            self.look(Duration::from_millis(20));
            assert!(started.elapsed() < PATIENCE, "hung: {:?}", self.seen());
        };
        self.rest();
        (status, self.seen())
    }

    /// Ends envbro if it is still there, for tests that don't care how it goes on.
    pub fn stop(&mut self) -> String {
        let _ = self.child.kill();
        let _ = self.child.wait();
        self.rest();
        self.seen()
    }
}

impl Drop for Terminal {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn stty(terminal: &File, args: &[&str]) -> String {
    let out = Command::new("stty")
        .args(args)
        .stdin(terminal.try_clone().unwrap())
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    String::from_utf8(out.stdout).unwrap()
}

/// `envbro show` at a terminal: whether it worked, and what it printed with plain line breaks.
pub fn show(sb: &Sandbox, pass: &str, project: &str, env: &str) -> (bool, String) {
    let args = ["show", project, env];
    let cwd = sb.vault().parent().unwrap().to_owned();
    let (status, printed) = Terminal::start(sb, Some(pass), &cwd, &args).exit();
    (status.success(), printed.replace("\r\n", "\n"))
}

/// Fails if the terminal got escape codes or control characters that envbro has no use for itself.
/// Those of its prompts and colors are fine, so this only finds the ones the tests plant.
#[track_caller]
pub fn assert_harmless(printed: &str) {
    for code in ["\x1b]", "\x1b[8m", "\x07", "\x08"] {
        assert!(!printed.contains(code), "{code:?} got through: {printed:?}");
    }
    assert!(
        !printed.contains(|c| ('\u{80}'..='\u{9f}').contains(&c)),
        "C1 control characters got through: {printed:?}"
    );
}
