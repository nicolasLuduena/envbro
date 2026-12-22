//! Like `terminal.rs`, but also for macOS, which has no `setsid` command and no `ioctl` that opens
//! the other side of a pseudo-terminal.
#![allow(dead_code)]

use super::support::{Sandbox, BIN, PASS};
use rustix::pty::{grantpt, openpt, ptsname, unlockpt, OpenptFlags};
use rustix::termios::{tcgetattr, tcgetwinsize, tcsetwinsize, LocalModes, Termios};
use std::fs::File;
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, ExitStatus};
use std::sync::mpsc::{channel, Receiver};
use std::thread;
use std::time::{Duration, Instant};

const PATIENCE: Duration = Duration::from_secs(60);
/// How long a program may take to set up the terminal after it has printed its question. Only a
/// program that changes no settings to read the answer takes all of it.
const SETUP: Duration = Duration::from_secs(1);

pub struct Terminal {
    pub child: Child,
    /// Before envbro started.
    pub before: String,
    keyboard: File,
    screen: Receiver<Vec<u8>>,
    /// Our own handle, so that the settings can be read. macOS makes it useless when envbro exits.
    inside: Option<File>,
    seen: Vec<u8>,
    looked: usize,
}

impl Terminal {
    /// Starts envbro at a new terminal. `change` can point stdout or stderr elsewhere.
    pub fn start(sb: &Sandbox, args: &[&str], change: impl FnOnce(&mut Command)) -> Self {
        let mut cmd = Command::new(BIN);
        cmd.args(args);
        Self::start_command(sb, cmd, change)
    }

    /// As `start`, for a command that ends up running envbro.
    pub fn start_command(
        sb: &Sandbox,
        mut cmd: Command,
        change: impl FnOnce(&mut Command),
    ) -> Self {
        let ours = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
        rustix::io::fcntl_setfd(&ours, rustix::io::FdFlags::CLOEXEC).unwrap();
        grantpt(&ours).unwrap();
        unlockpt(&ours).unwrap();
        let path = ptsname(&ours, vec![]).unwrap().into_string().unwrap();
        let theirs = File::options()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOCTTY)
            .open(path)
            .unwrap();

        let before = settings(&theirs);

        cmd.current_dir(sb.vault())
            .envs(sb.envs(PASS))
            .env("TERM", "xterm-256color")
            .env_remove("RUST_LOG")
            .stdin(theirs.try_clone().unwrap())
            .stdout(theirs.try_clone().unwrap())
            .stderr(theirs.try_clone().unwrap());
        // Not stdin, which `change` can point elsewhere.
        let controlling = theirs.try_clone().unwrap();
        // SAFETY: only makes system calls, which are allowed between fork and exec.
        unsafe {
            cmd.pre_exec(move || {
                rustix::process::setsid()?;
                rustix::process::ioctl_tiocsctty(&controlling)?;
                Ok(())
            });
        }
        change(&mut cmd);
        let child = cmd.spawn().unwrap();
        drop(cmd);

        let keyboard = File::from(ours);
        let mut output = keyboard.try_clone().unwrap();
        let (sender, screen) = channel();
        thread::spawn(move || {
            let mut buffer = [0; 4096];
            while let Ok(n @ 1..) = output.read(&mut buffer) {
                if sender.send(buffer[..n].to_vec()).is_err() {
                    break;
                }
            }
        });
        Self {
            child,
            before,
            keyboard,
            screen,
            inside: Some(theirs),
            seen: vec![],
            looked: 0,
        }
    }

    pub fn seen(&self) -> String {
        String::from_utf8_lossy(&self.seen).into_owned()
    }

    /// Waits until the screen shows `text`, which has to be new since the last call.
    #[track_caller]
    pub fn wait_for(&mut self, text: &str) {
        let started = Instant::now();
        while !String::from_utf8_lossy(&self.seen[self.looked..]).contains(text) {
            let exited = self.child.try_wait().unwrap();
            let more = self.screen.recv_timeout(Duration::from_millis(500));
            let goes_on = (more.is_ok() || exited.is_none()) && started.elapsed() < PATIENCE;
            self.seen.extend(more.unwrap_or_default());
            assert!(goes_on, "no {text:?}, exit {exited:?}: {:?}", self.seen());
        }
        self.looked = self.seen.len();
    }

    /// Which of the texts is the first one on the screen since the last call, or `None` if envbro
    /// ends without any. What comes after it stays to be found.
    #[track_caller]
    pub fn wait_for_any(&mut self, texts: &[&str]) -> Option<usize> {
        let started = Instant::now();
        let mut ended = false;
        loop {
            let new = &self.seen[self.looked..];
            let first = texts.iter().enumerate().filter_map(|(n, text)| {
                let at = new.windows(text.len()).position(|w| w == text.as_bytes());
                Some((at?, n))
            });
            if let Some((at, n)) = first.min() {
                self.looked += at + texts[n].len();
                return Some(n);
            }
            if ended {
                return None;
            }
            let exited = self.child.try_wait().unwrap().is_some();
            match self.screen.recv_timeout(Duration::from_millis(200)) {
                Ok(more) => self.seen.extend(more),
                // Nothing more comes, unless something else holds the terminal open.
                Err(_) => ended = exited,
            }
            assert!(started.elapsed() < PATIENCE, "hung: {:?}", self.seen());
        }
    }

    pub fn press(&mut self, keys: &str) {
        self.keyboard.write_all(keys.as_bytes()).unwrap();
    }

    /// Answers a question that has just appeared, once envbro is ready to read: a change of the
    /// settings may discard what was typed before. Whether the answer is shown is left open.
    pub fn answer(&mut self, keys: &str) {
        let started = Instant::now();
        // On macOS there are no settings any more once envbro has ended.
        while tcgetattr(self.inside.as_ref().unwrap()).is_ok_and(|s| describe(s) == self.before)
            && self.child.try_wait().unwrap().is_none()
            && started.elapsed() < SETUP
        {
            thread::sleep(Duration::from_millis(2));
        }
        self.press(keys);
    }

    /// Whether the terminal shows what is typed.
    pub fn echoes(&self) -> bool {
        tcgetattr(self.inside.as_ref().unwrap())
            .map_or(true, |s| s.local_modes.contains(LocalModes::ECHO))
    }

    /// Answers a question that has just appeared and has to hide the answer.
    #[track_caller]
    pub fn enter_hidden(&mut self, line: &str) {
        let started = Instant::now();
        while self.echoes() {
            let exited = self.child.try_wait().unwrap();
            assert!(
                exited.is_none() && started.elapsed() < 10 * SETUP,
                "the answer would be shown, exit {exited:?}: {:?}",
                self.seen()
            );
            thread::sleep(Duration::from_millis(2));
        }
        self.press(&format!("{line}\r"));
    }

    /// Such as whether it echoes.
    pub fn settings(&self) -> String {
        settings(self.inside.as_ref().unwrap())
    }

    pub fn resize(&self, ws_row: u16, ws_col: u16) {
        let mut size = tcgetwinsize(self.inside.as_ref().unwrap()).unwrap();
        (size.ws_row, size.ws_col) = (ws_row, ws_col);
        tcsetwinsize(self.inside.as_ref().unwrap(), size).unwrap();
    }

    /// Waits for envbro to end by itself, but keeps the terminal open.
    #[track_caller]
    pub fn wait(&mut self) -> ExitStatus {
        let started = Instant::now();
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status;
            }
            let more = self.screen.recv_timeout(Duration::from_millis(20));
            self.seen.extend(more.unwrap_or_default());
            assert!(started.elapsed() < PATIENCE, "hung: {:?}", self.seen());
        }
    }

    /// Ends envbro if it is still there, for tests that don't care how it goes on. Returns
    /// everything it printed.
    pub fn stop(&mut self) -> String {
        let _ = self.child.kill();
        self.exit().1
    }

    /// Returns also everything it printed.
    #[track_caller]
    pub fn exit(&mut self) -> (ExitStatus, String) {
        let status = self.wait();
        self.inside = None;
        // Ends once nobody has the terminal open any more.
        while let Ok(more) = self.screen.recv_timeout(PATIENCE) {
            self.seen.extend(more);
        }
        (status, self.seen())
    }
}

impl Drop for Terminal {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn settings(terminal: &File) -> String {
    describe(tcgetattr(terminal).unwrap())
}

fn describe(mut settings: Termios) -> String {
    // Not a setting: macOS notes there that it has to look at the input again.
    settings.local_modes.remove(LocalModes::PENDIN);
    format!("{settings:?}")
}
