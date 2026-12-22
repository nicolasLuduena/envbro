//! What a person at a terminal goes through, on a pseudo-terminal.
#![cfg(target_os = "linux")]

mod support;

use rustix::pty::{grantpt, ioctl_tiocgptpeer, openpt, unlockpt, OpenptFlags};
use std::fs::File;
use std::io::{Read, Write};
use std::process::{Child, Command, ExitStatus};
use std::sync::mpsc::{channel, Receiver};
use std::thread;
use std::time::{Duration, Instant};
use support::{Sandbox, BIN, PASS};

const PATIENCE: Duration = Duration::from_secs(30);

/// envbro running at a terminal of its own.
struct Terminal {
    child: Child,
    keyboard: File,
    screen: Receiver<Vec<u8>>,
    unread: String,
}

impl Terminal {
    fn run(sb: &Sandbox, args: &[&str]) -> Self {
        let flags = OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC;
        let ours = openpt(flags).unwrap();
        grantpt(&ours).unwrap();
        unlockpt(&ours).unwrap();
        let theirs = ioctl_tiocgptpeer(&ours, flags).unwrap();
        let child = Command::new(BIN)
            .args(args)
            .envs(sb.envs(PASS))
            .env("TERM", "xterm")
            .stdin(theirs.try_clone().unwrap())
            .stdout(theirs.try_clone().unwrap())
            .stderr(theirs)
            .spawn()
            .unwrap();

        let keyboard = File::from(ours);
        let mut output = keyboard.try_clone().unwrap();
        let (sender, screen) = channel();
        thread::spawn(move || {
            let mut buffer = [0; 4096];
            // Fails once envbro has exited.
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
            unread: String::new(),
        }
    }

    /// Waits until the screen shows `text`, which has to be new since the last call.
    #[track_caller]
    fn wait_for(&mut self, text: &str) {
        let started = Instant::now();
        while !self.unread.contains(text) {
            let left = PATIENCE.saturating_sub(started.elapsed());
            let Ok(more) = self.screen.recv_timeout(left) else {
                panic!("no {text:?} on the screen: {:?}", self.unread);
            };
            self.unread.push_str(&String::from_utf8_lossy(&more));
        }
        self.unread.clear();
    }

    fn press(&mut self, key: &str) {
        self.keyboard.write_all(key.as_bytes()).unwrap();
    }

    fn exit(mut self) -> ExitStatus {
        let started = Instant::now();
        while started.elapsed() < PATIENCE {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status;
            }
            thread::sleep(Duration::from_millis(5));
        }
        panic!("envbro hung");
    }
}

impl Drop for Terminal {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn a_confirmed_register_replaces_only_what_was_shown() {
    let sb = Sandbox::new();
    sb.register("web", "dev", "V=1");
    let mine = sb.source("V=mine");
    let args = ["register", "web", "dev", "--path", &mine];

    let mut terminal = Terminal::run(&sb, &args);
    terminal.wait_for("Are you sure you want to change");
    sb.register("web", "dev", "V=2");
    terminal.press("y");
    terminal.wait_for("Another process changed web/dev");
    assert!(!terminal.exit().success());
    sb.assert_content("web", "dev", "V=2");

    let mut terminal = Terminal::run(&sb, &args);
    terminal.wait_for("Are you sure you want to change");
    terminal.press("y");
    assert!(terminal.exit().success());
    sb.assert_content("web", "dev", "V=mine");
}

#[test]
fn a_confirmed_rm_removes_only_what_was_shown() {
    let sb = Sandbox::new();
    sb.register("web", "dev", "V=1");

    let mut terminal = Terminal::run(&sb, &["rm", "web", "dev"]);
    terminal.wait_for("Are you sure you want to remove");
    terminal.press("y");
    terminal.wait_for("Final confirmation");
    sb.register("web", "dev", "V=2");
    terminal.press("y");
    terminal.wait_for("Another process changed web/dev");
    assert!(!terminal.exit().success());
    sb.assert_content("web", "dev", "V=2");

    let mut terminal = Terminal::run(&sb, &["rm", "web", "dev"]);
    terminal.wait_for("Are you sure you want to remove");
    terminal.press("y");
    terminal.wait_for("Final confirmation");
    terminal.press("y");
    assert!(terminal.exit().success());
    assert!(!sb.is_listed("dev"));
}
