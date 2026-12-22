//! `envbro run` between a command and whoever started it: signals, streams that close early, and
//! processes that outlive the command.
#![cfg(unix)]

mod support;

use std::io::{BufRead, BufReader, Read};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use support::{Sandbox, BIN, PASS};

fn sandbox() -> Sandbox {
    let sb = Sandbox::new();
    sb.register("web", "dev", "TOKEN=hunter2-canary\nPORT=80\n");
    sb
}

fn start(sb: &Sandbox, script: &str) -> Child {
    Command::new(BIN)
        .args(["run", "web/dev", "--", "sh", "-c", script])
        .envs(sb.envs(PASS))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap()
}

#[track_caller]
fn wait(child: &mut Child) -> ExitStatus {
    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(30) {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        thread::sleep(Duration::from_millis(5));
    }
    child.kill().unwrap();
    panic!("envbro hung");
}

fn signal(name: &str, pid: u32) {
    let kill = Command::new("kill").args([name, &pid.to_string()]).status();
    assert!(kill.unwrap().success());
}

#[test]
fn short_values_do_not_garble_other_output() {
    let sb = sandbox();
    let args = ["run", "web/dev", "--", "sh", "-c"];
    let script = "printenv PORT; echo PORT=$PORT, 180, 80%";
    let out = sb.run(PASS, &[&args[..], &[script]].concat());
    let printed = String::from_utf8(out.stdout).unwrap();
    assert_eq!(printed, "***\nPORT=***, 180, 80%\n");
}

#[test]
fn a_signal_for_envbro_reaches_the_command() {
    let sb = sandbox();
    let script = "trap 'echo bye; exit 4' TERM; echo ready; while :; do sleep 0.05; done";
    let mut child = start(&sb, script);
    let mut output = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    output.read_line(&mut line).unwrap();
    assert_eq!(line, "ready\n");
    signal("-TERM", child.id());
    assert_eq!(wait(&mut child).code(), Some(4));
    output.read_line(&mut line).unwrap();
    assert_eq!(line, "ready\nbye\n");
}

#[test]
fn a_command_that_a_signal_ended_gives_the_code_a_shell_would() {
    let sb = sandbox();
    assert_eq!(wait(&mut start(&sb, "kill -KILL $$")).code(), Some(137));
}

/// `envbro run web/dev -- yes | head -1`
#[test]
fn the_command_ends_when_nobody_reads_its_output() {
    let sb = sandbox();
    let mut child = start(&sb, "exec yes $TOKEN");
    let mut some = [0; 8];
    child.stdout.take().unwrap().read_exact(&mut some).unwrap();
    assert_eq!(&some, b"***\n***\n");
    let status = wait(&mut child);
    assert!(!status.success(), "{status:?}");
}

#[cfg(target_os = "linux")]
mod at_a_terminal {
    use super::*;
    use std::fs::{self, File};
    use support::terminal::Terminal;

    fn sh(sb: &Sandbox, script: &str) -> Terminal {
        let args = ["run", "web/dev", "--", "sh", "-c", script];
        Terminal::start(sb, Some(PASS), &sb.vault(), &args)
    }

    #[test]
    fn a_process_left_in_the_background_does_not_hold_up_the_end() {
        let sb = sandbox();
        let started = Instant::now();
        let mut terminal = sh(&sb, "trap '' HUP; sleep 20 & echo done");
        let (status, printed) = terminal.exit();
        assert!(status.success() && printed.contains("done"), "{printed:?}");
        assert!(started.elapsed() < Duration::from_secs(15));
    }

    #[test]
    fn a_redirected_stderr_stays_apart() {
        let sb = sandbox();
        let log = sb.vault().parent().unwrap().join("log");
        let args = ["run", "web/dev", "--", "sh", "-c"];
        let script = "[ -t 0 ] && [ -t 1 ] && [ ! -t 2 ] && echo shown && echo logged $TOKEN >&2";
        let args = [&args[..], &[script]].concat();
        let mut terminal = Terminal::start_with(&sb, Some(PASS), &sb.vault(), &args, |cmd| {
            cmd.stderr(File::create(&log).unwrap());
        });
        let (status, printed) = terminal.exit();
        assert!(status.success(), "{printed:?}");
        assert!(printed.contains("shown") && !printed.contains("logged"));
        assert_eq!(fs::read_to_string(&log).unwrap(), "logged ***\n");
    }

    /// Far more than a terminal takes at once.
    #[test]
    fn a_long_paste_arrives_whole() {
        let sb = sandbox();
        let script = "stty raw -echo; echo ready; head -c 100000 | cksum";
        let mut terminal = sh(&sb, script);
        terminal.wait_for("ready");
        let paste = "0123456789".repeat(10_000);
        for part in paste.as_bytes().chunks(1000) {
            terminal.press(std::str::from_utf8(part).unwrap());
        }
        let (status, printed) = terminal.exit();
        assert!(status.success());
        let expected = cksum(&paste);
        assert!(printed.contains(&expected), "no {expected} at the end");
    }

    fn cksum(text: &str) -> String {
        use std::io::Write;
        let mut child = Command::new("cksum")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(text.as_bytes()).unwrap();
        drop(stdin);
        let out = child.wait_with_output().unwrap();
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    }

    #[test]
    fn the_terminal_is_restored_after_a_signal() {
        let sb = sandbox();
        let mut terminal = sh(&sb, "echo ready; sleep 30");
        terminal.wait_for("ready");
        let before = terminal.settings();
        signal("-TERM", terminal.child.id());
        let (status, printed) = terminal.exit();
        assert_eq!(status.code(), Some(143), "{printed:?}");
        assert_eq!(terminal.settings(), before);
    }

    /// What a person types has to appear, even if it is how a value starts.
    #[test]
    fn typed_characters_appear_at_once() {
        let sb = sandbox();
        let mut terminal = sh(&sb, "echo ready; read -r line; echo \"got <$line>\"");
        terminal.wait_for("ready\r\n");
        terminal.press("h");
        terminal.wait_for("h");
        terminal.enter("unter2-canary");
        terminal.wait_for("got <***>");
        assert!(!terminal.exit().1.contains("hunter2-canary"));
    }
}
