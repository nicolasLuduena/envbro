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

/// Not only from a terminal, which would send these to the command as well.
#[test]
fn a_sigint_or_sigquit_for_envbro_alone_reaches_the_command() {
    let sb = sandbox();
    for name in ["-INT", "-QUIT"] {
        let script = "trap 'exit 4' INT QUIT; echo ready; while :; do sleep 0.05; done";
        let mut child = start(&sb, script);
        let mut output = BufReader::new(child.stdout.take().unwrap());
        output.read_line(&mut String::new()).unwrap();
        signal(name, child.id());
        assert_eq!(wait(&mut child).code(), Some(4), "{name}");
    }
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

/// A pipe that nobody reads any more.
fn closed() -> std::io::PipeWriter {
    std::io::pipe().unwrap().1
}

/// `envbro run web/dev -- cmd 2>&1 >/dev/null | true`
#[test]
fn a_message_that_nobody_reads_does_not_stop_the_command() {
    let sb = sandbox();
    sb.add("web/dev", "OLD_KEY", "x", &["--expires", "2020-01-01"]);
    let envbro = |args: &[&str]| {
        let mut command = Command::new(BIN);
        command.args(args).envs(sb.envs(PASS)).stderr(closed());
        command.output().unwrap()
    };
    let out = envbro(&["run", "web/dev", "--", "sh", "-c", "echo ran; exit 3"]);
    assert_eq!(out.status.code(), Some(3));
    assert_eq!(out.stdout, b"ran\n");
    assert!(envbro(&["find", "OLD_KEY"]).status.success());
    assert!(envbro(&["find", "nothing-like-it"]).status.success());

    // Upgrading it logs a message.
    let fixture = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/vault-v1");
    support::copy_dir(fixture.as_ref(), &sb.vault());
    let out = envbro(&["run", "web/dev", "--", "echo", "ran"]);
    assert_eq!(out.stdout, b"ran\n");
}

/// The process keeps the pipe open, as a server started with `&` does.
#[test]
fn a_signal_ends_the_wait_for_a_process_in_the_background() {
    let sb = sandbox();
    for (name, code) in [("-TERM", 143), ("-INT", 130), ("-HUP", 129), ("-QUIT", 131)] {
        let started = Instant::now();
        let mut child = start(&sb, "sleep 20 & echo $!");
        let mut line = String::new();
        let mut output = BufReader::new(child.stdout.take().unwrap());
        output.read_line(&mut line).unwrap();
        assert!(still_runs(&mut child), "it doesn't wait at all");
        signal(name, child.id());
        let status = wait(&mut child);
        let took = started.elapsed();
        signal("-KILL", line.trim().parse().unwrap());
        assert_eq!(status.code(), Some(code), "{name}");
        assert!(took < Duration::from_secs(15), "{name} took {took:?}");
    }
}

/// Long enough for envbro to finish if nothing keeps it.
fn still_runs(child: &mut Child) -> bool {
    thread::sleep(Duration::from_millis(700));
    child.try_wait().unwrap().is_none()
}

/// `nohup envbro run web/dev -- server &`
#[test]
fn a_signal_that_was_ignored_stays_ignored() {
    let sb = sandbox();
    let script = "trap '' HUP INT QUIT; exec \"$0\" run web/dev -- sh -c \"$1\"";
    let mut child = Command::new("sh")
        .args(["-c", script, BIN, "echo ready; sleep 1; echo end"])
        .envs(sb.envs(PASS))
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap());
    let mut text = String::new();
    output.read_line(&mut text).unwrap();
    for name in ["-HUP", "-INT", "-QUIT"] {
        signal(name, child.id());
    }
    output.read_to_string(&mut text).unwrap();
    assert_eq!(text, "ready\nend\n");
    assert!(wait(&mut child).success());
}

/// `envbro run web/dev -- yes | less`, also with `2>&1`
#[test]
fn a_signal_works_while_the_reader_pauses() {
    let sb = sandbox();
    for script in ["exec yes", "yes & yes >&2; wait"] {
        let (mut ours, theirs) = std::io::pipe().unwrap();
        let mut child = Command::new(BIN)
            .args(["run", "web/dev", "--", "sh", "-c", script])
            .envs(sb.envs(PASS))
            .stdout(theirs.try_clone().unwrap())
            .stderr(theirs)
            .spawn()
            .unwrap();
        // The pipe is full each time, and then has room for one page.
        for _ in 0..3 {
            ours.read_exact(&mut [0; 4096]).unwrap();
            assert!(still_runs(&mut child));
        }
        signal("-TERM", child.id());
        assert_eq!(wait(&mut child).code(), Some(143), "{script}");
    }
}

/// A pipe with room for a little may not take a long piece at once.
#[test]
fn a_paused_reader_does_not_hold_up_the_other_output() {
    let sb = sandbox();
    let mut child = Command::new(BIN)
        .args(["run", "web/dev", "--", "sh", "-c"])
        .arg("yes & read -r _; echo note >&2; wait")
        .envs(sb.envs(PASS))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdout = child.stdout.take().unwrap();
    stdout.read_exact(&mut [0; 4096]).unwrap();
    assert!(still_runs(&mut child));
    // Now it is full, and this makes room.
    stdout.read_exact(&mut [0; 4096]).unwrap();
    assert!(still_runs(&mut child));

    let mut stderr = BufReader::new(child.stderr.take().unwrap());
    let (sender, note) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let mut line = String::new();
        stderr.read_line(&mut line).unwrap();
        let _ = sender.send(line);
    });
    drop(child.stdin.take());
    let note = note.recv_timeout(Duration::from_secs(20));
    signal("-TERM", child.id());
    wait(&mut child);
    assert_eq!(note.as_deref(), Ok("note\n"));
}

/// Exit code 0 would mean that all of the output is there.
#[test]
fn lost_output_is_no_success() {
    let sb = sandbox();
    // Not a shell that prints itself: on macOS that would wait for the reader before it exits.
    let script = "trap 'kill -KILL $!; exit 0' TERM; yes something & wait";
    let mut child = start(&sb, script);
    let output = child.stdout.as_mut().unwrap();
    output.read_exact(&mut [0; 9]).unwrap();
    assert!(still_runs(&mut child));
    signal("-TERM", child.id());
    assert_eq!(wait(&mut child).code(), Some(143));
}

/// A command may end before the processes that it told to end.
#[test]
fn a_shutdown_in_the_background_has_time_to_finish() {
    let sb = sandbox();
    let script = "trap 'kill $!; exit 5' TERM; \
                  (trap 'sleep 1; echo saved; exit' TERM; \
                  echo ready; while :; do sleep 0.05; done) & wait";
    let mut child = start(&sb, script);
    let mut output = BufReader::new(child.stdout.take().unwrap());
    let mut text = String::new();
    output.read_line(&mut text).unwrap();
    signal("-TERM", child.id());
    output.read_to_string(&mut text).unwrap();
    assert_eq!(text, "ready\nsaved\n");
    assert_eq!(wait(&mut child).code(), Some(5));
}

/// `kill -TERM -- -<group>`, as `timeout` and service managers do. The command may be gone before
/// envbro handles its own copy, so here envbro is stopped for that long.
#[test]
fn a_signal_for_the_whole_group_counts_once() {
    use std::os::unix::process::CommandExt;
    let sb = sandbox();
    // After a Ctrl-C, envbro waits for the background without a limit.
    for (name, seconds) in [("-TERM", "2"), ("-INT", "4.5")] {
        let script = format!(
            "trap 'exit 5' TERM INT; \
             (trap '' TERM INT; echo ready; sleep {seconds}; echo saved) & wait"
        );
        let mut child = Command::new(BIN)
            .args(["run", "web/dev", "--", "sh", "-c", &script])
            .envs(sb.envs(PASS))
            .stdout(Stdio::piped())
            .process_group(0)
            .spawn()
            .unwrap();
        let mut output = BufReader::new(child.stdout.take().unwrap());
        let mut text = String::new();
        output.read_line(&mut text).unwrap();
        signal("-STOP", child.id());
        let group = format!("-{}", child.id());
        let kill = Command::new("kill").args([name, "--", &group]).status();
        assert!(kill.unwrap().success());
        assert!(still_runs(&mut child));
        signal("-CONT", child.id());
        output.read_to_string(&mut text).unwrap();
        assert_eq!(text, "ready\nsaved\n", "{name}");
        assert_eq!(wait(&mut child).code(), Some(5), "{name}");
    }
}

#[test]
fn a_shutdown_that_takes_too_long_is_no_success() {
    let sb = sandbox();
    let script = "trap 'exit 0' TERM; (trap '' TERM; echo ready; sleep 8; echo late) & wait";
    let mut child = start(&sb, script);
    let mut output = BufReader::new(child.stdout.take().unwrap());
    output.read_line(&mut String::new()).unwrap();
    signal("-TERM", child.id());
    assert_eq!(wait(&mut child).code(), Some(143));
}

/// Such as the pipe of a parent that runs an event loop.
#[test]
fn a_stdout_that_does_not_block_gets_everything() {
    let sb = sandbox();
    let (mut ours, theirs) = std::io::pipe().unwrap();
    rustix::io::ioctl_fionbio(&theirs, true).unwrap();
    let mut child = Command::new(BIN)
        .args(["run", "web/dev", "--", "sh", "-c"])
        .arg("head -c 1000000 /dev/zero | tr '\\0' x; exit 3")
        .envs(sb.envs(PASS))
        .stdout(theirs)
        .spawn()
        .unwrap();
    thread::sleep(Duration::from_millis(300));
    let mut output = vec![];
    ours.read_to_end(&mut output).unwrap();
    assert_eq!(output.len(), 1_000_000);
    assert_eq!(wait(&mut child).code(), Some(3));
}

#[test]
fn a_command_that_can_not_start_gives_the_code_a_shell_would() {
    let sb = sandbox();
    for (command, code) in [("no-such-command-here", 127), ("/dev/null", 126)] {
        let out = sb.run(PASS, &["run", "web/dev", "--", command]);
        assert_eq!(out.status.code(), Some(code), "{out:?}");
        assert!(support::text(&out).contains(command), "{out:?}");
    }
}

#[path = "support/unix_terminal.rs"]
mod unix_terminal;

mod at_a_terminal {
    use super::unix_terminal::Terminal;
    use super::*;
    use std::fs::{self, File};

    fn sh(sb: &Sandbox, script: &str) -> Terminal {
        let args = ["run", "web/dev", "--", "sh", "-c", script];
        Terminal::start(sb, &args, |_| ())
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
        let mut terminal = Terminal::start(&sb, &args, |cmd| {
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

    /// Nobody can tell on macOS, where the terminal is gone with envbro.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_terminal_is_restored_after_a_signal() {
        let sb = sandbox();
        let mut terminal = sh(&sb, "echo ready; sleep 30");
        terminal.wait_for("ready");
        assert_ne!(terminal.settings(), terminal.before);
        signal("-TERM", terminal.child.id());
        assert_eq!(terminal.wait().code(), Some(143), "{:?}", terminal.seen());
        assert_eq!(terminal.settings(), terminal.before);
    }

    /// What a person types has to appear, even if it is how a value starts.
    #[test]
    fn typed_characters_appear_at_once() {
        let sb = sandbox();
        let mut terminal = sh(&sb, "echo ready; read -r line; echo \"got <$line>\"");
        terminal.wait_for("ready\r\n");
        terminal.press("h");
        terminal.wait_for("h");
        terminal.press("unter2-canary\r");
        terminal.wait_for("got <***>");
        assert!(!terminal.exit().1.contains("hunter2-canary"));
    }

    /// GNU coreutils quote what they print to a terminal.
    #[test]
    fn values_that_printenv_quotes_are_masked() {
        let sb = Sandbox::new();
        let values = [
            ("QUOTES", "it's-\"hunter2"),
            ("DOLLAR", "it's$hunter2"),
            ("TAB", "hunter2\thunter2"),
            ("ACCENT", "hunter2-ñandú"),
        ];
        for (key, value) in values {
            sb.add("web/dev", key, value, &[]);
        }
        for locale in ["C", "C.UTF-8"] {
            let script = format!(
                "export LC_ALL={locale}; printenv; printenv {}",
                "QUOTES DOLLAR"
            );
            let (status, printed) = sh(&sb, &script).exit();
            assert!(status.success(), "{printed:?}");
            assert!(printed.contains("QUOTES="), "{printed:?}");
            assert!(!printed.contains("hunter2"), "{locale}: {printed:?}");
        }
    }

    #[test]
    fn the_command_learns_about_a_new_size() {
        let sb = sandbox();
        let script = "trap 'stty size; exit' WINCH; echo ready; while :; do sleep 0.05; done";
        let mut terminal = sh(&sb, script);
        terminal.wait_for("ready");
        terminal.resize(44, 144);
        terminal.wait_for("44 144");
    }

    /// The outer envbro is only there for its terminal, which the shell can use as its own.
    fn inside(sb: &Sandbox, script: &str) -> Terminal {
        inside_shell(sb, "-c", script)
    }

    fn inside_shell(sb: &Sandbox, flags: &str, script: &str) -> Terminal {
        let args = ["run", "web/dev", "--", "sh", flags, script, BIN, PASS];
        let mut terminal = Terminal::start(sb, &args, |_| ());
        terminal.wait_for("ready");
        terminal
    }

    /// It may not change the settings of the terminal: that would stop it.
    #[test]
    fn a_background_job_uses_pipes() {
        let sb = sandbox();
        let script = "echo ready; set -m; export ENVBRO_PASSPHRASE=\"$1\"; \
                      \"$0\" run web/dev -- sh -c '[ -t 1 ] || echo piped' & wait $!; echo code $?";
        let (_, printed) = inside(&sb, script).exit();
        assert!(printed.contains("piped"), "{printed:?}");
        assert!(printed.contains("code 0"), "{printed:?}");
    }

    const COUNT: &str = "trap \"n=x\\$n\" INT; : > ../started; echo ready; \
                         i=0; while [ $i -lt 30 ]; do sleep 0.05; i=$((i+1)); done; echo got $n.";

    const HELPER: &str = "at_a_terminal::counts_interrupts";

    /// Not a test, but a command for one. A shell can't count signals that come close together.
    #[test]
    fn counts_interrupts() {
        use std::sync::atomic::{AtomicU32, Ordering};
        static COUNT: AtomicU32 = AtomicU32::new(0);
        if std::env::var_os("COUNT_INTERRUPTS").is_none() {
            return;
        }
        let count = || {
            COUNT.fetch_add(1, Ordering::SeqCst);
        };
        // SAFETY: an atomic addition is allowed in a signal handler.
        unsafe { signal_hook::low_level::register(2, count) }.unwrap();
        println!("counting");
        let started = Instant::now();
        while started.elapsed() < Duration::from_secs(2) {
            thread::sleep(Duration::from_millis(10));
        }
        println!("got {}.", COUNT.load(Ordering::SeqCst));
    }

    /// Such as from `xargs -o`, or a git hook that has to ask something. Nobody types here.
    #[test]
    fn stdin_can_be_the_device_for_any_terminal() {
        let sb = sandbox();
        let script = "echo ready; export ENVBRO_PASSPHRASE=\"$1\"; \
                      \"$0\" run web/dev -- sh -c '[ -t 1 ] && echo one; sleep 1; echo two; exit 6' \
                      </dev/tty; echo code $?";
        let mut terminal = inside(&sb, script);
        terminal.wait_for("two");
        terminal.wait_for("code 6");
        assert!(terminal.seen().contains("one"), "{:?}", terminal.seen());
    }

    /// The terminal sends it to both.
    #[test]
    fn ctrl_c_reaches_a_command_with_pipes_once() {
        let sb = sandbox();
        let helper = std::env::current_exe().unwrap();
        let script = format!(
            "trap : INT; echo ready; export COUNT_INTERRUPTS=1 ENVBRO_PASSPHRASE=\"$1\"; \
             \"$0\" run web/dev -- '{}' --exact {HELPER} --nocapture | (trap '' INT; cat)",
            helper.display()
        );
        let mut terminal = inside(&sb, &script);
        terminal.wait_for("counting");
        terminal.press("\x03");
        terminal.wait_for("got 1.");
    }

    /// A shell that waits for envbro is part of the same job.
    #[test]
    fn a_shell_around_envbro_stops_with_the_command() {
        let sb = sandbox();
        // Interactive, because otherwise the shell of macOS doesn't care about stopped jobs.
        let script = "echo ready; export ENVBRO_PASSPHRASE=\"$1\"; \
                      sh -c '\"$0\" run web/dev -- sh -c \"kill -STOP \\$\\$; echo resumed\"; \
                      echo after' \"$0\"; echo stopped; fg; echo end";
        let (_, printed) = inside_shell(&sb, "-ic", script).exit();
        // Whole lines, because the shell also prints the command.
        let at = |line| {
            let found = printed.find(&format!("\n{line}\r"));
            found.unwrap_or_else(|| panic!("{line}: {printed:?}"))
        };
        assert!(
            at("stopped") < at("resumed") && at("resumed") < at("after") && at("after") < at("end")
        );
    }

    #[test]
    fn a_sigint_from_another_process_reaches_a_command_with_pipes() {
        let sb = sandbox();
        let script = format!(
            "set -m; export ENVBRO_PASSPHRASE=\"$1\"; \
             \"$0\" run web/dev -- sh -c '{COUNT}' & \
             while [ ! -e ../started ]; do sleep 0.05; done; kill -INT $!; wait $!"
        );
        let mut terminal = inside(&sb, &script);
        terminal.wait_for("got x.");
    }

    /// So that a shell notices, and the person gets the terminal back.
    #[test]
    fn envbro_stops_and_goes_on_with_the_command() {
        let sb = sandbox();
        let mut terminal = sh(&sb, "echo ready; kill -STOP $$; echo resumed; exit 6");
        terminal.wait_for("ready");
        let pid = terminal.child.id().to_string();
        let started = Instant::now();
        loop {
            let ps = Command::new("ps")
                .args(["-o", "stat=", "-p", &pid])
                .output();
            if ps.unwrap().stdout.starts_with(b"T") {
                break;
            }
            assert!(started.elapsed() < Duration::from_secs(20), "didn't stop");
            thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(terminal.settings(), terminal.before);
        signal("-CONT", terminal.child.id());
        terminal.wait_for("resumed");
        assert_eq!(terminal.exit().0.code(), Some(6));
    }
}
