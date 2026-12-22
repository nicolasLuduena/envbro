//! Ticket #24: what the user approves with a touch, and what a command gets for it.
#![cfg(all(target_os = "linux", debug_assertions))]

#[path = "support/desktop.rs"]
mod desktop;
mod support;

use desktop::*;
use std::ffi::OsStr;
use std::fs;
use std::io::Write;
use std::net::Shutdown;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::process::Output;
use std::thread;
use std::time::{Duration, Instant};
use support::{assert_no_values, data_snapshot, snapshot, text};

/// Leaves the file `ran`, and says how long the value is that it got.
const USE: [&str; 6] = [
    "run",
    "web/dev",
    "--",
    "sh",
    "-c",
    "touch ran; echo got ${#TOKEN}",
];
const USE_PROD: [&str; 4] = ["run", "web/prod", "--", "true"];

#[track_caller]
fn assert_used(out: &Output) {
    assert!(out.status.success(), "{out:?}");
    let got = format!("got {}\n", DEV.len());
    assert_eq!(String::from_utf8_lossy(&out.stdout), got, "{out:?}");
}

/// `show`, which needs a terminal. Returns the text of the prompt, the exit status and the output.
#[track_caller]
fn show(d: &Desktop, answer: Answer) -> (String, Option<i32>, String) {
    let mut terminal = d.terminal(&["show", "web", "dev"]);
    let prompt = d.prompt_or(|| terminal.child.try_wait().unwrap().is_some());
    let prompt = prompt.unwrap_or_else(|| panic!("no prompt: {}", terminal.exit().1));
    let text = prompt.text.clone();
    prompt.answer(answer);
    let (status, printed) = terminal.exit();
    assert!(d.prompt_or(|| true).is_none(), "a second prompt");
    (text, status.code(), printed)
}

#[test]
fn a_secret_can_be_used_after_a_touch() {
    let d = Desktop::new();
    d.unlock(&[]);
    let (prompt, out) = d.ask(&USE, Answer::Approve);
    assert_used(&out);
    assert!(prompt.contains("web/dev"), "{prompt}");
    assert!(prompt.contains("touch ran"), "{prompt}");
}

#[test]
fn every_use_asks_by_default() {
    let d = Desktop::new();
    d.unlock(&[]);
    for _ in 0..3 {
        assert!(d.asks(&USE));
    }
}

#[test]
fn finding_and_using_are_approved_separately() {
    let d = Desktop::new();
    d.unlock(&["--reuse-approval", "60"]);
    assert!(d.asks(&USE));
    let (prompt, found) = d.ask(&["find", "--json", "issues"], Answer::Approve);
    assert!(prompt.contains("issues"), "{prompt}");
    let expected = d.with_passphrase(&["find", "--json", "issues"]);
    assert_eq!(found.stdout, expected.stdout);
    assert_no_values(&found, &[DEV, PROD]);
    assert!(d.asks(&USE_PROD));
}

/// Runs these commands in turn. Only the first one asks, and then none until exactly this long
/// after its touch, however often they run.
#[track_caller]
fn assert_one_touch_lasts(d: &Desktop, commands: &[&[&str]], time: Duration) {
    let before = Instant::now();
    assert!(d.asks(commands[0]), "{:?} didn't ask", commands[0]);
    let after = Instant::now();
    for n in 1.. {
        let started = Instant::now();
        if d.asks(commands[n % commands.len()]) {
            assert!(before.elapsed() >= time, "asked again too early");
            assert!(n > 1, "too slow to tell");
            return;
        }
        // Some more for clocks that aren't the same.
        let late = started.duration_since(after).saturating_sub(time);
        assert!(late < Duration::from_millis(100), "still doesn't ask");
        thread::sleep(Duration::from_millis(100));
    }
}

const MINUTE: Duration = Duration::from_millis(700);

#[test]
fn one_touch_finds_for_ten_minutes() {
    let d = Desktop::with_minute(MINUTE);
    d.unlock(&[]);
    let commands = [&["find", "issues"][..], &["list"], &["find"]];
    assert_one_touch_lasts(&d, &commands, 10 * MINUTE);
}

#[test]
fn a_reused_approval_ends_after_the_given_minutes() {
    let d = Desktop::with_minute(MINUTE);
    d.unlock(&["--reuse-approval", "4"]);
    let commands = [&USE[..], &["run", "web/dev", "--", "true"]];
    assert_one_touch_lasts(&d, &commands, 4 * MINUTE);
}

#[test]
fn an_approval_is_only_reused_for_the_same_secret() {
    let d = Desktop::new();
    d.unlock(&["--reuse-approval", "60"]);
    assert!(d.asks(&USE));
    assert!(!d.asks(&USE));
    assert!(d.asks(&USE_PROD));
    assert!(!d.asks(&USE_PROD));
    assert!(!d.asks(&USE));
}

#[test]
fn approvals_are_reused_for_1_to_60_minutes() {
    let d = Desktop::new();
    for minutes in ["0", "61", "-1", "1.5", "many", ""] {
        let option = format!("--reuse-approval={minutes}");
        let (status, printed) = d.answer(&["unlock", &option], "");
        assert!(!status.success(), "{option}: {printed}");
        assert!(!printed.contains("assphrase"), "{option}: {printed}");
    }
    for minutes in ["1", "60"] {
        d.unlock(&["--reuse-approval", minutes]);
    }
}

#[test]
fn printing_and_changing_secrets_asks_once_every_time() {
    let d = Desktop::new();
    d.unlock(&["--reuse-approval", "60"]);
    for args in [&USE[..], &["run", "web/new", "--", "true"], &["find"]] {
        d.approve(args);
    }
    let env_file = d.path("src/new.env");
    fs::write(&env_file, "NEW=canary-new-value").unwrap();
    let env_file = env_file.to_str().unwrap();
    let register = [
        "register",
        "web",
        "new",
        "--path",
        env_file,
        "--describe",
        "NEW=new",
        "-f",
    ];
    let add = ["add", "web/dev", "EXTRA", "--description", "more", "-f"];
    let describe = ["describe", "web/dev", "EXTRA", "--account", "helperbot"];
    let set = ["set", "web", "dev", "-f"];
    let commands = [
        (&add[..], "web/dev"),
        (&add, "web/dev"),
        (&describe, "web/dev"),
        (&describe, "web/dev"),
        (&register, "web/new"),
        (&register, "web/new"),
        (&set, "web/dev"),
        (&set, "web/dev"),
        (&["rm", "web", "prod", "-f"], "web/prod"),
    ];
    for (args, secret) in commands {
        let (prompt, out) = d.ask(args, Answer::Approve);
        assert!(out.status.success(), "{args:?}: {out:?}");
        assert!(prompt.contains(secret), "{args:?}: {prompt}");
    }
    for _ in 0..2 {
        let (prompt, code, printed) = show(&d, Answer::Approve);
        assert_eq!(code, Some(0), "{printed}");
        assert!(prompt.contains("web/dev"), "{prompt}");
        assert!(printed.contains(DEV), "{printed}");
    }

    // They did what they were asked to.
    let found = text(&d.with_passphrase(&["find", "--json"]));
    for word in ["helperbot", "web/new"] {
        assert!(found.contains(word), "{found}");
    }
    assert!(!found.contains("web/prod"), "{found}");
    let written = snapshot(&d.path("src"));
    let written = |value: &str| written.values().any(|f| f.ends_with(value.as_bytes()));
    let printed = show(&d, Answer::Approve).2;
    assert!(printed.contains(FED) && printed.contains(DEV), "{printed}");
    assert!(written("canary-new-value"));
}

/// Whether the second prompt appears next to the first one or after it is up to envbro.
#[test]
fn two_requests_at_once_need_a_touch_each() {
    let d = Desktop::new();
    d.unlock(&[]);
    for second in [&USE_PROD[..], &["run", "web/dev", "--", "true"]] {
        let mut first = d.start(&USE);
        let prompt = d.prompt(&mut first);
        assert!(prompt.text.contains("web/dev"), "{}", prompt.text);
        let mut second = d.start(second);
        let started = Instant::now();
        let early = d.prompt_or(|| started.elapsed() > Duration::from_millis(500));
        prompt.answer(Answer::Approve);
        assert_used(&first.finish());
        let prompt = early.unwrap_or_else(|| d.prompt(&mut second));
        assert!(!second.is_done(), "didn't wait: {:?}", second.out);
        prompt.answer(Answer::Dismiss);
        assert_refused(&second.finish(), "declined");
    }
}

/// Everything that can go wrong with the prompt, for every kind of command.
#[test]
fn without_an_approval_there_is_an_error_and_nothing_happens() {
    let d = Desktop::new();
    d.unlock(&["--reuse-approval", "60"]);
    let vault = data_snapshot(&d.sb.vault());
    let folder = snapshot(&d.path("src"));
    let policy = fs::read(d.policy()).unwrap();
    let commands = [
        &USE[..],
        &["find"],
        &["list"],
        &["set", "web", "dev", "-f"],
        &["add", "web/dev", "TOKEN", "-f", "--description", "x"],
        &["describe", "web/dev", "TOKEN", "--account", "x"],
        &["rm", "web", "dev", "-f"],
    ];
    for (polkit, answer, error) in [
        (Some(Polkit::Asks), Some(Answer::Dismiss), "declined"),
        (Some(Polkit::Asks), Some(Answer::Fail), ""),
        (Some(Polkit::HasNoAgent), None, "polkit agent"),
        // Nobody was asked, so this is no approval.
        (Some(Polkit::AlwaysYes), None, ""),
        (Some(Polkit::AlwaysNo), None, ""),
        // The action isn't registered.
        (None, None, "envbro setup"),
    ] {
        match polkit {
            Some(polkit) => d.sim.set(polkit),
            None => fs::remove_file(d.policy()).unwrap(),
        }
        for args in commands {
            let mut running = d.start(args);
            let prompt = d.prompt_or(|| running.is_done());
            assert_eq!(prompt.is_some(), answer.is_some(), "{polkit:?} {args:?}");
            if let (Some(prompt), Some(answer)) = (prompt, answer) {
                prompt.answer(answer);
            }
            assert_refused(&running.finish(), error);
        }
    }
    assert!(data_snapshot(&d.sb.vault()) == vault, "the vault changed");
    assert!(snapshot(&d.path("src")) == folder, "a file was written");

    // None of these counts as an approval for later.
    fs::write(d.policy(), policy).unwrap();
    d.sim.set(Polkit::Asks);
    for args in [&USE[..], &["find"]] {
        assert!(d.asks(args), "{args:?}");
    }
}

#[test]
fn show_prints_nothing_if_the_user_declines() {
    let d = Desktop::new();
    d.unlock(&[]);
    let (_, code, printed) = show(&d, Answer::Dismiss);
    assert_eq!(code, Some(1), "{printed}");
    assert!(printed.contains("declined"), "{printed}");
    assert!(!printed.contains(DEV), "{printed}");
}

#[test]
fn a_prompt_that_nobody_answers_ends_after_a_minute() {
    let d = Desktop::with_minute(MINUTE);
    d.unlock(&[]);
    for args in [&USE[..], &["find"]] {
        let started = Instant::now();
        let mut running = d.start(args);
        let prompt = d.prompt(&mut running);
        assert_refused(&running.finish(), "Nobody answered");
        assert!(started.elapsed() >= MINUTE, "didn't wait");
        let cancelled = d.cancelled.recv_timeout(PATIENCE);
        assert!(cancelled.is_ok(), "the prompt is still there");
        prompt.answer(Answer::Approve);
    }
    assert!(!d.path("src/ran").exists());
}

// What the prompt says.

#[test]
fn the_prompt_has_nothing_that_would_mislead() {
    let d = Desktop::new();
    d.unlock(&[]);
    let hidden = "\n\r\t\x07\x1b\u{7f}\u{9b}\u{ad}\u{200b}\u{202e}\u{2028}\u{2066}\u{feff}\u{3164}\
                  \u{e0041}<>&";
    let hostile = format!("first{hidden}$(polkit.message)$(secret)$(command)");
    let mut cmd = d.command(&["run", "web/dev", "--", "true", &hostile]);
    cmd.arg(OsStr::from_bytes(b"\xff\xfe"));
    let (prompt, out) = d.ask_for(cmd, Answer::Approve);
    assert!(out.status.success(), "{out:?}");
    assert!(prompt.contains("web/dev"), "{prompt:?}");
    assert!(prompt.contains("first"), "{prompt:?}");
    let bad = |c: char| c.is_control() || hidden.contains(c);
    assert!(!prompt.contains(bad), "{prompt:?}");
    assert!(!prompt.contains("$("), "{prompt:?}");
}

/// The name of the program is up to whoever starts it.
#[test]
fn the_prompt_names_the_secret_first_and_stays_short() {
    let d = Desktop::new();
    d.unlock(&[]);
    let long = "x".repeat(100_000);
    for name in [&long, "github/harmless"] {
        for args in [
            &["run", "web/dev", "--", "true", &long][..],
            &["set", "web", "dev", "-f"],
        ] {
            let mut cmd = d.command(args);
            cmd.arg0(name);
            let (prompt, out) = d.ask_for(cmd, Answer::Approve);
            assert!(out.status.success(), "{out:?}");
            assert!(prompt.chars().count() <= 1000, "{} bytes", prompt.len());
            let secret = prompt.find("web/dev").expect(&prompt);
            for other in ["github/harmless", "xxx"] {
                assert!(prompt.find(other).is_none_or(|at| secret < at), "{prompt}");
            }
        }
    }
}

// The process that holds the key.

#[test]
fn a_background_process_that_died_is_a_clear_error() {
    let d = Desktop::new();
    d.unlock(&[]).process.kill();
    d.assert_locked();

    let background = d.unlock(&[]);
    let mut running = d.start(&USE);
    let prompt = d.prompt(&mut running);
    background.process.kill();
    assert_refused(&running.finish(), "envbro unlock");
    prompt.answer(Answer::Approve);
    d.assert_locked();

    d.unlock(&[]);
    assert!(d.asks(&USE));
}

#[test]
fn strange_clients_get_nothing_and_do_not_get_in_the_way() {
    let d = Desktop::new();
    let background = d.unlock(&[]);
    let _silent = UnixStream::connect(d.socket()).unwrap();
    for garbage in [
        &[0xff; 5000][..],
        b"\0\0\0\0",
        b"{}\n",
        b"GET / HTTP/1.1\r\n\r\n",
    ] {
        let mut client = UnixStream::connect(d.socket()).unwrap();
        // It may hang up before it has read everything.
        let _ = client.write_all(garbage);
        let _ = client.shutdown(Shutdown::Write);
    }
    assert!(d.asks(&USE));
    assert!(!background.process.is_gone(Duration::ZERO));
}
