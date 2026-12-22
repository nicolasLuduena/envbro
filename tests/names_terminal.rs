//! Ticket #20 at a terminal: a bad name is rejected without asking for anything, and its error
//! carries no terminal escape codes from the name.
//!
//! This needs a real (pseudo-)terminal. Into a pipe, clap removes escape codes from its errors by
//! itself, and so hides that the same error would let them through to a person's screen.
#![cfg(target_os = "linux")]

#[path = "support/names.rs"]
mod names;
mod support;

use names::{
    app_env, args, everywhere, on_entry, raw, sandbox_dir, tree, ENTRY_COMMANDS, PATIENCE,
};
use rustix::pty::{grantpt, ioctl_tiocgptpeer, openpt, unlockpt, OpenptFlags};
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::Read;
use std::process::Command;
use std::sync::mpsc::{channel, RecvTimeoutError};
use std::thread;
use std::time::Instant;
use support::{Sandbox, BIN};

/// Runs envbro at a terminal where nobody types anything, without a passphrase in the environment.
/// Returns all it printed, or what it had printed when it asked for the passphrase or hung.
fn at_terminal(sb: &Sandbox, args: &[OsString]) -> Result<(Option<i32>, Vec<u8>), String> {
    let flags = OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC;
    let ours = openpt(flags).unwrap();
    grantpt(&ours).unwrap();
    unlockpt(&ours).unwrap();
    let theirs = ioctl_tiocgptpeer(&ours, flags).unwrap();
    let mut child = Command::new(BIN)
        .args(args)
        .current_dir(sandbox_dir(sb).join("src"))
        .envs(sb.envs(""))
        .env("TERM", "xterm-256color")
        .env_remove("ENVBRO_PASSPHRASE")
        .env_remove("RUST_LOG")
        // Would remove escape codes, and with them what these tests look for.
        .env_remove("NO_COLOR")
        .env_remove("CLICOLOR")
        .stdin(theirs.try_clone().unwrap())
        .stdout(theirs.try_clone().unwrap())
        .stderr(theirs)
        .spawn()
        .unwrap();

    let mut output = File::from(ours);
    let (sender, screen) = channel();
    thread::spawn(move || {
        let mut buffer = [0; 4096];
        // Fails once envbro has exited and everything was read.
        while let Ok(n @ 1..) = output.read(&mut buffer) {
            if sender.send(buffer[..n].to_vec()).is_err() {
                break;
            }
        }
    });
    let started = Instant::now();
    let mut printed = vec![];
    loop {
        match screen.recv_timeout(PATIENCE.saturating_sub(started.elapsed())) {
            Ok(more) => printed.extend(more),
            Err(RecvTimeoutError::Disconnected) => break,
            Err(RecvTimeoutError::Timeout) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(String::from_utf8_lossy(&printed).into_owned());
            }
        }
        if String::from_utf8_lossy(&printed).contains("assphrase") {
            let _ = child.kill();
            let _ = child.wait();
            return Err(String::from_utf8_lossy(&printed).into_owned());
        }
    }
    Ok((child.wait().unwrap().code(), printed))
}

/// Rejected without asking for anything. Returns what it printed.
#[track_caller]
fn rejected(sb: &Sandbox, args: &[OsString]) -> Vec<u8> {
    match at_terminal(sb, args) {
        Err(printed) => panic!("{args:?} waited for an answer: {printed:?}"),
        Ok((code, printed)) => {
            assert!(
                !matches!(code, None | Some(0) | Some(101)),
                "{args:?} was not rejected, {code:?}: {:?}",
                String::from_utf8_lossy(&printed)
            );
            printed
        }
    }
}

/// `text` without colors and other text styles (`ESC [ digits ; digits m`), which envbro may use
/// for its own words.
fn without_styles(text: &str) -> String {
    let mut plain = String::new();
    let mut rest = text;
    while let Some(at) = rest.find("\x1b[") {
        let (before, code) = rest.split_at(at);
        plain.push_str(before);
        let end = code[2..].trim_start_matches(|c: char| c.is_ascii_digit() || c == ';');
        rest = end.strip_prefix('m').unwrap_or_else(|| {
            plain.push_str("\x1b[");
            &code[2..]
        });
    }
    plain + rest
}

/// Nothing a terminal would act on, other than line breaks and envbro's own styles.
#[track_caller]
fn assert_harmless(args: &[OsString], printed: &[u8]) {
    let shown = String::from_utf8_lossy(printed);
    assert!(
        std::str::from_utf8(printed).is_ok(),
        "{args:?} printed raw bytes of the name: {shown:?}"
    );
    // Concealed text, the one style in the names below. envbro has no use for it.
    assert!(
        !shown.contains("\x1b[8m"),
        "{args:?} let a style through: {shown:?}"
    );
    let plain = without_styles(&shown).replace("\r\n", "\n");
    assert!(
        !plain.chars().any(|c| c.is_control() && c != '\n'),
        "{args:?} let control characters through: {plain:?}"
    );
}

#[test]
fn a_bad_name_is_rejected_without_a_prompt() {
    let sb = Sandbox::new();
    sb.register("web", "dev", "A=1");

    // The passphrase prompt would be noticed.
    let valid = on_entry(&sb, "show", "web".as_ref(), "dev".as_ref());
    assert!(at_terminal(&sb, &valid).is_err(), "no prompt to compare to");

    app_env(&sb);
    let before = tree(&sb);
    for bad in [
        "",
        "web ",
        "-web",
        ".web",
        "web/dev",
        "wéb",
        &"a".repeat(65),
    ] {
        for args in everywhere(&sb, bad.as_ref()) {
            rejected(&sb, &args);
            assert!(tree(&sb) == before, "{args:?} changed files");
        }
    }
}

#[test]
fn escape_codes_in_a_name_do_not_reach_the_terminal() {
    let sb = Sandbox::new();
    sb.register("web", "dev", "A=1");
    let long = format!("{}\x1b[2J", "a".repeat(70));
    let bad = [
        &b"zebra\x1b[8mx"[..],
        b"\x1b]0;zebra\x07",
        b"zebra\x1b[2J\x1b[H",
        b"zebra\x1b",
        b"-zebra\x1b[2J",
        b"zebra\x08\x08\x08\x08\x08",
        b"zebra\rok",
        b"zebra\x7f",
        // The same codes as single characters (C1), as UTF-8 and as plain bytes.
        "zebra\u{9b}2J".as_bytes(),
        "\u{9d}0;zebra\u{9c}".as_bytes(),
        b"zebra\x9b2J",
        // Not UTF-8, which takes another way through most programs.
        b"zebra\xff\x1b[2J",
        long.as_bytes(),
    ];
    for name in bad.map(raw) {
        for args in everywhere(&sb, &name) {
            assert_harmless(&args, &rejected(&sb, &args));
        }
        for command in ENTRY_COMMANDS {
            let args = on_entry(&sb, command, &name, &name);
            assert_harmless(&args, &rejected(&sb, &args));
        }
    }
}

/// Without `--` in front, a name that starts with `-` is an unknown option to the argument parser,
/// whose errors quote it.
#[test]
fn escape_codes_in_a_name_that_looks_like_an_option_do_not_reach_the_terminal() {
    let sb = Sandbox::new();
    sb.register("web", "dev", "A=1");
    let path = OsString::from(sb.source("A=2"));
    for bad in [
        &b"-\x1b[8mzebra"[..],
        b"--\x1b[8mzebra",
        b"--\x1b]0;zebra\x07",
        b"--zebra\x1b[2J",
        b"--force\x1b[2J",
        b"--force=\x1b[2J",
        b"-f\x1b[2J",
        "-\u{9b}2J".as_bytes(),
        "--zebra\u{9b}2J".as_bytes(),
        b"--zebra\rok",
        b"--zebra\xff\x1b[2J",
        b"-\xff\x1b[2J",
    ] {
        let bad = raw(bad);
        let (web, dev) = (OsStr::new("web"), OsStr::new("dev"));
        for (project, env) in [(bad.as_ref(), dev), (web, bad.as_ref())] {
            for command in ENTRY_COMMANDS {
                let mut args = args(&[command.as_ref(), project, env]);
                if command == "register" {
                    args.extend(["--path".into(), path.clone()]);
                }
                assert_harmless(&args, &rejected(&sb, &args));
            }
        }
        for option in ["-p", "--project"] {
            let args = args(&["list".as_ref(), option.as_ref(), &bad]);
            assert_harmless(&args, &rejected(&sb, &args));
        }
    }
}
