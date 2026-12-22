//! Ticket #23: `envbro run` at a terminal gives the command one of its own, so that colors and
//! interactive commands work while the values are masked.
#![cfg(target_os = "linux")]

mod support;

use std::fs::{self, File};
use support::terminal::Terminal;
use support::*;

const TOKEN: &str = "sk-live-canary-0123456789abcdef";
const LINES: [&str; 3] = [
    "MIICanaryFirstLine0123456789",
    "MIICanarySecondLine987654321",
    "MIICanaryThirdLineABCDEFGHIJ",
];

fn sandbox() -> Sandbox {
    let sb = Sandbox::new();
    sb.register("web", "dev", &format!("API_TOKEN={TOKEN}\n"));
    sb.add("web/dev", "PRIVATE_KEY", &LINES.join("\n"), &[]);
    sb
}

fn sh(sb: &Sandbox, script: &str) -> Terminal {
    let args = ["run", "web/dev", "--", "sh", "-c", script];
    Terminal::start(sb, Some(PASS), &sb.vault(), &args)
}

#[track_caller]
fn assert_masked(printed: &str) {
    for value in LINES.iter().chain(&[TOKEN]) {
        assert!(!printed.contains(value), "printed {value:?}: {printed:?}");
    }
}

/// A terminal turns the line breaks inside of a value into `\r\n`.
#[test]
fn values_are_masked_at_a_terminal() {
    let sb = sandbox();
    for script in [
        "printenv",
        "printenv >&2",
        "printenv PRIVATE_KEY",
        "echo \"$PRIVATE_KEY\" | sed -n 2p",
        "for i in 1 2 3; do printf %s \"$API_TOKEN\"; done",
        "echo \"$API_TOKEN\" | fold -w1 | while read -r c; do printf %s \"$c\"; sleep 0.01; done",
    ] {
        let (status, printed) = sh(&sb, &format!("echo begin; {script}; echo; echo end")).exit();
        assert!(status.success(), "{script}: {printed:?}");
        assert!(printed.contains("begin"), "{script}: {printed:?}");
        assert!(printed.contains("end"), "{script}: {printed:?}");
        assert_masked(&printed);
    }
}

#[test]
fn the_command_is_at_a_terminal_too() {
    let sb = sandbox();
    let script = "[ -t 0 ] && [ -t 1 ] && [ -t 2 ] && [ -z \"${ENVBRO_PASSPHRASE+set}\" ] \
                  && printf '\\033[31mred\\033[0m' && stty size";
    let (status, printed) = sh(&sb, script).exit();
    assert!(status.success(), "{printed:?}");
    assert!(printed.contains("\x1b[31mred\x1b[0m"), "{printed:?}");
    assert!(printed.contains("33 101"), "another size: {printed:?}");
}

/// The question has no line break, and is needed before the answer.
#[test]
fn an_interactive_command_works() {
    let sb = sandbox();
    let mut terminal = sh(
        &sb,
        "printf 'Who? '; read -r name; echo \"hello $name, $API_TOKEN\"; exit 7",
    );
    terminal.wait_for("Who? ");
    terminal.enter("zebra");
    terminal.wait_for("hello zebra");
    let (status, printed) = terminal.exit();
    assert_eq!(status.code(), Some(7), "{printed:?}");
    assert_masked(&printed);
}

#[test]
fn ctrl_c_reaches_the_command() {
    let sb = sandbox();
    let mut terminal = sh(
        &sb,
        "trap 'echo caught; exit 5' INT; echo ready; \
         i=0; while [ $i -lt 300 ]; do sleep 0.1; i=$((i+1)); done; echo ignored",
    );
    terminal.wait_for("ready");
    terminal.press("\x03");
    let (status, printed) = terminal.exit();
    assert!(printed.contains("caught"), "{printed:?}");
    assert_eq!(status.code(), Some(5), "{printed:?}");
}

/// A terminal left without echo is unusable for what comes next.
#[test]
fn the_terminal_is_left_as_it_was() {
    let sb = sandbox();
    for script in ["true", "exit 3", "stty raw -echo", "kill -KILL $$"] {
        let mut terminal = sh(&sb, script);
        let before = terminal.settings();
        let (_, printed) = terminal.exit();
        assert_eq!(terminal.settings(), before, "{script}: {printed:?}");
    }
    let args = ["run", "web/dev", "--", "no-such-command-here"];
    let mut terminal = Terminal::start(&sb, Some(PASS), &sb.vault(), &args);
    let before = terminal.settings();
    let (status, printed) = terminal.exit();
    assert!(!status.success(), "{printed:?}");
    assert_eq!(terminal.settings(), before, "{printed:?}");
    assert_masked(&printed);
}

#[test]
fn a_typed_passphrase_is_neither_shown_nor_passed_on() {
    let sb = sandbox();
    let script = format!("! printenv | grep -qF '{PASS}' && echo fine");
    let args = ["run", "web/dev", "--", "sh", "-c", &script];
    let mut terminal = Terminal::start(&sb, None, &sb.vault(), &args);
    assert!(terminal.waits(), "no question: {:?}", terminal.seen());
    assert!(terminal.question().contains("assphrase"));
    terminal.enter(PASS);
    let (status, printed) = terminal.exit();
    assert!(status.success(), "{printed:?}");
    assert!(printed.contains("fine"), "{printed:?}");
    assert!(!printed.contains(PASS), "{printed:?}");
}

/// `envbro run web/dev -- printenv > log`, typed at a terminal.
#[test]
fn redirected_output_is_masked_as_well() {
    let sb = sandbox();
    let files = tempfile::tempdir().unwrap();
    let (out, err) = (files.path().join("out"), files.path().join("err"));
    for (to_out, to_err) in [(true, false), (false, true), (true, true)] {
        let args = ["run", "web/dev", "--", "sh", "-c"];
        let script = "echo before; printenv; printenv >&2; echo after >&2";
        let args = [&args[..], &[script]].concat();
        fs::write(&out, "").unwrap();
        fs::write(&err, "").unwrap();
        let mut terminal = Terminal::start_with(&sb, Some(PASS), files.path(), &args, |cmd| {
            if to_out {
                cmd.stdout(File::create(&out).unwrap());
            }
            if to_err {
                cmd.stderr(File::create(&err).unwrap());
            }
        });
        let (status, mut printed) = terminal.exit();
        printed += &fs::read_to_string(&out).unwrap();
        printed += &fs::read_to_string(&err).unwrap();
        assert!(status.success(), "{printed:?}");
        assert!(
            printed.contains("before") && printed.contains("after"),
            "{printed:?}"
        );
        assert_masked(&printed);
    }
}
