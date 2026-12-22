//! Ticket #24: `envbro setup`, what `envbro unlock` needs, and that everything else stays as it was.
#![cfg(all(target_os = "linux", debug_assertions))]

#[path = "support/desktop.rs"]
mod desktop;
mod support;

use desktop::*;
use rustix::fs::Mode;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::os::unix::process::CommandExt;
use std::path::Path;
use support::{text, BIN, PASS, WRONG};

/// envbro is a file that the user's processes can change, so root must not run it.
#[track_caller]
fn assert_sudo_never_got_envbro(d: &Desktop) {
    let log = d.sudo_log();
    assert!(!log.is_empty(), "sudo wasn't used");
    for arg in log.lines() {
        let is_envbro = Path::new(arg).file_name().is_some_and(|n| n == "envbro");
        assert!(!is_envbro && !arg.contains(BIN), "{log}");
    }
}

#[test]
fn setup_shows_its_plan_and_installs_the_policy() {
    let d = Desktop::without_setup();
    // polkit runs as another user, and has to be able to read the file anyway.
    let mut terminal = d.terminal_with(&["setup"], |cmd| unsafe {
        cmd.pre_exec(|| {
            rustix::process::umask(Mode::RWXG | Mode::RWXO);
            Ok(())
        });
    });
    assert!(terminal.waits(), "{}", terminal.seen());
    let plan = terminal.question();
    for part in ["sudo", d.policy().to_str().unwrap()] {
        assert!(plan.contains(part), "no {part:?} in: {plan}");
    }
    assert!(!d.policy().exists(), "didn't wait for the answer");
    assert_eq!(d.sudo_log(), "", "didn't wait for the answer");
    terminal.enter("y");
    let (status, printed) = terminal.exit();
    assert!(status.success(), "{printed}");
    assert_sudo_never_got_envbro(&d);

    assert_eq!(fs::read_dir(d.path("actions")).unwrap().count(), 1);
    let mode = fs::metadata(d.policy()).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o644);
    let policy = fs::read_to_string(d.policy()).unwrap();
    assert_eq!(policy.matches("<action ").count(), 1, "{policy}");
    for part in [
        &format!("<action id=\"{}\"", action()),
        "org.freedesktop.policykit.owner",
        &format!("unix-user:{}<", uid()),
        "<allow_active>auth_self</allow_active>",
    ] {
        assert!(policy.contains(part), "no {part} in: {policy}");
    }
    for allowed in ["allow_any", "allow_inactive"] {
        let start = format!("<{allowed}>");
        let rest = policy.split_once(&start);
        let value = rest.and_then(|(_, rest)| rest.split_once("</"));
        assert!(
            value.is_none_or(|(value, _)| ["no", "auth_self"].contains(&value)),
            "{policy}"
        );
    }
    assert!(!policy.contains("_keep"), "{policy}");

    d.unlock(&[]);
    assert!(d.asks(&["list"]));
}

#[test]
fn setup_does_nothing_without_a_yes() {
    let d = Desktop::without_setup();
    d.answer(&["setup"], "n");
    for args in [&["setup"][..], &["setup", "--undo"]] {
        // stdin has no answer that counts, because this is no terminal.
        let out = d.start(args).finish();
        assert_eq!(out.status.code(), Some(1), "{args:?}: {out:?}");
        assert!(!out.stderr.is_empty(), "{args:?}");
    }
    assert_eq!(d.sudo_log(), "");
    assert_eq!(fs::read_dir(d.path("actions")).unwrap().count(), 0);
}

#[test]
fn setup_can_be_undone() {
    let d = Desktop::new();
    d.unlock(&[]);
    let (status, printed) = d.answer(&["setup", "--undo"], "y");
    assert!(status.success(), "{printed}");
    assert!(!d.policy().exists());
    assert_sudo_never_got_envbro(&d);
    let (asked, out) = d.approve(&["run", "web/dev", "--", "true"]);
    assert_eq!(asked, 0);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
}

#[test]
fn setup_fails_if_sudo_does() {
    let d = Desktop::without_setup();
    fs::write(d.path("bin/sudo.fails"), "").unwrap();
    let (status, printed) = d.answer(&["setup"], "y");
    assert_eq!(status.code(), Some(1), "{printed}");
    assert!(!d.policy().exists());

    let d = Desktop::new();
    fs::write(d.path("bin/sudo.fails"), "").unwrap();
    let (status, printed) = d.answer(&["setup", "--undo"], "y");
    assert_eq!(status.code(), Some(1), "{printed}");
    assert!(d.policy().exists());
}

// What `unlock` needs.

/// Fails with this error and leaves no process behind.
#[track_caller]
fn assert_stays_locked(d: &Desktop, passphrase: &str, error: &str) {
    let (status, printed) = d.answer(&["unlock"], passphrase);
    assert_eq!(status.code(), Some(1), "{printed}");
    assert!(printed.contains(error), "no {error:?} in: {printed}");
    assert!(d.background().is_none(), "something still runs");
}

#[test]
fn unlock_without_the_setup_says_to_run_it() {
    let d = Desktop::without_setup();
    assert_stays_locked(&d, PASS, "envbro setup");
}

#[test]
fn unlock_takes_only_the_right_passphrase() {
    let d = Desktop::new();
    assert_stays_locked(&d, WRONG, "Wrong passphrase");
    d.assert_locked();
}

#[test]
fn unlock_always_reads_the_passphrase_at_a_terminal() {
    let mut d = Desktop::new();
    d.env.insert("ENVBRO_PASSPHRASE", PASS.into());
    let out = d.start(&["unlock"]).finish();
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(d.background().is_none(), "something still runs");
    assert_stays_locked(&d, WRONG, "Wrong passphrase");
    d.env.insert("ENVBRO_PASSPHRASE", WRONG.into());
    d.unlock(&[]);
}

/// Whether `unlock` or the first request says so is up to envbro.
#[test]
fn without_a_screen_nothing_can_be_approved() {
    let d = Desktop::new();
    *d.sim.has_session.lock().unwrap() = false;
    let (status, printed) = d.answer(&["unlock"], PASS);
    assert!(matches!(status.code(), Some(0 | 1)), "{printed}");
    let mut running = d.start(&["run", "web/dev", "--", "touch", "ran"]);
    assert!(d.prompt_or(|| running.is_done()).is_none(), "a prompt");
    assert_refused(&running.finish(), "");
    assert!(!d.path("src/ran").exists());
}

// What stays as it was.

#[test]
fn a_locked_vault_opens_with_the_passphrase_at_a_terminal() {
    let locked = Desktop::new();
    locked.assert_locked();
    let without = Desktop::without_setup();
    let out = without.start(&["list"]).finish();
    assert_refused(&out, "ENVBRO_PASSPHRASE is not set");
    for d in [locked, without] {
        for args in [&["list"][..], &["show", "web", "dev"]] {
            let mut terminal = d.terminal(args);
            assert!(terminal.waits(), "{}", terminal.seen());
            let question = terminal.question();
            assert!(question.contains("Passphrase"), "{question}");
            terminal.enter(PASS);
            let (status, printed) = terminal.exit();
            assert!(status.success(), "{printed}");
            let expected = if args[0] == "show" { DEV } else { "prod" };
            assert!(printed.contains(expected), "{printed}");
        }
        assert!(d.prompt_or(|| true).is_none(), "a prompt");
        assert!(d.background().is_none(), "something runs");
    }
}

/// Commands that every kind of access goes through.
const COMMANDS: [&[&str]; 8] = [
    &["find"],
    &["list"],
    &["run", "web/dev", "--", "true"],
    &["set", "web", "dev", "-f"],
    &["add", "web/dev", "NEW", "--description", "x"],
    &["describe", "web/dev", "NEW", "--account", "x"],
    &["rm", "web", "prod", "-f"],
    &["help"],
];

#[test]
fn with_the_passphrase_nothing_else_is_contacted() {
    let mut d = Desktop::new();
    let listeners = ["envbro.sock", "bus", "wayland-7"].map(|name| {
        let listener = UnixListener::bind(d.path("run").join(name)).unwrap();
        listener.set_nonblocking(true).unwrap();
        listener
    });
    let bus = format!("unix:path={}", d.path("run/bus").display());
    d.env.insert("ENVBRO_TEST_SYSTEM_BUS", bus);
    d.env.insert("WAYLAND_DISPLAY", "wayland-7".into());
    for args in COMMANDS {
        let out = d.with_passphrase(args);
        assert!(out.status.success(), "{args:?}: {out:?}");
    }
    d.env.insert("ENVBRO_PASSPHRASE", PASS.into());
    let (status, printed) = d.terminal(&["show", "web", "dev"]).exit();
    assert!(status.success() && printed.contains(DEV), "{printed}");
    for listener in listeners {
        assert!(listener.accept().is_err(), "{listener:?} was contacted");
    }
}

/// A wrong passphrase is an error, even if the vault is unlocked.
#[test]
fn with_a_passphrase_an_unlocked_vault_makes_no_difference() {
    let mut d = Desktop::new();
    let background = d.unlock(&["--reuse-approval", "60"]);
    assert!(d.asks(&["list"]));
    d.env.insert("ENVBRO_PASSPHRASE", WRONG.into());
    for args in [&["list"][..], &["run", "web/dev", "--", "true"]] {
        let (asked, out) = d.approve(args);
        assert_eq!(asked, 0, "{args:?}");
        assert_refused(&out, "Wrong passphrase");
    }
    d.env.insert("ENVBRO_PASSPHRASE", PASS.into());
    assert!(!d.asks(&["run", "web/dev", "--", "true"]));
    assert!(!background.inhibitor.is_released(std::time::Duration::ZERO));
}

#[test]
fn the_new_commands_have_help() {
    let d = Desktop::without_setup();
    let help = text(&d.start(&["--help"]).finish());
    for command in ["setup", "unlock", "lock"] {
        let listed = |line: &str| line.split_whitespace().next() == Some(command);
        assert!(help.lines().any(listed), "no {command} in: {help}");
    }
    for (command, option) in [("setup", "--undo"), ("unlock", "--reuse-approval")] {
        let help = text(&d.start(&["help", command]).finish());
        assert!(help.contains(option), "no {option} in: {help}");
    }
}
