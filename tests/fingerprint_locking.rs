//! Ticket #24: where the key is while the vault is unlocked, and what makes envbro forget it.
#![cfg(all(target_os = "linux", debug_assertions))]

#[path = "support/desktop.rs"]
mod desktop;
mod support;

use desktop::*;
use std::cell::RefCell;
use std::fs;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::process::Command;
use std::time::Duration;
use support::{assert_no_values, copy_dir, data_snapshot, files, BIN, PASS};

const USE: [&str; 5] = ["run", "web/dev", "--", "touch", "ran"];

#[track_caller]
fn assert_locks(d: &Desktop, event: impl Fn(&Desktop)) {
    assert_locks_until(d, event, |_| ());
}

/// Whether nothing or a request is waiting when this happens, the key is gone afterwards.
/// `restore` makes it possible to unlock the vault again.
#[track_caller]
fn assert_locks_until(d: &Desktop, event: impl Fn(&Desktop), restore: impl Fn(&Desktop)) {
    let background = d.unlock(&["--reuse-approval", "60"]);
    for args in [&USE[..], &["find"]] {
        assert!(d.asks(args), "{args:?}");
    }
    fs::remove_file(d.path("src/ran")).unwrap();
    event(d);
    background.wait_until_locked();
    d.assert_locked();

    // What was approved before is forgotten too.
    restore(d);
    let background = d.unlock(&["--reuse-approval", "60"]);
    let mut finding = d.start(&["find"]);
    d.prompt(&mut finding).answer(Answer::Approve);
    assert!(finding.finish().status.success());
    let mut using = d.start(&USE);
    let prompt = d.prompt(&mut using);
    event(d);
    background.wait_until_locked();
    prompt.answer(Answer::Approve);
    assert_refused(&using.finish(), "");
    d.assert_locked();
}

#[test]
fn locks_when_logind_locks_the_session() {
    assert_locks(&Desktop::new(), |d| d.sim.lock_session(SESSION));
}

#[test]
fn locks_when_the_session_gets_the_locked_hint() {
    assert_locks(&Desktop::new(), |d| d.sim.hint(SESSION, true));
}

#[test]
fn locks_before_the_machine_sleeps() {
    assert_locks(&Desktop::new(), |d| d.sim.prepare_for_sleep(true));
}

#[test]
fn locks_when_the_session_ends() {
    assert_locks(&Desktop::new(), |d| d.sim.remove_session(SESSION));
}

/// As long as the background process runs, no signal comes.
#[test]
fn locks_when_the_user_logs_out() {
    assert_locks_until(&Desktop::new(), |d| d.sim.log_out(), |d| d.sim.log_in());
}

/// Whether `unlock` fails or the vault is locked right after it is up to envbro.
#[test]
fn nothing_can_be_unlocked_in_a_session_that_ends() {
    let d = Desktop::new();
    d.sim.log_out();
    let (status, printed) = d.answer(&["unlock"], PASS);
    assert!(matches!(status.code(), Some(0 | 1)), "{printed}");
    d.assert_locked();
    assert!(d.background().is_none(), "something still runs");
}

#[test]
fn locks_when_logind_goes_away() {
    let stop = |d: &Desktop| d.sim.stop_logind();
    assert_locks_until(&Desktop::new(), stop, |d| d.sim.start_logind());
}

#[track_caller]
fn assert_locks_without_compositor(offers_lock_notifier: bool) {
    let mut d = Desktop::new();
    d.env.insert("WAYLAND_DISPLAY", "wayland-7".into());
    let start = |d: &Desktop| Compositor::start(d, "wayland-7", offers_lock_notifier);
    let compositor = RefCell::new(start(&d));
    assert_locks_until(
        &d,
        |_| assert!(compositor.borrow().stop() > 0, "nobody listens"),
        |d| drop(compositor.replace(start(d))),
    );
}

#[test]
fn locks_when_the_compositor_goes_away() {
    assert_locks_without_compositor(true);
}

#[test]
fn locks_when_a_compositor_without_the_lock_notifier_goes_away() {
    assert_locks_without_compositor(false);
}

#[test]
fn locks_when_the_compositor_says_so() {
    let mut d = Desktop::new();
    let compositor = Compositor::start(&d, "wayland-7", true);
    d.env.insert("WAYLAND_DISPLAY", "wayland-7".into());
    assert_locks(&d, |_| assert!(compositor.lock() > 0, "nobody listens"));
}

#[test]
fn locks_when_the_bus_is_gone() {
    let mut d = Desktop::new();
    let background = d.unlock(&[]);
    let mut running = d.start(&USE);
    d.prompt(&mut running);
    d.stop_bus();
    background.wait_until_locked();
    assert_refused(&running.finish(), "");
    d.assert_locked();
}

#[test]
fn envbro_lock_ends_the_background_process() {
    let d = Desktop::new();
    let lock = |d: &Desktop| {
        let (asked, out) = d.approve(&["lock"]);
        assert!(out.status.success(), "{out:?}");
        assert_eq!(asked, 0);
        assert!(UnixStream::connect(d.socket()).is_err());
    };
    // Nothing to lock is fine.
    lock(&d);
    let background = d.unlock(&[]);
    let out = d.start(&["lock"]).finish();
    assert!(background.process.is_gone(Duration::ZERO), "still there");
    assert!(out.status.success(), "{out:?}");
    lock(&d);
    assert_locks(&d, lock);
}

#[test]
fn other_events_leave_it_unlocked() {
    let d = Desktop::new();
    let background = d.unlock(&[]);
    d.sim.prepare_for_sleep(false);
    d.sim.hint(SESSION, false);
    d.sim.hint(OTHER_SESSION, true);
    d.sim.lock_session(OTHER_SESSION);
    d.sim.remove_session(OTHER_SESSION);
    // polkit's answers are on the same bus, so these come after the signals.
    for _ in 0..2 {
        assert!(d.asks(&USE));
    }
    assert!(!background.inhibitor.is_released(Duration::ZERO));
}

#[test]
fn unlock_says_if_it_may_not_notice_the_screen_lock() {
    let mut d = Desktop::new();
    let without = d.unlock_printing(&[]).1;
    let _old = Compositor::start(&d, "wayland-6", false);
    d.env.insert("WAYLAND_DISPLAY", "wayland-6".into());
    let unsupported = d.unlock_printing(&[]).1;
    assert!(d.asks(&USE));
    let _new = Compositor::start(&d, "wayland-7", true);
    d.env.insert("WAYLAND_DISPLAY", "wayland-7".into());
    let supported = d.unlock_printing(&[]).1;
    for printed in [without, unsupported] {
        assert!(printed.to_lowercase().contains("screen"), "{printed}");
        assert_ne!(printed, supported);
    }
}

#[test]
fn unlocking_again_replaces_the_background_process() {
    let d = Desktop::new();
    let first = d.unlock(&["--reuse-approval", "60"]);
    assert!(d.asks(&USE));
    let second = d.unlock(&[]);
    assert!(first.process.is_gone(PATIENCE), "two of them");
    for _ in 0..2 {
        assert!(d.asks(&USE));
    }
    assert!(!second.process.is_gone(Duration::ZERO));
}

/// Same names and same passphrase, but the vault has a new key.
#[test]
fn a_replaced_vault_has_to_be_unlocked_again() {
    let d = Desktop::new();
    let other = Desktop::new();
    let add = ["add", "web/dev", "NEW", "--description", "x"];
    for args in [&USE[..], &["find"], &add] {
        let background = d.unlock(&[]);
        let ours = d.path("ours");
        fs::rename(d.sb.vault(), &ours).unwrap();
        copy_dir(&other.sb.vault(), &d.sb.vault());
        let before = data_snapshot(&d.sb.vault());

        let (asked, out) = d.approve(args);
        assert!(asked < 2, "{args:?}");
        assert_refused(&out, "envbro unlock");
        assert!(data_snapshot(&d.sb.vault()) == before, "{args:?} wrote");
        assert!(!d.path("src/ran").exists());

        // Even with the old one back.
        background.wait_until_locked();
        fs::remove_dir_all(d.sb.vault()).unwrap();
        fs::rename(&ours, d.sb.vault()).unwrap();
        d.assert_locked();
    }
}

/// An update replaces the file, while the background process still runs the old one.
#[test]
fn an_updated_binary_changes_nothing() {
    let d = Desktop::new();
    let installed = d.path("bin/envbro");
    let install = || {
        let new = d.path("bin/new");
        // Not by this process, or the file may be busy because of what other tests start.
        let copied = Command::new("cp").arg(BIN).arg(&new).status().unwrap();
        assert!(copied.success());
        fs::rename(new, &installed).unwrap();
    };
    install();
    // `Terminal` always starts the same binary, through `setsid -c <binary> <arguments>`.
    let setsid = d.path("bin/setsid");
    let ours = "#!/bin/sh\nshift 2\nexec /usr/bin/setsid -c \"${0%/*}/envbro\" \"$@\"\n";
    script(&setsid, ours);
    let background = d.unlock(&[]);
    let use_installed = || {
        let mut cmd = Command::new(&installed);
        cmd.args(USE).env_clear().current_dir(d.path("src"));
        let ours = d.command(&[]);
        cmd.envs(ours.get_envs().filter_map(|(k, v)| Some((k, v?))));
        let (_, out) = d.ask_for(cmd, Answer::Approve);
        assert!(out.status.success(), "{out:?}");
    };
    use_installed();
    install();
    use_installed();
    fs::remove_file(&installed).unwrap();
    assert!(d.asks(&USE));
    assert!(!background.process.is_gone(Duration::ZERO));
}

// Where the key is.

#[test]
fn nothing_is_written_to_disk() {
    let d = Desktop::new();
    let places = ["vault", "home", "tmp"].map(|sub| d.path(sub));
    let before = places.each_ref().map(|place| data_snapshot(place));
    let background = d.unlock(&["--reuse-approval", "60"]);
    for args in [&USE[..], &["find"], &["list"]] {
        d.approve(args);
    }
    assert!(!background.process.is_gone(Duration::ZERO));
    let after = places.each_ref().map(|place| data_snapshot(place));
    assert!(before == after, "a file changed");

    let socket = d.socket();
    let meta = fs::metadata(&socket).unwrap();
    assert!(meta.file_type().is_socket());
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    for file in files(&d.path("run")) {
        let is_empty = fs::metadata(&file).unwrap().len() == 0;
        assert!(file == socket || is_empty, "{}", file.display());
    }
}

/// Its key is out of reach for the user's other processes, for core dumps and for the swap.
#[test]
fn the_key_stays_in_the_background_process() {
    let d = Desktop::new();
    let process = d.unlock(&[]).process;
    let status = process.read("status").unwrap();
    let locked = status.lines().find_map(|l| l.strip_prefix("VmLck:"));
    let locked = locked.unwrap().trim().trim_end_matches(" kB");
    assert_ne!(locked, "0", "{status}");

    let limits = process.read("limits").unwrap();
    let core = limits
        .lines()
        .find_map(|l| l.strip_prefix("Max core file size"));
    let core: Vec<_> = core.unwrap().split_whitespace().collect();
    assert_eq!(core, ["0", "0", "bytes"], "{limits}");

    let args = process.read("cmdline").unwrap();
    assert!(!args.contains(PASS), "{args}");
    // root may read them anyway.
    if uid() != 0 {
        for file in ["mem", "environ"] {
            let path = format!("/proc/{}/{file}", process.pid);
            assert!(fs::File::open(&path).is_err(), "{path} can be read");
        }
    }
}

#[test]
fn unlocking_shows_no_secret() {
    let d = Desktop::new();
    let printed = d.unlock_printing(&[]).1;
    for value in [PASS, DEV, PROD] {
        assert!(!printed.contains(value), "{printed}");
    }
    let (_, out) = d.approve(&["list"]);
    assert_no_values(&out, &[PASS, DEV, PROD]);
}
