//! Ticket #27: the background process of `envbro unlock` holds the vault's key. The commands that
//! change who gets into the vault never ask it, nor for a touch, and end it.
#![cfg(all(target_os = "linux", debug_assertions))]

#[path = "support/desktop.rs"]
mod desktop;
#[path = "support/recovery.rs"]
mod recovery;
mod support;
#[path = "support/unix_terminal.rs"]
mod unix_terminal;

use desktop::{Desktop, DEV, PROD};
use recovery::*;
use std::time::Duration;
use support::PASS;
use unix_terminal::Terminal;

/// At a terminal of the desktop, with nothing of the real session.
#[track_caller]
fn succeed(d: &Desktop, dialog: &Dialog) -> Done {
    let ours = d.command(&[]);
    let mut terminal = Terminal::start(&d.sb, &dialog.args(), |cmd| {
        cmd.env_clear()
            .envs(ours.get_envs().filter_map(|(k, v)| Some((k, v?))))
            .current_dir(d.path("src"));
    });
    let done = dialog.finish(&mut terminal);
    assert!(done.status.success(), "{:?}: {}", dialog.args, done.printed);
    done
}

/// Whether the vault is unlocked or not.
#[test]
fn a_change_of_who_gets_in_locks_the_vault() {
    let d = Desktop::new();
    let key = succeed(&d, &recovery_key(PASS)).key.unwrap();
    // `Desktop::unlock` types this one, so the vault goes back to it each time.
    for (dialog, back) in [
        (passphrase(PASS, NEW), passphrase(NEW, PASS)),
        (recover(&key, NEW), passphrase(NEW, PASS)),
        (new_key(PASS, NEW), new_key(NEW, PASS)),
    ] {
        let background = d.unlock(&["--reuse-approval", "60"]);
        assert!(d.asks(&["run", "web/dev", "--", "true"]));
        succeed(&d, &dialog);
        // No prompt while it ran.
        assert!(d.prompt_or(|| true).is_none(), "{:?} asked", dialog.args);
        d.assert_locked();
        let gone = background.process.is_gone(Duration::from_secs(5));
        assert!(gone, "{:?}: still there", dialog.args);
        for (env, value) in [("dev", DEV), ("prod", PROD)] {
            let secret = format!("web/{env}");
            let check = format!("[ \"$TOKEN\" = {value} ]");
            let args = ["run", &secret, "--", "sh", "-c", &check];
            let out = d.sb.run(NEW, &args);
            assert!(out.status.success(), "{:?}: {out:?}", dialog.args);
        }
        succeed(&d, &back);
        assert!(d.background().is_none(), "something else runs");
    }
}

/// The person who types is the one to ask: the background process makes up for no passphrase.
#[test]
fn an_unlocked_vault_still_needs_the_passphrase() {
    let d = Desktop::new();
    let _background = d.unlock(&["--reuse-approval", "60"]);
    let ours = d.command(&[]);
    for args in [
        &["passphrase"][..],
        &["passphrase", "--new-key"],
        &["recovery-key"],
    ] {
        let mut terminal = Terminal::start(&d.sb, args, |cmd| {
            cmd.env_clear()
                .envs(ours.get_envs().filter_map(|(k, v)| Some((k, v?))));
        });
        terminal.wait_for("Current passphrase");
        terminal.enter_hidden(support::WRONG);
        let next = ["Wrong passphrase", "New passphrase"];
        if terminal.wait_for_any(&next) == Some(1) {
            terminal.enter_hidden(NEW);
            terminal.wait_for("Repeat the passphrase");
            terminal.enter_hidden(NEW);
            terminal.wait_for("Wrong passphrase");
        }
        assert!(!end(&mut terminal).status.success(), "{args:?}");
        assert!(d.prompt_or(|| true).is_none(), "{args:?} asked");
    }
    assert!(opens(&d.sb, PASS));

    // Nor can an agent get anywhere, although it could ask for a touch.
    for args in [&["passphrase"][..], &["recover"], &["recovery-key"]] {
        let (asked, out) = d.approve(args);
        assert_eq!(asked, 0, "{args:?}");
        assert!(!out.status.success(), "{out:?}");
        let error = String::from_utf8_lossy(&out.stderr).to_lowercase();
        assert!(error.contains("terminal"), "{out:?}");
    }
}
