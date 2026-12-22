//! Ticket #27: neither passphrases nor recovery keys get anywhere but on the terminal: not on disk,
//! not into logs and errors, not into arguments or the environment. `tests/new_vault_key.rs` also
//! looks at the files in the middle of a change.
#![cfg(unix)]

#[path = "support/recovery.rs"]
mod recovery;
mod support;
#[path = "support/unix_terminal.rs"]
mod unix_terminal;

use recovery::*;
use std::fs::{self, File};
use support::*;
use unix_terminal::Terminal;

const ENTRIES: [Entry; 1] = [("web", "dev", "TOKEN=canary-dev\n")];

/// With and without a recovery key, which is returned.
fn vaults() -> (Sandbox, Sandbox, String) {
    let without = vault_with(&ENTRIES);
    let with = copy(&without);
    let key = create_recovery_key(&with, PASS);
    (with, without, key)
}

fn dialogs<'a>(with: &'a Sandbox, without: &'a Sandbox, key: &str) -> [(&'a Sandbox, Dialog); 6] {
    [
        (with, passphrase(PASS, NEW)),
        (with, new_key(PASS, NEW)),
        (without, new_key_and_offer(PASS, NEW, true)),
        (with, recover(key, NEW)),
        (without, recovery_key(PASS)),
        (with, replace_recovery_key(PASS)),
    ]
}

/// Everything that is secret, however it is written. `shown` is the new recovery key.
fn secrets(typed: &str, shown: Option<&str>) -> Vec<String> {
    let mut all = vec![PASS.to_owned(), NEW.to_owned()];
    all.extend(spellings(typed));
    all.extend(shown.into_iter().flat_map(spellings));
    all
}

/// The new recovery key stands alone on its line, and nothing else is on the screen in any form.
#[track_caller]
fn assert_only_shown(printed: &str, typed: &str, shown: Option<&str>) {
    let printed = plain(printed);
    let lines = printed.split(['\r', '\n']);
    let rest: Vec<_> = lines.filter(|line| Some(line.trim()) != shown).collect();
    let rest = rest.join("\n");
    for secret in secrets(typed, shown) {
        assert!(!rest.contains(&secret), "{secret} in {printed}");
    }
}

#[test]
fn nothing_secret_is_in_the_logs() {
    let (with, without, key) = vaults();
    for (sb, dialog) in dialogs(&with, &without, &key) {
        let sb = copy(sb);
        let mut terminal = Terminal::start(&sb, &dialog.args(), |cmd| {
            cmd.env("RUST_LOG", "trace").env_remove("ENVBRO_PASSPHRASE");
        });
        let done = dialog.finish(&mut terminal);
        assert!(done.status.success(), "{}", done.printed);
        assert_only_shown(&done.printed, &key, done.key.as_deref());
    }

    // Nor in errors.
    let other = create_recovery_key(&vault_with(&ENTRIES), PASS);
    let mistyped = format!("{key}{}", last_group(&key));
    for (typed, error) in [(&other, OTHER_VAULT), (&mistyped, "mistyped")] {
        let mut terminal = Terminal::start(&with, &["recover"], |cmd| {
            cmd.env("RUST_LOG", "trace").env("RUST_BACKTRACE", "1");
        });
        terminal.wait_for("Recovery key");
        terminal.enter_hidden(typed);
        let done = end(&mut terminal);
        assert!(done.printed.contains(error), "{}", done.printed);
        assert_only_shown(&done.printed, typed, None);
    }
}

/// stdout may be redirected, and gets nothing at all.
#[test]
fn everything_is_shown_on_the_terminal_only() {
    let (with, without, key) = vaults();
    let shows_key = [false, true, true, false, true, true];
    for ((sb, dialog), shows_key) in dialogs(&with, &without, &key).into_iter().zip(shows_key) {
        let sb = copy(sb);
        let captured = tempfile::NamedTempFile::new().unwrap();
        let mut terminal = Terminal::start(&sb, &dialog.args(), |cmd| {
            cmd.stdout(File::create(captured.path()).unwrap());
        });
        let done = dialog.finish(&mut terminal);
        assert!(done.status.success(), "{}", done.printed);
        assert_eq!(done.key.is_some(), shows_key, "{}", done.printed);
        assert_eq!(fs::read_to_string(captured.path()).unwrap(), "");
    }
}

#[test]
fn nothing_secret_is_on_disk() {
    let (with, without, key) = vaults();
    for (sb, dialog) in dialogs(&with, &without, &key) {
        let sb = copy(sb);
        let mut terminal = dialog.start(&sb);
        for ask in &dialog.asks {
            ask.wait_for(&mut terminal);
            let shown = recovery_keys(&terminal.seen()).pop();
            assert_nowhere(&sb, &terminal, &secrets(&key, shown.as_deref()));
            ask.reply(&mut terminal);
        }
        let done = end(&mut terminal);
        assert!(done.status.success(), "{}", done.printed);
        let secrets = secrets(&key, done.key.as_deref());
        let secrets: Vec<_> = secrets.iter().map(String::as_str).collect();
        assert_not_in_sandbox(&sb, &secrets);
    }
}

/// Neither in a file nor in what others can see of the process.
#[track_caller]
fn assert_nowhere(sb: &Sandbox, terminal: &Terminal, secrets: &[String]) {
    let secrets: Vec<_> = secrets.iter().map(String::as_str).collect();
    assert_not_in_sandbox(sb, &secrets);
    #[cfg(target_os = "linux")]
    for file in ["cmdline", "environ"] {
        let path = format!("/proc/{}/{file}", terminal.child.id());
        // It may have made itself unreadable.
        let Ok(bytes) = fs::read(path) else { continue };
        let text = String::from_utf8_lossy(&bytes);
        for secret in &secrets {
            assert!(!text.contains(secret), "{file}: {text}");
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = terminal;
}
