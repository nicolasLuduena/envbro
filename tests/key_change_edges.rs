//! What the commands that change who can open the vault do where ticket #27 left it open.
#![cfg(unix)]

#[path = "support/recovery.rs"]
mod recovery;
mod support;
#[path = "support/unix_terminal.rs"]
mod unix_terminal;

use recovery::*;
use std::process::Stdio;
use support::*;
use unix_terminal::Terminal;

const ENTRIES: [Entry; 1] = [("web", "dev", "TOKEN=canary-dev\n")];

/// The passphrase was typed, so there is a person, even if the value comes from elsewhere.
#[test]
fn a_piped_value_does_not_stop_the_offer() {
    let sb = Sandbox::new();
    let value = sb.source("canary-dev");
    let args = ["add", "web/dev", "TOKEN", "--description", "x"];
    let mut terminal = Terminal::start(&sb, &args, |cmd| {
        cmd.env_remove("ENVBRO_PASSPHRASE")
            .stdin(std::fs::File::open(value).unwrap());
    });
    for prompt in ["Passphrase for the new vault", "Repeat the passphrase"] {
        terminal.wait_for(prompt);
        terminal.enter_hidden(PASS);
    }
    for ask in offer(true) {
        ask.answer(&mut terminal);
    }
    let done = end(&mut terminal);
    assert!(done.status.success(), "{}", done.printed);
    assert!(recovers(&sb, &done.key.unwrap()));
}

/// It is in the shell's history by then, but not on the screen or in a log as well.
#[test]
fn a_secret_given_as_an_argument_is_refused_without_repeating_it() {
    let sb = vault_with(&ENTRIES);
    let key = create_recovery_key(&sb, PASS);
    let before = data_snapshot(&sb.vault());
    for args in [
        &["recover", &key][..],
        &["passphrase", PASS],
        &["passphrase", "--new-key", PASS, NEW],
    ] {
        let done = end(&mut at_terminal(&sb, args));
        assert!(!done.status.success(), "{}", done.printed);
        assert!(done.printed.contains("as an argument"), "{}", done.printed);
        for secret in [&key, PASS, NEW] {
            assert!(!done.printed.contains(secret), "{}", done.printed);
        }
        let out = sb.run(PASS, args);
        assert!(text(&out).contains("terminal"), "{out:?}");
        assert!(!text(&out).contains(args[args.len() - 1]), "{out:?}");
        assert!(data_snapshot(&sb.vault()) == before);
    }
}

/// Whoever types it has a recovery key in hand, so this is what they need to hear.
#[test]
fn nothing_is_asked_when_no_answer_could_help() {
    let sb = vault_with(&ENTRIES);
    let done = end(&mut at_terminal(&sb, &["recover"]));
    assert!(done.printed.contains("no recovery key"), "{}", done.printed);

    let entry = files(&sb.vault().join("entries")).remove(0);
    std::fs::remove_file(entry).unwrap();
    let mut terminal = at_terminal(&sb, &["passphrase", "--new-key"]);
    terminal.wait_for("Current passphrase");
    terminal.enter_hidden(PASS);
    let done = end(&mut terminal);
    assert!(done.printed.contains("web/dev"), "{}", done.printed);
    assert!(!done.printed.contains("New pass"), "{}", done.printed);
}

/// With the same vault in place, but other files for its entries.
#[test]
fn an_interrupted_attempt_is_cleaned_up_first() {
    let sb = vault_with(&ENTRIES);
    let leftover = sb.vault().join("entries").join("0".repeat(32));
    std::fs::write(&leftover, "half an entry").unwrap();
    new_key_and_offer(PASS, NEW, false).succeed(&sb);
    assert_eq!(files(&sb.vault().join("entries")).len(), 1);
    assert_opens_all(&sb, NEW, &ENTRIES);
}

#[test]
fn stdin_from_elsewhere_is_refused_even_with_the_right_answers() {
    let sb = vault_with(&ENTRIES);
    let before = data_snapshot(&sb.vault());
    let mut terminal = Terminal::start(&sb, &["passphrase"], |cmd| {
        cmd.stdin(Stdio::piped());
    });
    let done = end(&mut terminal);
    assert!(!done.status.success(), "{}", done.printed);
    assert!(data_snapshot(&sb.vault()) == before);
}

#[cfg(all(target_os = "linux", debug_assertions))]
mod background_process {
    use super::*;

    /// Runs `passphrase` where nobody can tell whether there is a background process.
    fn change(sb: &Sandbox) -> Done {
        let dialog = passphrase(PASS, NEW);
        let mut terminal = Terminal::start(sb, &dialog.args(), |cmd| {
            cmd.env_remove("ENVBRO_PASSPHRASE")
                .env_remove("XDG_RUNTIME_DIR");
        });
        dialog.finish(&mut terminal)
    }

    #[test]
    fn the_user_hears_if_it_may_still_have_the_key() {
        let sb = vault_with(&ENTRIES);
        let uid = rustix::process::getuid().as_raw();
        let policy = format!("actions/io.github.nicolasluduena.envbro.u{uid}.policy");
        std::fs::write(sb.vault().with_file_name(policy), "").unwrap();

        let done = change(&sb);
        assert_eq!(done.status.code(), Some(1), "{}", done.printed);
        let printed = done.printed;
        assert!(
            printed.contains("The passphrase is changed, but"),
            "{printed}"
        );
        assert!(printed.contains("envbro lock"), "{printed}");
        assert_opens_all(&sb, NEW, &ENTRIES);
        assert_opens_none(&sb, PASS, &ENTRIES);
    }

    #[test]
    fn who_never_used_it_hears_nothing_about_it() {
        let sb = vault_with(&ENTRIES);
        let done = change(&sb);
        assert!(done.status.success(), "{}", done.printed);
        assert!(!done.printed.contains("envbro lock"), "{}", done.printed);
        assert_opens_all(&sb, NEW, &ENTRIES);
    }
}
