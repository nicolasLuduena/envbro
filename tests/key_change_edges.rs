//! What the commands that change who can open the vault do where ticket #27 left it open.
#![cfg(unix)]

#[cfg(all(target_os = "linux", debug_assertions))]
#[path = "support/desktop.rs"]
mod desktop;
#[path = "support/recovery.rs"]
mod recovery;
mod support;
#[path = "support/unix_terminal.rs"]
mod unix_terminal;

use recovery::*;
use std::os::unix::process::ExitStatusExt;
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
    let as_option = format!("--{PASS}");
    let as_value = format!("--new-key={PASS}");
    for args in [
        &["recover", &key][..],
        &["recovery-key", &key],
        &["passphrase", PASS],
        &["passphrase", &as_option],
        &["passphrase", &as_value],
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

/// Runs what comes before the last question of the dialog, and presses Ctrl-C there.
#[track_caller]
fn interrupt_at_last(sb: &Sandbox, dialog: &Dialog) -> String {
    let (mut terminal, _) = dialog.start_up_to_last(sb);
    let done = interrupt(&mut terminal);
    assert_eq!(done.status.signal(), Some(libc::SIGINT), "{}", done.printed);
    assert_shows_cursor(&done.printed);
    done.printed
}

/// Whatever has hidden it before.
#[track_caller]
fn assert_shows_cursor(printed: &str) {
    let last = |code| printed.rfind(code);
    let hidden = last("\x1b[?25l");
    assert!(hidden.is_none() || last("\x1b[?25h") > hidden, "{printed}");
}

/// With the new passphrase typed twice, the rest looks as if it could be skipped.
#[test]
fn whoever_ends_a_new_key_early_hears_that_nothing_is_changed() {
    let without = vault_with(&ENTRIES);
    let with = copy(&without);
    create_recovery_key(&with, PASS);
    let mut declined = new_key_and_offer(PASS, NEW, false);
    for (sb, dialog) in [
        (&with, new_key(PASS, NEW)),
        (&without, new_key_and_offer(PASS, NEW, true)),
        (&without, declined.clone()),
    ] {
        let before = data_snapshot(&sb.vault());
        let printed = interrupt_at_last(sb, &dialog);
        let (said, _) = printed
            .split_once("recovery key. Write")
            .unwrap_or((&printed, ""));
        assert!(
            said.contains("Nothing is changed yet. The old"),
            "{printed}"
        );
        assert!(printed.contains("The old passphrase still opens the vault"));
        assert!(data_snapshot(&sb.vault()) == before);
    }
    declined.asks.pop();
    declined.asks.extend(offer(false));
    let printed = declined.succeed(&without).printed;
    assert!(printed.contains("run `envbro recovery-key`"), "{printed}");
}

#[test]
fn whoever_wants_no_recovery_key_now_hears_how_to_get_one_later() {
    let start = |asks: Vec<Ask>| {
        let sb = Sandbox::new();
        let value = sb.source("canary-dev");
        let args = ["add", "web/dev", "TOKEN", "--description", "x"];
        let mut terminal = Terminal::start(&sb, &args, |cmd| {
            cmd.env_remove("ENVBRO_PASSPHRASE")
                .stdin(std::fs::File::open(value).unwrap());
        });
        let new = ["Passphrase for the new vault", "Repeat the passphrase"];
        for ask in new
            .map(|prompt| Ask::Hidden(prompt, PASS.into()))
            .iter()
            .chain(&asks)
        {
            ask.answer(&mut terminal);
        }
        (sb, terminal)
    };
    let (declined, mut terminal) = start(offer(false));
    let done = end(&mut terminal);
    assert!(done.status.success(), "{}", done.printed);
    let mut cases = vec![(declined, done)];
    for (asks, question) in [(vec![], OFFER), (vec![Ask::Key(OFFER, 'y')], LAST_GROUP)] {
        let (sb, mut terminal) = start(asks);
        terminal.wait_for(question);
        cases.push((sb, interrupt(&mut terminal)));
    }
    for (sb, Done { printed, .. }) in cases {
        assert!(
            printed.contains("later, run `envbro recovery-key`"),
            "{printed}"
        );
        assert_shows_cursor(&printed);
        assert!(opens(&sb, PASS));
        assert_eq!(sealed_keys(&sb).len(), 1);
    }
}

/// Also at a question that has nothing to do with keys, and if the signal comes from elsewhere.
#[test]
fn a_question_that_is_ended_gives_the_cursor_back() {
    let sb = vault_with(&ENTRIES);
    let settings = |terminal: &Terminal| terminal.settings();
    for typed in [true, false] {
        let mut terminal = at_terminal(&sb, &["rm", "web", "dev"]);
        terminal.wait_for("Passphrase");
        terminal.enter_hidden(PASS);
        terminal.wait_for("\x1b[?25l");
        let done = if typed {
            interrupt(&mut terminal)
        } else {
            // Once it waits for a key.
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while settings(&terminal) == terminal.before {
                assert!(std::time::Instant::now() < deadline, "no question");
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
            let pid = terminal.child.id() as i32;
            // SAFETY: nobody has waited for its end yet, so it is still the same process.
            assert_eq!(unsafe { libc::kill(pid, libc::SIGINT) }, 0);
            assert!(terminal.wait_for_any(&["\x1b[?25h"]).is_some());
            end(&mut terminal)
        };
        assert_eq!(done.status.signal(), Some(libc::SIGINT), "{}", done.printed);
        assert_shows_cursor(&done.printed);
        assert_opens_all(&sb, PASS, &ENTRIES);
    }
}

#[test]
fn an_enter_after_the_yes_is_no_wrong_answer() {
    let sb = vault_with(&ENTRIES);
    let (mut terminal, last) = {
        let mut terminal = new_key_and_offer(PASS, NEW, true).start_up_to(&sb, 3);
        terminal.wait_for(OFFER);
        terminal.answer("y\r");
        (terminal, Ask::LastGroup)
    };
    last.answer(&mut terminal);
    let done = end(&mut terminal);
    assert!(done.status.success(), "{}", done.printed);
    assert!(
        !done.printed.contains("isn't the last group"),
        "{}",
        done.printed
    );
}

/// What `list` says to somebody who types this passphrase.
#[track_caller]
fn error_of_typed(sb: &Sandbox, typed: &str) -> String {
    let mut terminal = at_terminal(sb, &["list"]);
    terminal.wait_for("Passphrase");
    terminal.enter_hidden(typed);
    let done = end(&mut terminal);
    assert_eq!(done.status.code(), Some(1), "{}", done.printed);
    let printed = plain(&done.printed);
    let (_, error) = printed.split_once("Error: ").unwrap();
    error.trim().to_owned()
}

#[test]
fn whoever_forgot_the_passphrase_hears_about_recover() {
    const SHORT: &str = "Wrong passphrase: it doesn't open this vault";
    let sb = vault_with(&ENTRIES);
    // There, `recover` couldn't help.
    assert_eq!(error_of_typed(&sb, WRONG), SHORT);
    let key = create_recovery_key(&sb, PASS);
    let error = error_of_typed(&sb, WRONG);
    assert_eq!(error, format!("{SHORT}. Forgot it? Run `envbro recover`"));
    for typed in spellings(&key) {
        let error = error_of_typed(&sb, &typed);
        assert!(
            error.contains("recovery key, which goes into `envbro recover`"),
            "{error}"
        );
        assert!(!error.contains(&typed), "{error}");
    }

    // As agents know it, also at a terminal.
    let mut terminal = Terminal::start(&sb, &["list"], |cmd| {
        cmd.env("ENVBRO_PASSPHRASE", WRONG);
    });
    let printed = end(&mut terminal).printed;
    assert_eq!(printed.trim(), format!("Error: {SHORT}"));
}

#[test]
fn the_same_passphrase_is_no_change_except_with_a_new_key() {
    let sb = vault_with(&ENTRIES);
    let key = create_recovery_key(&sb, PASS);
    let before = data_snapshot(&sb.vault());
    for dialog in [passphrase(PASS, PASS), recover(&key, PASS)] {
        let done = dialog.run(&sb);
        assert_eq!(done.status.code(), Some(1), "{}", done.printed);
        assert!(done.printed.contains("already"), "{}", done.printed);
        assert!(data_snapshot(&sb.vault()) == before);
    }

    let dialog = new_key(PASS, PASS);
    let mut terminal = Terminal::start(&sb, &dialog.args(), |cmd| {
        cmd.env("ENVBRO_PASSPHRASE", PASS);
    });
    let done = dialog.finish(&mut terminal);
    assert!(done.status.success(), "{}", done.printed);
    let (_, after) = done.printed.split_once("Everything is").unwrap();
    assert!(
        after.contains("Only the passphrase and the new recovery key"),
        "{after}"
    );
    assert!(
        !after.contains("new passphrase") && !after.contains("old passphrase"),
        "{after}"
    );
    assert!(!after.contains("ENVBRO_PASSPHRASE"), "{after}");
    assert!(!recovers(&sb, &key));
    assert!(recovers(&sb, &done.key.unwrap()));
}

#[test]
fn nothing_is_said_about_an_old_recovery_key_if_there_was_none() {
    let sb = vault_with(&ENTRIES);
    let printed = new_key_and_offer(PASS, NEW, true).succeed(&sb).printed;
    assert!(printed.contains("the old passphrase. Delete"), "{printed}");
    assert!(!printed.contains("old recovery key"), "{printed}");
}

/// Somebody else may have taken it out of the file, or have changed something else there.
#[test]
fn a_missing_recovery_key_is_noticed_before_the_new_passphrase() {
    let sb = vault_with(&ENTRIES);
    create_recovery_key(&sb, PASS);
    let (pass, key) = both_sealed_keys(&sb, PASS);
    let unmarked = with_marks(&key, &marks(&pass));
    for (keys, said) in [
        (vec![pass.clone()], "This vault has no recovery key"),
        (vec![pass, unmarked], "Warning: something other than envbro"),
    ] {
        let sb = copy(&sb);
        set_sealed_keys(&sb, keys);
        let done = passphrase(PASS, NEW).succeed(&sb);
        let (before, after) = done.printed.split_once("New passphrase").unwrap();
        assert!(before.contains(said), "{}", done.printed);
        assert!(!after.contains("stays the same"), "{}", done.printed);
        assert_eq!(sealed_keys(&sb).len(), 1);
    }
}

mod core_dumps {
    use super::*;
    use std::process::Command;

    /// The soft limit is in blocks, which are no more than 1024 bytes.
    #[test]
    fn a_command_has_the_limits_that_envbro_got() {
        let sb = vault_with(&ENTRIES);
        let limits = "ulimit -S -c 8 && ulimit -S -c && ulimit -H -c";
        let expected = Command::new("sh").args(["-c", limits]).output().unwrap();
        let expected = String::from_utf8(expected.stdout).unwrap();
        let script =
            r#"ulimit -S -c 8 && exec "$0" run web/dev -- sh -c 'ulimit -S -c && ulimit -H -c'"#;
        let command = || {
            let mut command = Command::new("sh");
            command.args(["-c", script, BIN]);
            command
        };

        let out = sb.finish(command().into(), PASS, &sb.vault());
        assert_eq!(String::from_utf8(out.stdout).unwrap(), expected);
        let mut terminal = Terminal::start_command(&sb, command(), |_| {});
        assert_eq!(end(&mut terminal).printed.replace('\r', ""), expected);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn there_are_none_from_the_first_question_on() {
        let sb = vault_with(&ENTRIES);
        let key = create_recovery_key(&sb, PASS);
        for (args, question) in [
            (&["passphrase"][..], "Current passphrase"),
            (&["recover"], "Recovery key"),
            (&["recovery-key"], "Current passphrase"),
            (&["list"], "Passphrase"),
        ] {
            let mut terminal = at_terminal(&sb, args);
            terminal.wait_for(question);
            let limits = format!("/proc/{}/limits", terminal.child.id());
            let limits = std::fs::read_to_string(limits).unwrap();
            let core = limits.lines().find(|l| l.starts_with("Max core")).unwrap();
            let soft = core.split_whitespace().nth(4).unwrap();
            assert!(["0", "1"].contains(&soft), "{args:?}: {core}");
            terminal.stop();
        }
        assert!(recovers(&sb, &key));
    }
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

    /// There the background process finds out that the passphrase is wrong.
    #[test]
    fn unlock_also_tells_about_recover() {
        let d = desktop::Desktop::new();
        let key = create_recovery_key(&d.sb, PASS);
        for (typed, said) in [
            (WRONG, "Forgot it? Run `envbro recover`"),
            (&key, "goes into `envbro recover`"),
        ] {
            let (status, printed) = d.answer(&["unlock"], typed);
            assert_eq!(status.code(), Some(1), "{printed}");
            assert!(printed.contains("Wrong passphrase"), "{printed}");
            assert!(printed.contains(said), "{printed}");
        }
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
