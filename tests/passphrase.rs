//! Ticket #27: `envbro passphrase` changes the passphrase, and what all commands that do have in
//! common: only a person at a terminal gets anywhere, and ending them early changes nothing.
#![cfg(unix)]

#[path = "support/recovery.rs"]
mod recovery;
mod support;
#[path = "support/unix_terminal.rs"]
mod unix_terminal;

use recovery::*;
use std::fs::{self, File};
use std::process::Stdio;
use support::*;
use unix_terminal::Terminal;

const ENTRIES: [Entry; 3] = [
    ("web", "dev", "TOKEN=canary-dev\nOTHER=\"two words\"\n"),
    ("web", "prod", "TOKEN=canary-prod\n"),
    (
        "billing",
        "staging",
        "# comment\nSTRIPE_KEY=canary-stripe\n",
    ),
];

/// What is in `tests/fixtures/vault-v2`, which envbro made before this ticket.
const EARLIER: [Entry; 3] = [
    (
        "web",
        "dev",
        "DATABASE_URL=postgres://dev-canary\nAPI_KEY=dev-api-canary\n",
    ),
    ("web", "prod", "# production\nAPI_KEY=\"prod api canary\"\n"),
    ("billing", "staging", "STRIPE_KEY=stripe-canary\n"),
];

const COMMANDS: [&[&str]; 4] = [
    &["passphrase"],
    &["passphrase", "--new-key"],
    &["recover"],
    &["recovery-key"],
];

#[test]
fn the_new_passphrase_opens_every_secret_and_the_old_one_none() {
    let sb = vault_with(&ENTRIES);
    let index = old_build_index(&sb, PASS).unwrap();
    passphrase(PASS, NEW).succeed(&sb);
    assert_opens_all(&sb, NEW, &ENTRIES);
    assert_opens_none(&sb, PASS, &ENTRIES);
    assert_eq!(old_build_index(&sb, NEW), Some(index));
    assert_eq!(sealed_keys(&sb).len(), 1);

    // The vault can still be changed, and so can the passphrase.
    let out = sb.register_out(NEW, "web", "later", "A=1\n");
    assert!(out.status.success(), "{out:?}");
    passphrase(NEW, THIRD).succeed(&sb);
    assert_opens_all(&sb, THIRD, &ENTRIES);
    assert_opens_all(&sb, THIRD, &[("web", "later", "A=1\n")]);
    for old in [PASS, NEW] {
        assert_opens_none(&sb, old, &ENTRIES);
    }
    assert_eq!(sealed_keys(&sb).len(), 1);
}

#[test]
fn a_changed_passphrase_leaves_the_recovery_key() {
    let sb = vault_with(&ENTRIES);
    let key = create_recovery_key(&sb, PASS);
    let done = passphrase(PASS, NEW).succeed(&sb);
    assert_eq!(done.key, None, "{}", done.printed);
    let now = Access {
        pass: NEW,
        key: Some(&key),
    };
    let old = Access { pass: PASS, ..now };
    assert!(is_changed(&sb, old, now, &ENTRIES));
}

/// Such a vault has one sealed key, without a word about what it is for.
#[test]
fn a_vault_from_before_the_recovery_key_works_with_every_command() {
    let sb = fixture("vault-v2");
    let made = old_build_index(&sb, PASS).unwrap();
    assert_opens_all(&sb, PASS, &EARLIER);

    let changed = copy(&sb);
    passphrase(PASS, NEW).succeed(&changed);
    assert_opens_all(&changed, NEW, &EARLIER);
    assert_opens_none(&changed, PASS, &EARLIER);

    // With the offer, because it has no recovery key.
    let rekeyed = copy(&sb);
    let key = new_key_and_offer(PASS, NEW, true).succeed(&rekeyed).key;
    assert_opens_all(&rekeyed, NEW, &EARLIER);
    assert_opens_none(&rekeyed, PASS, &EARLIER);
    assert!(recovers(&rekeyed, &key.unwrap()));

    // Without a question about replacing one.
    let key = create_recovery_key(&sb, PASS);
    assert_eq!(old_build_index(&sb, PASS), Some(made));
    recover(&key, NEW).succeed(&sb);
    assert_opens_all(&sb, NEW, &EARLIER);
    assert_opens_none(&sb, PASS, &EARLIER);
}

#[test]
fn a_wrong_passphrase_changes_nothing() {
    let sb = vault_with(&ENTRIES);
    create_recovery_key(&sb, PASS);
    let before = data_snapshot(&sb.vault());
    for dialog in [
        passphrase(WRONG, NEW),
        new_key(WRONG, NEW),
        replace_recovery_key(WRONG),
    ] {
        // Even if the right one is in the environment.
        for in_environment in [false, true] {
            let mut terminal = Terminal::start(&sb, &dialog.args(), |cmd| {
                if !in_environment {
                    cmd.env_remove("ENVBRO_PASSPHRASE");
                }
            });
            dialog.asks[0].answer(&mut terminal);
            // It may ask for the new one first.
            if terminal.wait_for_any(&["Wrong passphrase", "New passphrase"]) == Some(1) {
                terminal.enter_hidden(NEW);
                dialog.asks[2].answer(&mut terminal);
            }
            let done = end(&mut terminal);
            assert!(!done.status.success(), "{}", done.printed);
            assert!(
                done.printed.contains("Wrong passphrase"),
                "{}",
                done.printed
            );
            assert_eq!(done.key, None, "{}", done.printed);
            assert!(data_snapshot(&sb.vault()) == before, "{:?}", dialog.args);
        }
    }
}

/// Whether envbro then asks again or gives up is left open.
#[test]
fn an_empty_or_mistyped_new_passphrase_is_not_accepted() {
    let sb = vault_with(&ENTRIES);
    let key = create_recovery_key(&sb, PASS);
    let before = data_snapshot(&sb.vault());
    for dialog in [
        passphrase(PASS, NEW),
        new_key(PASS, NEW),
        recover(&key, NEW),
    ] {
        for (new, repeated) in [("", ""), (NEW, THIRD)] {
            let mut terminal = dialog.start_up_to(&sb, 1);
            terminal.wait_for("New passphrase");
            terminal.enter_hidden(new);
            let next = ["Repeat the passphrase", "New passphrase", LAST_GROUP];
            if terminal.wait_for_any(&next) == Some(0) {
                terminal.enter_hidden(repeated);
                let next = terminal.wait_for_any(&[LAST_GROUP, "New passphrase"]);
                assert_ne!(next, Some(0), "{}", terminal.seen());
            }
            let printed = terminal.stop();
            assert_eq!(recovery_keys(&printed), [""; 0], "{printed}");
            assert!(data_snapshot(&sb.vault()) == before, "{:?}", dialog.args);
        }
    }
    assert_opens_all(&sb, PASS, &ENTRIES);
}

#[test]
fn ending_a_command_at_any_question_changes_nothing() {
    let without = vault_with(&ENTRIES);
    let with = copy(&without);
    let key = create_recovery_key(&with, PASS);
    for (sb, dialog) in [
        (&with, passphrase(PASS, NEW)),
        (&with, new_key(PASS, NEW)),
        (&without, new_key_and_offer(PASS, NEW, true)),
        (&with, recover(&key, NEW)),
        (&without, recovery_key(PASS)),
        (&with, replace_recovery_key(PASS)),
    ] {
        let before = data_snapshot(&sb.vault());
        for (n, ask) in dialog.asks.iter().enumerate() {
            let mut terminal = dialog.start_up_to(sb, n);
            ask.wait_for(&mut terminal);
            interrupt(&mut terminal);
            assert!(
                data_snapshot(&sb.vault()) == before,
                "{:?} at {ask:?}",
                dialog.args
            );
        }
    }
}

/// Before envbro looks at anything else.
#[test]
fn without_a_terminal_the_commands_fail() {
    let good = vault_with(&ENTRIES);
    let none = Sandbox::new();
    let damaged = Sandbox::new();
    fs::write(damaged.vault().join("vault.json"), "zebra").unwrap();
    let ancient = Sandbox::new();
    fs::create_dir(ancient.vault().join("iroh-data")).unwrap();
    for sb in [&good, &none, &damaged, &ancient] {
        let before = snapshot(&sb.vault());
        for args in COMMANDS {
            for in_environment in [false, true] {
                let mut cmd = assert_cmd::Command::new("env");
                if !in_environment {
                    cmd.args(["-u", "ENVBRO_PASSPHRASE"]);
                }
                cmd.arg(BIN).args(args);
                cmd.write_stdin(format!("{PASS}\n{NEW}\n{NEW}\n"));
                let out = sb.finish(cmd, PASS, &sb.vault());
                assert!(!out.status.success(), "{args:?}: {out:?}");
                assert_ne!(out.status.code(), Some(101), "{out:?}");
                let printed = text(&out).to_lowercase();
                assert!(printed.contains("terminal"), "{args:?}: {out:?}");
                assert!(!printed.contains("damaged"), "{args:?}: {out:?}");
                assert!(snapshot(&sb.vault()) == before, "{args:?} wrote");
            }
        }
    }
}

/// An agent may have only some of its streams captured. No question can be asked then.
#[test]
fn both_the_input_and_the_messages_need_a_terminal() {
    let sb = vault_with(&ENTRIES);
    let before = snapshot(&sb.vault());
    let log = sb.vault().parent().unwrap().join("log");
    for args in COMMANDS {
        for captures_input in [true, false] {
            let mut terminal = Terminal::start(&sb, args, |cmd| {
                match captures_input {
                    true => cmd.stdin(Stdio::null()),
                    false => cmd.stderr(File::create(&log).unwrap()),
                };
            });
            let done = end(&mut terminal);
            assert!(!done.status.success(), "{args:?}: {}", done.printed);
            let printed = match captures_input {
                true => done.printed,
                false => fs::read_to_string(&log).unwrap(),
            };
            let printed = printed.to_lowercase();
            assert!(printed.contains("terminal"), "{args:?}: {printed}");
            assert!(!printed.contains("current passphrase"), "{printed}");
            assert!(snapshot(&sb.vault()) == before, "{args:?} wrote");
        }
    }
}

#[test]
fn without_a_vault_there_is_nothing_to_change() {
    let sb = Sandbox::new();
    for args in COMMANDS {
        let done = end(&mut at_terminal(&sb, args));
        assert!(!done.status.success(), "{args:?}: {}", done.printed);
        assert!(data_snapshot(&sb.vault()).is_empty(), "{args:?} wrote");
    }
}

/// It isn't used, but whatever sets it needs the new one from now on.
#[test]
fn a_passphrase_in_the_environment_is_only_mentioned() {
    let vault = vault_with(&ENTRIES);
    let key = create_recovery_key(&vault, PASS);
    for dialog in [
        passphrase(PASS, NEW),
        new_key(PASS, NEW),
        recover(&key, NEW),
    ] {
        for set in [PASS, WRONG, NEW] {
            let sb = copy(&vault);
            let mut terminal = Terminal::start(&sb, &dialog.args(), |cmd| {
                cmd.env("ENVBRO_PASSPHRASE", set);
            });
            let done = dialog.finish(&mut terminal);
            assert!(done.status.success(), "{}", done.printed);
            let (_, after) = done.printed.rsplit_once("Repeat the passphrase").unwrap();
            assert!(after.contains("ENVBRO_PASSPHRASE"), "{}", done.printed);
            assert_opens_all(&sb, NEW, &ENTRIES);
            assert!(!opens(&sb, PASS));
        }
    }
}

// Other processes.

/// `register` has unlocked the vault, and asks before it replaces something.
fn unlocked_before(sb: &Sandbox, content: &str) -> Terminal {
    let path = sb.source(content);
    let args = ["register", "web", "dev", "--path", &path];
    let mut terminal = Terminal::start(sb, &args, |_| ());
    terminal.wait_for("Are you sure you want to change");
    terminal
}

/// It must not bring back what the vault had when it was unlocked, either.
#[test]
fn a_process_from_before_the_change_keeps_working() {
    let vault = vault_with(&ENTRIES);
    let old_key = create_recovery_key(&vault, PASS);

    let sb = copy(&vault);
    let mut process = unlocked_before(&sb, "TOKEN=canary-new\n");
    passphrase(PASS, NEW).succeed(&sb);
    let key = replace_recovery_key(NEW).succeed(&sb).key.unwrap();
    process.answer("y");
    let done = end(&mut process);
    assert!(done.status.success(), "{}", done.printed);
    assert_opens_all(&sb, NEW, &[("web", "dev", "TOKEN=canary-new\n")]);
    assert_opens_all(&sb, NEW, &ENTRIES[1..]);
    assert_opens_none(&sb, PASS, &ENTRIES);
    assert!(recovers(&sb, &key));
    assert!(!recovers(&sb, &old_key));

    // The same after `recover`.
    let sb = copy(&vault);
    let mut process = unlocked_before(&sb, "TOKEN=canary-new\n");
    recover(&old_key, NEW).succeed(&sb);
    process.answer("y");
    let done = end(&mut process);
    assert!(done.status.success(), "{}", done.printed);
    assert_opens_all(&sb, NEW, &[("web", "dev", "TOKEN=canary-new\n")]);
    assert_opens_none(&sb, PASS, &ENTRIES);
}

/// While a person types, others can use the vault, and nothing they do gets lost.
#[test]
fn changes_during_the_questions_are_kept() {
    let vault = vault_with(&ENTRIES);
    let key = create_recovery_key(&vault, PASS);
    for dialog in [
        passphrase(PASS, NEW),
        new_key(PASS, NEW),
        recover(&key, NEW),
        replace_recovery_key(PASS),
    ] {
        let sb = copy(&vault);
        let (mut terminal, last) = dialog.start_up_to_last(&sb);
        sb.register("web", "meanwhile", "A=1\n");
        let out = sb.run(PASS, &["rm", "web", "prod", "--force"]);
        assert!(out.status.success(), "{out:?}");
        last.reply(&mut terminal);
        let done = end(&mut terminal);
        // It may as well refuse, as long as the vault is fine.
        let changes_passphrase = dialog.args != ["recovery-key"];
        let pass = match done.status.success() && changes_passphrase {
            true => NEW,
            false => PASS,
        };
        assert_opens_all(&sb, pass, &[("web", "meanwhile", "A=1\n")]);
        assert_opens_all(&sb, pass, &[ENTRIES[0], ENTRIES[2]]);
        let out = sb.read(pass, "web", "prod").unwrap_err();
        assert!(text(&out).contains("Environment not found"), "{out:?}");
        if changes_passphrase {
            assert_ne!(opens(&sb, PASS), opens(&sb, NEW), "{}", done.printed);
        }
    }
}

/// Two people, or one with two terminals: whichever is last must not undo what the other one was
/// told is done, such as that the old recovery key no longer works.
#[test]
fn a_change_does_not_undo_another_one() {
    let vault = vault_with(&ENTRIES);
    let old_key = create_recovery_key(&vault, PASS);

    // The recovery key is replaced during a change of the passphrase.
    let sb = copy(&vault);
    let dialog = passphrase(PASS, NEW);
    let (mut terminal, last) = dialog.start_up_to_last(&sb);
    let key = replace_recovery_key(PASS).succeed(&sb).key.unwrap();
    last.reply(&mut terminal);
    let done = end(&mut terminal);
    let pass = if done.status.success() { NEW } else { PASS };
    assert_opens_all(&sb, pass, &ENTRIES);
    assert_ne!(opens(&sb, PASS), opens(&sb, NEW), "{}", done.printed);
    assert!(recovers(&sb, &key));
    assert!(!recovers(&sb, &old_key));

    // The passphrase is changed while another recovery key is made.
    let sb = copy(&vault);
    let dialog = replace_recovery_key(PASS);
    let (mut terminal, last) = dialog.start_up_to_last(&sb);
    passphrase(PASS, NEW).succeed(&sb);
    last.reply(&mut terminal);
    let done = end(&mut terminal);
    assert_opens_all(&sb, NEW, &ENTRIES);
    assert_opens_none(&sb, PASS, &ENTRIES);
    let works = if done.status.success() {
        done.key.unwrap()
    } else {
        old_key.clone()
    };
    assert!(recovers(&sb, &works));

    // The vault gets another key during each of the others.
    for dialog in [
        passphrase(PASS, THIRD),
        recover(&old_key, THIRD),
        replace_recovery_key(PASS),
        new_key(PASS, THIRD),
    ] {
        let sb = copy(&vault);
        let (mut terminal, last) = dialog.start_up_to_last(&sb);
        let key = new_key(PASS, NEW).succeed(&sb).key.unwrap();
        let before = data_snapshot(&sb.vault());
        last.reply(&mut terminal);
        let done = end(&mut terminal);
        assert!(!done.status.success(), "{}", done.printed);
        assert!(data_snapshot(&sb.vault()) == before, "{:?}", dialog.args);
        assert_opens_all(&sb, NEW, &ENTRIES);
        assert!(recovers(&sb, &key));
    }
}

// Vaults of version 1. `tests/vault_v1.rs` says what is in this one.

const V1: [Entry; 1] = [(
    "web",
    "dev",
    "DATABASE_URL=postgres://dev-db-canary\nAPI_KEY=dev-api-canary\n",
)];
const V1_SECRETS: [(&str, &str); 6] = [
    ("web", "dev"),
    ("web", "prod"),
    ("billing", "staging"),
    ("github", "envbro-release"),
    ("legacy", "notes"),
    ("odd", "escapes"),
];

/// The files that `set` writes for all secrets.
#[track_caller]
fn v1_contents(sb: &Sandbox, pass: &str) -> Vec<Vec<u8>> {
    let contents = V1_SECRETS.map(|(project, env)| {
        let cwd = tempfile::tempdir().unwrap();
        let out = sb.run_in(pass, cwd.path(), &["set", project, env, "--force"]);
        assert!(out.status.success(), "{project}/{env}: {out:?}");
        snapshot(cwd.path()).into_values().next().unwrap()
    });
    contents.into()
}

#[test]
fn a_version_1_vault_is_upgraded_on_the_way() {
    let contents = v1_contents(&fixture("vault-v1"), PASS);
    for dialog in [
        passphrase(PASS, NEW),
        new_key_and_offer(PASS, NEW, true),
        new_key_and_offer(PASS, NEW, false),
        recovery_key(PASS),
    ] {
        let sb = fixture("vault-v1");
        assert_eq!(vault_json(&sb)["version"], 1);
        let done = dialog.succeed(&sb);
        let changes_passphrase = dialog.args != ["recovery-key"];
        let pass = if changes_passphrase { NEW } else { PASS };
        assert_opens_all(&sb, pass, &V1);
        assert!(v1_contents(&sb, pass) == contents, "{:?}", dialog.args);
        assert_unreadable(&sb.vault(), &["billing", "staging", "legacy"]);
        assert!(old_build_index(&sb, pass).is_some());
        if changes_passphrase {
            assert_opens_none(&sb, PASS, &V1);
        }
        if let Some(key) = done.key {
            assert!(recovers(&sb, &key));
        }
    }
}

/// While a file can't be read, no change goes ahead: it could lose what the file holds.
#[test]
fn a_version_1_vault_with_an_unreadable_file_is_not_changed() {
    let vault = fixture("vault-v1");
    let entry = vault
        .vault()
        .join("entries/32456eddff4761e61f20aa0213eda6c1");
    fs::remove_file(&entry).unwrap();
    // As good as a file without permissions, also for root.
    fs::create_dir(&entry).unwrap();
    for args in [&COMMANDS[0], &COMMANDS[1], &COMMANDS[3]] {
        let sb = copy(&vault);
        let before = data_snapshot(&sb.vault());
        let done = run_as_far_as_it_goes(&sb, args, PASS, NEW);
        assert!(!done.status.success(), "{args:?}: {}", done.printed);
        assert!(data_snapshot(&sb.vault()) == before, "{args:?} wrote");
        assert_opens_all(&sb, PASS, &V1);
    }
}
