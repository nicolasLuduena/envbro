//! Ticket #27: the recovery key, a second way into the vault that the user writes down.
#![cfg(unix)]

#[path = "support/recovery.rs"]
mod recovery;
mod support;
#[path = "support/unix_terminal.rs"]
mod unix_terminal;

use recovery::*;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::thread;
use std::time::{Duration, Instant};
use support::*;
use unix_terminal::Terminal;

const ENTRIES: [Entry; 2] = [
    ("web", "dev", "TOKEN=canary-dev\n"),
    ("web", "prod", "TOKEN=canary-prod\n"),
];

/// With a recovery key.
fn vault() -> (Sandbox, String) {
    let sb = vault_with(&ENTRIES);
    let key = create_recovery_key(&sb, PASS);
    (sb, key)
}

/// The vault of somebody else.
fn other_key() -> String {
    create_recovery_key(&vault_with(&ENTRIES[..1]), PASS)
}

/// The helpers have to find the key on any screen that the ticket allows.
#[test]
fn the_tests_find_a_recovery_key_on_the_screen() {
    let screen =
        "Keep it safe - NOT on this computer:\r\n\r\n   \x1b[1mAB12-CD34-EF56-GH78\x1b[0m  \
                  \r\n\r\n2026-12-22\r\nAB12-CD34-EF56-GH7\r\nab12-cd34-ef56-gh78\r\n\
                  not AB12-CD34-EF56-GH78 alone\r\nType the last group: gh78\r\n";
    assert_eq!(recovery_keys(screen), ["AB12-CD34-EF56-GH78"]);
    assert_eq!(last_group(&shown_key(screen)), "GH78");
    let spelled = spellings("AB12-CD34");
    assert_eq!(spelled, ["AB12-CD34", "ab12-cd34", "ab12cd34", "AB12CD34"]);
}

#[test]
fn a_forgotten_passphrase_is_replaced_with_the_recovery_key() {
    let (vault, key) = vault();
    // However it is written.
    for typed in spellings(&key) {
        let sb = copy(&vault);
        recover(&typed, NEW).succeed(&sb);
        assert_opens_all(&sb, NEW, &ENTRIES);
        assert_opens_none(&sb, PASS, &ENTRIES);
        // It stays the recovery key.
        recover(&key, THIRD).succeed(&sb);
        assert_opens_all(&sb, THIRD, &ENTRIES);
        assert_opens_none(&sb, NEW, &ENTRIES);
        assert_eq!(sealed_keys(&sb).len(), 2);
    }
}

#[test]
fn a_new_recovery_key_replaces_the_old_one() {
    let sb = vault_with(&ENTRIES);
    let index = old_build_index(&sb, PASS).unwrap();
    let mut keys = vec![create_recovery_key(&sb, PASS)];
    for _ in 0..7 {
        let old = both_sealed_keys(&sb, PASS).1;
        keys.push(replace_recovery_key(PASS).succeed(&sb).key.unwrap());
        assert_gone(&sb, &[&old]);
        assert_eq!(sealed_keys(&sb).len(), 2);
    }
    let (last, old) = keys.split_last().unwrap();
    assert!(recovers(&sb, last));
    assert!(!recovers(&sb, &old[0]) && !recovers(&sb, &old[6]));
    // The passphrase works as ever, also in an older envbro.
    assert_opens_all(&sb, PASS, &ENTRIES);
    assert_eq!(old_build_index(&sb, PASS), Some(index));

    // What the keys look like.
    let alphabet: BTreeSet<u8> = keys.iter().flat_map(|k| k.bytes()).collect();
    for alike in ["0O", "1I", "1L"] {
        assert!(
            !alike.bytes().all(|c| alphabet.contains(&c)),
            "both of {alike} are in {keys:?}"
        );
    }
    assert!(keys.iter().all(|k| k.len() == last.len()), "{keys:?}");
    // With one of each of the pairs above, 34 characters are left at most.
    let varies = |at: &usize| {
        keys.iter()
            .any(|k| k.as_bytes()[*at] != last.as_bytes()[*at])
    };
    let bits = (0..last.len()).filter(varies).count() as f64 * 34f64.log2();
    // Some of them are the checksum.
    assert!(bits > 128.0 + 5.0, "at most {bits} random bits: {keys:?}");
}

#[test]
fn a_recovery_key_is_only_replaced_if_the_user_says_so() {
    let (sb, key) = vault();
    let before = data_snapshot(&sb.vault());
    let mut dialog = replace_recovery_key(PASS);
    dialog.asks = vec![dialog.asks[0].clone(), Ask::Key("Replace", 'n')];
    let done = dialog.succeed(&sb);
    assert_eq!(done.key, None, "{}", done.printed);
    assert!(data_snapshot(&sb.vault()) == before);
    assert!(recovers(&sb, &key));
}

/// The typed code with one mistake each. All characters are ones that a recovery key can have.
fn mistakes(key: &str) -> Vec<String> {
    let code = key.replace('-', "").into_bytes();
    let text = |code: Vec<u8>| String::from_utf8(code).unwrap();
    let mut wrong = vec![];
    for at in (0..code.len()).step_by(code.len() / 6) {
        let mut one = code.clone();
        one[at] = *code.iter().find(|c| **c != code[at]).unwrap();
        wrong.push(text(one));
    }
    let differ = |at: &usize| code[*at] != code[at + 1];
    for at in [0, code.len() / 2] {
        let mut swapped = code.clone();
        let at = (at..code.len() - 1).find(differ).unwrap();
        swapped.swap(at, at + 1);
        wrong.push(text(swapped));
    }
    wrong.push(text(code[1..].to_vec()));
    wrong.push(text([&code[..], &code[..1]].concat()));
    let groups: Vec<_> = key.split('-').collect();
    wrong.push(groups[..groups.len() - 1].join("-"));
    wrong.push(format!("{key}-{}", groups[0]));
    wrong
}

#[test]
fn a_mistyped_recovery_key_is_reported_as_such() {
    let (sb, key) = vault();
    let before = data_snapshot(&sb.vault());
    let mut wrong = mistakes(&key);
    // The passphrase isn't one either.
    wrong.extend([PASS, "x", "ñandú-🦀", &"A".repeat(500)].map(str::to_owned));
    for typed in wrong {
        let mut terminal = at_terminal(&sb, &["recover"]);
        terminal.wait_for("Recovery key");
        terminal.enter_hidden(&typed);
        let done = end(&mut terminal);
        assert!(!done.status.success(), "{typed}: {}", done.printed);
        assert!(
            done.printed.contains("mistyped"),
            "{typed}: {}",
            done.printed
        );
        // It says nothing about the vault, and doesn't repeat the code.
        for part in [OTHER_VAULT, "no recovery key", "Wrong passphrase"] {
            assert!(!done.printed.contains(part), "{typed}: {}", done.printed);
        }
        assert!(typed == "x" || !done.printed.contains(&typed), "{typed}");
        assert!(data_snapshot(&sb.vault()) == before, "{typed}");
    }
}

/// With a vault where the key derivation takes much longer than anything else.
#[test]
fn a_mistyped_recovery_key_is_reported_at_once() {
    let (sb, key) = vault();
    let mut keys = sealed_keys(&sb);
    for key in &mut keys {
        key["argon2id"] = json!({"memory_kib": 65536, "iterations": 24, "parallelism": 1});
    }
    set_sealed_keys(&sb, keys);
    let time = |typed: &str, error: &str| {
        let mut terminal = at_terminal(&sb, &["recover"]);
        terminal.wait_for("Recovery key");
        let started = Instant::now();
        terminal.enter_hidden(typed);
        terminal.wait_for(error);
        started.elapsed()
    };
    let mistyped = time(&mistakes(&key)[0], "mistyped");
    let checked = time(&other_key(), OTHER_VAULT);
    assert!(
        mistyped < checked / 2 || mistyped < Duration::from_millis(200),
        "mistyped after {mistyped:?}, another one after {checked:?}"
    );
}

#[test]
fn a_recovery_key_opens_only_its_own_vault() {
    let (sb, _) = vault();
    let other = other_key();
    let done = try_to_recover(&sb, &other, NEW);
    assert!(done.printed.contains(OTHER_VAULT), "{}", done.printed);
    assert!(!plain(&done.printed).contains(&other), "{}", done.printed);

    let without = vault_with(&ENTRIES);
    for sb in [&without, &fixture("vault-v2"), &fixture("vault-v1")] {
        let done = try_to_recover(sb, &other, NEW);
        assert!(done.printed.contains("no recovery key"), "{}", done.printed);
        assert!(opens(sb, PASS));
    }
}

#[test]
fn a_recovery_key_is_no_passphrase() {
    let (sb, key) = vault();
    let before = data_snapshot(&sb.vault());
    for typed in spellings(&key) {
        assert!(!opens(&sb, &typed), "{typed}");
        assert!(sb.read(&typed, "web", "dev").is_err());

        let mut terminal = at_terminal(&sb, &["list"]);
        terminal.wait_for("assphrase");
        terminal.enter_hidden(&typed);
        let done = end(&mut terminal);
        assert!(!done.status.success(), "{}", done.printed);

        let mut terminal = at_terminal(&sb, &["passphrase"]);
        terminal.wait_for("Current passphrase");
        terminal.enter_hidden(&typed);
        if terminal.wait_for_any(&["Wrong passphrase", "New passphrase"]) == Some(1) {
            terminal.enter_hidden(NEW);
            terminal.wait_for("Repeat the passphrase");
            terminal.enter_hidden(NEW);
            terminal.wait_for("Wrong passphrase");
        }
        assert!(!end(&mut terminal).status.success());
        assert!(data_snapshot(&sb.vault()) == before);
    }
}

/// Even if it has the form of a recovery key.
#[test]
fn a_passphrase_is_no_recovery_key() {
    let (vault, key) = vault();
    let code = other_key();
    for pass in spellings(&code) {
        let sb = copy(&vault);
        passphrase(PASS, &pass).succeed(&sb);
        assert_opens_all(&sb, &pass, &ENTRIES);
        let done = try_to_recover(&sb, &code, NEW);
        assert!(!done.status.success(), "{pass}: {}", done.printed);
        assert!(recovers(&sb, &key));
    }
}

/// The last group has to be typed back before the vault is changed.
#[test]
fn the_last_group_is_asked_for_until_it_is_right() {
    let without = vault_with(&ENTRIES);
    let (with, _) = vault();
    for (sb, dialog) in [
        (&without, recovery_key(PASS)),
        (&with, replace_recovery_key(PASS)),
        (&with, new_key(PASS, NEW)),
        (&without, new_key_and_offer(PASS, NEW, true)),
    ] {
        let sb = copy(sb);
        let before = data_snapshot(&sb.vault());
        let (mut terminal, _) = dialog.start_up_to_last(&sb);
        let key = shown_key(&terminal.seen());
        let right = last_group(&key);
        let other = key.chars().find(|c| !right.starts_with(*c) && *c != '-');
        let almost = format!("{}{}", other.unwrap(), &right[1..]);
        for wrong in [&almost, "zebra", &right[1..]] {
            terminal.answer(&format!("{wrong}\r"));
            terminal.wait_for(LAST_GROUP);
            thread::sleep(Duration::from_millis(100));
            assert!(data_snapshot(&sb.vault()) == before, "{:?}", dialog.args);
        }
        terminal.answer(&format!("{}\r", right.to_lowercase()));
        let done = end(&mut terminal);
        assert!(done.status.success(), "{}", done.printed);
        assert!(recovers(&sb, &key));
    }
}

// The offer when a vault is created.

/// `add` or `register` in a sandbox without a vault, up to the offer.
#[track_caller]
fn create_up_to_offer(command: &str) -> (Sandbox, Terminal) {
    let sb = Sandbox::new();
    let path = sb.source(ENTRIES[0].2);
    let add = ["add", "web/dev", "TOKEN", "--description", "x", "--force"];
    let register = ["register", "web", "dev", "--path", &path];
    let register = [&register[..], &["--describe", "TOKEN=x"]].concat();
    let args = if command == "add" {
        &add[..]
    } else {
        &register
    };
    let mut terminal = at_terminal(&sb, args);
    if command == "add" {
        terminal.wait_for("Value of TOKEN");
        terminal.enter_hidden("canary-dev");
    }
    for prompt in ["Passphrase for the new vault", "Repeat the passphrase"] {
        terminal.wait_for(prompt);
        terminal.enter_hidden(PASS);
    }
    terminal.wait_for(OFFER);
    assert_stored(&sb);
    (sb, terminal)
}

/// Also while envbro still waits for an answer.
#[track_caller]
fn assert_stored(sb: &Sandbox) {
    let out = sb.run(PASS, &["run", "web/dev", "--", "sh", "-c", CHECK]);
    assert!(out.status.success(), "{out:?}");
}
const CHECK: &str = "[ \"$TOKEN\" = canary-dev ]";

#[test]
fn a_person_who_creates_a_vault_is_offered_a_recovery_key() {
    for command in ["add", "register"] {
        let (sb, mut terminal) = create_up_to_offer(command);
        terminal.answer("y");
        terminal.wait_for(LAST_GROUP);
        Ask::LastGroup.reply(&mut terminal);
        let done = end(&mut terminal);
        assert!(done.status.success(), "{}", done.printed);
        assert_stored(&sb);
        recover(&done.key.unwrap(), NEW).succeed(&sb);
        assert!(opens(&sb, NEW) && !opens(&sb, PASS));
    }
}

#[test]
fn the_offer_can_be_declined_or_ignored() {
    for command in ["add", "register"] {
        let (sb, mut terminal) = create_up_to_offer(command);
        terminal.answer("n");
        let done = end(&mut terminal);
        assert!(done.status.success(), "{}", done.printed);
        assert_eq!(done.key, None, "{}", done.printed);
        assert_stored(&sb);
        // It can be made later, as the first one.
        assert!(recovers(&sb, &create_recovery_key(&sb, PASS)));
    }
    for accept in [false, true] {
        let (sb, mut terminal) = create_up_to_offer("add");
        if accept {
            terminal.answer("y");
            terminal.wait_for(LAST_GROUP);
        }
        interrupt(&mut terminal);
        assert_stored(&sb);
        assert_eq!(sealed_keys(&sb).len(), 1);
        assert!(recovers(&sb, &create_recovery_key(&sb, PASS)));
    }
}

#[test]
fn only_a_person_who_creates_a_vault_gets_the_offer() {
    let sb = Sandbox::new();
    let path = sb.source(ENTRIES[0].2);
    let args = ["register", "web", "dev", "--path", &path];
    let args = [&args[..], &["--describe", "TOKEN=x", "--force"]].concat();

    // With the passphrase in the environment.
    let done = end(&mut Terminal::start(&sb, &args, |_| ()));
    assert!(done.status.success(), "{}", done.printed);
    assert!(!done.printed.contains(OFFER), "{}", done.printed);

    // In a vault that is there already.
    let mut terminal = at_terminal(&sb, &args);
    terminal.wait_for("Passphrase");
    terminal.enter_hidden(PASS);
    let done = end(&mut terminal);
    assert!(done.status.success(), "{}", done.printed);
    assert!(!done.printed.contains(OFFER), "{}", done.printed);

    // Without a terminal.
    let out = Sandbox::new().run(PASS, &args);
    assert!(out.status.success(), "{out:?}");
    assert!(!text(&out).contains(OFFER), "{out:?}");
}

// What the file says about its sealed keys. Anybody who can write to the vault can change that.

/// What a newer envbro has added stays.
#[test]
fn unknown_fields_of_the_other_sealed_key_are_kept() {
    let (vault, key) = vault();
    let mut keys = sealed_keys(&vault);
    for (n, key) in keys.iter_mut().enumerate() {
        key["zebra"] = json!({ "n": n });
    }
    set_sealed_keys(&vault, keys);
    let (pass, recovery) = both_sealed_keys(&vault, PASS);

    for dialog in [passphrase(PASS, NEW), recover(&key, NEW)] {
        let sb = copy(&vault);
        dialog.succeed(&sb);
        let now = both_sealed_keys(&sb, NEW).1;
        assert_eq!(now["zebra"], recovery["zebra"], "{:?}", dialog.args);
        assert!(recovers(&sb, &key));
    }
    let sb = copy(&vault);
    replace_recovery_key(PASS).succeed(&sb);
    assert_eq!(both_sealed_keys(&sb, PASS).0["zebra"], pass["zebra"]);
}

/// Other sealed keys than there should be, or with other marks, whatever marks envbro uses.
fn tampered(pass: &Value, key: &Value) -> Vec<(&'static str, Vec<Value>)> {
    let (of_pass, of_key) = (&marks(pass), &marks(key));
    let none = &Default::default();
    let [pass, key] = [pass, key].map(|k| move |marks| with_marks(k, marks));
    vec![
        ("other order", vec![key(of_key), pass(of_pass)]),
        ("swapped marks", vec![pass(of_key), key(of_pass)]),
        ("no marks", vec![pass(none), key(none)]),
        ("two passphrases", vec![pass(of_pass), key(of_pass)]),
        ("two recovery keys", vec![pass(of_key), key(of_key)]),
        (
            "copies in front",
            vec![pass(of_key), pass(of_pass), pass(of_pass), key(of_key)],
        ),
        (
            "copies of both",
            vec![pass(of_pass), key(of_key), key(of_pass), pass(of_key)],
        ),
        ("deleted recovery key", vec![pass(of_pass)]),
        ("deleted, but still marked", vec![pass(of_key)]),
    ]
}

/// Whether `passphrase` told the user that no recovery key works any more: before the question for
/// the new passphrase, where the user can still stop. `kept` is what it prints when the recovery key
/// stays, so whatever it says about it there is false now. How either is said is left open.
fn says_it_is_gone(printed: &str, kept: &str) -> bool {
    fn about_it(printed: &str) -> Vec<String> {
        plain(printed)
            .to_lowercase()
            .split(['\r', '\n'])
            .filter(|line| line.contains("recovery key"))
            // The time in a log is never the same.
            .map(|line| line.trim().replace(|c: char| c.is_ascii_digit(), ""))
            .collect()
    }
    let kept = about_it(kept);
    let is_true = |line: &String| !kept.contains(line);
    let printed = plain(printed);
    let (before, _) = printed.split_once("New passphrase").unwrap();
    about_it(before).iter().any(is_true) && about_it(&printed).iter().all(is_true)
}

#[test]
fn the_tests_notice_a_false_word_about_the_recovery_key() {
    let ask = "Current passphrase: \r\n";
    let new = "New passphrase: \r\nRepeat the passphrase: \r\n";
    let log = |second| format!("\x1b[2m2026-12-22T10:00:0{second}Z\x1b[0m INFO ");
    let stays = "The recovery key stays the same.\r\n";
    let gone = "Warning: the recovery key stops working.\r\n";
    let kept = &format!("{ask}{new}{}{stays}", log(1));
    let says = |printed: String| says_it_is_gone(&printed, kept);

    assert!(says(format!("{ask}{gone}{new}Changed.\r\n")));
    // It says that the key stays, whether it warns as well or not, and whenever it says so.
    assert!(!says(format!("{ask}{new}{}{stays}", log(2))));
    assert!(!says(format!("{ask}{gone}{new}{}{stays}", log(2))));
    assert!(!says(format!("{ask}{}{stays}{new}", log(2))));
    // It says nothing, or too late.
    assert!(!says(format!("{ask}{new}")));
    assert!(!says(format!("{ask}{new}{gone}")));
}

/// A sealed key that the user thinks is gone has to be gone, or somebody could give it back its
/// place later. The new passphrase works in any case, and nobody is left without a recovery key and
/// without a word about it.
#[test]
fn tampered_marks_do_not_keep_an_old_key() {
    let (vault, key) = &vault();
    let (sealed_pass, sealed_key) = &both_sealed_keys(vault, PASS);
    let untouched = copy(vault);
    let kept = &passphrase(PASS, NEW).succeed(&untouched).printed;
    assert!(recovers(&untouched, key));
    thread::scope(|scope| {
        for (what, keys) in tampered(sealed_pass, sealed_key) {
            scope.spawn(move || {
                let tampered = copy(vault);
                set_sealed_keys(&tampered, keys);
                assert_opens_all(&tampered, PASS, &ENTRIES);

                let sb = copy(&tampered);
                let done = passphrase(PASS, NEW).succeed(&sb);
                assert_gone(&sb, &[sealed_pass]);
                assert_opens_all(&sb, NEW, &ENTRIES);
                assert_opens_none(&sb, PASS, &ENTRIES);
                let says_so = says_it_is_gone(&done.printed, kept);
                assert!(says_so || recovers(&sb, key), "{what}: {}", done.printed);

                let sb = copy(&tampered);
                if try_to_recover(&sb, key, NEW).status.success() {
                    assert_gone(&sb, &[sealed_pass]);
                    assert_opens_all(&sb, NEW, &ENTRIES);
                    assert_opens_none(&sb, PASS, &ENTRIES);
                }

                // It may take the vault for one without a recovery key.
                let sb = copy(&tampered);
                let done = run_as_far_as_it_goes(&sb, &["recovery-key"], PASS, NEW);
                assert!(done.status.success(), "{what}: {}", done.printed);
                assert_gone(&sb, &[sealed_key]);
                assert!(!recovers(&sb, key), "{what}: the old recovery key works");
                assert!(recovers(&sb, &done.key.unwrap()), "{what}");
                assert_opens_all(&sb, PASS, &ENTRIES);

                let sb = copy(&tampered);
                let args = ["passphrase", "--new-key"];
                let done = run_as_far_as_it_goes(&sb, &args, PASS, NEW);
                assert!(done.status.success(), "{what}: {}", done.printed);
                assert_gone(&sb, &[sealed_pass, sealed_key]);
                assert_opens_all(&sb, NEW, &ENTRIES);
                assert_opens_none(&sb, PASS, &ENTRIES);
                assert!(!recovers(&sb, key), "{what}: the old recovery key works");
            });
        }
    });
}
