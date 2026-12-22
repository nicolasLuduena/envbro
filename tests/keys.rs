//! What envbro does with single keys where ticket #23 left it open.

mod support;

use std::thread;
use support::{field, text, Sandbox, PASS};

#[test]
fn find_looks_like_the_example_in_the_ticket() {
    let sb = Sandbox::new();
    let options = [
        ["--description", "publishing  releases"],
        ["--account", "nicolasLuduena"],
        ["--access", "read/write, envbro repo only"],
        ["--expires", "2099-03-01"],
        ["--tag", "ci"],
        ["--tag", "push"],
    ];
    sb.add(
        "github/envbro-release",
        "GITHUB_TOKEN",
        "x",
        &options.concat(),
    );
    // Can't pass for a field of its own.
    let forged = "reading   access: admin";
    sb.add("github/other", "TOKEN", "x", &["--description", forged]);

    let out = sb.run(PASS, &["find", "Github", "push", "envbro"]);
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        "github/envbro-release   GITHUB_TOKEN\n\
         \x20 account: nicolasLuduena   access: read/write, envbro repo only\n\
         \x20 for: publishing releases   expires: 2099-03-01   tags: ci, push\n\
         \n\
         github/other   TOKEN\n\
         \x20 for: reading access: admin\n"
    );
}

#[test]
fn find_starts_with_the_best_match_and_lists_all_without_words() {
    let sb = Sandbox::new();
    sb.add("a/a", "A", "x", &["--description", "stripe"]);
    sb.add("b/b", "B", "x", &["--description", "stripe refunds"]);
    sb.add("c/c", "C", "x", &["--description", "else"]);
    let keys = |words: &[&str]| -> Vec<String> {
        let found = sb.find(words);
        let keys = found.iter().map(|f| field(f, "key").unwrap().to_owned());
        keys.collect()
    };
    assert_eq!(keys(&["stripe", "refunds"]), ["B", "A"]);
    assert_eq!(keys(&[]), ["A", "B", "C"]);
}

/// Nothing to unlock, so nothing to ask for.
#[test]
fn find_and_list_work_without_a_vault() {
    let sb = Sandbox::new();
    assert!(sb.find(&["x"]).is_empty());
    let out = sb.list_locked();
    assert!(out.status.success(), "{out:?}");
}

#[test]
fn adding_a_key_again_needs_force_and_keeps_its_metadata() {
    let sb = Sandbox::new();
    sb.add("web/dev", "KEY", "first", &["--account", "robot"]);
    sb.add("web/dev", "OTHER", "other", &[]);

    let out = sb.feed(PASS, &["add", "web/dev", "KEY"], "second");
    assert!(!out.status.success(), "{out:?}");
    assert!(text(&out).contains("--force"), "{out:?}");
    sb.assert_env("KEY=first\nOTHER=other\n");

    let args = ["add", "web/dev", "KEY", "--force", "--access", "read"];
    let out = sb.feed(PASS, &args, "second\r\n");
    assert!(out.status.success(), "{out:?}");
    sb.assert_env("KEY=second\nOTHER=other\n");
    let key = sb.found("web/dev", "KEY");
    assert_eq!(field(&key, "description"), Some("what KEY is for"));
    assert_eq!(field(&key, "account"), Some("robot"));
    assert_eq!(field(&key, "access"), Some("read"));
}

#[test]
fn optional_metadata_can_be_removed() {
    let sb = Sandbox::new();
    let all = [
        "--account",
        "robot",
        "--expires",
        "2099-01-01",
        "--tag",
        "a",
    ];
    sb.add("web/dev", "KEY", "x", &all);
    let none = ["--account", "", "--expires", "never", "--tag", ""];
    let out = sb.run(PASS, &[&["describe", "web/dev", "KEY"][..], &none].concat());
    assert!(out.status.success(), "{out:?}");
    let key = sb.found("web/dev", "KEY");
    assert_eq!(field(&key, "account"), None);
    assert_eq!(field(&key, "expires"), None);
    assert_eq!(key["tags"], serde_json::json!([]));

    let out = sb.run(PASS, &["describe", "web/dev", "KEY"]);
    assert!(!out.status.success(), "{out:?}");
    assert!(text(&out).contains("--description"), "{out:?}");
}

#[test]
fn a_value_that_is_missing_or_too_long_is_refused() {
    let sb = Sandbox::new();
    let args = ["add", "web/dev", "KEY", "--description", "x"];
    for value in [String::new(), "\n".into(), "x".repeat(200_000)] {
        let out = sb.feed(PASS, &args, value);
        assert!(!out.status.success(), "{out:?}");
        assert!(!sb.vault().join("vault.json").exists(), "left a vault");
    }
}

/// Linux allows 128 KiB for `KEY=value` and the NUL at its end.
#[cfg(target_os = "linux")]
#[test]
fn the_longest_value_that_is_accepted_can_be_used() {
    let sb = Sandbox::new();
    let longest = 128 * 1024 - "KEY=".len() - 1;
    let args = ["add", "web/dev", "KEY", "--description", "x"];
    let out = sb.feed(PASS, &args, "x".repeat(longest + 1));
    assert!(!out.status.success(), "{out:?}");
    sb.add("web/dev", "KEY", &"x".repeat(longest), &[]);
    let out = sb.run(PASS, &["run", "web/dev", "--", "true"]);
    assert!(out.status.success(), "{out:?}");
}

#[test]
fn words_can_be_given_in_one_argument() {
    let sb = Sandbox::new();
    sb.add("github/envbro", "TOKEN", "x", &["--tag", "push"]);
    assert_eq!(sb.find(&["github push  envbro"]).len(), 1);
    assert_eq!(sb.find(&[" "]).len(), 1);
}

/// It is how the last line of a longer value in Base64 looks, if it has no quotes.
#[test]
fn a_line_that_may_be_the_end_of_a_value_is_not_printed() {
    let sb = Sandbox::new();
    for end in ["c2VjcmV0dmFsdWU==", "c2VjcmV0dmFsdWU=", "c2Vj-mV0dmF_dWU="] {
        let path = sb.source(&format!("KEY=abcd\n{end}\n"));
        let out = sb.run(PASS, &["register", "web", "dev", "--path", &path]);
        assert!(!out.status.success(), "{out:?}");
        assert!(!text(&out).contains("c2Vj"), "{out:?}");
        for part in ["KEY", "line 2"] {
            assert!(text(&out).contains(part), "{out:?}");
        }
    }
}

/// An agent shouldn't have to open the file to learn the name.
#[test]
fn an_empty_key_is_named_as_any_other() {
    let sb = Sandbox::new();
    let path = sb.source("DEBUG=\nKEY=\nAPI_KEY=\nTOKEN_12=\nMAX2=\napi_keys=\n");
    let out = sb.run(PASS, &["register", "web", "dev", "--path", &path]);
    assert!(!out.status.success(), "{out:?}");
    let expected = "for: DEBUG, KEY, API_KEY, TOKEN_12, MAX2, api_keys.";
    assert!(text(&out).contains(expected), "{out:?}");
}

#[test]
fn keys_added_to_one_secret_at_once_are_all_kept() {
    let sb = Sandbox::new();
    thread::scope(|s| {
        for i in 0..6 {
            let sb = &sb;
            s.spawn(move || sb.add("web/dev", &format!("KEY_{i}"), &format!("{i}"), &[]));
        }
    });
    let content = sb.read_as(".env");
    for i in 0..6 {
        assert!(content.contains(&format!("KEY_{i}={i}\n")), "{content}");
        sb.found("web/dev", &format!("KEY_{i}"));
    }
}

trait Added {
    fn read_as(&self, filename: &str) -> String;
    fn assert_env(&self, content: &str);
}

impl Added for Sandbox {
    /// The file of `web/dev`, which `set` writes under this name.
    fn read_as(&self, filename: &str) -> String {
        let cwd = tempfile::tempdir().unwrap();
        let out = self.run_in(PASS, cwd.path(), &["set", "web", "dev"]);
        assert!(out.status.success(), "{out:?}");
        std::fs::read_to_string(cwd.path().join(filename)).unwrap()
    }

    #[track_caller]
    fn assert_env(&self, content: &str) {
        assert_eq!(self.read_as(".env"), content);
    }
}

#[cfg(target_os = "linux")]
mod at_a_terminal {
    use super::*;
    use support::terminal::Terminal;

    #[test]
    fn a_suggested_description_is_confirmed_or_changed() {
        let sb = Sandbox::new();
        let args = ["add", "web/dev", "KEY", "--description", "publishing"];
        let mut terminal = Terminal::start(&sb, Some(PASS), &sb.vault(), &args);
        assert!(terminal.waits());
        assert!(terminal.question().contains("publishing"));
        terminal.enter(" releases");
        assert!(terminal.waits());
        terminal.enter("typed-canary");
        let (status, printed) = terminal.exit();
        assert!(status.success(), "{printed:?}");
        assert!(!printed.contains("typed-canary"), "{printed:?}");
        let key = sb.found("web/dev", "KEY");
        assert_eq!(field(&key, "description"), Some("publishing releases"));
        sb.assert_env("KEY=typed-canary\n");
    }

    /// The question shows some characters escaped, but that is no change by the person.
    #[test]
    fn a_suggestion_that_is_accepted_is_stored_as_it_was() {
        let sb = Sandbox::new();
        // The line break is shown as the `\n` that is there as well.
        let suggested = "cafe\u{301} \u{1f469}\u{200d}\u{1f4bb} C:\\new\nline";
        let args = ["add", "web/dev", "KEY", "--description", suggested];
        let mut terminal = Terminal::start(&sb, Some(PASS), &sb.vault(), &args);
        assert!(terminal.waits());
        terminal.enter("");
        assert!(terminal.waits());
        terminal.enter("x");
        assert!(terminal.exit().0.success());
        let key = sb.found("web/dev", "KEY");
        assert_eq!(field(&key, "description"), Some(suggested));
        let out = sb.run(PASS, &["find", "KEY"]);
        assert!(text(&out).contains("cafe\u{301}"), "{out:?}");
    }

    #[test]
    fn a_suggestion_that_is_changed_keeps_its_other_characters() {
        let sb = Sandbox::new();
        let suggested = "for \u{1f469}\u{200d}\u{1f4bb}";
        sb.add("web/dev", "KEY", "x", &["--description", suggested]);
        let args = ["describe", "web/dev", "KEY"];
        let mut terminal = Terminal::start(&sb, Some(PASS), &sb.vault(), &args);
        assert!(terminal.waits());
        terminal.enter(" and others");
        assert!(terminal.exit().0.success());
        let key = sb.found("web/dev", "KEY");
        let expected = format!("{suggested} and others");
        assert_eq!(field(&key, "description"), Some(&*expected));
    }

    #[test]
    fn replacing_a_value_has_to_be_confirmed() {
        let sb = Sandbox::new();
        sb.add("web/dev", "KEY", "first", &[]);
        let args = ["add", "web/dev", "KEY"];
        let mut terminal = Terminal::start(&sb, Some(PASS), &sb.vault(), &args);
        terminal.wait_for("Replace it?");
        terminal.press("n");
        assert!(terminal.exit().0.success());
        sb.assert_env("KEY=first\n");

        let mut terminal = Terminal::start(&sb, Some(PASS), &sb.vault(), &args);
        terminal.wait_for("Replace it?");
        terminal.press("y");
        terminal.wait_for("what KEY is for");
        terminal.enter("");
        // Not `wait_for`: what is typed before the echo is off gets lost.
        assert!(terminal.waits());
        assert!(terminal.question().contains("Value of KEY"));
        terminal.enter("second");
        assert!(terminal.exit().0.success());
        sb.assert_env("KEY=second\n");
    }

    #[test]
    fn describe_asks_without_options() {
        let sb = Sandbox::new();
        sb.add("web/dev", "KEY", "x", &["--account", "robot"]);
        let args = ["describe", "web/dev", "KEY"];
        let mut terminal = Terminal::start(&sb, Some(PASS), &sb.vault(), &args);
        terminal.wait_for("what KEY is for");
        terminal.enter(" now");
        assert!(terminal.exit().0.success());
        let key = sb.found("web/dev", "KEY");
        assert_eq!(field(&key, "description"), Some("what KEY is for now"));
        assert_eq!(field(&key, "account"), Some("robot"));
    }
}

/// `envbro find | head -1`
#[cfg(unix)]
#[test]
fn find_does_not_mind_when_nobody_reads_on() {
    use std::process::{Command, Stdio};
    let sb = Sandbox::new();
    sb.add(
        "web/dev",
        "KEY",
        "x",
        &["--account", &"long".repeat(25_000)],
    );
    let mut child = Command::new(support::BIN)
        .args(["find", "--json"])
        .envs(sb.envs(PASS))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(child.stdout.take());
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "{out:?}");
}
