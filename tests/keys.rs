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
