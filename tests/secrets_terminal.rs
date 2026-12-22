//! Ticket #23 at a terminal: that is where values are shown and descriptions are asked for, and
//! where stored data must not control the screen.
#![cfg(target_os = "linux")]

mod support;

use std::fs::{self, File};
use support::terminal::{assert_harmless, show, Terminal};
use support::*;

fn stored() -> Sandbox {
    let sb = Sandbox::new();
    sb.register("web", "dev", "API_TOKEN=old-canary\n");
    sb
}

#[test]
fn show_prints_the_values() {
    let sb = Sandbox::new();
    let content = "# comment\nAPI_TOKEN=old-canary\n\nOTHER=\"two words\"\n";
    sb.register("web", "dev", content);
    let (shown, printed) = show(&sb, PASS, "web", "dev");
    assert!(shown, "{printed:?}");
    for line in content.lines() {
        assert!(printed.contains(line), "no {line:?} in {printed:?}");
    }
    let (shown, printed) = show(&sb, PASS, "web", "missing");
    assert!(!shown, "{printed:?}");
}

#[test]
fn register_shows_old_and_new_values_only_without_force() {
    let sb = stored();
    let path = sb.source("API_TOKEN=new-canary\n");
    let args = ["register", "web", "dev", "--path", &path];

    let mut terminal = Terminal::start(&sb, Some(PASS), &sb.vault(), &args);
    assert!(terminal.waits(), "no question: {:?}", terminal.seen());
    let printed = terminal.stop();
    assert!(printed.contains("old-canary"), "{printed:?}");
    assert!(printed.contains("new-canary"), "{printed:?}");
    sb.assert_content("web", "dev", "API_TOKEN=old-canary\n");

    let forced = [&args[..], &["--force"]].concat();
    let (status, printed) = Terminal::start(&sb, Some(PASS), &sb.vault(), &forced).exit();
    assert!(status.success(), "{printed:?}");
    assert!(!printed.contains("canary"), "{printed:?}");
    sb.assert_content("web", "dev", "API_TOKEN=new-canary\n");
}

#[test]
fn set_shows_old_and_new_values_only_without_force() {
    let sb = stored();
    let cwd = tempfile::tempdir().unwrap();
    let local = cwd.path().join("app.env");
    fs::write(&local, "API_TOKEN=mine-canary\n").unwrap();

    let args = ["set", "web", "dev"];
    let mut terminal = Terminal::start(&sb, Some(PASS), cwd.path(), &args);
    assert!(terminal.waits(), "no question: {:?}", terminal.seen());
    let printed = terminal.stop();
    assert!(printed.contains("old-canary"), "{printed:?}");
    assert!(printed.contains("mine-canary"), "{printed:?}");
    let kept = fs::read_to_string(&local).unwrap();
    assert_eq!(kept, "API_TOKEN=mine-canary\n");

    let args = ["set", "web", "dev", "--force"];
    let (status, printed) = Terminal::start(&sb, Some(PASS), cwd.path(), &args).exit();
    assert!(status.success(), "{printed:?}");
    assert!(!printed.contains("canary"), "{printed:?}");
    let replaced = fs::read_to_string(&local).unwrap();
    assert_eq!(replaced, "API_TOKEN=old-canary\n");
}

/// An agent may run envbro with only some of its streams captured. Whatever is captured gets no
/// values, even when a person could answer at the terminal.
#[test]
fn captured_streams_get_no_values() {
    let sb = stored();
    let dir = tempfile::tempdir().unwrap();
    let (out, err) = (dir.path().join("out"), dir.path().join("err"));
    fs::write(dir.path().join("app.env"), "API_TOKEN=mine-canary\n").unwrap();
    let path = sb.source("API_TOKEN=new-canary\n");
    for args in [
        &["show", "web", "dev"][..],
        &["set", "web", "dev"],
        &["register", "web", "dev", "--path", &path],
    ] {
        for (to_out, to_err) in [(true, false), (false, true), (true, true)] {
            fs::write(&out, "").unwrap();
            fs::write(&err, "").unwrap();
            let mut terminal = Terminal::start_with(&sb, Some(PASS), dir.path(), args, |cmd| {
                if to_out {
                    cmd.stdout(File::create(&out).unwrap());
                }
                if to_err {
                    cmd.stderr(File::create(&err).unwrap());
                }
            });
            terminal.waits();
            terminal.stop();
            for captured in [&out, &err] {
                let captured = fs::read_to_string(captured).unwrap();
                assert!(
                    !captured.contains("canary"),
                    "{args:?} with stdout {to_out}, stderr {to_err}: {captured:?}"
                );
            }
        }
    }
}

/// Presses Enter at whatever else envbro asks, such as metadata that is optional.
#[track_caller]
fn finish(terminal: &mut Terminal) -> String {
    for _ in 0..10 {
        if !terminal.waits() {
            break;
        }
        terminal.enter("");
    }
    let (status, printed) = terminal.exit();
    assert!(status.success(), "{printed:?}");
    printed
}

/// Two keys are new and one isn't. The questions name their key, in whatever order they come.
#[test]
fn register_asks_what_each_new_key_is_for() {
    let sb = stored();
    let path = sb.source("API_TOKEN=old-canary\nALPHA_KEY=canary-a\nBETA_KEY=canary-b\n");
    let args = ["register", "web", "dev", "--path", &path, "--force"];
    // `--force` skips confirmations. It is no description, so either envbro asks or it refuses.
    let mut forced = Terminal::start(&sb, Some(PASS), &sb.vault(), &args);
    forced.waits();
    forced.stop();
    sb.assert_content("web", "dev", "API_TOKEN=old-canary\n");

    let mut terminal = Terminal::start(&sb, Some(PASS), &sb.vault(), &args[..5]);
    let answers = ["the first answer", "the second answer"];
    let mut asked = 0;
    for _ in 0..10 {
        if !terminal.waits() {
            break;
        }
        let new = terminal.question();
        if new.contains("Are you sure") {
            terminal.press("y");
        } else if asked == answers.len() {
            terminal.enter("");
        } else if new.contains("ALPHA_KEY") || new.contains("BETA_KEY") {
            terminal.enter(answers[asked]);
            asked += 1;
        }
    }
    assert_eq!(asked, 2, "questions for each key: {:?}", terminal.seen());
    let (status, printed) = terminal.exit();
    assert!(status.success(), "{printed:?}");

    let mut described = ["ALPHA_KEY", "BETA_KEY"].map(|key| {
        let found = sb.found("web/dev", key);
        field(&found, "description").unwrap().to_owned()
    });
    described.sort();
    assert_eq!(described, answers);
    let old = sb.found("web/dev", "API_TOKEN");
    assert_eq!(field(&old, "description"), Some("what API_TOKEN is for"));
}

#[test]
fn an_empty_answer_is_no_description() {
    let sb = stored();
    let path = sb.source("ALPHA_KEY=canary-a\n");
    for answer in ["", "   "] {
        let args = ["register", "web", "new", "--path", &path];
        let mut terminal = Terminal::start(&sb, Some(PASS), &sb.vault(), &args);
        assert!(terminal.waits(), "no question: {:?}", terminal.seen());
        let question = terminal.question();
        assert!(question.contains("ALPHA_KEY"), "{question:?}");
        // Asking again and giving up are both fine.
        for _ in 0..3 {
            terminal.enter(answer);
            if !terminal.waits() {
                break;
            }
        }
        terminal.stop();
        assert!(!sb.is_listed("new"), "stored without a description");
    }
}

/// `add` needs a value and a description. The order of the questions is left open, so this answers
/// both with a line that could be either.
#[test]
fn add_asks_for_the_value_and_what_it_is_for() {
    let sb = stored();
    let args = ["add", "web/dev", "TYPED_KEY"];
    let mut terminal = Terminal::start(&sb, Some(PASS), &sb.vault(), &args);
    let lines = ["typed-line-one", "typed-line-two"];
    for line in lines {
        assert!(terminal.waits(), "no question: {:?}", terminal.seen());
        terminal.enter(line);
    }
    finish(&mut terminal);

    let found = sb.found("web/dev", "TYPED_KEY");
    let description = field(&found, "description").unwrap();
    let other = lines.iter().find(|l| **l != description).unwrap();
    assert!(lines.contains(&description), "{found}");
    let content = sb.read(PASS, "web", "dev").unwrap();
    assert!(content.contains(other), "the value is not the other line");
    assert!(!content.contains(description));
}

/// Codes a terminal acts on: a new title, hidden text, a bell, and the same as single characters.
const CODES: &str = "\x1b]0;owned\x07\x1b[8mhidden\u{9b}8m\u{9d}0;owned\u{9c}";

/// Whether control characters are refused or shown some other way is left open.
#[test]
fn stored_text_does_not_control_the_terminal() {
    let sb = Sandbox::new();
    sb.add("web/dev", "PLAIN_KEY", "value-canary", &[]);
    let nasty = format!("zebra{CODES}");
    for (n, option) in [
        "--description",
        "--account",
        "--access",
        "--applies-to",
        "--tag",
    ]
    .into_iter()
    .enumerate()
    {
        let key = format!("KEY_{n}");
        let mut args = vec!["add", "web/dev", &key, option, &nasty];
        if option != "--description" {
            args.extend(["--description", "zebra"]);
        }
        let out = sb.feed(PASS, &args, "value-canary");
        assert_ne!(out.status.code(), Some(101), "{out:?}");
        // The same as a person would see it.
        if out.status.success() {
            let args = ["find", &key];
            let (_, printed) = Terminal::start(&sb, Some(PASS), &sb.vault(), &args).exit();
            assert!(printed.contains(&key), "{printed:?}");
            assert_harmless(&printed);
        }
    }

    // Values, in a file that is shown or compared.
    let content = format!("API_TOKEN=\"zebra{CODES}\"\n");
    if sb
        .register_out(PASS, "web", "nasty", &content)
        .status
        .success()
    {
        assert_harmless(&show(&sb, PASS, "web", "nasty").1);
        let path = sb.source("API_TOKEN=other\n");
        let args = ["register", "web", "nasty", "--path", &path];
        let mut terminal = Terminal::start(&sb, Some(PASS), &sb.vault(), &args);
        assert!(terminal.waits(), "{:?}", terminal.seen());
        assert_harmless(&terminal.stop());
    }
}

/// `set` says which file it wrote, and it wrote it under the name it was registered with.
#[test]
fn a_stored_filename_does_not_control_the_terminal() {
    let sb = Sandbox::new();
    sb.register("web", "plain", "API_TOKEN=new-canary\n");
    let source = tempfile::tempdir().unwrap();
    let path = source.path().join(format!("zebra{CODES}.env"));
    fs::write(&path, "API_TOKEN=new-canary\n").unwrap();
    let args = [
        "register",
        "web",
        "dev",
        "--path",
        path.to_str().unwrap(),
        "--describe",
        "API_TOKEN=x",
    ];
    let (status, printed) = Terminal::start(&sb, Some(PASS), &sb.vault(), &args).exit();
    assert_harmless(&printed);
    if !status.success() {
        return;
    }

    // With no file in the way, with the same one, and with another one.
    let cwd = tempfile::tempdir().unwrap();
    for content in ["", "API_TOKEN=new-canary\n", "API_TOKEN=mine\n"] {
        if !content.is_empty() {
            let local = cwd.path().join(path.file_name().unwrap());
            fs::write(local, content).unwrap();
        }
        let args = ["set", "web", "dev"];
        let mut terminal = Terminal::start(&sb, Some(PASS), cwd.path(), &args);
        terminal.waits();
        assert_harmless(&terminal.stop());
    }
}
