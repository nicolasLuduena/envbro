//! Ticket #20: which project and environment names envbro accepts, and that it rejects the others
//! before it does anything else.

#[path = "support/names.rs"]
mod names;
mod support;

use names::{
    answer, app_env, args, assert_failed, everywhere, list_forms, on_entry, run, tree,
    ENTRY_COMMANDS,
};
use std::ffi::{OsStr, OsString};
use std::fs;
use support::{text, Sandbox, PASS, WRONG};

/// The part of the rule that a name breaks, which is the least its error has to explain.
#[derive(Clone, Copy, Debug)]
enum Broken {
    Characters,
    Start,
    Length,
    Empty,
}

/// Whether the error says what is allowed, in whatever words.
fn explains(error: &str, broken: Broken) -> bool {
    let error = error.to_lowercase();
    let any = |words: &[&str]| words.iter().any(|w| error.contains(w));
    let characters = any(&["letter", "alphanumeric", "a-z"])
        && any(&["digit", "number", "alphanumeric", "0-9"])
        && any(&["_", "underscore"]);
    match broken {
        Broken::Characters => characters,
        Broken::Start => any(&["start", "begin", "first", "lead"]),
        Broken::Length => any(&["64"]),
        Broken::Empty => characters || any(&["64", "empty", "at least"]),
    }
}

#[test]
fn the_error_says_which_name_is_wrong_and_what_is_allowed() {
    use Broken::*;
    let mut cases: Vec<(OsString, Broken)> = vec![
        ("zebra crossing".into(), Characters),
        ("zebra/crossing".into(), Characters),
        ("zebra\u{e9}".into(), Characters),
        ("zebra\n".into(), Characters),
        (".zebra".into(), Start),
        ("-zebra".into(), Start),
        (format!("zebra{}", "a".repeat(60)).into(), Length),
        ("".into(), Empty),
    ];
    #[cfg(unix)]
    cases.push((names::raw(b"zebra\xff"), Characters));

    let sb = Sandbox::new();
    sb.register("web", "dev", "A=1");
    for (bad, broken) in &cases {
        for command in ENTRY_COMMANDS {
            let errors = [
                (bad.as_ref(), "dev".as_ref()),
                ("web".as_ref(), bad.as_ref()),
            ]
            .map(|(project, env): (&OsStr, &OsStr)| {
                let args = on_entry(&sb, command, project, env);
                let out = run(&sb, Some(PASS), &args);
                assert_failed(&args, &out);
                let error = text(&out);
                assert!(
                    explains(&error, *broken),
                    "{args:?} doesn't say what is allowed ({broken:?}): {error:?}"
                );
                error
            });
            // It either shows the name or says which of the two it is.
            assert!(
                errors.iter().all(|e| e.contains("zebra")) || errors[0] != errors[1],
                "{command} doesn't say which name is wrong, {bad:?}: {errors:?}"
            );
        }
        for args in list_forms(bad) {
            let out = run(&sb, None, &args);
            assert_failed(&args, &out);
            assert!(
                explains(&text(&out), *broken),
                "{args:?} doesn't say what is allowed ({broken:?}): {out:?}"
            );
        }
    }
}

/// Each of these is close to `web` or `dev`, so a name that gets trimmed, folded, decoded or cut
/// would reach the stored entry or another valid name.
#[test]
fn bad_names_are_rejected_everywhere_and_never_changed() {
    let mut bad: Vec<OsString> = [
        "",
        " ",
        ".",
        "..",
        "-",
        "--",
        ".web",
        "-web",
        " web",
        "web ",
        "dev ",
        "web\n",
        "\nweb",
        "web\r\n",
        "web\t",
        "web\nweb",
        "web/dev",
        "web/",
        "./web",
        "../web",
        "/web",
        "web\\dev",
        "web:dev",
        "web%20",
        "\"web\"",
        "web*",
        // Letters and digits, but not ASCII. The last ones turn into ASCII when folded.
        "wéb",
        "we\u{301}b",
        "w\u{435}b",
        "web\u{661}",
        "web\u{b2}",
        "\u{ff57}\u{ff45}\u{ff42}",
        "wor\u{212a}",
        // Invisible.
        "web\u{200b}",
        "\u{feff}web",
        "web\u{a0}",
        "web\u{202e}",
    ]
    .map(OsString::from)
    .into();
    bad.push("a".repeat(65).into());
    bad.push(format!("web{}", " ".repeat(62)).into());
    bad.push("a".repeat(100_000).into());
    // 64 characters, but not of the right kind. Then 64 bytes.
    bad.push("\u{e9}".repeat(64).into());
    bad.push("\u{e9}".repeat(32).into());
    #[cfg(unix)]
    bad.extend([names::raw(b"web\xff"), names::raw(b"w\xc3b")]);

    let sb = Sandbox::new();
    sb.register("web", "dev", "A=1");
    app_env(&sb);
    let before = tree(&sb);
    for name in &bad {
        for args in everywhere(&sb, name) {
            let out = run(&sb, Some(PASS), &args);
            assert_failed(&args, &out);
            assert!(!text(&out).contains("A=1"), "{args:?} opened web/dev");
            assert!(tree(&sb) == before, "{args:?} changed files");
        }
        // Without a terminal, `show` fails for any name.
        #[cfg(target_os = "linux")]
        if let Some(name) = name.to_str() {
            for (project, env) in [(name, "dev"), ("web", name)] {
                let args = ["show", "--", project, env];
                let mut show =
                    support::terminal::Terminal::start(&sb, Some(PASS), &sb.vault(), &args);
                let (status, printed) = show.exit();
                assert!(!status.success(), "{args:?} was not rejected: {printed}");
                assert!(!printed.contains("A=1"), "{args:?} opened web/dev");
                assert!(tree(&sb) == before, "{args:?} changed files");
            }
        }
    }
    for command in ENTRY_COMMANDS {
        let args = on_entry(&sb, command, "web ".as_ref(), "dev ".as_ref());
        assert_failed(&args, &run(&sb, Some(PASS), &args));
    }
    assert!(tree(&sb) == before, "two bad names changed files");
    sb.assert_content("web", "dev", "A=1");
}

#[test]
fn no_other_ascii_character_is_accepted() {
    let sb = Sandbox::new();
    for byte in 1..=127u8 {
        let c = char::from(byte);
        if c.is_ascii_alphanumeric() || "._-".contains(c) {
            continue;
        }
        for name in [format!("w{c}b"), format!("{c}web"), format!("web{c}")] {
            for args in list_forms(name.as_ref()) {
                assert_failed(&args, &run(&sb, None, &args));
            }
        }
    }
}

/// Without a passphrase and whatever the vault looks like, the answer is the same: envbro can't
/// have needed either of them.
#[test]
fn a_bad_name_is_rejected_before_the_vault_or_passphrase_matter() {
    let states = [
        "missing",
        "empty",
        "in use",
        "damaged",
        "of a newer envbro",
        "of an old envbro",
        "a file",
        // Whoever opens a named pipe to read it waits forever.
        #[cfg(unix)]
        "a pipe",
    ];
    let sb = Sandbox::new();
    let vault = sb.vault();
    let commands = everywhere(&sb, OsStr::new("web dev"));
    let mut answers = vec![None; commands.len()];
    for state in states {
        if vault.is_dir() {
            fs::remove_dir_all(&vault).unwrap();
        } else if vault.exists() {
            fs::remove_file(&vault).unwrap();
        }
        let index = vault.join("vault.json");
        if !["missing", "a file"].contains(&state) {
            fs::create_dir(&vault).unwrap();
        }
        match state {
            "in use" => sb.register("web", "dev", "A=1"),
            "damaged" => fs::write(index, "garbage").unwrap(),
            "of a newer envbro" => fs::write(index, r#"{"version":999,"new":[]}"#).unwrap(),
            "of an old envbro" => {
                fs::create_dir(vault.join("iroh-data")).unwrap();
                fs::write(vault.join("iroh-data/blobs.db"), "old").unwrap();
            }
            "a file" => fs::write(&vault, "not a folder").unwrap(),
            "a pipe" => {
                let made = std::process::Command::new("mkfifo").arg(index).status();
                assert!(made.unwrap().success());
            }
            _ => {}
        }

        let before = tree(&sb);
        for (args, first) in commands.iter().zip(&mut answers) {
            for pass in [None, Some(""), Some(WRONG), Some(PASS)] {
                let out = run(&sb, pass, args);
                assert_failed(args, &out);
                assert!(
                    tree(&sb) == before,
                    "{args:?} changed files, vault {state}: {out:?}"
                );
                let got = (out.status, answer(&out));
                let first = first.get_or_insert_with(|| got.clone());
                assert_eq!(
                    &got, first,
                    "{args:?} depends on the vault ({state}) or the passphrase ({pass:?})"
                );
            }
        }
    }
}

/// A leading `-` without `--` in front may be taken for an option, so only the outcome is pinned.
#[test]
fn a_name_that_looks_like_an_option_does_nothing() {
    let sb = Sandbox::new();
    sb.register("web", "dev", "A=1");
    let path = sb.source("A=2");
    let before = tree(&sb);
    for bad in ["-web", "--web", "-", "-1", "-_"] {
        for all in [
            &[
                "register",
                bad,
                "dev",
                "-f",
                "--path",
                &path,
                "--describe",
                "A=x",
            ][..],
            &[
                "register",
                "web",
                bad,
                "-f",
                "--path",
                &path,
                "--describe",
                "A=x",
            ],
            &["set", bad, "dev", "-f"],
            &["set", "web", bad, "-f"],
            &["rm", bad, "dev", "-f"],
            &["rm", "web", bad, "-f"],
            &["show", bad, "dev"],
            &["show", "web", bad],
            &["list", "-p", bad],
            &["list", "--project", bad],
        ] {
            let args = args(&all.iter().map(OsStr::new).collect::<Vec<_>>());
            assert_failed(&args, &run(&sb, Some(PASS), &args));
            assert!(tree(&sb) == before, "{args:?} changed files");
        }
    }
}

#[test]
fn valid_names_at_the_limits_work_everywhere() {
    // 64 characters: every letter and digit there is, `_` and `-`.
    let all: String = ('a'..='z')
        .chain('A'..='Z')
        .chain('0'..='9')
        .chain(['_', '-'])
        .collect();
    assert_eq!(all.len(), 64);
    let dots = format!("a{}", ".".repeat(63));
    let names = ["a", "0", "_", "_-.", "v1..2-", "vault.json", &all, &dots];

    let sb = Sandbox::new();
    sb.register("web", "dev", "A=1");
    for name in names {
        for (project, env) in [(name, "dev"), ("web", name)] {
            let content = format!("NAME={project}/{env}");
            sb.register(project, env, &content);
            sb.assert_content(project, env, &content);
            #[cfg(target_os = "linux")]
            {
                let (shown, printed) = support::terminal::show(&sb, PASS, project, env);
                assert!(shown && printed.contains(&content), "{printed:?}");
            }
            for args in list_forms(project.as_ref()) {
                let out = run(&sb, Some(PASS), &args);
                assert!(out.status.success(), "{args:?}: {out:?}");
                let listed = text(&out);
                assert!(
                    listed.contains(project) && listed.contains(env),
                    "{args:?} doesn't list {project}/{env}: {out:?}"
                );
            }
        }
    }
    for name in names {
        for (project, env) in [(name, "dev"), ("web", name)] {
            let out = sb.run(PASS, &["rm", project, env, "-f"]);
            assert!(out.status.success(), "rm {project}/{env}: {out:?}");
        }
    }
    assert!(!sb.is_listed(&all) && !sb.is_listed(&dots));
    sb.assert_content("web", "dev", "A=1");
}

#[test]
fn valid_names_that_differ_only_in_case_or_punctuation_stay_apart() {
    let sb = Sandbox::new();
    let names = ["web.app", "Web.app", "web-app", "web_app", "webapp"];
    for name in names {
        sb.register(name, "dev", &format!("PROJECT={name}"));
        sb.register("envs", name, &format!("ENV={name}"));
    }
    for name in names {
        sb.assert_content(name, "dev", &format!("PROJECT={name}"));
        sb.assert_content("envs", name, &format!("ENV={name}"));
    }
}
