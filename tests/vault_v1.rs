//! Ticket #23, criterion 7: a vault of the envbro before this ticket (format version 1) keeps
//! working, and its names stop being readable once this envbro has changed it.
//!
//! `tests/fixtures/vault-v1` was made with that envbro and holds:
//!
//! - `web/dev`, `web/prod`, `billing/staging` and `github/envbro-release`: env files of two keys.
//! - `legacy/notes`: text that is no env file, which `register` used to accept.
//! - `odd/escapes`: a filename, a key and values with terminal escape codes.
#![cfg(unix)]

mod support;

use std::fs;
use std::path::{Path, PathBuf};
use support::*;

const FILES: [(&str, &str, &str, &str); 6] = [
    (
        "web",
        "dev",
        "app.env",
        "DATABASE_URL=postgres://dev-db-canary\nAPI_KEY=dev-api-canary\n",
    ),
    (
        "web",
        "prod",
        ".env",
        "# production\n\nexport DATABASE_URL=\"prod db canary\"\nAPI_KEY='prod-api-canary'\n",
    ),
    (
        "billing",
        "staging",
        "billing.env",
        "STRIPE_KEY=stripe-canary-value\nWEBHOOK_SECRET=webhook-canary-value\n",
    ),
    (
        "github",
        "envbro-release",
        "github.env",
        "GITHUB_TOKEN=github-token-canary\nGITHUB_USER=github-user-canary\n",
    ),
    (
        "legacy",
        "notes",
        "notes.txt",
        "not an env file, but holds legacy-notes-canary\n",
    ),
    (
        "odd",
        "escapes",
        "odd\x1b]0;owned\x07.env",
        "ODD_VALUE=odd-canary\x1b[8mtail\x1b]0;owned\x07\nODD\x1b]0;owned\x07KEY=second-odd-canary\n",
    ),
];

/// Names that don't turn up in a file by chance. The first is there twice.
const NAMES: [&str; 8] = [
    "\"web\"",
    "billing",
    "staging",
    "github",
    "envbro-release",
    "legacy",
    "notes",
    "escapes",
];

fn old_vault() -> Sandbox {
    let sb = Sandbox::new();
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/vault-v1");
    copy_dir(&fixture, &sb.vault());
    sb
}

fn version(sb: &Sandbox) -> u64 {
    let index = fs::read(sb.vault().join("vault.json")).unwrap();
    let index: serde_json::Value = serde_json::from_slice(&index).unwrap();
    index["version"].as_u64().unwrap()
}

/// `set` writes this file as it was registered.
#[track_caller]
fn assert_file(sb: &Sandbox, project: &str, env: &str, filename: &str, content: &str) {
    let cwd = tempfile::tempdir().unwrap();
    let out = sb.run_in(PASS, cwd.path(), &["set", project, env, "--force"]);
    assert!(out.status.success(), "{project}/{env}: {out:?}");
    let got = snapshot(cwd.path());
    let expected = [(PathBuf::from(filename), content.as_bytes().to_vec())];
    assert!(got == expected.into(), "{project}/{env}: {got:?}");
}

#[track_caller]
fn assert_intact(sb: &Sandbox) {
    for (project, env, filename, content) in FILES {
        assert_file(sb, project, env, filename, content);
    }
}

#[test]
fn an_old_vault_opens() {
    let sb = old_vault();
    assert_eq!(version(&sb), 1, "the fixture has to be an old vault");
    let listed = sb.list();
    assert!(listed.status.success(), "{listed:?}");
    for (project, env, ..) in FILES {
        assert!(text(&listed).contains(project), "{project}: {listed:?}");
        assert!(text(&listed).contains(env), "{env}: {listed:?}");
    }
    assert_intact(&sb);
    #[cfg(target_os = "linux")]
    {
        let (shown, printed) = terminal::show(&sb, PASS, "billing", "staging");
        assert!(shown && printed.contains(FILES[2].3), "{printed:?}");
    }

    let script = "[ \"$DATABASE_URL\" = 'prod db canary' ] && [ \"$API_KEY\" = prod-api-canary ] \
                  && printenv";
    let out = sb.run(PASS, &["run", "web/prod", "--", "sh", "-c", script]);
    assert!(out.status.success(), "{out:?}");
    assert_no_values(&out, &["prod db canary", "prod-api-canary"]);
}

#[test]
fn keys_of_an_old_vault_have_no_metadata_until_they_are_given_some() {
    let sb = old_vault();
    let stripe = sb.found("billing/staging", "STRIPE_KEY");
    for name in ["description", "account", "access", "applies_to", "expires"] {
        assert_eq!(field(&stripe, name), None, "{stripe}");
    }
    let out = sb.run(PASS, &["find", "STRIPE_KEY"]);
    assert!(out.status.success(), "{out:?}");
    assert!(text(&out).contains("billing/staging"), "{out:?}");
    assert_no_values(&out, &["stripe-canary-value"]);

    for (secret, key, purpose) in [
        ("billing/staging", "STRIPE_KEY", "charging testers"),
        ("web/prod", "DATABASE_URL", "customer records"),
    ] {
        let args = ["describe", secret, key, "--account", "robot"];
        let args = [&args[..], &["--description", purpose]].concat();
        let out = sb.run(PASS, &args);
        assert!(out.status.success(), "{out:?}");
        let found = sb.found(secret, key);
        assert_eq!(field(&found, "description"), Some(purpose));
        assert_eq!(field(&found, "account"), Some("robot"));
        let word = purpose.split(' ').next().unwrap();
        assert_eq!(sb.find(&[word]).len(), 1);
    }
    for (secret, key) in [
        ("billing/staging", "WEBHOOK_SECRET"),
        ("web/dev", "API_KEY"),
    ] {
        assert_eq!(field(&sb.found(secret, key), "description"), None);
    }
    assert_intact(&sb);
}

/// The description is the one thing metadata can't be without.
#[test]
fn an_old_key_needs_a_description_first() {
    let sb = old_vault();
    let args = ["describe", "web/dev", "API_KEY", "--account", "robot"];
    let out = sb.run(PASS, &args);
    assert!(!out.status.success(), "{out:?}");
    assert!(text(&out).contains("--description"), "{out:?}");
    assert_eq!(field(&sb.found("web/dev", "API_KEY"), "account"), None);
}

/// Keys that are stored already need no description, even if they never had one.
#[test]
fn an_old_env_file_can_be_replaced_without_descriptions() {
    let sb = old_vault();
    let path = sb.source("DATABASE_URL=replaced\nAPI_KEY=replaced\n");
    let args = ["register", "web", "dev", "--path", &path, "--force"];
    let out = sb.run(PASS, &args);
    assert!(out.status.success(), "{out:?}");
    sb.assert_content("web", "dev", "DATABASE_URL=replaced\nAPI_KEY=replaced\n");

    let path = sb.source("DATABASE_URL=replaced\nAPI_KEY=replaced\nNEW_KEY=1\n");
    let args = ["register", "web", "dev", "--path", &path, "--force"];
    let out = sb.run(PASS, &args);
    assert!(!out.status.success(), "{out:?}");
    assert!(text(&out).contains("NEW_KEY"), "{out:?}");
    sb.assert_content("web", "dev", "DATABASE_URL=replaced\nAPI_KEY=replaced\n");
}

/// Whichever command is the first to change the vault, no name is left behind in any file.
#[test]
fn names_stop_being_readable_with_the_first_change() {
    let changes: [(&str, &[&str]); 4] = [
        (
            "add",
            &["add", "web/dev", "FRESH_KEY", "--description", "x"],
        ),
        (
            "describe",
            &["describe", "web/dev", "API_KEY", "--description", "x"],
        ),
        ("rm", &["rm", "web", "dev", "--force"]),
        ("register", &[]),
    ];
    for (command, args) in changes {
        let sb = old_vault();
        let out = if command == "register" {
            sb.register_out(PASS, "web", "fresh", "FRESH_KEY=1")
        } else {
            sb.feed(PASS, args, "fresh-canary")
        };
        assert!(out.status.success(), "{command}: {out:?}");

        assert_unreadable(&sb.vault(), &NAMES);
        assert_unreadable(&sb.vault(), &["STRIPE_KEY", "FRESH_KEY", "canary"]);
        // An older envbro has to refuse this instead of misreading it.
        assert!(version(&sb) > 1, "{command} left the version at 1");
        for (project, env, filename, content) in FILES {
            if (project, env) != ("web", "dev") {
                assert_file(&sb, project, env, filename, content);
            }
        }
        match command {
            "rm" => {
                let out = sb.run(PASS, &["set", "web", "dev", "--force"]);
                assert!(!out.status.success(), "{out:?}");
            }
            "add" => {
                let content = sb.read(PASS, "web", "dev").unwrap();
                for word in ["dev-db-canary", "dev-api-canary", "FRESH_KEY"] {
                    assert!(content.contains(word), "{word} is lost");
                }
            }
            _ => sb.assert_content("web", "dev", FILES[0].3),
        }
    }
}

#[test]
fn a_new_vault_is_refused_by_an_older_envbro() {
    let sb = Sandbox::new();
    sb.register("web", "dev", "A=1");
    assert!(version(&sb) > 1);
}

#[test]
fn a_wrong_passphrase_does_not_change_an_old_vault() {
    let sb = old_vault();
    let before = data_snapshot(&sb.vault());
    let describe = ["describe", "web/dev", "API_KEY", "--description", "x"];
    let add = ["add", "web/dev", "NEW_KEY", "--description", "x"];
    let run = ["run", "web/dev", "--", "true"];
    for args in [&["list"][..], &["find", "API_KEY"], &run, &describe, &add] {
        let out = sb.feed(WRONG, args, "value-canary");
        assert!(!out.status.success(), "{args:?} succeeded: {out:?}");
        assert!(
            text(&out).to_lowercase().contains("passphrase"),
            "{args:?}: {out:?}"
        );
        assert!(data_snapshot(&sb.vault()) == before, "{args:?} wrote");
    }
    assert_intact(&sb);
}

/// Not everything in an old vault can be used as environment variables. That is an error, which
/// must not print the text, and which must not get in the way of the other entries.
#[test]
fn an_old_entry_that_is_no_env_file_does_no_harm() {
    let sb = old_vault();
    let out = sb.run(PASS, &["run", "legacy/notes", "--", "true"]);
    assert!(!out.status.success(), "{out:?}");
    assert_ne!(out.status.code(), Some(101), "{out:?}");
    assert_no_values(&out, &["legacy-notes-canary", "but holds"]);

    for word in ["legacy", "GITHUB_TOKEN", "holds"] {
        let out = sb.run(PASS, &["find", word]);
        assert_ne!(out.status.code(), Some(101), "{out:?}");
        assert_no_values(&out, &["legacy-notes-canary", "but holds"]);
    }
    sb.found("github/envbro-release", "GITHUB_TOKEN");

    let args = ["rm", "legacy", "notes", "--force"];
    let out = sb.run(PASS, &args);
    assert!(out.status.success(), "{out:?}");
    assert!(!sb.is_listed("legacy"));
}

/// Nobody checked what went into an old vault.
#[cfg(target_os = "linux")]
#[test]
fn escape_codes_in_an_old_vault_do_not_reach_the_terminal() {
    use terminal::{assert_harmless, Terminal};
    let sb = old_vault();
    let cwd = tempfile::tempdir().unwrap();
    let path = sb.source("ODD_VALUE=other\n");
    for args in [
        &["list"][..],
        &["find", "odd"],
        &["find", "--json", "odd"],
        &["find", "ODD_VALUE"],
        &["show", "odd", "escapes"],
        &["set", "odd", "escapes"],
        // The same file is there now, and then another one.
        &["set", "odd", "escapes"],
        &["set", "odd", "escapes", "--force"],
        &["register", "odd", "escapes", "--path", &path],
    ] {
        let mut terminal = Terminal::start(&sb, Some(PASS), cwd.path(), args);
        terminal.waits();
        let printed = terminal.stop();
        assert!(!printed.is_empty(), "{args:?} printed nothing");
        assert_harmless(&printed);
    }
    fs::write(cwd.path().join(FILES[5].2), "ODD_VALUE=mine\n").unwrap();
    let args = ["set", "odd", "escapes"];
    let mut terminal = Terminal::start(&sb, Some(PASS), cwd.path(), &args);
    assert!(terminal.waits(), "{:?}", terminal.seen());
    assert_harmless(&terminal.stop());
}

/// The change to the new format has to be as safe as any other one.
#[test]
fn an_interrupted_first_change_loses_nothing() {
    for trap in ["", "trap '' XFSZ; "] {
        // In blocks of 512 bytes. The index alone has more than two.
        for blocks in [0, 1, 2, 4] {
            let sb = old_vault();
            let mut cmd = assert_cmd::Command::new("sh");
            cmd.arg("-c")
                .arg(format!(
                    "{trap}ulimit -c 0 && ulimit -f {blocks} && exec \"$0\" \"$@\""
                ))
                .arg(BIN)
                .args(["describe", "web/dev", "API_KEY", "--description", "new"]);
            let out = sb.finish(cmd, PASS, &sb.vault());

            assert_intact(&sb);
            let found = sb.found("web/dev", "API_KEY");
            let description = field(&found, "description");
            if out.status.success() {
                assert_eq!(description, Some("new"), "{trap:?} at {blocks}");
            } else {
                assert!(matches!(description, None | Some("new")), "{found}");
            }
            sb.add("web/dev", "LATER_KEY", "later", &[]);
            assert_unreadable(&sb.vault(), &NAMES);
        }
    }
}

#[test]
fn processes_that_change_an_old_vault_at_once_lose_nothing() {
    let sb = old_vault();
    std::thread::scope(|s| {
        for i in 0..5 {
            let sb = &sb;
            s.spawn(move || match i {
                0 => assert_file(sb, "billing", "staging", FILES[2].2, FILES[2].3),
                1 => {
                    let args = ["describe", "web/prod", "API_KEY", "--description", "new"];
                    let out = sb.run(PASS, &args);
                    assert!(out.status.success(), "{out:?}");
                }
                i => sb.register("fresh", &format!("env{i}"), &format!("N={i}")),
            });
        }
    });
    assert_intact(&sb);
    for i in 2..5 {
        sb.assert_content("fresh", &format!("env{i}"), &format!("N={i}"));
    }
    let found = sb.found("web/prod", "API_KEY");
    assert_eq!(field(&found, "description"), Some("new"));
}

#[test]
fn a_vault_of_a_newer_envbro_is_left_alone() {
    let sb = Sandbox::new();
    fs::write(sb.vault().join("vault.json"), r#"{"version":999,"new":[]}"#).unwrap();
    let before = snapshot(&sb.vault());
    for args in [
        &["list"][..],
        &["find", "x"],
        &["run", "web/dev", "--", "true"],
        &["add", "web/dev", "KEY", "--description", "x"],
        &["describe", "web/dev", "KEY", "--description", "x"],
    ] {
        let out = sb.feed(PASS, args, "value-canary");
        assert!(!out.status.success(), "{args:?} succeeded: {out:?}");
        assert!(
            text(&out).to_lowercase().contains("newer"),
            "{args:?}: {out:?}"
        );
        assert!(snapshot(&sb.vault()) == before, "{args:?} wrote");
    }
}
