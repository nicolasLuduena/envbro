//! Ticket #25: one key opens the whole vault, and only the right passphrase opens that key.

mod support;

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::Output;
use support::*;

#[track_caller]
fn assert_rejected(out: &Output) {
    assert!(!out.status.success(), "wrong passphrase accepted: {out:?}");
    assert!(
        text(out).to_lowercase().contains("passphrase"),
        "the error doesn't mention the passphrase: {out:?}"
    );
}

#[track_caller]
fn assert_unwritten(sb: &Sandbox, before: &BTreeMap<PathBuf, Vec<u8>>) {
    let now = data_snapshot(&sb.vault());
    let changed: Vec<_> = before
        .keys()
        .chain(now.keys())
        .filter(|f| before.get(*f) != now.get(*f))
        .collect();
    assert!(changed.is_empty(), "the vault was written to: {changed:?}");
}

#[test]
fn every_entry_opens_with_the_same_passphrase() {
    let sb = Sandbox::new();
    let entries = [
        ("web", "dev", "A=1\n"),
        ("web", "prod", "A=2\nB=\"with spaces\"\n"),
        ("api", "dev", "UNICODE=ñandú\r\n\r\n# end"),
    ];
    for (project, env, content) in entries {
        sb.register(project, env, content);
    }
    for (project, env, content) in entries {
        sb.assert_content(project, env, content);
        assert!(sb.read(WRONG, project, env).is_err());
    }
}

#[test]
fn wrong_passphrase_cannot_add_an_entry() {
    let sb = Sandbox::new();
    sb.register("web", "dev", "A=1");
    let before = data_snapshot(&sb.vault());

    for wrong in [WRONG, "Correct horse battery", "x"] {
        for project in ["web", "newproject"] {
            assert_rejected(&sb.register_out(wrong, project, "typoenv", "B=2"));
        }
    }

    assert_unwritten(&sb, &before);
    assert!(!sb.is_listed("typoenv"));
    sb.assert_content("web", "dev", "A=1");
    sb.register("web", "typoenv", "B=3");
    sb.assert_content("web", "typoenv", "B=3");
}

#[test]
fn wrong_passphrase_cannot_replace_an_entry() {
    let sb = Sandbox::new();
    sb.register("web", "dev", "A=1");
    let before = data_snapshot(&sb.vault());

    assert_rejected(&sb.register_out(WRONG, "web", "dev", "A=2"));

    assert_unwritten(&sb, &before);
    sb.assert_content("web", "dev", "A=1");
}

#[test]
fn wrong_passphrase_cannot_remove_an_entry() {
    let sb = Sandbox::new();
    sb.register("web", "dev", "A=1");
    let before = data_snapshot(&sb.vault());

    assert_rejected(&sb.run(WRONG, &["rm", "web", "dev", "-f"]));

    assert_unwritten(&sb, &before);
    sb.assert_content("web", "dev", "A=1");
}

#[test]
fn wrong_passphrase_reads_nothing() {
    let sb = Sandbox::new();
    sb.register("web", "dev", "TOKEN=visible");
    let before = data_snapshot(&sb.vault());

    for args in [
        &["find", "TOKEN"][..],
        &["find", "--json", "TOKEN"],
        &["run", "web/dev", "--", "printenv"],
        &["list"],
    ] {
        let out = sb.run(WRONG, args);
        assert_rejected(&out);
        assert!(!text(&out).contains("visible"), "{args:?}: {out:?}");
    }
    // `show` only works at a terminal.
    #[cfg(target_os = "linux")]
    {
        let (shown, printed) = terminal::show(&sb, WRONG, "web", "dev");
        assert!(!shown, "wrong passphrase accepted: {printed:?}");
        assert!(printed.to_lowercase().contains("passphrase"), "{printed:?}");
        assert!(!printed.contains("visible"));
    }

    // `set` neither creates the file nor touches one that is there.
    let cwd = tempfile::tempdir().unwrap();
    assert_rejected(&sb.run_in(WRONG, cwd.path(), &["set", "web", "dev", "-f"]));
    assert_eq!(fs::read_dir(cwd.path()).unwrap().count(), 0);
    let local = cwd.path().join("app.env");
    fs::write(&local, "MINE=1").unwrap();
    assert_rejected(&sb.run_in(WRONG, cwd.path(), &["set", "web", "dev", "-f"]));
    assert_eq!(fs::read_to_string(&local).unwrap(), "MINE=1");

    assert_unwritten(&sb, &before);
}

/// The passphrase is checked first: a typo must not come back as "Environment not found".
#[test]
fn wrong_passphrase_is_rejected_before_looking_up_the_entry() {
    let sb = Sandbox::new();
    sb.register("web", "dev", "A=1");
    for args in [
        &["set", "web", "missing", "-f"][..],
        &["rm", "web", "missing", "-f"],
        &["run", "web/missing", "--", "true"],
    ] {
        let out = sb.run(WRONG, args);
        assert_rejected(&out);
        assert!(!text(&out).contains("Environment not found"), "{out:?}");
    }
    #[cfg(target_os = "linux")]
    {
        let (shown, printed) = terminal::show(&sb, WRONG, "web", "missing");
        assert!(!shown, "wrong passphrase accepted: {printed:?}");
        assert!(printed.to_lowercase().contains("passphrase"), "{printed:?}");
        assert!(!printed.contains("Environment not found"), "{printed:?}");
    }
}

/// The names are encrypted too.
#[test]
fn list_needs_the_passphrase() {
    let sb = Sandbox::new();
    sb.register("shopfront", "testing", "A=1");
    assert!(sb.is_listed("shopfront"));
    assert!(sb.is_listed("testing"));
    assert_rejected(&sb.list_with(WRONG));
    for out in [sb.list_locked(), sb.list_with(WRONG), sb.list_with("")] {
        assert!(!out.status.success(), "listed without unlocking: {out:?}");
        for name in ["shopfront", "testing"] {
            assert!(!text(&out).contains(name), "{name} is listed: {out:?}");
        }
    }
}

#[test]
fn emptied_vault_keeps_working_with_its_passphrase() {
    let sb = Sandbox::new();
    sb.register("web", "dev", "A=1");
    let out = sb.run(PASS, &["rm", "web", "dev", "-f"]);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(sb.entry("web", "dev"), None);
    sb.register("web", "dev", "A=2");
    sb.assert_content("web", "dev", "A=2");
}

#[test]
fn entries_with_equal_content_are_independent() {
    let sb = Sandbox::new();
    sb.register("web", "first", "SAME=1");
    sb.register("web", "second", "SAME=1");
    let out = sb.run(PASS, &["rm", "web", "first", "-f"]);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(sb.entry("web", "first"), None);
    sb.assert_content("web", "second", "SAME=1");
}

#[test]
fn copied_vault_works_elsewhere_and_stays_encrypted() {
    let secret = "s3cr3t-canary-value";
    let old = Sandbox::new();
    old.register("web", "dev", &format!("TOKEN={secret}"));
    old.register("web", "prod", "A=2");
    old.assert_not_on_disk(secret);
    old.assert_not_on_disk(PASS);

    // A machine with another home, another path to the vault, and nothing left of the first one.
    let new = Sandbox::new();
    copy_dir(&old.vault(), &new.vault());
    drop(old);

    assert!(new.read(WRONG, "web", "dev").is_err());
    assert_rejected(&new.register_out(WRONG, "web", "typoenv", "B=1"));
    new.assert_content("web", "dev", &format!("TOKEN={secret}"));
    new.assert_content("web", "prod", "A=2");
    new.register("api", "staging", "C=3");
    new.assert_content("api", "staging", "C=3");
    new.assert_not_on_disk(secret);
    new.assert_not_on_disk(PASS);
}
