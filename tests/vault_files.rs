//! What the vault's files protect against, and what envbro does where the ticket left it open.

mod support;

use envbro::info::InfoChange;
use envbro::name::Key;
use envbro::vault::{EnvFile, Expect, UnlockedVault, Vault};
use secrecy::SecretString;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use support::{files, snapshot, text, Sandbox, PASS, WRONG};

fn env_file(content: &str) -> EnvFile {
    EnvFile {
        filename: ".env".into(),
        content: content.into(),
    }
}

fn described(key: &str) -> BTreeMap<Key, InfoChange> {
    let info = InfoChange {
        description: Some("for tests".into()),
        ..Default::default()
    };
    BTreeMap::from([(key.parse().unwrap(), info)])
}

fn unlocked(root: &Path) -> UnlockedVault {
    Vault::at(root)
        .unlock_or_create(&SecretString::from(PASS))
        .unwrap()
}

/// The file `put` just wrote.
fn entry_file(root: &Path, known: &[PathBuf]) -> PathBuf {
    let mut new = files(&root.join("entries"));
    new.retain(|f| !known.contains(f));
    assert_eq!(new.len(), 1);
    new.remove(0)
}

#[test]
fn an_entry_under_another_name_does_not_open() {
    let dir = tempfile::tempdir().unwrap();
    let vault = unlocked(dir.path());
    vault
        .put(
            "web",
            "dev",
            &env_file("DB=dev"),
            &described("DB"),
            Expect::Nothing,
        )
        .unwrap();
    let dev = entry_file(dir.path(), &[]);
    vault
        .put(
            "web",
            "prod",
            &env_file("DB=prod"),
            &described("DB"),
            Expect::Nothing,
        )
        .unwrap();
    let prod = entry_file(dir.path(), std::slice::from_ref(&dev));

    fs::copy(&dev, &prod).unwrap();
    assert!(vault.get("web", "prod").is_err());
    let stored = vault.get("web", "dev").unwrap().unwrap();
    assert_eq!(stored.file, env_file("DB=dev"));
}

#[test]
fn a_damaged_entry_can_still_be_removed() {
    let sb = Sandbox::new();
    sb.register("web", "dev", "A=1");
    fs::write(entry_file(&sb.vault(), &[]), "garbage").unwrap();

    let out = sb.run(PASS, &["set", "web", "dev"]);
    assert!(!out.status.success());
    assert!(text(&out).contains("web/dev is damaged"), "{out:?}");

    let out = sb.run(PASS, &["rm", "web", "dev", "-f"]);
    assert!(out.status.success(), "{out:?}");
    assert!(!sb.is_listed("dev"));
}

#[test]
fn entries_without_vault_json_are_never_overwritten() {
    let sb = Sandbox::new();
    sb.register("web", "dev", "A=1");
    fs::remove_file(sb.vault().join("vault.json")).unwrap();
    let before = snapshot(&sb.vault());

    let out = sb.register_out(PASS, "web", "new", "B=2");
    assert!(!out.status.success());
    assert!(text(&out).contains("vault.json is missing"), "{out:?}");
    assert!(!sb.list().status.success());
    assert_eq!(snapshot(&sb.vault()), before);
}

#[test]
fn a_vault_of_a_newer_envbro_is_left_alone() {
    let sb = Sandbox::new();
    fs::write(sb.vault().join("vault.json"), r#"{"version":3,"new":[]}"#).unwrap();
    let before = snapshot(&sb.vault());

    let out = sb.register_out(PASS, "web", "dev", "A=1");
    assert!(!out.status.success());
    assert!(text(&out).contains("newer envbro"), "{out:?}");
    assert_eq!(snapshot(&sb.vault()), before);
}

/// A failed command must not settle the vault's passphrase.
#[test]
fn only_a_valid_register_creates_a_vault() {
    let sb = Sandbox::new();
    for args in [
        &["show", "web", "dev"][..],
        &["set", "web", "dev", "-f"],
        &["rm", "web", "dev", "-f"],
        &["register", "web", "dev", "--path", "missing.env"],
        &["list"],
    ] {
        sb.run(WRONG, args);
        assert!(snapshot(&sb.vault()).is_empty(), "{args:?} left files");
    }
    let out = sb.register_out("", "web", "dev", "A=1");
    assert!(text(&out).contains("needs a passphrase"), "{out:?}");
    assert!(snapshot(&sb.vault()).is_empty());

    sb.register("web", "dev", "A=1");
    sb.assert_content("web", "dev", "A=1");
}

#[test]
fn a_new_vault_can_start_next_to_an_old_one() {
    let sb = Sandbox::new();
    fs::create_dir(sb.vault().join("iroh-data")).unwrap();
    fs::write(sb.vault().join("iroh-data/blobs.db"), "old").unwrap();

    let out = sb.list();
    assert!(!out.status.success());

    let out = sb.register_out(PASS, "web", "dev", "A=1");
    assert!(out.status.success(), "{out:?}");
    assert!(text(&out).contains("again"), "{out:?}");
    assert!(sb.is_listed("dev"));
    sb.assert_content("web", "dev", "A=1");
    let old = fs::read_to_string(sb.vault().join("iroh-data/blobs.db"));
    assert_eq!(old.unwrap(), "old");
}

#[cfg(unix)]
#[test]
fn only_the_owner_can_read_the_vault() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("vault");
    unlocked(&root)
        .put(
            "web",
            "dev",
            &env_file("A=1"),
            &described("A"),
            Expect::Nothing,
        )
        .unwrap();

    let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&root), 0o700);
    assert_eq!(mode(&root.join("entries")), 0o700);
    for file in files(&root) {
        assert_eq!(mode(&file), 0o600, "{}", file.display());
    }
}
