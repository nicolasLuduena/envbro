//! Vaults of format version 1, as reading commands leave them.
#![cfg(unix)]

mod support;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use support::{assert_unreadable, copy_dir, data_snapshot, files, text, Sandbox, PASS};

fn old_vault() -> Sandbox {
    let sb = Sandbox::new();
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/vault-v1");
    copy_dir(&fixture, &sb.vault());
    sb
}

/// Someone who only reads would otherwise keep readable names forever.
#[test]
fn unlocking_is_enough_to_encrypt_the_names() {
    let sb = old_vault();
    assert!(sb.list().status.success());
    assert_unreadable(&sb.vault(), &["billing", "github", "STRIPE_KEY"]);

    // Only once.
    let before = data_snapshot(&sb.vault());
    assert!(sb.list().status.success());
    assert!(data_snapshot(&sb.vault()) == before);
}

#[test]
fn a_read_only_old_vault_can_be_used() {
    let sb = old_vault();
    let chmod = |files_mode, dirs_mode| {
        let mode = fs::Permissions::from_mode;
        for file in files(&sb.vault()) {
            fs::set_permissions(file, mode(files_mode)).unwrap();
        }
        for dir in [sb.vault().join("entries"), sb.vault()] {
            fs::set_permissions(dir, mode(dirs_mode)).unwrap();
        }
    };
    chmod(0o400, 0o500);
    let before = data_snapshot(&sb.vault());
    let list = sb.list();
    let key = sb.found("billing/staging", "STRIPE_KEY");
    let run = sb.run(PASS, &["run", "web/dev", "--", "printenv", "API_KEY"]);
    let unchanged = data_snapshot(&sb.vault()) == before;
    chmod(0o600, 0o700);

    assert!(text(&list).contains("billing"), "{list:?}");
    assert_eq!(key["description"], serde_json::Value::Null);
    assert!(run.status.success(), "{run:?}");
    assert!(unchanged);
}

/// A key that can't be read from its file doesn't keep the rest from being upgraded.
#[test]
fn a_damaged_entry_does_not_stop_the_upgrade() {
    let sb = old_vault();
    for file in files(&sb.vault().join("entries")).iter().take(2) {
        fs::write(file, "garbage").unwrap();
    }
    let out = sb.list();
    assert!(out.status.success(), "{out:?}");
    assert_unreadable(&sb.vault(), &["billing"]);
    assert!(text(&out).contains("billing"), "{out:?}");
}
