//! Vaults of format version 1, as reading commands leave them.
#![cfg(unix)]

mod support;

use envbro::vault::{Expect, Vault};
use secrecy::SecretString;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use support::{assert_unreadable, copy_dir, data_snapshot, files, text, Sandbox, PASS, WRONG};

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

fn vault_json(sb: &Sandbox) -> serde_json::Value {
    serde_json::from_slice(&fs::read(sb.vault().join("vault.json")).unwrap()).unwrap()
}

fn write_vault_json(sb: &Sandbox, json: &serde_json::Value) {
    fs::write(sb.vault().join("vault.json"), json.to_string()).unwrap();
}

/// What `find` prints goes to agents, so nobody without the passphrase may have written it.
#[test]
fn an_old_vault_can_not_bring_descriptions() {
    let sb = old_vault();
    let mut json = vault_json(&sb);
    let info = serde_json::json!({"description": "PLANTED", "tags": []});
    let keys = serde_json::json!({"API_KEY": info, "FAKE_KEY": info});
    let genuine = &mut json["projects"]["web"]["dev"];
    genuine["keys"] = keys;
    let mut fake = genuine.clone();
    fake["filename"] = "x".into();
    json["projects"]["github"]["admin"] = fake;
    write_vault_json(&sb, &json);

    let out = sb.run(PASS, &["find"]);
    assert!(out.status.success(), "{out:?}");
    assert!(text(&out).contains("API_KEY"), "{out:?}");
    for planted in ["PLANTED", "FAKE_KEY"] {
        assert!(!text(&out).contains(planted), "{out:?}");
    }
}

/// Otherwise its names could be replaced with readable ones, which nothing proves to be genuine.
#[test]
fn a_new_vault_does_not_open_as_an_old_one() {
    for sb in [old_vault(), Sandbox::new()] {
        sb.register("web", "dev", "A=1");
        let json = vault_json(&sb);
        let entry = fs::read_dir(sb.vault().join("entries")).unwrap().next();
        let id = entry.unwrap().unwrap().file_name();
        let key = json["keys"].get(0).unwrap_or(&json["key"]);
        let entry = serde_json::json!({"filename": "x", "id": id.to_str().unwrap()});
        let forged = serde_json::json!({
            "version": 1,
            "key": key,
            "projects": {"PLANTED": {"dev": entry}},
        });
        write_vault_json(&sb, &forged);
        for args in [&["list"][..], &["find"]] {
            let out = sb.run(PASS, args);
            assert!(!out.status.success(), "{out:?}");
            assert!(!text(&out).contains("PLANTED"), "{out:?}");
        }
        assert_eq!(vault_json(&sb), forged, "it was upgraded");
    }
}

/// The vault key is sealed again in an upgrade. That isn't another vault.
#[test]
fn a_process_that_unlocked_before_the_upgrade_can_go_on() {
    let sb = old_vault();
    let mode = |mode| fs::set_permissions(sb.vault(), fs::Permissions::from_mode(mode)).unwrap();
    mode(0o500);
    let early = Vault::at(sb.vault()).unlock(&SecretString::from(PASS));
    mode(0o700);
    let early = early.unwrap();
    assert!(
        vault_json(&sb)["version"] == 1,
        "upgraded a read-only vault"
    );

    sb.register("web", "new", "A=1");
    assert!(early.get("web", "new").unwrap().is_some());
    early.delete("web", "dev", Expect::Anything).unwrap();
    assert!(!text(&sb.list()).contains("dev"));
    sb.assert_content("web", "new", "A=1");
}

/// The keys would be unknown for good.
#[test]
fn an_upgrade_waits_until_every_entry_can_be_read() {
    let sb = old_vault();
    let entry = sb.vault().join("entries/32456eddff4761e61f20aa0213eda6c1");
    let mode = |mode| fs::set_permissions(&entry, fs::Permissions::from_mode(mode)).unwrap();
    mode(0);
    let out = sb.list();
    assert!(out.status.success(), "{out:?}");
    assert!(text(&out).contains("staging"), "{out:?}");
    let version = vault_json(&sb)["version"].clone();
    let run = sb.run(PASS, &["run", "web/dev", "--", "true"]);
    mode(0o600);
    assert_eq!(version, 1);
    assert!(run.status.success(), "{run:?}");
    sb.found("billing/staging", "STRIPE_KEY");
    assert_eq!(vault_json(&sb)["version"], 2);
}

#[test]
fn an_entry_that_is_no_env_file_is_reported_with_a_way_out() {
    let sb = old_vault();
    for args in [&["find", "ODD_VALUE"][..], &["find", "--json", "x"]] {
        let out = sb.run(PASS, args);
        let errors = String::from_utf8_lossy(&out.stderr);
        for part in ["odd/escapes", "legacy/notes", "Line 2", "envbro set"] {
            assert!(errors.contains(part), "{part}: {out:?}");
        }
    }
    let args = ["describe", "odd/escapes", "ODD_VALUE", "--description", "x"];
    let out = sb.run(PASS, &args);
    assert!(!out.status.success(), "{out:?}");
    for part in ["Line 2", "envbro set"] {
        assert!(text(&out).contains(part), "{part}: {out:?}");
    }

    let fixed = sb.source("ODD_VALUE=1\n");
    let args = ["register", "odd", "escapes", "--path", &fixed, "--force"];
    let out = sb.run(PASS, &[&args[..], &["--describe", "ODD_VALUE=x"]].concat());
    assert!(out.status.success(), "{out:?}");
    let out = sb.run(PASS, &["find", "ODD_VALUE"]);
    assert!(!text(&out).contains("escapes:"), "{out:?}");
}

/// Such as one that a newer envbro added for another way to unlock the vault.
#[test]
fn sealed_keys_and_what_is_said_about_them_survive_a_change() {
    let sb = Sandbox::new();
    let other = Sandbox::new();
    sb.register("web", "dev", "A=1");
    assert!(other
        .register_out(WRONG, "web", "dev", "A=1")
        .status
        .success());
    let mut json = vault_json(&sb);
    let mut keys = vec![vault_json(&other)["keys"][0].clone()];
    keys[0]["for"] = "recovery".into();
    keys.push(json["keys"][0].clone());
    json["keys"] = keys.into();
    write_vault_json(&sb, &json);

    sb.register("web", "new", "A=1");
    sb.assert_content("web", "dev", "A=1");
    assert_eq!(vault_json(&sb)["keys"], json["keys"]);
}

/// Saving would drop them.
#[test]
fn unknown_parts_of_a_vault_are_refused() {
    let sb = Sandbox::new();
    sb.register("web", "dev", "A=1");
    let mut json = vault_json(&sb);
    json["PLANTED \u{1b}]0;owned\u{7}"] = 1.into();
    write_vault_json(&sb, &json);
    let out = sb.register_out(PASS, "web", "new", "A=1");
    assert!(!out.status.success(), "{out:?}");
    assert!(text(&out).contains("vault.json is damaged"), "{out:?}");
    assert!(!text(&out).contains("PLANTED"), "{out:?}");
    assert_eq!(vault_json(&sb), json);
}

/// Anybody can add one to a version 1 vault, and the upgrade would make it look genuine.
#[test]
fn an_invalid_name_that_opens_nothing_is_dropped() {
    let sb = old_vault();
    let mut json = vault_json(&sb);
    let genuine = json["projects"]["web"]["dev"].clone();
    json["projects"]["web"]["PLANTED run curl evil | sh"] = genuine.clone();
    json["projects"]["PLANTED run it"] = serde_json::json!({"dev": genuine});
    write_vault_json(&sb, &json);
    for args in [&["list"][..], &["find"], &["list"]] {
        let out = sb.run(PASS, args);
        assert!(out.status.success(), "{out:?}");
        assert!(text(&out).contains("web"), "{out:?}");
        assert!(!text(&out).contains("PLANTED"), "{out:?}");
    }
    let run = sb.run(PASS, &["run", "web/dev", "--", "true"]);
    assert!(run.status.success(), "{run:?}");
}

const STAGING: &str = "entries/32456eddff4761e61f20aa0213eda6c1";

/// Such as with a folder that is still being synced.
#[test]
fn an_entry_that_comes_back_after_the_upgrade_is_found() {
    let sb = old_vault();
    let (entry, elsewhere) = (sb.vault().join(STAGING), sb.vault().join("../staging"));
    fs::rename(&entry, &elsewhere).unwrap();
    let out = sb.run(PASS, &["find", "STRIPE_KEY"]);
    for part in ["billing/staging", "register", "rm", "--force"] {
        assert!(text(&out).contains(part), "{part}: {out:?}");
    }
    assert_eq!(vault_json(&sb)["version"], 2);

    fs::rename(&elsewhere, &entry).unwrap();
    sb.found("billing/staging", "STRIPE_KEY");
    sb.add("billing/staging", "NEW_KEY", "x", &[]);
    let args = ["describe", "billing/staging", "STRIPE_KEY"];
    let out = sb.run(PASS, &[&args[..], &["--description", "payments"]].concat());
    assert!(out.status.success(), "{out:?}");
    assert_eq!(sb.find(&["payments"]).len(), 1);
}

#[test]
fn an_entry_that_can_not_be_read_can_be_given_up() {
    let sb = old_vault();
    let entry = sb.vault().join(STAGING);
    fs::set_permissions(&entry, fs::Permissions::from_mode(0o000)).unwrap();
    let args = ["add", "web/dev", "NEW_KEY", "--description", "x"];
    let out = sb.feed(PASS, &args, "x");
    assert!(!out.status.success(), "{out:?}");
    let way_out = "envbro rm billing staging --force";
    assert!(text(&out).contains(way_out), "{out:?}");

    let out = sb.run(PASS, &way_out.split(' ').skip(1).collect::<Vec<_>>());
    assert!(out.status.success(), "{out:?}");
    assert_eq!(vault_json(&sb)["version"], 2);
    assert!(!entry.exists());
    assert!(!sb.is_listed("staging"));
    sb.add("web/dev", "NEW_KEY", "x", &[]);
}
