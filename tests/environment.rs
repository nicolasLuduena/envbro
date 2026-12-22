//! What envbro makes of its environment variables.

mod support;

use std::fs;
use support::{snapshot, text, Sandbox, PASS};

#[test]
fn an_empty_envbro_root_means_the_default_folder() {
    let sb = Sandbox::new();
    let cwd = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let path = sb.source("A=1");
    let out = assert_cmd::Command::new(support::BIN)
        .args([
            "register",
            "web",
            "dev",
            "--path",
            &path,
            "--describe",
            "A=x",
        ])
        .current_dir(cwd.path())
        .envs(sb.envs(PASS))
        .env("HOME", home.path())
        .env("ENVBRO_ROOT", "")
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    assert!(snapshot(cwd.path()).is_empty());
    assert!(home.path().join(".envbro/vault.json").exists());
}

#[test]
fn log_settings_do_not_hide_an_old_vault() {
    let sb = Sandbox::new();
    fs::create_dir(sb.vault().join("iroh-data")).unwrap();
    let path = sb.source("A=1");
    for args in [
        &[
            "register",
            "web",
            "dev",
            "--path",
            &path,
            "--describe",
            "A=x",
        ][..],
        &["list"],
    ] {
        let out = assert_cmd::Command::new(support::BIN)
            .args(args)
            .envs(sb.envs(PASS))
            .env("RUST_LOG", "off")
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        assert!(text(&out).contains("again"), "{out:?}");
    }
}
