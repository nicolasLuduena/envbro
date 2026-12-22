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

/// Not as if it was missing, and without repeating what may be nearly the right one.
#[cfg(target_os = "linux")]
#[test]
fn a_passphrase_that_is_not_valid_unicode_is_an_error_of_its_own() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    use support::terminal::Terminal;

    let sb = Sandbox::new();
    sb.register("web", "dev", "A=1");
    let pass = OsStr::from_bytes(b"pass-canary\xff");

    let check = |code: Option<i32>, printed: String| {
        assert_eq!(code, Some(1), "{printed:?}");
        let error = "ENVBRO_PASSPHRASE is not valid UTF-8";
        assert!(printed.contains(error), "{printed:?}");
        assert!(!printed.contains("canary"), "{printed:?}");
    };

    let out = assert_cmd::Command::new(support::BIN)
        .arg("find")
        .envs(sb.envs(PASS))
        .env("ENVBRO_PASSPHRASE", pass)
        .output()
        .unwrap();
    check(out.status.code(), text(&out));

    // At a terminal it doesn't ask for another one either.
    let mut terminal = Terminal::start_with(&sb, Some(PASS), &sb.vault(), &["find"], |cmd| {
        cmd.env("ENVBRO_PASSPHRASE", pass);
    });
    let (status, printed) = terminal.exit();
    check(status.code(), printed);
}
