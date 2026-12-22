//! `install.sh` tries the new binary before it replaces the old one: a download can match its
//! checksum and still not run on this machine.
#![cfg(unix)]

use std::fs;
use std::path::Path;

use assert_cmd::Command;
use predicates::prelude::*;
use tempfile::tempdir;

/// SHA-256 of `BROKEN`, from `printf 'exit 1\n' | sha256sum`.
const BROKEN: &str = "exit 1\n";
const BROKEN_SHA256: &str = "0c6868c2c44f053619cef1cc383e1d530743b574ca192ace9168a9ccf46a86e3";

#[test]
fn a_binary_that_does_not_run_keeps_the_existing_one() {
    let root = tempdir().unwrap();
    let release = root.path().join("latest/download");
    let bin = root.path().join("bin");
    fs::create_dir_all(&release).unwrap();
    fs::create_dir(&bin).unwrap();
    fs::write(bin.join("envbro"), "the old one").unwrap();

    let mut sums = String::new();
    for target in [
        "x86_64-unknown-linux-musl",
        "aarch64-unknown-linux-musl",
        "x86_64-apple-darwin",
        "aarch64-apple-darwin",
    ] {
        fs::write(release.join(format!("envbro-{target}")), BROKEN).unwrap();
        sums += &format!("{BROKEN_SHA256}  envbro-{target}\n");
    }
    fs::write(release.join("SHA256SUMS"), sums).unwrap();

    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("install.sh");
    Command::new("/bin/sh")
        .env("HOME", root.path())
        .env("ENVBRO_INSTALL_DIR", &bin)
        .env(
            "ENVBRO_RELEASES_URL",
            format!("file://{}", root.path().display()),
        )
        .env_remove("ENVBRO_VERSION")
        .write_stdin(fs::read(script).unwrap())
        .assert()
        .failure()
        .stderr(predicate::str::contains("does not run"));

    let left: Vec<_> = fs::read_dir(&bin)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(left, ["envbro"]);
    assert_eq!(
        fs::read_to_string(bin.join("envbro")).unwrap(),
        "the old one"
    );
}
