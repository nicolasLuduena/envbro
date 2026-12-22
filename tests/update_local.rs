//! More tests of `envbro update`, next to the acceptance tests in `update.rs`. These replace
//! `curl` with a script, to see what it is asked for and to answer without a server.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use assert_cmd::assert::Assert;
use assert_cmd::Command;
use predicates::prelude::*;
use tempfile::{tempdir, TempDir};

// Hash from `printf '<contents>' | sha256sum`.
const BROKEN: &str = "exit 1\n";
const BROKEN_SHA256: &str = "0c6868c2c44f053619cef1cc383e1d530743b574ca192ace9168a9ccf46a86e3";

/// Logs its arguments and answers as if the latest release were 9.0.0, made of `$HOME/release`.
const CURL: &str = r#"#!/bin/sh
echo "$*" >> "$HOME/curl.log"
while [ $# -gt 0 ]; do
    case "$1" in
        --output) output=$2 ;;
        --url) url=$2 ;;
    esac
    shift
done
case "$url" in
    */latest) printf %s "${url%/latest}/tag/v9.0.0" ;;
    *) cat "$HOME/release/${url##*/}" > "$output" ;;
esac
"#;

struct Sandbox {
    root: TempDir,
}

impl Sandbox {
    /// Has a copy of envbro in `bin`, the fake curl in `stubs`, and a release whose binary matches
    /// its checksum but doesn't run.
    fn new() -> Self {
        let sandbox = Sandbox {
            root: tempdir().unwrap(),
        };
        for dir in ["bin", "stubs", "release", "tmp"] {
            fs::create_dir(sandbox.path(dir)).unwrap();
        }
        // Copied by a child process, see `write_executable` in install.rs.
        Command::new("cp")
            .arg(env!("CARGO_BIN_EXE_envbro"))
            .arg(sandbox.path("bin/envbro"))
            .assert()
            .success();
        fs::write(sandbox.path("stubs/curl"), CURL).unwrap();
        fs::set_permissions(
            sandbox.path("stubs/curl"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();

        let mut sums = String::new();
        for target in [
            "x86_64-unknown-linux-musl",
            "aarch64-unknown-linux-musl",
            "x86_64-apple-darwin",
            "aarch64-apple-darwin",
        ] {
            let asset = format!("envbro-{target}");
            fs::write(sandbox.path("release").join(&asset), BROKEN).unwrap();
            sums += &format!("{BROKEN_SHA256}  {asset}\n");
        }
        fs::write(sandbox.path("release/SHA256SUMS"), sums).unwrap();
        sandbox
    }

    fn path(&self, path: &str) -> PathBuf {
        self.root.path().join(path)
    }

    fn update(&self, path: &str, vars: &[(&str, &str)]) -> Assert {
        Command::new(self.path("bin/envbro"))
            .arg("update")
            .env_clear()
            .env("PATH", path)
            .env("HOME", self.root.path())
            .env("TMPDIR", self.path("tmp"))
            .envs(vars.iter().copied())
            .assert()
    }

    fn update_with_fake_curl(&self, vars: &[(&str, &str)]) -> Assert {
        let stubs = self.path("stubs");
        self.update(&format!("{}:/usr/bin:/bin", stubs.display()), vars)
    }

    fn curl_calls(&self) -> Vec<String> {
        let log = fs::read_to_string(self.path("curl.log")).unwrap();
        log.lines().map(str::to_string).collect()
    }
}

/// A download can match its checksum and still not run on this machine.
#[test]
fn a_binary_that_does_not_run_keeps_the_current_one() {
    let sandbox = Sandbox::new();
    sandbox
        .update_with_fake_curl(&[])
        .failure()
        .stderr(predicate::str::contains("does not run"));

    let left: Vec<_> = fs::read_dir(sandbox.path("bin"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(left, ["envbro"]);
    Command::new(sandbox.path("bin/envbro"))
        .arg("--version")
        .assert()
        .success()
        .stdout(concat!("envbro ", env!("CARGO_PKG_VERSION"), "\n"));
}

/// Also when the variable is set but empty, as in install.sh.
#[test]
fn downloads_from_github_by_default() {
    for vars in [&[][..], &[("ENVBRO_RELEASES_URL", "")]] {
        let sandbox = Sandbox::new();
        sandbox.update_with_fake_curl(vars).failure();
        let calls = sandbox.curl_calls();
        assert!(!calls.is_empty());
        for call in calls {
            let url = "--url https://github.com/nicolasLuduena/envbro/releases/";
            assert!(call.contains(url), "{call}");
        }
    }
}

/// URL schemes are case-insensitive, and only an http:// URL opts out of HTTPS.
#[test]
fn https_downloads_do_not_follow_redirects_to_http() {
    for (url, https_only) in [
        ("https://example.test/releases", true),
        ("HTTPS://example.test/releases", true),
        ("http://example.test/releases", false),
    ] {
        let sandbox = Sandbox::new();
        sandbox
            .update_with_fake_curl(&[("ENVBRO_RELEASES_URL", url)])
            .failure();
        let calls = sandbox.curl_calls();
        assert_eq!(calls.len(), 3, "{calls:?}");
        for call in calls {
            assert_eq!(call.contains("--proto-redir =https"), https_only, "{call}");
        }
    }
}

#[test]
fn says_that_curl_is_missing() {
    let sandbox = Sandbox::new();
    fs::remove_file(sandbox.path("stubs/curl")).unwrap();
    sandbox
        .update(sandbox.path("stubs").to_str().unwrap(), &[])
        .failure()
        .stderr(predicate::str::contains("could not run curl"));
}
