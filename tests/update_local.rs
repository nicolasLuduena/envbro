//! More tests of `envbro update`, next to the acceptance tests in `update.rs`. These replace
//! `curl` with a script, to see what it is asked for and to answer without a server.
#![cfg(unix)]

use std::ffi::OsStr;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use assert_cmd::assert::Assert;
use assert_cmd::Command;
use predicates::prelude::*;
use tempfile::{tempdir, TempDir};

// Hash from `printf '<contents>' | sha256sum`.
const BROKEN: &str = "exit 1\n";
const BROKEN_SHA256: &str = "0c6868c2c44f053619cef1cc383e1d530743b574ca192ace9168a9ccf46a86e3";

/// Logs its arguments and answers as if the latest release were 9.0.0, made of `$HOME/release`.
/// `$LATEST` replaces where `releases/latest` leads to, and `$HOOK` runs before each download.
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
    */latest) printf %s "${LATEST:-${url%/latest}/tag/v9.0.0}" ;;
    *) eval "${HOOK:-}"; cat "$HOME/release/${url##*/}" > "$output" ;;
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
        for dir in ["stubs", "release", "tmp"] {
            fs::create_dir(sandbox.path(dir)).unwrap();
        }
        sandbox.copy_envbro_to("bin");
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

    fn path(&self, path: impl AsRef<Path>) -> PathBuf {
        self.root.path().join(path)
    }

    /// Copies in a child process, see `write_executable` in install.rs.
    fn copy_envbro_to(&self, dir: impl AsRef<Path>) {
        let dir = self.path(dir);
        fs::create_dir_all(&dir).unwrap();
        Command::new("cp")
            .arg(env!("CARGO_BIN_EXE_envbro"))
            .arg(dir.join("envbro"))
            .assert()
            .success();
    }

    /// Records envbro as installed into `root` by Cargo.
    fn track_with_cargo(&self, root: impl AsRef<Path>) {
        let records = concat!(
            "[v1]\n\"envbro ",
            env!("CARGO_PKG_VERSION"),
            " (registry+https://github.com/rust-lang/crates.io-index)\" = [\"envbro\"]\n"
        );
        fs::write(self.path(root).join(".crates.toml"), records).unwrap();
    }

    fn update(&self, path: &str, vars: &[(&str, &str)]) -> Assert {
        self.update_binary("bin/envbro", path, vars)
    }

    /// Runs with a umask that would let everyone write to new files.
    fn update_binary(&self, binary: impl AsRef<Path>, path: &str, vars: &[(&str, &str)]) -> Assert {
        Command::new("/bin/sh")
            .args(["-c", "umask 000; exec \"$1\" update", "sh"])
            .arg(self.path(binary))
            .env_clear()
            .env("PATH", path)
            .env("HOME", self.root.path())
            .env("TMPDIR", self.path("tmp"))
            .envs(vars.iter().copied())
            .timeout(Duration::from_secs(60))
            .assert()
    }

    fn update_with_fake_curl(&self, vars: &[(&str, &str)]) -> Assert {
        let stubs = self.path("stubs");
        self.update(&format!("{}:/usr/bin:/bin", stubs.display()), vars)
    }

    fn curl_calls(&self) -> Vec<String> {
        let log = fs::read_to_string(self.path("curl.log")).unwrap_or_default();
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
            assert!(call.contains(&format!("--url {url}/")), "{call}");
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

/// Without a scheme, curl would use plain HTTP. One later in the URL, as in the address of a proxy
/// for GitHub, doesn't count.
#[test]
fn a_releases_url_without_a_scheme_means_https() {
    for url in [
        "example.test/releases",
        "example.test:8443/releases",
        "example.test/https://github.com/nicolasLuduena/envbro/releases",
    ] {
        let sandbox = Sandbox::new();
        sandbox
            .update_with_fake_curl(&[("ENVBRO_RELEASES_URL", url)])
            .failure();
        let calls = sandbox.curl_calls();
        assert_eq!(calls.len(), 3, "{calls:?}");
        for call in calls {
            assert!(call.contains(&format!("--url https://{url}/")), "{call}");
            assert!(call.contains("--proto-redir =https"), "{call}");
        }
    }
}

#[test]
fn every_request_gives_up_on_a_silent_server() {
    let sandbox = Sandbox::new();
    sandbox.update_with_fake_curl(&[]).failure();
    let calls = sandbox.curl_calls();
    assert_eq!(calls.len(), 3, "{calls:?}");
    for call in calls {
        for option in ["--connect-timeout", "--speed-limit", "--speed-time"] {
            assert!(call.contains(option), "no {option}: {call}");
        }
    }
}

/// Otherwise another user could swap both the binary and its checksum.
#[test]
fn downloads_into_a_directory_nobody_else_can_use() {
    let sandbox = Sandbox::new();
    let hook = r#"ls -ld "$(dirname "$output")" >> "$HOME/dirs.log""#;
    sandbox.update_with_fake_curl(&[("HOOK", hook)]).failure();
    let dirs = fs::read_to_string(sandbox.path("dirs.log")).unwrap();
    assert_eq!(dirs.lines().count(), 2, "{dirs}");
    for dir in dirs.lines() {
        assert!(dir.starts_with("drwx------"), "{dir}");
    }
}

#[test]
fn an_unwritable_directory_is_noticed_before_downloading() {
    let sandbox = Sandbox::new();
    let bin = sandbox.path("bin");
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o555)).unwrap();
    if fs::write(bin.join("probe"), "").is_ok() {
        return; // Running as root.
    }
    sandbox
        .update_with_fake_curl(&[])
        .failure()
        .stderr(predicate::str::contains(bin.to_str().unwrap()));
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(sandbox.curl_calls().len(), 1, "{:?}", sandbox.curl_calls());
}

/// Anything but one line with 64 hex digits is a failed check, and never reaches the terminal.
#[test]
fn malformed_and_repeated_checksums_are_refused() {
    for hash in ["\u{1b}[31m0c6868c2", &BROKEN_SHA256[1..], &"g".repeat(64)] {
        assert_checksum_refused(&[hash]);
    }
    assert_checksum_refused(&[BROKEN_SHA256, &"0".repeat(64)]);
}

fn assert_checksum_refused(hashes: &[&str]) {
    let sandbox = Sandbox::new();
    let mut sums = String::new();
    for hash in hashes {
        for asset in fs::read_dir(sandbox.path("release")).unwrap() {
            let asset = asset.unwrap().file_name().into_string().unwrap();
            sums += &format!("{hash}  {asset}\n");
        }
    }
    fs::write(sandbox.path("release/SHA256SUMS"), sums).unwrap();
    sandbox
        .update_with_fake_curl(&[])
        .failure()
        .stderr(predicate::str::contains("no valid checksum"))
        .stderr(predicate::str::contains("\u{1b}").not());
}

/// Before 8.4, curl doesn't limit a file whose size the server doesn't declare.
#[test]
fn a_huge_checksum_file_is_refused() {
    let sandbox = Sandbox::new();
    let sums = sandbox.path("release/SHA256SUMS");
    let valid = fs::read_to_string(&sums).unwrap();
    fs::write(&sums, valid + &"\n".repeat(1_000_000)).unwrap();
    sandbox
        .update_with_fake_curl(&[])
        .failure()
        .stderr(predicate::str::contains("SHA256SUMS is too large"));
}

/// Such as an empty file on curl 7.29, or any file with `output` in ~/.curlrc.
#[test]
fn names_the_file_that_curl_did_not_write() {
    for (file, error) in [
        ("SHA256SUMS", "could not read the checksum file"),
        ("envbro-*", "could not read the downloaded envbro-"),
    ] {
        let hook = format!("case \"$url\" in */{file}) output=/dev/null ;; esac");
        Sandbox::new()
            .update_with_fake_curl(&[("HOOK", &hook)])
            .failure()
            .stderr(predicate::str::contains(error));
    }
}

/// Old versions of curl pass on what the server sent as it is.
#[test]
fn escape_codes_from_the_server_do_not_reach_the_terminal() {
    for (var, value) in [
        ("LATEST", "https://example.test/\u{1b}[31mred"),
        ("HOOK", r"printf '404 \033[31mred' >&2; exit 22"),
    ] {
        Sandbox::new()
            .update_with_fake_curl(&[(var, value)])
            .failure()
            .stderr(predicate::str::contains("[31mred"))
            .stderr(predicate::str::contains("\u{1b}").not());
    }
}

/// Such as a login page that wants to send the user back to the release.
#[test]
fn a_version_in_a_query_is_not_a_release() {
    let sandbox = Sandbox::new();
    let login = "https://example.test/login?next=/releases/tag/v9.0.0";
    sandbox
        .update_with_fake_curl(&[("LATEST", login)])
        .failure()
        .stderr(predicate::str::contains(
            "could not find a released version",
        ));
}

#[test]
fn names_the_binary_that_went_missing_during_the_update() {
    let sandbox = Sandbox::new();
    let binary = sandbox.path("bin/envbro");
    sandbox
        .update_with_fake_curl(&[("HOOK", r#"rm -f "$HOME/bin/envbro""#)])
        .failure()
        .stderr(predicate::str::contains(binary.to_str().unwrap()));
    assert!(!binary.exists());
}

/// The arguments that a shell passes to cargo for the command that envbro printed.
fn printed_cargo_arguments(assert: Assert) -> Vec<String> {
    let stdout = String::from_utf8(assert.success().get_output().stdout.clone()).unwrap();
    let command = &stdout[stdout.find("cargo install").expect(&stdout)..];
    let printed = Command::new("/bin/sh")
        .args([
            "-c",
            &format!("cargo() {{ printf '%s\\n' \"$@\"; }}\n{command}"),
        ])
        .output()
        .unwrap();
    let printed = String::from_utf8(printed.stdout).unwrap();
    printed.lines().map(str::to_string).collect()
}

fn assert_left_to_cargo(sandbox: &Sandbox, root: &str, path: &str, vars: &[(&str, &str)]) {
    let binary = Path::new(root).join("bin/envbro");
    let arguments = printed_cargo_arguments(sandbox.update_binary(binary, path, vars));
    let root = fs::canonicalize(sandbox.path(root)).unwrap();
    assert_eq!(
        arguments,
        ["install", "envbro", "--root", root.to_str().unwrap()]
    );
    assert_eq!(sandbox.curl_calls(), Vec::<String>::new());
}

/// Even for Cargo's default root, because its configuration can name another one to install into.
/// Without `--root`, the command would then leave the running envbro as it is.
#[test]
fn the_cargo_command_always_names_the_root() {
    for root in [".cargo", "it's mine"] {
        let sandbox = Sandbox::new();
        sandbox.copy_envbro_to(Path::new(root).join("bin"));
        sandbox.track_with_cargo(root);
        let stubs = sandbox.path("stubs");
        assert_left_to_cargo(&sandbox, root, stubs.to_str().unwrap(), &[]);
    }
}

/// Such as ~/.cargo/bin kept in a dotfiles repository. The running binary's real path then has no
/// records next to it.
#[test]
fn a_cargo_install_behind_a_symlinked_bin_is_left_to_cargo() {
    for (root, var, in_path) in [
        (".cargo", None, false),
        ("other", Some("CARGO_HOME"), false),
        ("other", Some("CARGO_INSTALL_ROOT"), false),
        ("other", None, true),
    ] {
        let sandbox = Sandbox::new();
        sandbox.copy_envbro_to("dotfiles/bin");
        fs::create_dir(sandbox.path(root)).unwrap();
        symlink(sandbox.path("dotfiles/bin"), sandbox.path(root).join("bin")).unwrap();
        sandbox.track_with_cargo(root);

        let value = sandbox.path(root);
        let vars: Vec<_> = var
            .map(|var| (var, value.to_str().unwrap()))
            .into_iter()
            .collect();
        let mut path = sandbox
            .path("stubs")
            .into_os_string()
            .into_string()
            .unwrap();
        if in_path {
            path += &format!(":{}", value.join("bin").display());
        }
        assert_left_to_cargo(&sandbox, root, &path, &vars);
    }
}

/// A path that can't be printed as it is would be wrong, or could control the terminal.
#[test]
fn the_cargo_command_leaves_out_an_unprintable_root() {
    let mut roots = vec![OsStr::from_bytes(b"\x1b[31mred")];
    if cfg!(target_os = "linux") {
        // macOS has no such names.
        roots.push(OsStr::from_bytes(b"not-utf8-\xff"));
    }
    for root in roots {
        let sandbox = Sandbox::new();
        sandbox.copy_envbro_to(Path::new(root).join("bin"));
        sandbox.track_with_cargo(root);
        let binary = Path::new(root).join("bin/envbro");
        let update = sandbox.update_binary(binary, "/usr/bin:/bin", &[]);
        assert_eq!(printed_cargo_arguments(update), ["install", "envbro"]);
    }
}

/// curl's own retries would wait as long as the server says, or exit as if nothing was wrong when
/// `--retry-max-time` forbids that. So this one uses the real curl.
#[test]
fn a_busy_server_is_an_error_right_away() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/releases", listener.local_addr().unwrap());
    thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let _ = stream.read(&mut [0; 4096]);
            let _ = stream.write_all(
                b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 3600\r\nContent-Length: 0\r\n\
                  Connection: close\r\n\r\n",
            );
        }
    });
    Sandbox::new()
        .update("/usr/bin:/bin", &[("ENVBRO_RELEASES_URL", &url)])
        .failure()
        .stderr(predicate::str::contains("429"))
        .stderr(predicate::str::contains("could not download"));
}
