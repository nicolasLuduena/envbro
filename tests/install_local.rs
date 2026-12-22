//! More tests of `install.sh`, next to the acceptance tests in `install.rs`. These install from a
//! local directory laid out like the releases.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use assert_cmd::assert::Assert;
use assert_cmd::Command;
use predicates::prelude::*;
use tempfile::{tempdir, TempDir};

// Hashes from `printf '<contents>' | sha256sum`.
const WORKING: &str = "#!/bin/sh\necho envbro 0.3.0\n";
const WORKING_SHA256: &str = "e03a0e63d67a546e499edde1d7eedd7ed8f84a4c2acb49b6e929b7435fbd77e3";
const BROKEN: &str = "exit 1\n";
const BROKEN_SHA256: &str = "0c6868c2c44f053619cef1cc383e1d530743b574ca192ace9168a9ccf46a86e3";

struct Sandbox {
    root: TempDir,
}

impl Sandbox {
    fn new() -> Self {
        Sandbox {
            root: tempdir().unwrap(),
        }
    }

    /// Releases `contents` as the binary for every platform.
    fn releasing(contents: &str, sha256: &str) -> Self {
        let sandbox = Sandbox::new();
        let release = sandbox.dir("latest/download");
        let mut sums = String::new();
        for target in [
            "x86_64-unknown-linux-musl",
            "aarch64-unknown-linux-musl",
            "x86_64-apple-darwin",
            "aarch64-apple-darwin",
        ] {
            fs::write(release.join(format!("envbro-{target}")), contents).unwrap();
            sums += &format!("{sha256}  envbro-{target}\n");
        }
        fs::write(release.join("SHA256SUMS"), sums).unwrap();
        sandbox
    }

    fn dir(&self, name: &str) -> PathBuf {
        let dir = self.root.path().join(name);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn executable(&self, name: &str, contents: &str) -> PathBuf {
        let path = self.root.path().join(name);
        self.dir(Path::new(name).parent().unwrap().to_str().unwrap());
        fs::write(&path, contents).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    /// Installs into `bin`, with `path` in front of the system's PATH.
    fn install(&self, releases_url: &str, path: &[PathBuf]) -> Assert {
        self.install_from(self.root.path(), releases_url, path)
    }

    fn install_from(&self, cwd: &Path, releases_url: &str, path: &[PathBuf]) -> Assert {
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("install.sh");
        let system = ["/usr/bin", "/bin", "/usr/sbin", "/sbin"].map(PathBuf::from);
        let path = std::env::join_paths(path.iter().chain(&system)).unwrap();
        Command::new("/bin/sh")
            .current_dir(cwd)
            .env_clear()
            .env("PATH", path)
            .env("HOME", self.root.path())
            .env("ENVBRO_INSTALL_DIR", self.dir("bin"))
            .env("ENVBRO_RELEASES_URL", releases_url)
            .write_stdin(fs::read(script).unwrap())
            .assert()
    }

    fn url(&self) -> String {
        format!("file://{}", self.root.path().display())
    }
}

/// A download can match its checksum and still not run on this machine.
#[test]
fn a_binary_that_does_not_run_keeps_the_existing_one() {
    let sandbox = Sandbox::releasing(BROKEN, BROKEN_SHA256);
    let bin = sandbox.dir("bin");
    fs::write(bin.join("envbro"), "the old one").unwrap();

    sandbox
        .install(&sandbox.url(), &[])
        .failure()
        .stderr(predicate::str::contains("does not run"));

    let left: Vec<_> = fs::read_dir(&bin)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(left, ["envbro"]);
    let contents = fs::read_to_string(bin.join("envbro")).unwrap();
    assert_eq!(contents, "the old one");
}

/// Such as one from `cargo install`, when ~/.cargo/bin comes before ~/.local/bin.
#[test]
fn names_another_envbro_that_comes_first_in_path() {
    let sandbox = Sandbox::releasing(WORKING, WORKING_SHA256);
    let other = sandbox.executable("cargo/envbro", WORKING);
    let (cargo, bin) = (sandbox.dir("cargo"), sandbox.dir("bin"));

    sandbox
        .install(&sandbox.url(), &[cargo.clone(), bin.clone()])
        .success()
        .stdout(predicate::str::contains(other.to_str().unwrap()));
    sandbox
        .install(&sandbox.url(), &[bin, cargo])
        .success()
        .stdout(predicate::str::contains(other.to_str().unwrap()).not());
}

/// The directory just installed into can be in PATH under another name.
#[test]
fn does_not_mistake_the_new_envbro_for_another_one() {
    let sandbox = Sandbox::releasing(WORKING, WORKING_SHA256);
    let bin = sandbox.dir("bin");
    let link = sandbox.root.path().join("link");
    std::os::unix::fs::symlink(&bin, &link).unwrap();
    sandbox
        .install(&sandbox.url(), &[link.clone(), bin])
        .success()
        .stdout(predicate::str::contains(link.to_str().unwrap()).not());
}

/// So can the binary itself.
#[test]
fn does_not_mistake_a_link_to_the_new_envbro_for_another_one() {
    let sandbox = Sandbox::releasing(WORKING, WORKING_SHA256);
    let (links, bin) = (sandbox.dir("links"), sandbox.dir("bin"));
    let link = links.join("envbro");
    std::os::unix::fs::symlink(bin.join("envbro"), &link).unwrap();
    sandbox
        .install(&sandbox.url(), &[links, bin])
        .success()
        .stdout(predicate::str::contains(link.to_str().unwrap()).not());
}

/// An empty PATH entry stands for the current directory, here the one installed into. Some shells
/// then find `envbro` without any directory in front, dash and busybox among them.
#[test]
fn finds_the_new_envbro_through_an_empty_path_entry() {
    let sandbox = Sandbox::releasing(WORKING, WORKING_SHA256);
    let bin = sandbox.dir("bin");
    sandbox
        .install_from(&bin, &sandbox.url(), &[PathBuf::new(), bin.clone()])
        .success()
        .stdout(predicate::str::contains("still runs").not())
        .stderr("");
}

#[test]
fn a_failed_download_is_pointed_to_cargo() {
    let sandbox = Sandbox::new();
    sandbox
        .install(&sandbox.url(), &[])
        .failure()
        .stderr(predicate::str::contains("cargo install envbro"));
}

/// URL schemes are case-insensitive, and only an http:// URL opts out of HTTPS.
#[test]
fn https_downloads_do_not_follow_redirects_to_http() {
    let sandbox = Sandbox::new();
    let log = sandbox.root.path().join("curl.log");
    sandbox.executable(
        "stubs/curl",
        &format!("#!/bin/sh\necho \"$*\" > '{}'\nexit 1\n", log.display()),
    );
    for url in ["https://example.test", "HTTPS://example.test"] {
        sandbox.install(url, &[sandbox.dir("stubs")]).failure();
        let args = fs::read_to_string(&log).unwrap();
        assert!(args.contains("--proto-redir =https"), "{url}: {args}");
    }
}
