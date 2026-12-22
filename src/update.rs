//! `envbro update`: replaces the running binary with the latest release, as described in
//! docs/releasing.md.
//!
//! Downloads go through the `curl` command, like in `install.sh`. That keeps a TLS stack and its
//! root certificates out of envbro, and uses the certificates and proxies of the machine.

use std::fs::{self, File};
use std::io::{self, ErrorKind};
use std::path::Path;
use std::process::{Command, Stdio};

use anyhow::{bail, ensure, Context, Result};
use semver::Version;
use sha2::{Digest, Sha256};

const RELEASES_URL: &str = "https://github.com/nicolasLuduena/envbro/releases";
const SUMS: &str = "SHA256SUMS";

pub fn run() -> Result<()> {
    let current = Version::parse(env!("CARGO_PKG_VERSION"))?;
    // The real file, so that a symlink to it stays a symlink.
    let binary = std::env::current_exe()
        .and_then(fs::canonicalize)
        .context("could not find the envbro binary to update")?;

    if installed_by_cargo(&binary)? {
        println!("envbro {current} was installed with Cargo. Update it with: cargo install envbro");
        return Ok(());
    }

    let asset = asset()?;
    let releases = std::env::var("ENVBRO_RELEASES_URL")
        .ok()
        .filter(|url| !url.is_empty())
        .unwrap_or_else(|| RELEASES_URL.into());
    let releases = releases.trim_end_matches('/');

    let latest = latest_version(releases)?;
    if latest == current {
        println!("envbro {current} is already up to date");
        return Ok(());
    }
    if latest < current {
        println!("envbro {current} is newer than the latest release, {latest}");
        return Ok(());
    }

    println!("Downloading envbro {latest}");
    let downloads = tempfile::tempdir().context("could not create a temporary directory")?;
    let (sums, download) = (downloads.path().join(SUMS), downloads.path().join(&asset));
    for (name, file) in [(SUMS, &sums), (&asset, &download)] {
        let url = format!("{releases}/download/v{latest}/{name}");
        curl(&url, |curl| curl.arg("--output").arg(file))?;
    }
    verify(&download, &asset, &sums)?;
    replace(&binary, &download)?;

    println!("Updated envbro from {current} to {latest}");
    Ok(())
}

/// Whether `cargo install` put `binary` there. It records what it installs into `<root>/bin` in
/// `<root>/.crates.toml`, with lines like `"envbro 0.1.0 (<source>)" = ["envbro"]`.
fn installed_by_cargo(binary: &Path) -> Result<bool> {
    let Some(bin) = binary.parent().filter(|dir| dir.ends_with("bin")) else {
        return Ok(false);
    };
    let records = bin.with_file_name(".crates.toml");
    match fs::read_to_string(&records) {
        Ok(records) => Ok(records.lines().any(|line| line.starts_with("\"envbro "))),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e).with_context(|| format!("could not read {}", records.display())),
    }
}

/// The release file for this machine, which can differ from the target envbro was compiled for.
fn asset() -> Result<String> {
    use std::env::consts::{ARCH, OS};
    let platform = match OS {
        "linux" => "unknown-linux-musl",
        "macos" => "apple-darwin",
        _ => "",
    };
    ensure!(
        !platform.is_empty() && matches!(ARCH, "x86_64" | "aarch64"),
        "there is no prebuilt envbro for {OS} on {ARCH}. With Rust installed, build it with: \
         cargo install envbro"
    );
    Ok(format!("envbro-{ARCH}-{platform}"))
}

/// Reads the version from where `<releases>/latest` redirects to: `<releases>/tag/v<version>`, or
/// `<releases>` while there is no release.
fn latest_version(releases: &str) -> Result<Version> {
    let url = curl(&format!("{releases}/latest"), |curl| {
        curl.args(["--head", "--output", "/dev/null"])
            .args(["--write-out", "%{url_effective}"])
    })?;
    url.rsplit_once("/releases/tag/v")
        .and_then(|(_, version)| Version::parse(version).ok())
        .with_context(|| {
            format!("could not find a released version, {releases}/latest leads to {url}")
        })
}

/// Requests `url` with the options that `configure` adds, and returns what curl printed.
fn curl(url: &str, configure: impl FnOnce(&mut Command) -> &mut Command) -> Result<String> {
    let mut command = Command::new("curl");
    command.args(["-fsSL", "--globoff", "--retry", "3"]);
    if !url.to_ascii_lowercase().starts_with("http:") {
        // Never follow a redirect to plain HTTP.
        command.args(["--proto-redir", "=https"]);
    }
    let output = configure(&mut command)
        .args(["--url", url])
        .stdin(Stdio::null())
        .output()
        .context("could not run curl, which `envbro update` needs to download")?;
    if !output.status.success() {
        let error = String::from_utf8_lossy(&output.stderr);
        bail!("could not download {url}: {}", error.trim());
    }
    Ok(String::from_utf8(output.stdout)?)
}

/// Checks `file` against the line for `asset` in the checksum file `sums`.
fn verify(file: &Path, asset: &str, sums: &Path) -> Result<()> {
    let sums = fs::read_to_string(sums).context("could not read the checksum file")?;
    let expected = sums
        .lines()
        .filter_map(|line| line.split_once("  "))
        .find_map(|(hash, name)| (name == asset).then_some(hash))
        .with_context(|| format!("the release has no checksum for {asset}, nothing was changed"))?;
    let mut hasher = Sha256::new();
    io::copy(&mut File::open(file)?, &mut hasher)?;
    let actual = format!("{:x}", hasher.finalize());
    ensure!(
        actual == expected,
        "{asset} does not match its checksum, nothing was changed (expected {expected}, got {actual})"
    );
    Ok(())
}

/// Puts a copy of `new` in the place of `binary` with a rename, so there is always a whole binary.
fn replace(binary: &Path, new: &Path) -> Result<()> {
    let dir = binary.parent().context("the binary has no directory")?;
    let cannot_write = || format!("could not write to {}, nothing was changed", dir.display());

    let mut staged = tempfile::Builder::new()
        .prefix(".envbro.")
        .tempfile_in(dir)
        .with_context(cannot_write)?;
    io::copy(&mut File::open(new)?, &mut staged).with_context(cannot_write)?;
    let permissions = fs::metadata(binary)?.permissions();
    staged.as_file().set_permissions(permissions)?;
    // Otherwise a power cut could leave the new name with none of its contents.
    staged.as_file().sync_all().with_context(cannot_write)?;

    // Closed first, because a file open for writing can't be run.
    let staged = staged.into_temp_path();
    let runs = Command::new(&staged)
        .arg("--version")
        .stdin(Stdio::null())
        .output()
        .is_ok_and(|output| output.status.success());
    ensure!(
        runs,
        "the new envbro does not run on this machine, nothing was changed"
    );
    staged.persist(binary).with_context(cannot_write)?;
    Ok(())
}
