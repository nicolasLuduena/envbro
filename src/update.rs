//! `envbro update`: replaces the running binary with the latest release, as described in
//! docs/releasing.md.
//!
//! Downloads go through the `curl` command, like in `install.sh`. That keeps a TLS stack and its
//! root certificates out of envbro, and uses the certificates and proxies of the machine.

use std::fs::{self, File};
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{bail, ensure, Context, Result};
use semver::Version;
use sha2::{Digest, Sha256};

const RELEASES_URL: &str = "https://github.com/nicolasLuduena/envbro/releases";
const SUMS: &str = "SHA256SUMS";
const MAX_SUMS_BYTES: u64 = 1_000_000;
const MAX_BINARY_BYTES: u64 = 1_000_000_000;

pub fn run() -> Result<()> {
    let current = Version::parse(env!("CARGO_PKG_VERSION"))?;
    // The real file, so that a symlink to it stays a symlink.
    let binary = std::env::current_exe()
        .and_then(fs::canonicalize)
        .context("could not find the envbro binary to update")?;

    if let Some(command) = cargo_command(&binary)? {
        println!("envbro {current} was installed with Cargo. Update it with: {command}");
        return Ok(());
    }

    let asset = asset()?;
    let mut releases = std::env::var("ENVBRO_RELEASES_URL")
        .ok()
        .filter(|url| !url.is_empty())
        .unwrap_or_else(|| RELEASES_URL.into());
    if !has_scheme(&releases) {
        // curl would use plain HTTP.
        releases.insert_str(0, "https://");
    }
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

    let dir = binary.parent().context("the binary has no directory")?;
    // Only to fail before the download, `replace` creates the file that counts.
    tempfile::tempfile_in(dir)
        .with_context(|| format!("could not write to {}, nothing was changed", dir.display()))?;

    println!("Downloading envbro {latest}");
    let downloads = private_tempdir().context("could not create a temporary directory")?;
    let (sums, download) = (downloads.path().join(SUMS), downloads.path().join(&asset));
    for (name, file, max_bytes) in [
        (SUMS, &sums, MAX_SUMS_BYTES),
        (&asset, &download, MAX_BINARY_BYTES),
    ] {
        let url = format!("{releases}/download/v{latest}/{name}");
        curl(&url, |curl| {
            curl.args(["--max-filesize", &max_bytes.to_string(), "--output"])
                .arg(file)
        })?;
    }
    verify(&download, &asset, &sums)?;
    replace(&binary, &download)?;

    println!("Updated envbro from {current} to {latest}");
    Ok(())
}

/// The command that updates `binary` if `cargo install` put it into the `bin` of some root.
fn cargo_command(binary: &Path) -> Result<Option<String>> {
    // `binary` has no symlinks left in it. If a root's `bin` is one, only these other places can
    // still lead to that root.
    let path = std::env::var_os("PATH").unwrap_or_default();
    // The parent of a bare `bin` would be an empty path, which can't be resolved.
    let bins = std::env::split_paths(&path).filter(|dir| dir.is_absolute());
    let roots = ["CARGO_INSTALL_ROOT", "CARGO_HOME"]
        .into_iter()
        .filter_map(std::env::var_os)
        .filter(|root| !root.is_empty())
        .map(PathBuf::from)
        .chain(dirs::home_dir().map(|home| home.join(".cargo")))
        .chain(bins.filter_map(|bin| Some(bin.parent()?.to_path_buf())))
        .chain(binary.ancestors().nth(2).map(Path::to_path_buf));

    let name = format!("envbro{}", std::env::consts::EXE_SUFFIX);
    for root in roots {
        let installed = fs::canonicalize(root.join("bin").join(&name));
        if !installed.is_ok_and(|installed| installed == binary) || !tracks_envbro(&root)? {
            continue;
        }
        let mut command = "cargo install envbro".to_string();
        // Always with the root, because Cargo's configuration can set another default. Left out
        // only if printing it would change it, or could control the terminal.
        let root = fs::canonicalize(root)?;
        if let Some(root) = root
            .to_str()
            .filter(|root| !root.contains(char::is_control))
        {
            command += &format!(" --root '{}'", root.replace('\'', r"'\''"));
        }
        return Ok(Some(command));
    }
    Ok(None)
}

/// Whether Cargo installed envbro into `root`. It records that in `<root>/.crates.toml`, with
/// lines like `"envbro 0.1.0 (<source>)" = ["envbro"]`.
fn tracks_envbro(root: &Path) -> Result<bool> {
    let records = root.join(".crates.toml");
    match fs::read_to_string(&records) {
        Ok(records) => Ok(records.lines().any(|line| line.starts_with("\"envbro "))),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e).with_context(|| format!("could not read {}", records.display())),
    }
}

/// The release file for this machine, which can differ from the target envbro was compiled for.
fn asset() -> Result<String> {
    use std::env::consts::{ARCH, OS};
    let target = match (OS, ARCH) {
        ("linux", "x86_64") => "x86_64-unknown-linux-musl",
        ("linux", "aarch64") => "aarch64-unknown-linux-musl",
        ("macos", "x86_64") => "x86_64-apple-darwin",
        ("macos", "aarch64") => "aarch64-apple-darwin",
        _ => bail!(
            "there is no prebuilt envbro for {OS} on {ARCH}. With Rust installed, build it with: \
             cargo install envbro"
        ),
    };
    Ok(format!("envbro-{target}"))
}

/// A directory that no other user can use, whatever the umask. Someone who can write to it could
/// swap the binary together with its checksum.
fn private_tempdir() -> io::Result<tempfile::TempDir> {
    let mut builder = tempfile::Builder::new();
    #[cfg(unix)]
    builder.permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700));
    builder.tempdir()
}

/// Whether `url` starts with a scheme. A `://` further on, as in `example.com/https://…`, is part of
/// the path.
fn has_scheme(url: &str) -> bool {
    let is_scheme_char = |c: char| c.is_ascii_alphanumeric() || "+.-".contains(c);
    url.split_once("://")
        .is_some_and(|(scheme, _)| !scheme.is_empty() && scheme.chars().all(is_scheme_char))
}

/// Reads the version from where `<releases>/latest` redirects to: `<releases>/tag/v<version>`, or
/// `<releases>` while there is no release.
fn latest_version(releases: &str) -> Result<Version> {
    let url = curl(&format!("{releases}/latest"), |curl| {
        curl.args(["--head", "--output", "/dev/null"])
            .args(["--write-out", "%{url_effective}"])
    })?;
    let page = url.split(['?', '#']).next().unwrap_or_default();
    page.rsplit_once("/releases/tag/v")
        .and_then(|(_, version)| Version::parse(version).ok())
        .with_context(|| {
            let url = printable(&url);
            format!("could not find a released version, {releases}/latest leads to {url}")
        })
}

/// Requests `url` with the options that `configure` adds, and returns what curl printed.
///
/// Only uses options that curl 7.29 has, the version in CentOS 7.
fn curl(url: &str, configure: impl FnOnce(&mut Command) -> &mut Command) -> Result<String> {
    let mut command = Command::new("curl");
    command
        .args(["-fsSL", "--globoff"])
        // Give up on a server that stays below 1000 bytes per second for 30 seconds.
        .args(["--connect-timeout", "30"])
        .args(["--speed-limit", "1000", "--speed-time", "30"]);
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
        bail!("could not download {url}: {}", printable(error.trim()));
    }
    Ok(String::from_utf8(output.stdout)?)
}

/// `text` without control characters, for what a server can put in it. Old versions of curl pass
/// those on, and they could control the terminal.
fn printable(text: &str) -> String {
    text.chars()
        .filter(|c| *c == '\n' || !c.is_control())
        .collect()
}

/// Checks `file` against the line for `asset` in the checksum file `sums`.
fn verify(file: &Path, asset: &str, sums: &Path) -> Result<()> {
    let cannot_read = "could not read the checksum file";
    // Before 8.4, curl only applies its limit to a size that the server declares.
    ensure!(
        fs::metadata(sums).context(cannot_read)?.len() <= MAX_SUMS_BYTES,
        "{SUMS} is too large, nothing was changed"
    );
    let sums = fs::read_to_string(sums).context(cannot_read)?;
    let mut hashes = sums
        .lines()
        .filter_map(|line| line.split_once("  "))
        .filter_map(|(hash, name)| (name == asset).then_some(hash));
    let expected = match (hashes.next(), hashes.next()) {
        (Some(hash), None) if hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()) => {
            hash
        }
        (None, _) => bail!("the release has no checksum for {asset}, nothing was changed"),
        _ => bail!("the release has no valid checksum for {asset}, nothing was changed"),
    };
    let mut hasher = Sha256::new();
    File::open(file)
        .and_then(|mut file| io::copy(&mut file, &mut hasher))
        .with_context(|| format!("could not read the downloaded {asset}"))?;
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
    let permissions = fs::metadata(binary)
        .with_context(|| format!("could not read {}", binary.display()))?
        .permissions();
    staged.as_file().set_permissions(permissions)?;
    // Otherwise a power cut could leave the new name with none of its contents.
    staged.as_file().sync_all().with_context(cannot_write)?;

    // Closed first, because a file open for writing can't be run.
    let staged = staged.into_temp_path();
    let runs = Command::new(&staged)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success());
    ensure!(
        runs,
        "the new envbro does not run on this machine, nothing was changed"
    );
    staged.persist(binary).with_context(cannot_write)?;
    Ok(())
}
