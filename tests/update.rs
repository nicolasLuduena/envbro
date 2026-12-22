//! Acceptance tests for `envbro update` (ticket #22).
//!
//! Each test copies the built binary into a throwaway machine and updates that copy from a fake
//! releases server on 127.0.0.1, which answers and redirects like GitHub (see docs/releasing.md).
//!
//! Public contract pinned here:
//!
//! * `ENVBRO_RELEASES_URL` is the base URL, as in `install.sh`. Plain `http://` has to work.
//! * Exit code 0 and a message on stdout: updated, nothing newer to install, or installed by cargo.
//! * Any other outcome exits non-zero, says why on stderr and changes no file.
//! * An update replaces the real file behind the running `envbro` and changes no other file.
//! * Installed by cargo means that the running binary is `<root>/bin/envbro` and that cargo's
//!   records in `<root>` list the `envbro` package.
#![cfg(unix)]

use std::collections::{BTreeMap, HashMap};
use std::env::consts::{ARCH, OS};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use assert_cmd::Command;
use tempfile::TempDir;

const CURRENT: &str = env!("CARGO_PKG_VERSION");
const TARGETS: [&str; 4] = [
    "x86_64-unknown-linux-musl",
    "aarch64-unknown-linux-musl",
    "x86_64-apple-darwin",
    "aarch64-apple-darwin",
];
const SUMS: &str = "SHA256SUMS";
const CARGO_COMMAND: &str = "cargo install envbro";
const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";
const SYSTEM_DIRS: [&str; 4] = ["/usr/bin", "/bin", "/usr/sbin", "/sbin"];
const TIMEOUT: Duration = Duration::from_secs(120);

// ---------------------------------------------------------------------------------------------
// Versions
// ---------------------------------------------------------------------------------------------

/// Major, minor and patch of the binary under test.
fn current() -> [u64; 3] {
    let core = CURRENT.split(['-', '+']).next().unwrap();
    let numbers: Vec<u64> = core.split('.').map(|n| n.parse().unwrap()).collect();
    numbers.try_into().unwrap()
}

fn version([major, minor, patch]: [u64; 3]) -> String {
    format!("{major}.{minor}.{patch}")
}

/// The next minor version.
fn newer() -> String {
    let [major, minor, _] = current();
    version([major, minor + 1, 0])
}

// ---------------------------------------------------------------------------------------------
// Fake releases
// ---------------------------------------------------------------------------------------------

fn asset(target: &str) -> String {
    format!("envbro-{target}")
}

/// The release file for the machine running the tests.
fn own_asset() -> String {
    match OS {
        "linux" => asset(&format!("{ARCH}-unknown-linux-musl")),
        "macos" => asset(&format!("{ARCH}-apple-darwin")),
        _ => panic!("there are no release files for {OS}"),
    }
}

/// A runnable stand-in for a release binary, different for every version and asset. The bytes
/// after `exit` never run, they are there to catch an updater that mangles binary data.
fn fake_binary(version: &str, asset: &str) -> Vec<u8> {
    let mut contents = format!("#!/bin/sh\n# {asset}\necho 'envbro {version}'\nexit 0\n");
    contents.extend(std::iter::repeat_n(' ', 4096));
    let mut contents = contents.into_bytes();
    contents.extend((0..=255u8).cycle().take(100_000));
    contents
}

fn sha256_command() -> Command {
    let find = |name: &str| {
        let mut paths = SYSTEM_DIRS.iter().map(|dir| Path::new(dir).join(name));
        paths.find(|path| path.exists())
    };
    if let Some(tool) = find("sha256sum") {
        return Command::new(tool);
    }
    let mut command = Command::new(find("shasum").expect("sha256sum or shasum is needed"));
    command.args(["-a", "256"]);
    command
}

fn sha256(mut command: Command) -> String {
    let output = command.timeout(TIMEOUT).output().unwrap();
    let hash = String::from_utf8(output.stdout).unwrap()[..64].to_string();
    assert!(hash.bytes().all(|b| b.is_ascii_hexdigit()), "{hash}");
    hash
}

fn sha256_of_file(path: &Path) -> String {
    let mut command = sha256_command();
    command.arg(path);
    sha256(command)
}

fn sums_line(contents: &[u8], name: &str) -> String {
    let mut command = sha256_command();
    command.write_stdin(contents);
    format!("{}  {name}\n", sha256(command))
}

#[derive(Clone)]
enum Reply {
    File(Vec<u8>),
    /// Promises the whole file, then drops the connection halfway through.
    CutShort(Vec<u8>),
    /// Promises the whole file, sends half of it and then nothing for a while.
    Stalled(Vec<u8>),
    /// To another path on the same server.
    Redirect(String),
}

fn html(text: &str) -> Reply {
    Reply::File(format!("<!DOCTYPE html>\n<html><body>{text}</body></html>\n").into_bytes())
}

#[derive(Clone)]
struct Release {
    version: String,
    files: BTreeMap<String, Reply>,
    sums: String,
}

impl Release {
    /// A complete, valid release.
    fn new(version: &str) -> Self {
        let mut release = Release {
            version: version.to_string(),
            files: BTreeMap::new(),
            sums: String::new(),
        };
        for name in TARGETS.map(asset) {
            let contents = fake_binary(version, &name);
            release.sums += &sums_line(&contents, &name);
            release.files.insert(name, Reply::File(contents));
        }
        let sums = release.sums.clone();
        release.with_sums(sums)
    }

    fn with(mut self, name: &str, reply: Reply) -> Self {
        self.files.insert(name.to_string(), reply);
        self
    }

    fn with_sums(self, sums: impl Into<String>) -> Self {
        self.with(SUMS, Reply::File(sums.into().into_bytes()))
    }

    fn without(mut self, name: &str) -> Self {
        self.files.remove(name).expect("no such file in release");
        self
    }

    fn own_binary(&self) -> Vec<u8> {
        fake_binary(&self.version, &own_asset())
    }

    /// The checksum file without the line for this machine's binary.
    fn sums_of_others(&self) -> String {
        let name = own_asset();
        let lines = self.sums.split_inclusive('\n');
        lines
            .filter(|line| !line.trim_end().ends_with(&name))
            .collect()
    }

    /// This machine's binary was swapped after its checksum was published.
    fn tampered(version: &str) -> Self {
        let mut contents = fake_binary(version, &own_asset());
        *contents.last_mut().unwrap() ^= 1;
        Release::new(version).with(&own_asset(), Reply::File(contents))
    }
}

type Routes = HashMap<String, Reply>;

/// Lays releases out as GitHub does. The last one is the latest.
fn routes(releases: &[Release]) -> Routes {
    let mut routes = Routes::from([("/releases".to_string(), html("Releases"))]);
    let mut redirect = |from: String, to: String| routes.insert(from, Reply::Redirect(to));
    match releases.last() {
        None => {
            redirect("/releases/latest".into(), "/releases".into());
        }
        Some(Release { version, .. }) => {
            redirect(
                "/releases/latest".into(),
                format!("/releases/tag/v{version}"),
            );
            for name in TARGETS.map(asset).iter().map(String::as_str).chain([SUMS]) {
                redirect(
                    format!("/releases/latest/download/{name}"),
                    format!("/releases/download/v{version}/{name}"),
                );
            }
        }
    }
    for Release { version, files, .. } in releases {
        routes.insert(format!("/releases/tag/v{version}"), html(version));
        for (name, reply) in files {
            let storage = format!("/storage/v{version}/{name}");
            routes.insert(
                format!("/releases/download/v{version}/{name}"),
                Reply::Redirect(storage.clone()),
            );
            routes.insert(storage, reply.clone());
        }
    }
    routes
}

/// Answers until the test process ends.
struct Server {
    url: String,
    requests: Arc<Mutex<Vec<String>>>,
}

impl Server {
    fn new(releases: &[Release]) -> Self {
        Server::with_routes(routes(releases))
    }

    /// Any path not in `routes` is a 404 with an HTML body.
    fn with_routes(routes: Routes) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let server = Server {
            url: format!("{origin}/releases"),
            requests: Arc::default(),
        };
        let requests = server.requests.clone();
        let shared = Arc::new((origin, routes));
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let (requests, shared) = (requests.clone(), shared.clone());
                // A client hanging up early is its own business.
                thread::spawn(move || drop(answer(stream, &shared.0, &shared.1, &requests)));
            }
        });
        server
    }

    fn requests(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }
}

fn answer(
    mut stream: TcpStream,
    origin: &str,
    routes: &Routes,
    requests: &Mutex<Vec<String>>,
) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    let mut request = Vec::new();
    let mut chunk = [0; 1024];
    while !request.windows(4).any(|w| w == b"\r\n\r\n") && request.len() < 64 * 1024 {
        match stream.read(&mut chunk)? {
            0 => break,
            n => request.extend(&chunk[..n]),
        }
    }
    let request = String::from_utf8_lossy(&request).into_owned();
    let mut words = request.split_whitespace();
    let method = words.next().unwrap_or_default();
    let path = words.next().unwrap_or_default();
    requests.lock().unwrap().push(format!("{method} {path}"));

    let not_found = html("Not Found");
    let (status, reply) = match routes.get(path) {
        Some(reply @ Reply::Redirect(_)) => ("302 Found", reply),
        Some(reply) => ("200 OK", reply),
        None => ("404 Not Found", &not_found),
    };
    let (location, body, sent) = match reply {
        Reply::File(body) => (String::new(), &body[..], body.len()),
        Reply::CutShort(body) | Reply::Stalled(body) => (String::new(), &body[..], body.len() / 2),
        Reply::Redirect(to) => (format!("Location: {origin}{to}\r\n"), &[][..], 0),
    };
    write!(
        stream,
        "HTTP/1.1 {status}\r\n{location}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )?;
    if method != "HEAD" {
        stream.write_all(&body[..sent])?;
        stream.flush()?;
        if let Reply::Stalled(_) = reply {
            // Returns when the client hangs up, or at the read timeout.
            let _ = stream.read(&mut chunk)?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Fake machine
// ---------------------------------------------------------------------------------------------

/// Path, mode and hash of every file under a directory. Links have their target for a hash.
type Snapshot = BTreeMap<PathBuf, (u32, String)>;

fn snapshot(dir: &Path) -> Snapshot {
    let mut files = Snapshot::new();
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let metadata = fs::symlink_metadata(&path).unwrap();
        if metadata.is_dir() {
            files.extend(snapshot(&path));
            continue;
        }
        let contents = if metadata.is_symlink() {
            fs::read_link(&path).unwrap().display().to_string()
        } else {
            sha256_of_file(&path)
        };
        files.insert(path, (metadata.mode(), contents));
    }
    files
}

struct Outcome {
    success: bool,
    stdout: String,
    stderr: String,
}

impl std::fmt::Display for Outcome {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "stdout:\n{}\nstderr:\n{}", self.stdout, self.stderr)
    }
}

struct Machine {
    root: TempDir,
    vars: Vec<(&'static str, String)>,
}

impl Machine {
    fn new() -> Self {
        // Not in /tmp, which can be in memory: the debug build of envbro is big.
        let root = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        for dir in ["home", "cwd", "tmp"] {
            fs::create_dir(root.path().join(dir)).unwrap();
        }
        Machine { root, vars: vec![] }
    }

    fn path(&self, path: &str) -> PathBuf {
        self.root.path().join(path)
    }

    /// Copies envbro to `path`. The copy is made by a child process: if this process held the
    /// file open for writing, a test forking on another thread could inherit the descriptor and
    /// make running it fail with "text file busy".
    fn install(&self, path: &str) -> PathBuf {
        let binary = self.path(path);
        fs::create_dir_all(binary.parent().unwrap()).unwrap();
        Command::new("/bin/sh")
            .args(["-c", "cp \"$1\" \"$2\" && chmod 755 \"$2\"", "sh"])
            .arg(env!("CARGO_BIN_EXE_envbro"))
            .arg(&binary)
            .timeout(TIMEOUT)
            .assert()
            .success();
        binary
    }

    /// Where `install.sh` puts envbro.
    fn install_default(&self) -> PathBuf {
        self.install("home/.local/bin/envbro")
    }

    /// Leaves the records of `cargo install --root <root>` for these packages, each with a binary
    /// of the same name.
    fn cargo_records(&self, root: &str, packages: &[(&str, &str, &str)]) {
        let mut toml = "[v1]\n".to_string();
        let mut json = Vec::new();
        for (name, version, source) in packages {
            let id = format!("{name} {version} ({source})");
            toml += &format!("\"{id}\" = [\"{name}\"]\n");
            json.push(format!(
                r#""{id}":{{"version_req":null,"bins":["{name}"],"features":[],"all_features":false,"no_default_features":false,"profile":"release","target":"{ARCH}-unknown-linux-gnu","rustc":"rustc 1.96.0 (ac68faa20 2026-05-25)\nbinary: rustc\n"}}"#
            ));
        }
        let root = self.path(root);
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join(".crates.toml"), toml).unwrap();
        let json = format!(r#"{{"installs":{{{}}}}}"#, json.join(","));
        fs::write(root.join(".crates2.json"), json).unwrap();
    }

    fn run(&self, binary: &Path, releases_url: &str, args: &[&str]) -> Outcome {
        self.run_for(TIMEOUT, binary, releases_url, args)
    }

    fn run_for(&self, limit: Duration, binary: &Path, url: &str, args: &[&str]) -> Outcome {
        self.feed(limit, binary, url, args, "")
    }

    /// Runs `binary` with `input` on stdin.
    fn feed(
        &self,
        limit: Duration,
        binary: &Path,
        url: &str,
        args: &[&str],
        input: &str,
    ) -> Outcome {
        let dir = binary.parent().unwrap().to_path_buf();
        let path = std::iter::once(dir).chain(SYSTEM_DIRS.map(PathBuf::from));
        let output = Command::new(binary)
            .args(args)
            .current_dir(self.path("cwd"))
            .env_clear()
            .env("PATH", std::env::join_paths(path).unwrap())
            .env("HOME", self.path("home"))
            .env("TMPDIR", self.path("tmp"))
            .env("ENVBRO_ROOT", self.path("vault"))
            .env("ENVBRO_RELEASES_URL", url)
            // The fake server speaks plain HTTP, so this only stops requests to the real network.
            .env("https_proxy", "http://127.0.0.1:9")
            .env("HTTPS_PROXY", "http://127.0.0.1:9")
            .envs(self.vars.iter().map(|(name, value)| (name, value)))
            .write_stdin(input)
            .timeout(limit)
            .output()
            .unwrap();
        Outcome {
            success: output.status.success(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        }
    }

    /// Checks the value of a key in `project/dev`. `envbro run` masks values in what a command prints,
    /// so the command compares it, also with a wrong one to show that it does.
    #[track_caller]
    fn assert_value(&self, binary: &Path, releases_url: &str, key: &str, value: &str) {
        let script =
            format!("if [ \"${key}\" = \"$1\" ]; then echo same; else echo different; exit 1; fi");
        let run = ["run", "project/dev", "--", "sh", "-c", &script, "sh"];
        let compare = |with: &str| self.run(binary, releases_url, &[&run[..], &[with]].concat());
        let right = compare(value);
        assert!(right.success, "{key} has another value\n{right}");
        assert_eq!(right.stdout, "same\n", "{right}");
        let wrong = compare(&format!("not {value}"));
        assert!(!wrong.success, "{key} has any value\n{wrong}");
        assert_eq!(wrong.stdout, "different\n", "{wrong}");
    }

    #[track_caller]
    fn update(&self, binary: &Path, releases_url: &str) -> Outcome {
        let outcome = self.run(binary, releases_url, &["update"]);
        assert_command_exists(&outcome);
        outcome
    }

    #[track_caller]
    fn assert_unchanged_since(&self, before: &Snapshot, outcome: &Outcome) {
        let after = snapshot(self.root.path());
        assert!(
            *before == after,
            "files changed\nbefore: {before:#?}\nafter: {after:#?}\n{outcome}"
        );
    }

    /// Runs `binary update` expecting it to install `version`: the real file at `binary` becomes
    /// the release binary for this machine, and no other file is changed, added or left behind.
    #[track_caller]
    fn updates_to(&self, version: &str, binary: &Path, releases_url: &str) -> Outcome {
        let real = fs::canonicalize(binary).unwrap();
        let root = fs::canonicalize(self.root.path()).unwrap();
        let mut expected = snapshot(&root);
        let outcome = self.update(binary, releases_url);
        assert!(outcome.success, "the update failed\n{outcome}");
        for expected in [CURRENT, version] {
            assert!(
                outcome.stdout.contains(expected),
                "stdout does not mention {expected}\n{outcome}"
            );
        }

        let mode = fs::metadata(&real).unwrap().mode();
        assert_eq!(mode & 0o111, 0o111, "not executable by all: {mode:o}");
        assert!(
            fs::read(&real).unwrap() == fake_binary(version, &own_asset()),
            "{} is not {} {version}",
            real.display(),
            own_asset()
        );
        assert_eq!(version_of(binary), format!("envbro {version}"));

        let mut after = snapshot(&root);
        expected.remove(&real);
        after.remove(&real);
        assert!(
            expected == after,
            "more than the binary changed\nbefore: {expected:#?}\nafter: {after:#?}\n{outcome}"
        );
        outcome
    }

    /// Runs `binary update` expecting success without any change.
    #[track_caller]
    fn keeps(&self, binary: &Path, releases_url: &str) -> Outcome {
        let before = snapshot(self.root.path());
        let inode = fs::metadata(binary).unwrap().ino();
        let outcome = self.update(binary, releases_url);
        assert!(outcome.success, "the update failed\n{outcome}");
        assert!(!outcome.stdout.trim().is_empty(), "nothing on stdout");
        self.assert_unchanged_since(&before, &outcome);
        assert_eq!(fs::metadata(binary).unwrap().ino(), inode, "was replaced");
        outcome
    }

    /// Runs `binary update` expecting it to fail, say why, change nothing and leave nothing
    /// behind.
    #[track_caller]
    fn refuses(&self, binary: &Path, releases_url: &str) -> Outcome {
        let before = snapshot(self.root.path());
        let outcome = self.update(binary, releases_url);
        self.assert_refused(binary, &before, &outcome);
        outcome
    }

    #[track_caller]
    fn assert_refused(&self, binary: &Path, before: &Snapshot, outcome: &Outcome) {
        assert!(!outcome.success, "should have failed\n{outcome}");
        assert!(!outcome.stderr.trim().is_empty(), "no error on stderr");
        self.assert_unchanged_since(before, outcome);
        assert_eq!(version_of(binary), format!("envbro {CURRENT}"));
    }
}

/// Without this, tests expecting a failure would pass while there is no `update` at all.
#[track_caller]
fn assert_command_exists(outcome: &Outcome) {
    assert!(
        !outcome.stderr.contains("unrecognized subcommand"),
        "envbro has no `update` command\n{outcome}"
    );
}

#[track_caller]
fn version_of(binary: &Path) -> String {
    let output = Command::new(binary)
        .arg("--version")
        .timeout(TIMEOUT)
        .output()
        .unwrap();
    assert!(output.status.success());
    String::from_utf8(output.stdout).unwrap().trim().to_string()
}

// ---------------------------------------------------------------------------------------------
// Updating
// ---------------------------------------------------------------------------------------------

#[test]
fn installs_the_latest_release_and_prints_both_versions() {
    let machine = Machine::new();
    let binary = machine.install_default();
    let server = Server::new(&[Release::new(CURRENT), Release::new(&newer())]);
    machine.updates_to(&newer(), &binary, &server.url);
}

/// Every component is compared, as a number: 0.10.0 is newer than 0.9.0.
#[test]
fn compares_versions_numerically() {
    // The next number that sorts before `n` as text, unless `n` starts with 1.
    let next_power_of_ten = |n: u64| 10u64.pow(n.checked_ilog10().unwrap_or(0) + 1);
    let [major, minor, patch] = current();
    for latest in [
        [major, minor, patch + 1],
        [major, minor, next_power_of_ten(patch)],
        [major, next_power_of_ten(minor), 0],
        [major + 1, 0, 0],
        [next_power_of_ten(major), 0, 0],
    ] {
        let latest = version(latest);
        let machine = Machine::new();
        let binary = machine.install_default();
        let server = Server::new(&[Release::new(&latest)]);
        machine.updates_to(&latest, &binary, &server.url);
    }
}

/// Whoever looks at any moment, such as after a crash, finds the whole old binary or the whole new
/// one, and a running envbro keeps the old one.
#[test]
fn replaces_the_binary_atomically() {
    let machine = Machine::new();
    let binary = machine.install_default();
    let old = machine.path("old-envbro");
    fs::hard_link(&binary, &old).unwrap();
    let sizes = [
        fs::metadata(&binary).unwrap().len(),
        fake_binary(&newer(), &own_asset()).len() as u64,
    ];
    let server = Server::new(&[Release::new(&newer())]);

    let done = AtomicBool::new(false);
    thread::scope(|scope| {
        let watcher = scope.spawn(|| {
            let start = Instant::now();
            while !done.load(Ordering::Relaxed) && start.elapsed() < TIMEOUT {
                let metadata = fs::metadata(&binary).map_err(|e| e.to_string())?;
                let (size, mode) = (metadata.len(), metadata.mode());
                if !sizes.contains(&size) || mode & 0o111 != 0o111 {
                    return Err(format!("{size} bytes, mode {mode:o}"));
                }
            }
            Ok(())
        });
        let outcome = machine.run(&binary, &server.url, &["update"]);
        done.store(true, Ordering::Relaxed);
        assert_command_exists(&outcome);
        assert!(outcome.success, "{outcome}");
        assert_eq!(watcher.join().unwrap(), Ok(()), "seen during the update");
    });
    assert_eq!(version_of(&binary), format!("envbro {}", newer()));
    assert_eq!(version_of(&old), format!("envbro {CURRENT}"));
}

#[test]
fn updates_the_file_behind_a_symlink() {
    for target in ["../../tools/envbro", "{root}/home/tools/envbro"] {
        let machine = Machine::new();
        let real = machine.install("home/tools/envbro");
        let link = machine.path("home/.local/bin/envbro");
        let target = target.replace("{root}", machine.root.path().to_str().unwrap());
        fs::create_dir_all(link.parent().unwrap()).unwrap();
        symlink(&target, &link).unwrap();

        let server = Server::new(&[Release::new(&newer())]);
        machine.updates_to(&newer(), &link, &server.url);
        assert_eq!(fs::read_link(&link).unwrap(), Path::new(&target));
        assert_eq!(version_of(&real), format!("envbro {}", newer()));
    }
}

#[test]
fn the_path_to_the_binary_may_contain_spaces_and_quotes() {
    let machine = Machine::new();
    let binary = machine.install("home/my  own $tools/it's \"here\"/envbro");
    let server = Server::new(&[Release::new(&newer())]);
    machine.updates_to(&newer(), &binary, &server.url);
}

/// `install.sh` accepts it too.
#[test]
fn the_releases_url_may_end_with_a_slash() {
    let machine = Machine::new();
    let binary = machine.install_default();
    let server = Server::new(&[Release::new(&newer())]);
    machine.updates_to(&newer(), &binary, &format!("{}/", server.url));
}

/// The checksum file may list more than the binaries, such as signatures.
#[test]
fn checksums_of_similarly_named_files_are_ignored() {
    let name = own_asset();
    let release = Release::new(&newer());
    let sums = [
        sums_line(b"a signature", &format!("{name}.sig")),
        sums_line(b"a debug build", &format!("debug-{name}")),
        release.sums.clone(),
        sums_line(b"an archive", &format!("{name}.tar.gz")),
    ]
    .concat();
    let machine = Machine::new();
    let binary = machine.install_default();
    let server = Server::new(&[release.with_sums(sums)]);
    machine.updates_to(&newer(), &binary, &server.url);
}

// ---------------------------------------------------------------------------------------------
// Nothing to update
// ---------------------------------------------------------------------------------------------

#[test]
fn says_so_when_already_up_to_date() {
    let machine = Machine::new();
    let binary = machine.install_default();
    let server = Server::new(&[Release::new(CURRENT)]);
    let outcome = machine.keeps(&binary, &server.url);
    let stdout = outcome.stdout.to_lowercase();
    assert!(
        ["up to date", "up-to-date", "latest"]
            .iter()
            .any(|words| stdout.contains(words)),
        "{outcome}"
    );
    assert!(!server.requests().is_empty(), "did not ask the server");
}

#[test]
fn never_downgrades() {
    let numbers = current();
    // `-0` is the lowest prerelease there is.
    let mut older = vec![format!("{}-0", version(numbers))];
    for i in 0..3 {
        if numbers[i] > 0 {
            let mut lower = numbers;
            lower[i] -= 1;
            lower[i + 1..].fill(999);
            older.push(version(lower));
        }
    }
    for latest in older {
        let machine = Machine::new();
        let binary = machine.install_default();
        let server = Server::new(&[Release::new(&latest)]);
        machine.keeps(&binary, &server.url);
    }
}

// ---------------------------------------------------------------------------------------------
// Installed with cargo
// ---------------------------------------------------------------------------------------------

#[track_caller]
fn assert_left_to_cargo(machine: &Machine, binary: &Path) {
    let server = Server::new(&[Release::new(&newer())]);
    let outcome = machine.keeps(binary, &server.url);
    assert!(outcome.stdout.contains(CARGO_COMMAND), "{outcome}");
}

/// With `--root`, `CARGO_HOME` and `CARGO_INSTALL_ROOT` the directory can be any, and nothing in
/// the environment tells which one it was.
#[test]
fn a_cargo_install_is_left_to_cargo() {
    for root in ["home/.cargo", "opt/my tools"] {
        let machine = Machine::new();
        let binary = machine.install(&format!("{root}/bin/envbro"));
        machine.cargo_records(
            root,
            &[
                ("cargo-edit", "0.13.0", CRATES_IO),
                ("envbro", CURRENT, CRATES_IO),
                ("ripgrep", "14.1.1", CRATES_IO),
            ],
        );
        assert_left_to_cargo(&machine, &binary);
    }
}

#[test]
fn a_cargo_install_from_source_is_left_to_cargo() {
    for source in [
        "git+https://github.com/nicolasLuduena/envbro#4a61aca0f3a1b7a3a9f7c6d1f1f0c1a2b3c4d5e6",
        "path+file:///home/someone/envbro",
    ] {
        let machine = Machine::new();
        let binary = machine.install("home/.cargo/bin/envbro");
        machine.cargo_records("home/.cargo", &[("envbro", CURRENT, source)]);
        assert_left_to_cargo(&machine, &binary);
    }
}

#[test]
fn a_symlink_to_a_cargo_install_is_left_to_cargo() {
    let machine = Machine::new();
    let binary = machine.install("home/.cargo/bin/envbro");
    machine.cargo_records("home/.cargo", &[("envbro", CURRENT, CRATES_IO)]);
    let link = machine.path("home/.local/bin/envbro");
    fs::create_dir_all(link.parent().unwrap()).unwrap();
    symlink(&binary, &link).unwrap();
    assert_left_to_cargo(&machine, &link);
}

/// Such as with `ENVBRO_INSTALL_DIR=~/.cargo/bin`, or after `cargo uninstall envbro`.
#[test]
fn updates_a_binary_that_cargo_does_not_track() {
    let others = [
        ("envbro-extras", CURRENT, CRATES_IO),
        ("not-envbro", CURRENT, CRATES_IO),
        ("ripgrep", "14.1.1", CRATES_IO),
    ];
    for packages in [&others[..], &[]] {
        let machine = Machine::new();
        let binary = machine.install("home/.cargo/bin/envbro");
        machine.cargo_records("home/.cargo", packages);
        let server = Server::new(&[Release::new(&newer())]);
        machine.updates_to(&newer(), &binary, &server.url);
    }
}

/// What counts is the binary that runs, not that cargo installed another one.
#[test]
fn updates_the_running_binary_next_to_a_separate_cargo_install() {
    let mut machine = Machine::new();
    let binary = machine.install_default();
    machine.install("home/.cargo/bin/envbro");
    machine.cargo_records("home/.cargo", &[("envbro", CURRENT, CRATES_IO)]);
    let cargo_home = machine.path("home/.cargo").to_str().unwrap().to_string();
    machine.vars.push(("CARGO_HOME", cargo_home));
    let server = Server::new(&[Release::new(&newer())]);
    machine.updates_to(&newer(), &binary, &server.url);
}

// ---------------------------------------------------------------------------------------------
// Failing without a trace
// ---------------------------------------------------------------------------------------------

#[track_caller]
fn assert_release_refused(release: Release) {
    let machine = Machine::new();
    let binary = machine.install_default();
    machine.refuses(&binary, &Server::new(&[release]).url);
}

#[test]
fn a_checksum_mismatch_changes_nothing() {
    assert_release_refused(Release::tampered(&newer()));
}

#[test]
fn a_missing_checksum_entry_changes_nothing() {
    let release = Release::new(&newer());
    let sums = release.sums_of_others();
    assert_eq!(sums.lines().count(), TARGETS.len() - 1);
    assert_release_refused(release.with_sums(sums));
}

/// The downloaded file matches a hash in the checksum file, but not the one for its own name.
#[test]
fn a_matching_checksum_of_another_file_does_not_count() {
    let name = own_asset();
    let release = Release::new(&newer());
    let served = release.own_binary();

    let wrong_entry = sums_line(b"something else", &name) + &sums_line(&served, "envbro");
    assert_release_refused(release.clone().with_sums(wrong_entry));

    // No entry of its own, only for names that contain it.
    for other in [format!("{name}.old"), format!("old-{name}")] {
        let sums = sums_line(&served, &other);
        assert_release_refused(release.clone().with_sums(sums));
    }
}

#[test]
fn a_missing_or_empty_checksum_file_changes_nothing() {
    let release = Release::new(&newer());
    assert_release_refused(release.clone().without(SUMS));
    assert_release_refused(release.with_sums(""));
}

#[test]
fn a_missing_binary_changes_nothing() {
    assert_release_refused(Release::new(&newer()).without(&own_asset()));
}

#[test]
fn an_interrupted_download_changes_nothing() {
    let release = Release::new(&newer());
    let sums = Reply::CutShort(release.sums.clone().into_bytes());
    assert_release_refused(release.clone().with(SUMS, sums));
    let binary = Reply::CutShort(release.own_binary());
    assert_release_refused(release.with(&own_asset(), binary));
}

/// A killed process can't clean up, but the installed envbro has to survive.
#[test]
fn being_killed_during_the_download_keeps_the_current_binary() {
    let release = Release::new(&newer());
    let stalled = Reply::Stalled(release.own_binary());
    let server = Server::new(&[release.with(&own_asset(), stalled)]);
    let machine = Machine::new();
    let binary = machine.install_default();
    let hash = sha256_of_file(&binary);

    let limit = Duration::from_secs(5);
    let outcome = machine.run_for(limit, &binary, &server.url, &["update"]);
    assert_command_exists(&outcome);
    assert!(!outcome.success, "{outcome}");
    assert_eq!(sha256_of_file(&binary), hash);
    assert_eq!(version_of(&binary), format!("envbro {CURRENT}"));
}

#[test]
fn web_pages_in_place_of_the_files_change_nothing() {
    let page = html("Sign in to this network");
    let release = Release::new(&newer());
    assert_release_refused(release.clone().with(&own_asset(), page.clone()));
    assert_release_refused(release.clone().with(SUMS, page.clone()));

    let mut everywhere = routes(&[release]);
    everywhere
        .values_mut()
        .for_each(|reply| *reply = page.clone());
    let machine = Machine::new();
    let binary = machine.install_default();
    machine.refuses(&binary, &Server::with_routes(everywhere).url);
}

#[test]
fn an_unreachable_server_changes_nothing() {
    let port = {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let machine = Machine::new();
    let binary = machine.install_default();
    machine.refuses(&binary, &format!("http://127.0.0.1:{port}/releases"));
}

#[test]
fn fails_while_there_is_no_release() {
    let machine = Machine::new();
    let binary = machine.install_default();
    machine.refuses(&binary, &Server::new(&[]).url);
}

/// Everything about the release is fine, except that its tag has no version to compare.
#[test]
fn a_latest_release_without_a_version_changes_nothing() {
    assert_release_refused(Release::new("next"));
}

#[test]
fn a_directory_that_cannot_be_written_to_changes_nothing() {
    let machine = Machine::new();
    let binary = machine.install_default();
    let dir = binary.parent().unwrap();
    let server = Server::new(&[Release::new(&newer())]);
    let before = snapshot(machine.root.path());

    let set_mode = |mode| fs::set_permissions(dir, fs::Permissions::from_mode(mode)).unwrap();
    set_mode(0o555);
    let is_root = tempfile::tempfile_in(dir).is_ok();
    let outcome = (!is_root).then(|| machine.run(&binary, &server.url, &["update"]));
    set_mode(0o755);

    let Some(outcome) = outcome else {
        eprintln!("skipped: permissions don't stop root");
        return;
    };
    assert_command_exists(&outcome);
    machine.assert_refused(&binary, &before, &outcome);
}

// ---------------------------------------------------------------------------------------------
// The vault and the other commands
// ---------------------------------------------------------------------------------------------

/// `updates_to` also checks that no vault is created when there is none.
#[test]
fn needs_neither_the_vault_nor_the_passphrase() {
    let mut machine = Machine::new();
    let binary = machine.install_default();
    let not_a_vault = machine.path("file");
    fs::write(&not_a_vault, "a vault can't be opened here").unwrap();
    machine.vars = vec![
        ("ENVBRO_ROOT", not_a_vault.to_str().unwrap().to_string()),
        ("ENVBRO_PASSPHRASE", "not the passphrase".to_string()),
    ];
    let server = Server::new(&[Release::new(&newer())]);
    machine.updates_to(&newer(), &binary, &server.url);
}

#[test]
fn no_other_command_contacts_the_server() {
    let mut machine = Machine::new();
    let binary = machine.install_default();
    // `lock` ends the background process that belongs to this directory.
    let runtime_dir = machine.path("run");
    fs::create_dir(&runtime_dir).unwrap();
    fs::set_permissions(&runtime_dir, fs::Permissions::from_mode(0o700)).unwrap();
    machine.vars = vec![
        ("ENVBRO_PASSPHRASE", "testpass".to_string()),
        ("XDG_RUNTIME_DIR", runtime_dir.to_str().unwrap().to_string()),
    ];
    let source = machine.path("home/.env.test");
    fs::write(&source, "FOO=bar").unwrap();
    let path = format!("--path={}", source.display());

    let server = Server::new(&[Release::new(&newer())]);
    let check = |args: &[&str], input: &str, succeeds: bool, output: &str| {
        let outcome = machine.feed(TIMEOUT, &binary, &server.url, args, input);
        assert_eq!(outcome.success, succeeds, "{args:?}\n{outcome}");
        let said = outcome.stdout.contains(output) || outcome.stderr.contains(output);
        assert!(said, "{args:?} did not say {output}\n{outcome}");
    };
    let works = |args: &[&str], output: &str| check(args, "", true, output);

    works(&["--version"], CURRENT);
    works(&["--help"], "register");
    works(&["help"], "envbro find");
    works(&["help", "run"], "Usage: envbro run");
    let register = [
        "register",
        "project",
        "dev",
        &path,
        "--describe=FOO=greeting",
    ];
    works(&register, "registered");
    works(&["list"], "dev");
    let add = ["add", "project/dev", "TOKEN", "--description=deploying"];
    check(&add, "s3cret", true, "TOKEN");
    machine.assert_value(&binary, &server.url, "FOO", "bar");
    machine.assert_value(&binary, &server.url, "TOKEN", "s3cret");
    works(&["find", "deploying"], "TOKEN");
    let describe = ["describe", "project/dev", "TOKEN", "--account=octocat"];
    works(&describe, "TOKEN");
    works(&["find", "octocat"], "TOKEN");
    // There is no terminal here.
    check(&["show", "project", "dev"], "", false, "terminal");
    works(&["set", "project", "dev"], "dev set");
    let written = fs::read_to_string(machine.path("cwd/.env.test")).unwrap();
    assert!(written.contains("FOO=bar"), "set wrote {written:?}");
    if cfg!(target_os = "linux") {
        works(&["lock"], "Nothing to lock");
    } else {
        check(&["lock"], "", false, "only works on Linux");
    }
    works(&["rm", "project", "dev", "--force"], "Removed");
    works(&["list"], "No projects found");

    // Leaves time for a request from the background.
    thread::sleep(Duration::from_secs(1));
    assert_eq!(server.requests(), Vec::<String>::new());
    assert_eq!(version_of(&binary), format!("envbro {CURRENT}"));
}

#[test]
fn asking_for_help_does_not_update() {
    let machine = Machine::new();
    let binary = machine.install_default();
    let server = Server::new(&[Release::new(&newer())]);
    let before = snapshot(machine.root.path());
    let outcome = machine.run(&binary, &server.url, &["update", "--help"]);
    assert_command_exists(&outcome);
    assert!(outcome.success, "{outcome}");
    machine.assert_unchanged_since(&before, &outcome);
    assert_eq!(server.requests(), Vec::<String>::new());
}

#[test]
fn the_vault_still_works_after_a_failed_update() {
    let mut machine = Machine::new();
    let binary = machine.install_default();
    machine.vars = vec![("ENVBRO_PASSPHRASE", "testpass".to_string())];
    let source = machine.path("home/.env.test");
    fs::write(&source, "FOO=bar").unwrap();
    let path = format!("--path={}", source.display());

    let server = Server::new(&[Release::tampered(&newer())]);
    let register = [
        "register",
        "project",
        "dev",
        &path,
        "--describe=FOO=greeting",
    ];
    let registered = machine.run(&binary, &server.url, &register);
    assert!(registered.success, "{registered}");
    machine.refuses(&binary, &server.url);
    machine.assert_value(&binary, &server.url, "FOO", "bar");
}

// ---------------------------------------------------------------------------------------------
// Documentation
// ---------------------------------------------------------------------------------------------

#[test]
fn update_is_documented() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("README.md");
    let readme = fs::read_to_string(path).unwrap();
    assert!(readme.contains("envbro update"), "README.md");

    let output = Command::new(env!("CARGO_BIN_EXE_envbro"))
        .arg("--help")
        .timeout(TIMEOUT)
        .output()
        .unwrap();
    let help = String::from_utf8(output.stdout).unwrap();
    let mut commands = help.lines().map(|line| line.split_whitespace().next());
    assert!(commands.any(|word| word == Some("update")), "{help}");
}
