//! Acceptance tests for the curl installer (ticket #21).
//!
//! `install.sh` is piped to `sh`, as in `curl -fsSL <url> | sh`, inside a throwaway HOME with a
//! stubbed `uname`, and downloads from a fake releases server on 127.0.0.1.
//!
//! Public contract pinned here:
//!
//! * `ENVBRO_VERSION`: release to install, `0.2.0` or `v0.2.0`; the latest one when unset.
//! * `ENVBRO_INSTALL_DIR`: where to put `envbro`; `$HOME/.local/bin` when unset.
//! * `ENVBRO_RELEASES_URL`: base URL, `https://github.com/nicolasLuduena/envbro/releases` when
//!   unset. Plain `http://` has to work, these tests rely on it.
//! * Assets are bare executables named `envbro-<target>`, for the targets in `TARGETS`.
//! * `SHA256SUMS` is `sha256sum` output: one `<64 lowercase hex>  <asset>` line per asset.
//! * Files are at `<base>/latest/download/<file>` and `<base>/download/v<version>/<file>`.
#![cfg(unix)]

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{Read, Seek, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use assert_cmd::Command;
use tempfile::{tempdir, TempDir};

const LINUX_X86_64: &str = "x86_64-unknown-linux-musl";
const LINUX_ARM64: &str = "aarch64-unknown-linux-musl";
const MACOS_X86_64: &str = "x86_64-apple-darwin";
const MACOS_ARM64: &str = "aarch64-apple-darwin";
const TARGETS: [&str; 4] = [LINUX_X86_64, LINUX_ARM64, MACOS_X86_64, MACOS_ARM64];

const SUMS: &str = "SHA256SUMS";
const OLD: &str = "v0.2.0";
const LATEST: &str = "v0.3.0";

const DEFAULT_RELEASES_URL: &str = "https://github.com/nicolasLuduena/envbro/releases";
const CURL_COMMAND: &str =
    "curl -fsSL https://raw.githubusercontent.com/nicolasLuduena/envbro/main/install.sh | sh";
const CARGO_COMMAND: &str = "cargo install envbro";

const SYSTEM_DIRS: [&str; 4] = ["/usr/bin", "/bin", "/usr/sbin", "/sbin"];

// ---------------------------------------------------------------------------------------------
// Fake releases
// ---------------------------------------------------------------------------------------------

fn asset(target: &str) -> String {
    format!("envbro-{target}")
}

/// What the fake binary of `tag` for `target` prints when run.
fn greeting(tag: &str, target: &str) -> String {
    format!("envbro {tag} for {target}")
}

/// A runnable stand-in for a release binary. The bytes after `exit` never run, they are there to
/// catch an installer that mangles binary data.
fn fake_binary(tag: &str, target: &str) -> Vec<u8> {
    let mut contents = format!(
        "#!/bin/sh\n# Stand-in for a release binary, long enough to hide the binary tail from sh.\n\
         echo '{}'\nexit 0\n",
        greeting(tag, target)
    )
    .into_bytes();
    contents.extend(0..=255u8);
    contents
}

fn system_tool(name: &str) -> Option<PathBuf> {
    SYSTEM_DIRS
        .iter()
        .map(|dir| Path::new(dir).join(name))
        .find(|path| path.exists())
}

fn sha256(contents: &[u8]) -> String {
    let mut cmd = if let Some(tool) = system_tool("sha256sum") {
        Command::new(tool)
    } else {
        let mut cmd = Command::new("shasum");
        cmd.args(["-a", "256"]);
        cmd
    };
    let output = cmd.write_stdin(contents).output().unwrap();
    let hash = String::from_utf8(output.stdout).unwrap()[..64].to_string();
    assert!(hash.bytes().all(|b| b.is_ascii_hexdigit()), "{hash}");
    hash
}

fn sums_line(contents: &[u8], name: &str) -> String {
    format!("{}  {name}\n", sha256(contents))
}

#[derive(Clone)]
struct Release {
    tag: String,
    files: BTreeMap<String, Vec<u8>>,
}

impl Release {
    /// A complete, valid release: every asset plus a correct checksum file.
    fn new(tag: &str) -> Self {
        let mut files = BTreeMap::new();
        let mut sums = String::new();
        for target in TARGETS {
            let contents = fake_binary(tag, target);
            sums += &sums_line(&contents, &asset(target));
            files.insert(asset(target), contents);
        }
        files.insert(SUMS.to_string(), sums.into_bytes());
        Release {
            tag: tag.to_string(),
            files,
        }
    }

    fn with(mut self, name: &str, contents: impl Into<Vec<u8>>) -> Self {
        self.files.insert(name.to_string(), contents.into());
        self
    }

    fn without(mut self, name: &str) -> Self {
        self.files.remove(name).expect("no such file in release");
        self
    }

    /// The checksum file without the line for `target`.
    fn sums_without(&self, target: &str) -> String {
        String::from_utf8(self.files[SUMS].clone())
            .unwrap()
            .lines()
            .filter(|line| !line.ends_with(&asset(target)))
            .map(|line| format!("{line}\n"))
            .collect()
    }

    /// The asset for `target` was swapped after its checksum was published.
    fn tampered(tag: &str, target: &str) -> Self {
        Release::new(tag).with(
            &asset(target),
            "#!/bin/sh\necho 'this binary was tampered with'\n",
        )
    }
}

#[derive(Clone)]
enum Reply {
    File(Vec<u8>),
    /// Promises the whole file, then drops the connection halfway through.
    CutShort(Vec<u8>),
    Redirect(String),
}

type Routes = HashMap<String, Reply>;

/// Lays releases out as GitHub does. The last one is the latest.
fn routes(releases: &[Release]) -> Routes {
    let mut routes = Routes::new();
    for release in releases {
        for (name, contents) in &release.files {
            let reply = Reply::File(contents.clone());
            routes.insert(
                format!("/releases/download/{}/{name}", release.tag),
                reply.clone(),
            );
        }
    }
    for (name, contents) in &releases.last().unwrap().files {
        routes.insert(
            format!("/releases/latest/download/{name}"),
            Reply::File(contents.clone()),
        );
    }
    routes
}

/// Serves `routes` until the test process ends and returns the releases URL. Anything else is a
/// 404 with an HTML body.
fn serve_routes(routes: Routes) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let routes = routes.clone();
            // A client hanging up early is its own business.
            thread::spawn(move || drop(answer(stream, &routes)));
        }
    });
    format!("{origin}/releases")
}

fn serve(releases: &[Release]) -> String {
    serve_routes(routes(releases))
}

fn answer(mut stream: TcpStream, routes: &Routes) -> std::io::Result<()> {
    let mut request = Vec::new();
    let mut chunk = [0; 1024];
    while !request.windows(4).any(|w| w == b"\r\n\r\n") {
        match stream.read(&mut chunk)? {
            0 => return Ok(()),
            n => request.extend(&chunk[..n]),
        }
    }
    let request = String::from_utf8_lossy(&request).into_owned();
    let mut words = request.split_whitespace();
    let method = words.next().unwrap_or_default();
    let path = words.next().unwrap_or_default();

    let not_found = b"<html>Not Found</html>".to_vec();
    let (status, extra, body, sent) = match routes.get(path) {
        Some(Reply::File(body)) => ("200 OK", String::new(), body.clone(), body.len()),
        Some(Reply::CutShort(body)) => ("200 OK", String::new(), body.clone(), body.len() / 2),
        Some(Reply::Redirect(to)) => ("302 Found", format!("Location: {to}\r\n"), vec![], 0),
        None => {
            let len = not_found.len();
            ("404 Not Found", String::new(), not_found, len)
        }
    };
    write!(
        stream,
        "HTTP/1.1 {status}\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )?;
    if method != "HEAD" {
        stream.write_all(&body[..sent])?;
    }
    stream.flush()
}

// ---------------------------------------------------------------------------------------------
// Fake machine
// ---------------------------------------------------------------------------------------------

/// Writes an executable from a child process. If this process held the file open for writing, a
/// test forking on another thread could inherit the descriptor and make running it fail with
/// "text file busy".
fn write_executable(path: &Path, contents: &[u8]) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    Command::new("/bin/sh")
        .args(["-c", "cat > \"$1\" && chmod 755 \"$1\"", "sh"])
        .arg(path)
        .write_stdin(contents)
        .assert()
        .success();
}

/// Every regular file or symlink under `dir`, with its mode and contents.
fn snapshot(dir: &Path) -> BTreeMap<PathBuf, (u32, Vec<u8>)> {
    let mut files = BTreeMap::new();
    let Ok(entries) = fs::read_dir(dir) else {
        return files;
    };
    for entry in entries {
        let path = entry.unwrap().path();
        let metadata = fs::symlink_metadata(&path).unwrap();
        if metadata.is_dir() {
            files.extend(snapshot(&path));
        } else {
            let contents = fs::read(&path).unwrap_or_default();
            files.insert(path, (metadata.permissions().mode(), contents));
        }
    }
    files
}

fn file_names(dir: &Path) -> Vec<PathBuf> {
    snapshot(dir).into_keys().collect()
}

fn installer() -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("install.sh");
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()))
}

struct Machine {
    root: TempDir,
    /// PATH after the stubs.
    path: Vec<PathBuf>,
    shell: Vec<String>,
}

impl Machine {
    /// A machine whose `uname` reports `os` and `arch`, and that has neither Rust nor sudo:
    /// calling either is recorded and fails the test.
    fn new(os: &str, arch: &str) -> Self {
        let machine = Machine {
            root: tempdir().unwrap(),
            path: SYSTEM_DIRS.iter().map(PathBuf::from).collect(),
            shell: vec!["/bin/sh".to_string()],
        };
        for dir in ["home", "cwd", "tmp"] {
            fs::create_dir(machine.root.path().join(dir)).unwrap();
        }
        machine.stub(
            "uname",
            &format!(
                r#"[ $# -gt 0 ] || set -- -s
case "$*" in *[!\ amnoprsv-]*) echo "uname: unexpected arguments: $*" >&2; exit 1 ;; esac
out=
case "$*" in *[as]*) out="$out {os}" ;; esac
case "$*" in *[anrv]*) out="$out unknown" ;; esac
case "$*" in *[amp]*) out="$out {arch}" ;; esac
case "$*" in *o*) out="$out {os}" ;; esac
echo "${{out# }}""#
            ),
        );
        let log = machine.forbidden_log();
        for tool in ["sudo", "doas", "su", "pkexec", "cargo", "rustc", "rustup"] {
            machine.stub(
                tool,
                &format!("echo \"{tool} $*\" >> '{}'\nexit 1", log.display()),
            );
        }
        machine
    }

    fn linux() -> Self {
        Machine::new("Linux", "x86_64")
    }

    fn stub(&self, name: &str, body: &str) {
        let script = format!("#!/bin/sh\n{body}\n");
        write_executable(&self.stubs().join(name), script.as_bytes());
    }

    /// Hides system tools by replacing the system directories with a directory of links to
    /// everything else in them.
    fn hide_tools(&mut self, hidden: &[&str]) {
        let mirror = self.root.path().join("system");
        fs::create_dir(&mirror).unwrap();
        for dir in SYSTEM_DIRS {
            let Ok(entries) = fs::read_dir(dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let name = entry.file_name();
                let link = mirror.join(&name);
                let is_hidden = hidden.iter().any(|h| name == *h);
                if !is_hidden && fs::symlink_metadata(&link).is_err() {
                    symlink(entry.path(), link).unwrap();
                }
            }
        }
        self.path = vec![mirror];
    }

    fn stubs(&self) -> PathBuf {
        self.root.path().join("stubs")
    }

    fn forbidden_log(&self) -> PathBuf {
        self.root.path().join("forbidden.log")
    }

    fn home(&self) -> PathBuf {
        self.root.path().join("home")
    }

    fn cwd(&self) -> PathBuf {
        self.root.path().join("cwd")
    }

    fn default_dir(&self) -> PathBuf {
        self.home().join(".local/bin")
    }

    /// `curl <install-url> | sh` with `vars` set for `sh`.
    fn install(&self, vars: &[(&str, &str)]) -> Outcome {
        self.pipe_to_shell(&installer(), vars)
    }

    fn pipe_to_shell(&self, script: &str, vars: &[(&str, &str)]) -> Outcome {
        let path = std::iter::once(self.stubs()).chain(self.path.iter().cloned());
        let output = Command::new(&self.shell[0])
            .args(&self.shell[1..])
            .current_dir(self.cwd())
            .env_clear()
            .env("PATH", std::env::join_paths(path).unwrap())
            .env("HOME", self.home())
            .env("TMPDIR", self.root.path().join("tmp"))
            .env("SHELL", "/bin/bash")
            // The fake server speaks plain HTTP, so this only stops requests to the real network.
            .env("https_proxy", "http://127.0.0.1:9")
            .env("HTTPS_PROXY", "http://127.0.0.1:9")
            .envs(vars.iter().copied())
            .timeout(Duration::from_secs(120))
            .write_stdin(script)
            .output()
            .unwrap();
        let outcome = Outcome {
            success: output.status.success(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        };
        let forbidden = fs::read_to_string(self.forbidden_log()).unwrap_or_default();
        assert_eq!(forbidden, "", "the installer ran a forbidden command");
        outcome
    }

    /// Runs the installer expecting it to fail, say why on stderr and leave no trace: no new
    /// file, and no change to an existing one.
    fn install_refused(&self, vars: &[(&str, &str)]) -> Outcome {
        let home = snapshot(&self.home());
        let outcome = self.install(vars);
        assert!(!outcome.success, "should have failed\n{outcome}");
        assert!(!outcome.stderr.trim().is_empty(), "no error on stderr");
        assert!(
            home == snapshot(&self.home()),
            "a failed install changed files, HOME now has {:?}\n{outcome}",
            file_names(&self.home())
        );
        assert_eq!(file_names(&self.cwd()), Vec::<PathBuf>::new());
        outcome
    }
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

impl Outcome {
    #[track_caller]
    fn succeeded(self) -> Self {
        assert!(self.success, "the installer failed\n{self}");
        self
    }

    fn says(&self, text: &str) -> bool {
        self.stdout.contains(text) || self.stderr.contains(text)
    }
}

/// `dir` holds exactly one file, `envbro`, which is the binary of `tag` for `target` and runs.
#[track_caller]
fn assert_installed(dir: &Path, tag: &str, target: &str) {
    let binary = dir.join("envbro");
    assert_eq!(file_names(dir), vec![binary.clone()]);
    assert!(
        fs::read(&binary).unwrap() == fake_binary(tag, target),
        "{} is not the {tag} binary for {target}",
        binary.display()
    );
    assert_eq!(run(&binary), greeting(tag, target));
}

#[track_caller]
fn run(binary: &Path) -> String {
    let output = Command::new(binary).arg("--version").output().unwrap();
    assert!(output.status.success());
    String::from_utf8(output.stdout).unwrap().trim().to_string()
}

// ---------------------------------------------------------------------------------------------
// Installing
// ---------------------------------------------------------------------------------------------

#[track_caller]
fn assert_platform_gets(os: &str, arch: &str, target: &str) {
    let machine = Machine::new(os, arch);
    let url = serve(&[Release::new(LATEST)]);
    machine
        .install(&[("ENVBRO_RELEASES_URL", &url)])
        .succeeded();
    assert_installed(&machine.default_dir(), LATEST, target);
}

#[test]
fn installs_on_linux_x86_64() {
    assert_platform_gets("Linux", "x86_64", LINUX_X86_64);
}

#[test]
fn installs_on_linux_arm64() {
    assert_platform_gets("Linux", "aarch64", LINUX_ARM64);
    assert_platform_gets("Linux", "arm64", LINUX_ARM64);
}

#[test]
fn installs_on_macos_x86_64() {
    assert_platform_gets("Darwin", "x86_64", MACOS_X86_64);
}

#[test]
fn installs_on_macos_arm64() {
    assert_platform_gets("Darwin", "arm64", MACOS_ARM64);
    assert_platform_gets("Darwin", "aarch64", MACOS_ARM64);
}

#[test]
fn installs_the_real_envbro() {
    let machine = Machine::linux();
    let binary = fs::read(env!("CARGO_BIN_EXE_envbro")).unwrap();
    let sums = sums_line(&binary, &asset(LINUX_X86_64));
    let release = Release::new(LATEST)
        .with(&asset(LINUX_X86_64), binary)
        .with(SUMS, sums);
    machine
        .install(&[("ENVBRO_RELEASES_URL", &serve(&[release]))])
        .succeeded();
    assert_eq!(
        run(&machine.default_dir().join("envbro")),
        concat!("envbro ", env!("CARGO_PKG_VERSION"))
    );
}

/// `sh` is not bash everywhere, so try the stricter shells this machine has as well.
#[test]
fn works_in_every_posix_shell_available() {
    let url = serve(&[Release::new(LATEST)]);
    let mut shells = vec![vec!["/bin/sh".to_string()]];
    for (tool, args) in [("dash", &[][..]), ("busybox", &["sh"][..])] {
        if let Some(path) = system_tool(tool) {
            let mut shell = vec![path.to_str().unwrap().to_string()];
            shell.extend(args.iter().map(|arg| arg.to_string()));
            shells.push(shell);
        }
    }
    for shell in shells {
        let mut machine = Machine::linux();
        machine.shell = shell;
        machine
            .install(&[("ENVBRO_RELEASES_URL", &url)])
            .succeeded();
        assert_installed(&machine.default_dir(), LATEST, LINUX_X86_64);
    }
}

/// GitHub answers both download URLs with redirects.
#[test]
fn follows_redirects() {
    let machine = Machine::linux();
    let mut redirected = Routes::new();
    for (path, reply) in routes(&[Release::new(LATEST)]) {
        let name = path.rsplit('/').next().unwrap();
        let to = if path.contains("/latest/") {
            format!("/releases/download/{LATEST}/{name}")
        } else {
            redirected.insert(format!("/storage/{name}"), reply);
            format!("/storage/{name}")
        };
        redirected.insert(path, Reply::Redirect(to));
    }
    machine
        .install(&[("ENVBRO_RELEASES_URL", &serve_routes(redirected))])
        .succeeded();
    assert_installed(&machine.default_dir(), LATEST, LINUX_X86_64);
}

/// Without `ENVBRO_RELEASES_URL` everything comes from this repo's GitHub releases. The download
/// tools are wrapped to send those URLs, and only those, to the fake server.
#[test]
fn downloads_from_github_by_default() {
    let machine = Machine::linux();
    let url = serve(&[Release::new(OLD), Release::new(LATEST)]);
    for tool in ["curl", "wget"] {
        if let Some(real) = system_tool(tool) {
            machine.stub(
                tool,
                &format!(
                    r#"for arg; do
  shift
  case "$arg" in "{DEFAULT_RELEASES_URL}"/*) arg="{url}${{arg#"{DEFAULT_RELEASES_URL}"}}" ;; esac
  set -- "$@" "$arg"
done
exec '{}' "$@""#,
                    real.display()
                ),
            );
        }
    }
    machine.install(&[]).succeeded();
    assert_installed(&machine.default_dir(), LATEST, LINUX_X86_64);
    machine.install(&[("ENVBRO_VERSION", OLD)]).succeeded();
    assert_installed(&machine.default_dir(), OLD, LINUX_X86_64);
}

// ---------------------------------------------------------------------------------------------
// Picking a version and a directory
// ---------------------------------------------------------------------------------------------

#[test]
fn installs_the_latest_version_by_default() {
    let machine = Machine::linux();
    let url = serve(&[Release::new(OLD), Release::new(LATEST)]);
    machine
        .install(&[("ENVBRO_RELEASES_URL", &url)])
        .succeeded();
    assert_installed(&machine.default_dir(), LATEST, LINUX_X86_64);
}

#[test]
fn installs_the_chosen_version_with_or_without_the_v() {
    let url = serve(&[Release::new(OLD), Release::new(LATEST)]);
    for version in ["v0.2.0", "0.2.0"] {
        let machine = Machine::linux();
        machine
            .install(&[("ENVBRO_RELEASES_URL", &url), ("ENVBRO_VERSION", version)])
            .succeeded();
        assert_installed(&machine.default_dir(), OLD, LINUX_X86_64);
    }
}

#[test]
fn a_version_that_does_not_exist_installs_nothing() {
    let url = serve(&[Release::new(LATEST)]);
    Machine::linux()
        .install_refused(&[("ENVBRO_RELEASES_URL", &url), ("ENVBRO_VERSION", "v9.9.9")]);
}

#[test]
fn installs_into_the_chosen_directory() {
    let machine = Machine::linux();
    let dir = machine.home().join("tools/bin");
    let url = serve(&[Release::new(LATEST)]);
    machine
        .install(&[
            ("ENVBRO_RELEASES_URL", &url),
            ("ENVBRO_INSTALL_DIR", dir.to_str().unwrap()),
        ])
        .succeeded();
    assert_installed(&dir, LATEST, LINUX_X86_64);
    assert_eq!(file_names(&machine.default_dir()), Vec::<PathBuf>::new());
}

#[test]
fn the_chosen_directory_may_contain_spaces() {
    let machine = Machine::linux();
    let dir = machine.home().join("my  own tools/bin dir");
    let url = serve(&[Release::new(LATEST)]);
    machine
        .install(&[
            ("ENVBRO_RELEASES_URL", &url),
            ("ENVBRO_INSTALL_DIR", dir.to_str().unwrap()),
        ])
        .succeeded();
    assert_eq!(file_names(&machine.home()), vec![dir.join("envbro")]);
    assert_installed(&dir, LATEST, LINUX_X86_64);
}

/// The new binary replaces the old file instead of being written into it, which would break an
/// `envbro` that is still running.
#[test]
fn upgrades_an_existing_binary() {
    let machine = Machine::linux();
    let binary = machine.default_dir().join("envbro");
    let old = fake_binary(OLD, LINUX_X86_64);
    write_executable(&binary, &old);
    let mut in_use = fs::File::open(&binary).unwrap();

    let url = serve(&[Release::new(OLD), Release::new(LATEST)]);
    machine
        .install(&[("ENVBRO_RELEASES_URL", &url)])
        .succeeded();
    assert_installed(&machine.default_dir(), LATEST, LINUX_X86_64);

    let mut still = Vec::new();
    in_use.rewind().unwrap();
    in_use.read_to_end(&mut still).unwrap();
    assert!(still == old, "the old binary was overwritten in place");
}

// ---------------------------------------------------------------------------------------------
// Being a good guest
// ---------------------------------------------------------------------------------------------

#[test]
fn says_so_when_the_directory_is_not_in_path() {
    let url = serve(&[Release::new(LATEST)]);

    let machine = Machine::linux();
    let outcome = machine
        .install(&[("ENVBRO_RELEASES_URL", &url)])
        .succeeded();
    assert!(outcome.says("PATH"), "{outcome}");
    assert!(outcome.says(".local/bin"), "{outcome}");

    let machine = Machine::linux();
    let dir = machine.home().join("tools");
    let outcome = machine
        .install(&[
            ("ENVBRO_RELEASES_URL", &url),
            ("ENVBRO_INSTALL_DIR", dir.to_str().unwrap()),
        ])
        .succeeded();
    assert!(outcome.says("PATH"), "{outcome}");
    assert!(outcome.says(dir.to_str().unwrap()), "{outcome}");
}

#[test]
fn does_not_mistake_a_similar_path_entry_for_the_directory() {
    let mut machine = Machine::linux();
    let dir = machine.default_dir();
    machine.path.push(dir.join("nested"));
    machine.path.push(machine.home().join(".local/bin-old"));
    let url = serve(&[Release::new(LATEST)]);
    let outcome = machine
        .install(&[("ENVBRO_RELEASES_URL", &url)])
        .succeeded();
    assert!(outcome.says("PATH"), "{outcome}");
}

#[test]
fn does_not_mention_path_when_the_directory_is_in_it() {
    let url = serve(&[Release::new(LATEST)]);
    // First, middle and last entry.
    for position in [0, 2, SYSTEM_DIRS.len()] {
        let mut machine = Machine::linux();
        let dir = machine.default_dir();
        machine.path.insert(position, dir.clone());
        let outcome = machine
            .install(&[("ENVBRO_RELEASES_URL", &url)])
            .succeeded();
        assert!(!outcome.says("PATH"), "{outcome}");
        assert_installed(&dir, LATEST, LINUX_X86_64);
    }
}

#[test]
fn leaves_shell_startup_files_alone() {
    const STARTUP_FILES: [&str; 7] = [
        ".profile",
        ".bashrc",
        ".bash_profile",
        ".zshrc",
        ".zprofile",
        ".zshenv",
        ".config/fish/config.fish",
    ];
    let url = serve(&[Release::new(LATEST)]);

    let machine = Machine::linux();
    machine
        .install(&[("ENVBRO_RELEASES_URL", &url)])
        .succeeded();
    for file in STARTUP_FILES {
        assert!(!machine.home().join(file).exists(), "{file} was created");
    }

    let machine = Machine::linux();
    fs::create_dir_all(machine.home().join(".config/fish")).unwrap();
    for file in STARTUP_FILES {
        fs::write(machine.home().join(file), "# mine\n").unwrap();
    }
    machine
        .install(&[("ENVBRO_RELEASES_URL", &url)])
        .succeeded();
    for file in STARTUP_FILES {
        let contents = fs::read_to_string(machine.home().join(file)).unwrap();
        assert_eq!(contents, "# mine\n", "{file} was changed");
    }
}

/// `Machine` fails any test in which sudo runs. This is the case that tempts an installer most.
#[test]
fn fails_without_sudo_when_the_directory_cannot_be_created() {
    let machine = Machine::linux();
    let file = machine.home().join("file");
    fs::write(&file, "not a directory").unwrap();
    let dir = file.join("bin");
    let url = serve(&[Release::new(LATEST)]);
    machine.install_refused(&[
        ("ENVBRO_RELEASES_URL", &url),
        ("ENVBRO_INSTALL_DIR", dir.to_str().unwrap()),
    ]);
}

// ---------------------------------------------------------------------------------------------
// Refusing to install
// ---------------------------------------------------------------------------------------------

#[track_caller]
fn assert_release_refused(release: Release) {
    Machine::linux().install_refused(&[("ENVBRO_RELEASES_URL", &serve(&[release]))]);
}

#[test]
fn a_checksum_mismatch_installs_nothing() {
    for (os, arch, target) in [
        ("Linux", "x86_64", LINUX_X86_64),
        ("Linux", "aarch64", LINUX_ARM64),
        ("Darwin", "x86_64", MACOS_X86_64),
        ("Darwin", "arm64", MACOS_ARM64),
    ] {
        let url = serve(&[Release::tampered(LATEST, target)]);
        Machine::new(os, arch).install_refused(&[("ENVBRO_RELEASES_URL", &url)]);
    }
}

#[test]
fn a_checksum_mismatch_in_a_chosen_version_installs_nothing() {
    let url = serve(&[Release::tampered(OLD, LINUX_X86_64), Release::new(LATEST)]);
    Machine::linux().install_refused(&[("ENVBRO_RELEASES_URL", &url), ("ENVBRO_VERSION", OLD)]);
}

#[test]
fn a_missing_checksum_entry_installs_nothing() {
    let release = Release::new(LATEST);
    let sums = release.sums_without(LINUX_X86_64);
    assert_release_refused(release.with(SUMS, sums));
}

#[test]
fn an_empty_checksum_file_installs_nothing() {
    assert_release_refused(Release::new(LATEST).with(SUMS, ""));
}

#[test]
fn a_missing_checksum_file_installs_nothing() {
    assert_release_refused(Release::new(LATEST).without(SUMS));
}

/// The downloaded file matches a hash in the checksum file, but not the one for its own name.
#[test]
fn a_matching_checksum_of_another_asset_does_not_count() {
    let name = asset(LINUX_X86_64);
    let release = Release::new(LATEST);
    let served = &release.files[&name];

    let mut wrong_entry = sums_line(b"something else", &name);
    wrong_entry += &sums_line(served, &asset(LINUX_ARM64));
    assert_release_refused(release.clone().with(SUMS, wrong_entry));

    // No entry of its own, only for names that contain it.
    for other in [format!("{name}.old"), format!("old-{name}")] {
        let sums = sums_line(served, &other);
        assert_release_refused(release.clone().with(SUMS, sums));
    }
}

/// The checksum file may list more than the binaries, such as signatures.
#[test]
fn checksums_of_similarly_named_files_are_ignored() {
    let name = asset(LINUX_X86_64);
    let release = Release::new(LATEST);
    let sums = [
        sums_line(b"a signature", &format!("{name}.sig")),
        sums_line(b"a debug build", &format!("debug-{name}")),
        String::from_utf8(release.files[SUMS].clone()).unwrap(),
        sums_line(b"an archive", &format!("{name}.tar.gz")),
    ]
    .concat();
    let machine = Machine::linux();
    let url = serve(&[release.with(SUMS, sums)]);
    machine
        .install(&[("ENVBRO_RELEASES_URL", &url)])
        .succeeded();
    assert_installed(&machine.default_dir(), LATEST, LINUX_X86_64);
}

/// macOS ships `shasum`, whose default is SHA-1, and not always `sha256sum`.
#[test]
fn verifies_with_shasum_when_there_is_no_sha256sum() {
    let real = match (system_tool("sha256sum"), system_tool("shasum")) {
        (Some(tool), _) => format!("'{}'", tool.display()),
        (None, Some(tool)) => format!("'{}' -a 256", tool.display()),
        (None, None) => panic!("these tests need sha256sum or shasum"),
    };
    let shasum = format!(
        r#"bits=1
count=$#
while [ "$count" -gt 0 ]; do
  case "$1" in
    -a | --algorithm) bits=$2; shift; count=$((count - 1)) ;;
    -a256 | --algorithm=256) bits=256 ;;
    -s) set -- "$@" --status ;;
    *) set -- "$@" "$1" ;;
  esac
  shift
  count=$((count - 1))
done
[ "$bits" = 256 ] || {{ echo "shasum: SHA-$bits instead of SHA-256" >&2; exit 1; }}
exec {real} "$@""#
    );
    let mut machine = Machine::new("Darwin", "arm64");
    machine.hide_tools(&["sha256sum", "gsha256sum", "shasum"]);
    machine.stub("shasum", &shasum);

    let bad = serve(&[Release::tampered(LATEST, MACOS_ARM64)]);
    machine.install_refused(&[("ENVBRO_RELEASES_URL", &bad)]);

    let good = serve(&[Release::new(LATEST)]);
    machine
        .install(&[("ENVBRO_RELEASES_URL", &good)])
        .succeeded();
    assert_installed(&machine.default_dir(), LATEST, MACOS_ARM64);
}

/// Being unable to verify is no reason to skip verification.
#[test]
fn without_a_sha256_tool_an_unverified_binary_is_not_installed() {
    let mut machine = Machine::linux();
    machine.hide_tools(&[
        "sha256sum",
        "gsha256sum",
        "shasum",
        "sha256",
        "openssl",
        "busybox",
    ]);
    let unlisted = Release::new(LATEST);
    let sums = unlisted.sums_without(LINUX_X86_64);
    for release in [
        Release::tampered(LATEST, LINUX_X86_64),
        unlisted.with(SUMS, sums),
    ] {
        machine.install_refused(&[("ENVBRO_RELEASES_URL", &serve(&[release]))]);
    }
}

#[test]
fn a_missing_binary_installs_nothing() {
    assert_release_refused(Release::new(LATEST).without(&asset(LINUX_X86_64)));
}

#[test]
fn an_interrupted_download_installs_nothing() {
    let mut routes = routes(&[Release::new(LATEST)]);
    let contents = fake_binary(LATEST, LINUX_X86_64);
    let path = format!("/releases/latest/download/{}", asset(LINUX_X86_64));
    routes.insert(path, Reply::CutShort(contents)).unwrap();
    Machine::linux().install_refused(&[("ENVBRO_RELEASES_URL", &serve_routes(routes))]);
}

#[test]
fn an_unreachable_server_installs_nothing() {
    let port = {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let url = format!("http://127.0.0.1:{port}/releases");
    Machine::linux().install_refused(&[("ENVBRO_RELEASES_URL", &url)]);
}

#[test]
fn a_failed_install_keeps_the_existing_binary() {
    let machine = Machine::linux();
    let binary = machine.default_dir().join("envbro");
    write_executable(&binary, &fake_binary(OLD, LINUX_X86_64));

    let release = Release::new(LATEST);
    let unlisted = release.sums_without(LINUX_X86_64);
    for release in [
        Release::tampered(LATEST, LINUX_X86_64),
        release.clone().with(SUMS, unlisted),
        release.clone().without(SUMS),
        release.clone().without(&asset(LINUX_X86_64)),
    ] {
        machine.install_refused(&[("ENVBRO_RELEASES_URL", &serve(&[release]))]);
        assert_installed(&machine.default_dir(), OLD, LINUX_X86_64);
    }
}

#[track_caller]
fn assert_platform_unsupported(os: &str, arch: &str) {
    let machine = Machine::new(os, arch);
    let url = serve(&[Release::new(LATEST)]);
    let outcome = machine.install_refused(&[("ENVBRO_RELEASES_URL", &url)]);
    assert!(
        outcome.stderr.contains(CARGO_COMMAND),
        "{os} {arch}: the error does not point to `{CARGO_COMMAND}`\n{outcome}"
    );
}

#[test]
fn an_unsupported_os_is_pointed_to_cargo() {
    for os in [
        "FreeBSD",
        "SunOS",
        "MINGW64_NT-10.0-22631",
        "MSYS_NT-10.0-22631",
        "CYGWIN_NT-10.0",
        "Windows_NT",
    ] {
        assert_platform_unsupported(os, "x86_64");
    }
}

#[test]
fn an_unsupported_architecture_is_pointed_to_cargo() {
    for arch in ["i686", "armv7l", "armv8l", "aarch64_be", "riscv64"] {
        assert_platform_unsupported("Linux", arch);
    }
    assert_platform_unsupported("Darwin", "i386");
}

/// `sh` runs what it received when the connection drops, so nothing may happen before the last
/// line of code has arrived.
#[test]
fn a_truncated_script_installs_nothing() {
    let script = installer();
    let url = serve(&[Release::new(LATEST)]);
    let machine = Machine::linux();

    let mut line_starts = Vec::new();
    let mut last_code_line = 0;
    let mut offset = 0;
    for line in script.split_inclusive('\n') {
        if !line.trim().is_empty() && !line.trim_start().starts_with('#') {
            last_code_line = offset;
        }
        line_starts.push(offset);
        offset += line.len();
    }
    assert!(last_code_line > 0, "install.sh has no code");

    line_starts.retain(|start| *start <= last_code_line);
    for pair in line_starts.windows(2) {
        // Cut in the middle of the line, and right after it.
        let mut middle = (pair[0] + pair[1]) / 2;
        while !script.is_char_boundary(middle) {
            middle -= 1;
        }
        for cut in [middle, pair[1]] {
            machine.pipe_to_shell(&script[..cut], &[("ENVBRO_RELEASES_URL", &url)]);
            assert_eq!(
                file_names(&machine.home()),
                Vec::<PathBuf>::new(),
                "installed from a script cut after {cut} of {} bytes",
                script.len()
            );
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Release workflow and README
// ---------------------------------------------------------------------------------------------

/// Only checks that a workflow runs on pushed tags and knows every name the installer asks for.
#[test]
fn a_tag_workflow_releases_every_asset() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join(".github/workflows");
    let workflows: Vec<String> = fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", dir.display()))
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|e| e == "yml" || e == "yaml"))
        .map(|path| {
            let text = fs::read_to_string(path).unwrap();
            let code = text.lines().filter(|l| !l.trim_start().starts_with('#'));
            code.collect::<Vec<_>>().join("\n")
        })
        .collect();
    let mut names = TARGETS.to_vec();
    names.extend(["push", "tags:", "envbro-", SUMS]);
    assert!(
        workflows
            .iter()
            .any(|workflow| names.iter().all(|name| workflow.contains(name))),
        "no workflow in {} mentions all of {names:?}",
        dir.display()
    );
}

#[test]
fn the_readme_installs_with_curl_first() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("README.md");
    let readme = fs::read_to_string(path).unwrap();
    let section = &readme[readme
        .find("Installation")
        .expect("no Installation section")..];
    let curl = section
        .find(CURL_COMMAND)
        .unwrap_or_else(|| panic!("README does not have `{CURL_COMMAND}`"));
    let cargo = section
        .find(CARGO_COMMAND)
        .unwrap_or_else(|| panic!("README lost `{CARGO_COMMAND}`"));
    assert!(curl < cargo, "the curl command should come first");
}
