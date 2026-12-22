//! Shared helpers for the black-box tests of tickets #25 and #23.
//!
//! Everything drives the real binary inside a throwaway sandbox: the vault, `HOME` and `TMPDIR` all
//! live in it, so the real `~/.envbro` is never touched. Nothing here knows how the vault stores
//! its data.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::time::{Duration, Instant};
use tempfile::TempDir;

#[cfg(target_os = "linux")]
pub mod terminal;

pub const BIN: &str = env!("CARGO_BIN_EXE_envbro");
pub const PASS: &str = "correct horse battery";
pub const WRONG: &str = "correct horse batteru";

/// Generous on purpose: only a process that hangs should ever get here.
pub const TIMEOUT: Duration = Duration::from_secs(120);

pub struct Sandbox {
    dir: TempDir,
}

impl Sandbox {
    pub fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        for sub in ["vault", "home", "tmp", "src", "run", "actions"] {
            fs::create_dir(dir.path().join(sub)).unwrap();
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let private = fs::Permissions::from_mode(0o700);
            fs::set_permissions(dir.path().join("run"), private).unwrap();
        }
        Self { dir }
    }

    pub fn vault(&self) -> PathBuf {
        self.dir.path().join("vault")
    }

    /// The environment every envbro process of this sandbox gets.
    pub fn envs(&self, pass: &str) -> Vec<(&'static str, PathBuf)> {
        vec![
            ("ENVBRO_ROOT", self.vault()),
            ("ENVBRO_PASSPHRASE", PathBuf::from(pass)),
            ("HOME", self.dir.path().join("home")),
            ("TMPDIR", self.dir.path().join("tmp")),
            // Or the tests would see the setup and the unlocked vault of whoever runs them.
            ("XDG_RUNTIME_DIR", self.dir.path().join("run")),
            ("ENVBRO_TEST_POLICY_DIR", self.dir.path().join("actions")),
        ]
    }

    pub fn run(&self, pass: &str, args: &[&str]) -> Output {
        self.run_in(pass, &self.dir.path().join("src"), args)
    }

    pub fn run_in(&self, pass: &str, cwd: &Path, args: &[&str]) -> Output {
        let mut cmd = assert_cmd::Command::new(BIN);
        cmd.args(args);
        self.finish(cmd, pass, cwd)
    }

    /// Runs a prepared command in this sandbox, without a terminal, and panics if it hangs.
    pub fn finish(&self, mut cmd: assert_cmd::Command, pass: &str, cwd: &Path) -> Output {
        let started = Instant::now();
        let out = cmd
            .current_dir(cwd)
            .envs(self.envs(pass))
            .env_remove("RUST_LOG")
            .timeout(TIMEOUT)
            .output()
            .unwrap();
        assert!(started.elapsed() < TIMEOUT, "envbro hung: {cmd:?}");
        out
    }

    /// Like `run`, with `input` on stdin.
    pub fn feed(&self, pass: &str, args: &[&str], input: impl Into<Vec<u8>>) -> Output {
        let mut cmd = assert_cmd::Command::new(BIN);
        cmd.args(args).write_stdin(input);
        self.finish(cmd, pass, &self.dir.path().join("src"))
    }

    /// `envbro add`: one key with its value and a description made up from its name.
    #[track_caller]
    pub fn add(&self, secret: &str, key: &str, value: &str, options: &[&str]) {
        let description = format!("what {key} is for");
        let mut args = vec!["add", secret, key];
        if !options.contains(&"--description") {
            args.extend(["--description", &description]);
        }
        args.extend(options);
        let out = self.feed(PASS, &args, value);
        assert!(out.status.success(), "add {secret} {key}: {out:?}");
    }

    /// What `envbro find --json` prints, whatever its exit status says about finding nothing.
    #[track_caller]
    pub fn find(&self, words: &[&str]) -> Vec<serde_json::Value> {
        let out = self.run(PASS, &[&["find", "--json"], words].concat());
        match serde_json::from_slice(&out.stdout) {
            Ok(found) => found,
            Err(e) => panic!("find --json {words:?} printed no JSON array: {e}, {out:?}"),
        }
    }

    /// The one match of `find` for this key, which has to exist.
    #[track_caller]
    pub fn found(&self, secret: &str, key: &str) -> serde_json::Value {
        let mut found = self.find(&[key]);
        found.retain(|f| f["secret"] == secret && f["key"] == key);
        assert_eq!(found.len(), 1, "matches for {secret} {key}: {found:?}");
        found.remove(0)
    }

    /// `envbro list`, which needs the vault unlocked.
    pub fn list(&self) -> Output {
        self.list_with(PASS)
    }

    pub fn list_with(&self, pass: &str) -> Output {
        self.run(pass, &["list"])
    }

    /// `envbro list` without any passphrase in the environment.
    pub fn list_locked(&self) -> Output {
        let mut cmd = assert_cmd::Command::new(BIN);
        cmd.arg("list");
        let started = Instant::now();
        let out = cmd
            .current_dir(self.dir.path().join("src"))
            .envs(self.envs(""))
            .env_remove("ENVBRO_PASSPHRASE")
            .env_remove("RUST_LOG")
            .timeout(TIMEOUT)
            .output()
            .unwrap();
        assert!(started.elapsed() < TIMEOUT, "envbro list hung");
        out
    }

    /// Writes `content` to its own source file, always named `app.env`, and returns the path.
    pub fn source(&self, content: &str) -> String {
        let dir = tempfile::tempdir_in(self.dir.path().join("src"))
            .unwrap()
            .keep();
        let path = dir.join("app.env");
        fs::write(&path, content).unwrap();
        path.to_str().unwrap().to_owned()
    }

    pub fn register_out(&self, pass: &str, project: &str, env: &str, content: &str) -> Output {
        let path = self.source(content);
        let describe = describe_args(content);
        let mut args = vec!["register", project, env, "--path", &path, "-f"];
        args.extend(describe.iter().map(String::as_str));
        self.run(pass, &args)
    }

    #[track_caller]
    pub fn register(&self, project: &str, env: &str, content: &str) {
        let out = self.register_out(PASS, project, env, content);
        assert!(out.status.success(), "register {project}/{env}: {out:?}");
    }

    /// The exact content of an entry, as `envbro set` writes it, or what went wrong.
    pub fn read(&self, pass: &str, project: &str, env: &str) -> Result<String, Output> {
        let cwd = tempfile::tempdir_in(self.dir.path().join("src")).unwrap();
        let out = self.run_in(pass, cwd.path(), &["set", project, env, "-f"]);
        if !out.status.success() {
            return Err(out);
        }
        Ok(fs::read_to_string(cwd.path().join("app.env")).unwrap())
    }

    #[track_caller]
    pub fn assert_content(&self, project: &str, env: &str, expected: &str) {
        match self.read(PASS, project, env) {
            Ok(got) => assert!(
                got == expected,
                "{project}/{env} has other content ({} bytes instead of {})",
                got.len(),
                expected.len()
            ),
            Err(out) => panic!("{project}/{env} can't be read: {out:?}"),
        }
    }

    /// Whether `envbro list` shows this word (tests use names that are unique in the output).
    #[track_caller]
    pub fn is_listed(&self, name: &str) -> bool {
        let out = self.list();
        assert!(out.status.success(), "list failed: {out:?}");
        String::from_utf8_lossy(&out.stdout).contains(name)
    }

    /// `None` when the entry is not listed. A listed entry that can't be opened is a broken vault.
    #[track_caller]
    pub fn entry(&self, project: &str, env: &str) -> Option<String> {
        if self.is_listed(env) {
            match self.read(PASS, project, env) {
                Ok(content) => Some(content),
                Err(out) => panic!("{project}/{env} is listed but can't be read: {out:?}"),
            }
        } else {
            // Not `show`, which only works at a terminal.
            let out = match self.read(PASS, project, env) {
                Ok(_) => panic!("{project}/{env} can be read, but isn't listed"),
                Err(out) => out,
            };
            assert!(
                text(&out).contains("Environment not found"),
                "{project}/{env} is not listed, yet not reported as missing: {out:?}"
            );
            None
        }
    }

    /// Bytes used by the vault, `HOME` and `TMPDIR`: everywhere envbro could leave data behind.
    pub fn disk_usage(&self) -> u64 {
        ["vault", "home", "tmp"]
            .iter()
            .flat_map(|sub| files(&self.dir.path().join(sub)))
            .filter_map(|f| fs::metadata(f).ok())
            .map(|m| m.len())
            .sum()
    }

    /// Fails if `needle` is stored readably anywhere envbro could have put it.
    #[track_caller]
    pub fn assert_not_on_disk(&self, needle: &str) {
        for sub in ["vault", "home", "tmp"] {
            for file in files(&self.dir.path().join(sub)) {
                let bytes = fs::read(&file).unwrap();
                assert!(
                    !bytes.windows(needle.len()).any(|w| w == needle.as_bytes()),
                    "{} holds unencrypted data",
                    file.display()
                );
            }
        }
    }
}

/// The `--describe` options that `register` needs for a file with this content. It has to accept
/// them for keys the entry already has: a script can't know which those are.
pub fn describe_args(content: &str) -> Vec<String> {
    content
        .lines()
        .map(|line| line.trim_start().trim_start_matches("export "))
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| line.split_once('='))
        .flat_map(|(key, _)| {
            let key = key.trim();
            ["--describe".into(), format!("{key}=what {key} is for")]
        })
        .collect()
}

/// A text field of a match of `find --json`. A field without a value may be null, "" or missing.
pub fn field<'a>(found: &'a serde_json::Value, name: &str) -> Option<&'a str> {
    match &found[name] {
        serde_json::Value::Null => None,
        serde_json::Value::String(s) => Some(s.as_str()).filter(|s| !s.is_empty()),
        other => panic!("{name} is not a string: {other}"),
    }
}

/// Fails if any of the values is in what envbro printed.
#[track_caller]
pub fn assert_no_values(out: &Output, values: &[&str]) {
    let printed = text(out);
    for value in values {
        assert!(!printed.contains(value), "printed {value:?}: {out:?}");
    }
}

/// Fails if a word is readable in the contents or the names of the files below `dir`.
#[track_caller]
pub fn assert_unreadable(dir: &Path, words: &[&str]) {
    for (path, bytes) in snapshot(dir) {
        let name = path.to_string_lossy().to_lowercase().into_bytes();
        let bytes = bytes.to_ascii_lowercase();
        for word in words {
            let word = word.to_lowercase();
            for place in [&name, &bytes] {
                assert!(
                    !place.windows(word.len()).any(|w| w == word.as_bytes()),
                    "{word:?} is readable in {}",
                    path.display()
                );
            }
        }
    }
}

/// The date this many days from today, as `YYYY-MM-DD` in UTC. The local date can be a day off, so
/// tests must not depend on a single day.
pub fn date_in(days: i64) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    // Days to a civil date, counting years from March and eras of 400 years.
    let z = (now.as_secs() / 86_400) as i64 + days + 719_468;
    let (era, doe) = (z.div_euclid(146_097), z.rem_euclid(146_097));
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}")
}

/// stdout and stderr together.
pub fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// All files below `dir`. Files that vanish meanwhile are fine.
pub fn files(dir: &Path) -> Vec<PathBuf> {
    let mut found = vec![];
    let Ok(entries) = fs::read_dir(dir) else {
        return found;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            found.extend(files(&path));
        } else {
            found.push(path);
        }
    }
    found
}

/// Every file below `dir` with its bytes.
pub fn snapshot(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    files(dir)
        .into_iter()
        .map(|f| {
            (
                f.strip_prefix(dir).unwrap().to_owned(),
                fs::read(&f).unwrap(),
            )
        })
        .collect()
}

/// A snapshot without lock files, which hold no vault data: empty files and `lock` / `*.lock`.
pub fn data_snapshot(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut snap = snapshot(dir);
    snap.retain(|path, bytes| {
        let name = path.file_name().unwrap().to_string_lossy().to_lowercase();
        !bytes.is_empty() && name != "lock" && !name.ends_with(".lock")
    });
    snap
}

pub fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.path().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).unwrap();
        }
    }
}

/// Reproducible text of `len` bytes that does not compress away.
pub fn noise(seed: u64, len: usize) -> String {
    let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let mut out = String::with_capacity(len + 32);
    out.push_str("NOISE=");
    while out.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.push_str(&format!("{state:016x}"));
    }
    out.truncate(len);
    out
}
