//! Shared helpers for the black-box tests of ticket #25.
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
        for sub in ["vault", "home", "tmp", "src"] {
            fs::create_dir(dir.path().join(sub)).unwrap();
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

    /// `envbro list` without any passphrase in the environment.
    pub fn list(&self) -> Output {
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
        self.run(pass, &["register", project, env, "--path", &path, "-f"])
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
            let out = self.run(PASS, &["show", project, env]);
            assert!(!out.status.success(), "{project}/{env} shown, not listed");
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
