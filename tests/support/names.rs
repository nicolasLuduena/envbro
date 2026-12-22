//! Shared helpers for the tests of ticket #20: every place where a command takes a name, and what
//! has to be true when that name is rejected.
#![allow(dead_code)]

use crate::support::{text, Sandbox, BIN};
use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::time::{Duration, SystemTime};

/// Generous on purpose: only a process that hangs should ever get here.
pub const PATIENCE: Duration = Duration::from_secs(30);

pub type Args = Vec<OsString>;

/// Bytes that don't have to be UTF-8.
#[cfg(unix)]
pub fn raw(bytes: &[u8]) -> OsString {
    use std::os::unix::ffi::OsStringExt;
    OsString::from_vec(bytes.to_vec())
}

pub fn args(parts: &[&OsStr]) -> Args {
    parts.iter().map(|p| p.to_os_string()).collect()
}

/// `command project env`, written so that a name starting with `-` still arrives as a name.
pub fn on_entry(sb: &Sandbox, command: &str, project: &OsStr, env: &OsStr) -> Args {
    let mut all: Args = vec![command.into()];
    if command == "register" {
        all.extend(["--path".into(), app_env(sb).into()]);
        // Without it, a name that gets through would still be refused.
        all.extend(["--describe".into(), "A=what A is for".into()]);
    }
    all.extend(["--".into(), project.into(), env.into()]);
    all
}

pub const ENTRY_COMMANDS: [&str; 4] = ["register", "set", "rm", "show"];

/// A valid env file to register, created on first use and always the same one.
pub fn app_env(sb: &Sandbox) -> PathBuf {
    let path = sandbox_dir(sb).join("app.env");
    if !path.exists() {
        fs::write(&path, "A=new").unwrap();
    }
    path
}

/// The bad name as a project and then as an environment on each command, and in `list --project`.
/// The other name, if there is one, is that of the stored entry `web/dev`.
pub fn everywhere(sb: &Sandbox, bad: &OsStr) -> Vec<Args> {
    let mut all = vec![];
    for command in ENTRY_COMMANDS {
        for (project, env) in [(bad, OsStr::new("dev")), (OsStr::new("web"), bad)] {
            let plain = on_entry(sb, command, project, env);
            if command != "show" {
                let mut forced = plain.clone();
                forced.insert(1, "--force".into());
                all.push(forced);
            }
            all.push(plain);
        }
    }
    all.extend(list_forms(bad));
    all
}

pub fn list_forms(project: &OsStr) -> Vec<Args> {
    let mut joined = OsString::from("--project=");
    joined.push(project);
    let mut all = vec![vec!["list".into(), joined]];
    // Separated by a space, it would be taken for an option.
    if !project.as_encoded_bytes().starts_with(b"-") {
        all.push(args(&["list".as_ref(), "-p".as_ref(), project]));
    }
    all
}

/// Runs envbro without a terminal. `pass: None` means there is no passphrase in the environment.
pub fn run(sb: &Sandbox, pass: Option<&str>, args: &[OsString]) -> Output {
    let mut cmd = assert_cmd::Command::new(BIN);
    cmd.args(args)
        .current_dir(sandbox_dir(sb).join("src"))
        .envs(sb.envs(pass.unwrap_or_default()))
        .env_remove("RUST_LOG")
        .timeout(PATIENCE);
    if pass.is_none() {
        cmd.env_remove("ENVBRO_PASSPHRASE");
    }
    cmd.output().unwrap()
}

/// The folder with everything a sandboxed envbro can reach: vault, `HOME`, `TMPDIR` and cwd.
pub fn sandbox_dir(sb: &Sandbox) -> PathBuf {
    sb.vault().parent().unwrap().to_owned()
}

/// Everything in the sandbox. The times also give away files that were created and removed again.
pub fn tree(sb: &Sandbox) -> BTreeMap<PathBuf, (SystemTime, Option<Vec<u8>>)> {
    fn walk(path: &Path, found: &mut BTreeMap<PathBuf, (SystemTime, Option<Vec<u8>>)>) {
        let meta = fs::symlink_metadata(path).unwrap();
        // Not everything can be read: some tests put a named pipe in the vault.
        let bytes = meta.is_file().then(|| fs::read(path).unwrap());
        found.insert(path.to_owned(), (meta.modified().unwrap(), bytes));
        if meta.is_dir() {
            for entry in fs::read_dir(path).unwrap() {
                walk(&entry.unwrap().path(), found);
            }
        }
    }
    let mut found = BTreeMap::new();
    walk(&sandbox_dir(sb), &mut found);
    found
}

/// What envbro printed, without digits: a log line may carry the time.
pub fn answer(out: &Output) -> String {
    let mut answer = text(out);
    answer.retain(|c| !c.is_ascii_digit());
    answer
}

/// envbro ended by itself with an error: it didn't succeed, hang or panic.
#[track_caller]
pub fn assert_failed(args: &[OsString], out: &Output) {
    let code = out.status.code();
    assert!(
        !matches!(code, None | Some(0) | Some(101)),
        "{args:?} was not rejected: {out:?}"
    );
}
