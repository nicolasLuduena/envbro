//! Processes and prompts that overlap: who waits for whom, and which entry a change applies to.
//!
//! The lock tests hold the lock themselves instead of racing, so a missing lock always shows.

mod support;

use envbro::info::InfoChange;
use envbro::name::Key;
use envbro::vault::{EnvFile, Expect, UnlockedVault, Vault};
use secrecy::SecretString;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use support::{Sandbox, BIN, PASS, TIMEOUT, WRONG};

fn env_file(content: &str) -> EnvFile {
    EnvFile {
        filename: ".env".into(),
        content: content.into(),
    }
}

fn described(key: &str) -> BTreeMap<Key, InfoChange> {
    let info = InfoChange {
        description: Some("for tests".into()),
        ..Default::default()
    };
    BTreeMap::from([(key.parse().unwrap(), info)])
}

fn unlocked(root: &Path, passphrase: &str) -> UnlockedVault {
    Vault::at(root)
        .unlock_or_create(&SecretString::from(passphrase))
        .unwrap()
}

fn start(sb: &Sandbox, args: &[&str]) -> Child {
    Command::new(BIN)
        .args(args)
        .envs(sb.envs(PASS))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap()
}

/// Long enough for envbro to finish if nothing makes it wait.
fn still_runs(child: &mut Child) -> bool {
    thread::sleep(Duration::from_secs(1));
    child.try_wait().unwrap().is_none()
}

fn succeeds(mut child: Child) -> bool {
    let started = Instant::now();
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status.success();
        }
        if started.elapsed() > TIMEOUT {
            child.kill().unwrap();
            panic!("envbro hung");
        }
        thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn everyone_waits_for_a_writer() {
    let sb = Sandbox::new();
    sb.register("web", "dev", "A=1");
    sb.register("web", "gone", "A=1");
    let path = sb.source("B=2");
    let lock = File::open(sb.vault().join("lock")).unwrap();

    lock.lock().unwrap();
    let mut children = [
        start(
            &sb,
            &[
                "register",
                "web",
                "new",
                "--path",
                &path,
                "--describe",
                "B=x",
            ],
        ),
        start(&sb, &["rm", "web", "gone", "-f"]),
        start(&sb, &["run", "web/dev", "--", "true"]),
    ];
    let waited = children.each_mut().map(still_runs);
    lock.unlock().unwrap();
    let succeeded = children.map(succeeds);

    assert_eq!(waited, [true; 3], "register, rm, run");
    assert_eq!(succeeded, [true; 3], "register, rm, run");
}

#[test]
fn writers_wait_for_a_reader_but_readers_do_not() {
    let sb = Sandbox::new();
    sb.register("web", "dev", "A=1");
    let path = sb.source("B=2");
    let lock = File::open(sb.vault().join("lock")).unwrap();

    lock.lock_shared().unwrap();
    let mut register = start(
        &sb,
        &[
            "register",
            "web",
            "new",
            "--path",
            &path,
            "--describe",
            "B=x",
        ],
    );
    let read = succeeds(start(&sb, &["run", "web/dev", "--", "true"]));
    let waited = still_runs(&mut register);
    lock.unlock().unwrap();

    assert!(succeeds(register));
    assert!(read);
    assert!(waited, "register didn't wait");
}

/// What the user confirmed was shown before the prompt. Another process may have stored something
/// else while it waited.
#[test]
fn a_change_applies_only_to_the_entry_that_was_shown() {
    let dir = tempfile::tempdir().unwrap();
    let vault = unlocked(dir.path(), PASS);
    vault
        .put(
            "web",
            "dev",
            &env_file("V=1"),
            &described("V"),
            Expect::Nothing,
        )
        .unwrap();
    let shown = vault.get("web", "dev").unwrap().unwrap();

    vault
        .put(
            "web",
            "dev",
            &env_file("V=2"),
            &described("V"),
            Expect::Anything,
        )
        .unwrap();
    let expect = Expect::Entry(&shown.id);
    assert!(vault
        .put("web", "dev", &env_file("V=3"), &described("V"), expect)
        .is_err());
    assert!(vault.delete("web", "dev", expect).is_err());
    assert!(vault
        .put(
            "web",
            "dev",
            &env_file("V=3"),
            &described("V"),
            Expect::Nothing
        )
        .is_err());

    let now = vault.get("web", "dev").unwrap().unwrap();
    assert_eq!(now.file, env_file("V=2"));
    vault
        .put(
            "web",
            "dev",
            &env_file("V=3"),
            &described("V"),
            Expect::Entry(&now.id),
        )
        .unwrap();
    let now = vault.get("web", "dev").unwrap().unwrap();
    vault.delete("web", "dev", Expect::Entry(&now.id)).unwrap();
    assert!(vault.get("web", "dev").unwrap().is_none());
}

/// Its key would write an entry that no passphrase opens.
#[test]
fn a_vault_replaced_after_unlocking_is_left_alone() {
    let dir = tempfile::tempdir().unwrap();
    let stale = unlocked(dir.path(), PASS);
    stale
        .put(
            "web",
            "dev",
            &env_file("OLD=1"),
            &described("OLD"),
            Expect::Nothing,
        )
        .unwrap();

    fs::remove_dir_all(dir.path().join("entries")).unwrap();
    fs::remove_file(dir.path().join("vault.json")).unwrap();
    let new = unlocked(dir.path(), WRONG);
    new.put(
        "web",
        "dev",
        &env_file("NEW=1"),
        &described("NEW"),
        Expect::Nothing,
    )
    .unwrap();

    for result in [
        stale.put(
            "web",
            "dev",
            &env_file("OLD=2"),
            &described("OLD"),
            Expect::Anything,
        ),
        stale.delete("web", "dev", Expect::Anything),
        stale.get("web", "dev").map(|_| ()),
    ] {
        let error = format!("{:#}", result.unwrap_err());
        assert!(error.contains("replaced"), "{error}");
    }
    let kept = new.get("web", "dev").unwrap().unwrap();
    assert_eq!(kept.file, env_file("NEW=1"));
}

#[cfg(unix)]
#[test]
fn a_read_only_vault_can_be_read() {
    use std::os::unix::fs::PermissionsExt;
    let sb = Sandbox::new();
    sb.register("web", "dev", "A=1");
    let chmod = |files, dirs| {
        for (path, mode) in [
            ("lock", files),
            ("vault.json", files),
            ("entries", dirs),
            ("", dirs),
        ] {
            let path = sb.vault().join(path);
            fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
        }
    };

    chmod(0o400, 0o500);
    let content = sb.read(PASS, "web", "dev");
    chmod(0o600, 0o700);

    assert_eq!(content.unwrap(), "A=1");
}
