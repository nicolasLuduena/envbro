//! A vault folder that somebody else could write to, such as a synced copy, and damaged vaults.
//!
//! Vaults that could make envbro use endless memory or time are only opened with [`capped`], and
//! hold nothing endless themselves (no `/dev/zero`). If a check is lost, the test has to fail
//! quickly instead of taking the machine down.

mod support;

use std::fs;
use std::process::Output;
use std::time::Duration;
use support::{files, text, Sandbox, BIN, PASS};

/// Runs envbro with at most 2 GiB of memory (where `ulimit -v` works) and 10 seconds.
fn capped(sb: &Sandbox, args: &[&str]) -> Output {
    let run = "ulimit -v 2097152 2>/dev/null; exec \"$0\" \"$@\"";
    assert_cmd::Command::new("sh")
        .args(["-c", run, BIN])
        .args(args)
        .envs(sb.envs(PASS))
        .timeout(Duration::from_secs(10))
        .output()
        .unwrap()
}

/// Changes a value in `vault.json`.
fn edit(sb: &Sandbox, change: impl FnOnce(&mut serde_json::Value)) {
    let path = sb.vault().join("vault.json");
    let mut json = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    change(&mut json);
    fs::write(&path, serde_json::to_vec(&json).unwrap()).unwrap();
}

#[test]
fn force_replaces_a_damaged_entry() {
    let sb = Sandbox::new();
    sb.register("web", "dev", "A=1");
    fs::write(files(&sb.vault().join("entries")).remove(0), "garbage").unwrap();

    let path = sb.source("A=2");
    let out = sb.run(PASS, &["register", "web", "dev", "--path", &path]);
    assert!(!out.status.success(), "{out:?}");
    assert!(text(&out).contains("--force"), "{out:?}");

    sb.register("web", "dev", "A=2");
    sb.assert_content("web", "dev", "A=2");
}

/// Entries that an older vault.json doesn't list count as leftovers.
#[test]
fn a_missing_vault_json_comes_with_safe_advice() {
    let sb = Sandbox::new();
    sb.register("web", "dev", "A=1");
    fs::remove_file(sb.vault().join("vault.json")).unwrap();
    let out = text(&sb.list());
    assert!(out.contains("whole folder"), "{out}");
    assert!(out.contains("delete"), "{out}");
}

#[cfg(unix)]
#[test]
fn extreme_argon2_costs_are_refused() {
    // 3 GiB is above the cap, so it fails either way, but only envbro's own check names Argon2.
    for (cost, value) in [("memory_kib", 3 << 20), ("iterations", u32::MAX)] {
        let sb = Sandbox::new();
        sb.register("web", "dev", "A=1");
        edit(&sb, |json| json["keys"][0]["argon2id"][cost] = value.into());
        let out = capped(&sb, &["run", "web/dev", "--", "true"]);
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        assert!(text(&out).contains("Argon2"), "{out:?}");
    }
}

/// Neither a folder nor a file that isn't envbro's may keep replaced secrets on disk.
#[test]
fn strange_files_do_not_stop_cleaning_up() {
    let sb = Sandbox::new();
    sb.register("web", "dev", "A=1");
    let entries = sb.vault().join("entries");
    for i in 0..8 {
        fs::create_dir(entries.join(format!("{i:032x}"))).unwrap();
    }
    fs::create_dir(entries.join("folder")).unwrap();
    fs::write(entries.join("notes.txt"), "mine").unwrap();

    for i in 0..8 {
        sb.register("web", "dev", &format!("A={i}"));
    }

    assert_eq!(files(&entries).len(), 2, "one entry and notes.txt");
    assert!(entries.join("notes.txt").exists());
}

#[cfg(unix)]
mod unix {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::path::Path;
    use std::process::Command;

    fn mkfifo(path: &Path) {
        assert!(Command::new("mkfifo").arg(path).status().unwrap().success());
    }

    #[test]
    fn a_symlinked_entries_folder_is_refused() {
        let sb = Sandbox::new();
        sb.register("web", "dev", "A=1");
        let outside = tempfile::tempdir().unwrap();
        // Even a name that looks like an entry.
        let precious = outside.path().join("0".repeat(32));
        fs::write(&precious, "mine").unwrap();
        fs::remove_dir_all(sb.vault().join("entries")).unwrap();
        symlink(outside.path(), sb.vault().join("entries")).unwrap();

        let out = sb.register_out(PASS, "web", "new", "B=2");
        assert!(!out.status.success());
        assert!(text(&out).contains("entries is not a folder"), "{out:?}");
        assert_eq!(files(outside.path()), [precious]);
    }

    #[test]
    fn a_planted_temporary_file_is_not_used() {
        let sb = Sandbox::new();
        sb.register("web", "dev", "A=1");
        let tmp = sb.vault().join("vault.json.tmp");
        let outside = tempfile::tempdir().unwrap();
        let precious = outside.path().join("precious");
        fs::write(&precious, "mine").unwrap();

        symlink(&precious, &tmp).unwrap();
        sb.register("web", "dev", "A=2");
        assert_eq!(fs::read_to_string(&precious).unwrap(), "mine");

        fs::write(&tmp, "").unwrap();
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o666)).unwrap();
        sb.register("web", "dev", "A=3");
        let vault_json = fs::symlink_metadata(sb.vault().join("vault.json")).unwrap();
        assert!(vault_json.is_file());
        assert_eq!(vault_json.permissions().mode() & 0o777, 0o600);
        sb.assert_content("web", "dev", "A=3");
    }

    /// Reading one would hang, maybe with the lock held.
    #[test]
    fn named_pipes_are_not_opened() {
        for name in ["vault.json", "lock", "entry"] {
            let sb = Sandbox::new();
            sb.register("web", "dev", "A=1");
            let path = match name {
                "entry" => files(&sb.vault().join("entries")).remove(0),
                name => sb.vault().join(name),
            };
            fs::remove_file(&path).unwrap();
            mkfifo(&path);
            let out = capped(&sb, &["run", "web/dev", "--", "true"]);
            assert_eq!(out.status.code(), Some(1), "{name}: {out:?}");
            assert!(text(&out).contains("not a regular file"), "{name}: {out:?}");
        }
    }

    #[test]
    fn a_symlinked_lock_file_creates_nothing_elsewhere() {
        let sb = Sandbox::new();
        sb.register("web", "dev", "A=1");
        let outside = tempfile::tempdir().unwrap();
        fs::remove_file(sb.vault().join("lock")).unwrap();
        symlink(outside.path().join("new"), sb.vault().join("lock")).unwrap();
        assert!(!sb.register_out(PASS, "web", "new", "B=2").status.success());
        assert!(files(outside.path()).is_empty());
    }
}

/// The index says which file holds which entry, and what the keys are for.
#[test]
fn a_changed_index_does_not_open() {
    let sb = Sandbox::new();
    sb.register("web", "dev", "A=1");
    edit(&sb, |json| {
        let index = json["index"].as_str().unwrap();
        let last = if index.ends_with('0') { "1" } else { "0" };
        json["index"] = format!("{}{last}", &index[..index.len() - 1]).into();
    });
    let out = sb.list();
    assert!(!out.status.success(), "{out:?}");
    assert!(text(&out).contains("vault.json is damaged"), "{out:?}");
}

/// In a version 1 vault anybody can change names and ids.
#[cfg(unix)]
#[test]
fn changed_names_and_ids_in_an_old_vault_open_nothing() {
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/vault-v1");
    let sb = Sandbox::new();
    support::copy_dir(&fixture, &sb.vault());
    edit(&sb, |json| {
        json["projects"]["web"]["dev"]["filename"] = "../.bashrc".into();
    });
    let out = sb.read(PASS, "web", "dev").unwrap_err();
    assert!(text(&out).contains("damaged"), "{out:?}");

    let outside = sb.source("elsewhere");
    for id in [&outside, "../lock", "", "ABCDEFABCDEFABCDEFABCDEFABCDEFAB"] {
        let sb = Sandbox::new();
        support::copy_dir(&fixture, &sb.vault());
        edit(&sb, |json| json["projects"]["web"]["dev"]["id"] = id.into());
        let out = capped(&sb, &["run", "web/dev", "--", "true"]);
        assert!(!out.status.success());
        assert!(text(&out).contains("vault.json is damaged"), "{out:?}");
    }
}
