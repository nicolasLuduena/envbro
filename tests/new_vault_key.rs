//! Ticket #27: `envbro passphrase --new-key` encrypts the whole vault again with a new key, for
//! when the passphrase or the recovery key has leaked. And whatever interrupts any of the commands,
//! the vault opens either as before or completely as after it.
#![cfg(unix)]

#[path = "support/recovery.rs"]
mod recovery;
mod support;
#[path = "support/unix_terminal.rs"]
mod unix_terminal;

use recovery::*;
use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};
use support::*;
use unix_terminal::Terminal;

const ENTRIES: [Entry; 3] = [
    ("web", "dev", "TOKEN=canary-dev\n"),
    ("web", "prod", "# comment\nTOKEN=\"canary prod\"\n"),
    ("billing", "staging", "STRIPE_KEY=canary-stripe\n"),
];

const NEW_KEY: [&str; 2] = ["passphrase", "--new-key"];

fn vault() -> (Sandbox, String) {
    let sb = vault_with(&ENTRIES);
    let key = create_recovery_key(&sb, PASS);
    (sb, key)
}

/// The names of the entries' files, and the index without them.
fn ids(mut index: Value) -> (BTreeSet<String>, Value) {
    let mut ids = BTreeSet::new();
    for project in index["projects"].as_object_mut().unwrap().values_mut() {
        for entry in project.as_object_mut().unwrap().values_mut() {
            let id = entry.as_object_mut().unwrap().remove("id").unwrap();
            ids.insert(id.as_str().unwrap().to_owned());
        }
    }
    (ids, index)
}

#[test]
fn everything_gets_a_new_key() {
    let (sb, old_key) = vault();
    let out = sb.run(
        PASS,
        &["describe", "web/dev", "TOKEN", "--account", "robot"],
    );
    assert!(out.status.success(), "{out:?}");
    let (old_ids, old_index) = ids(old_build_index(&sb, PASS).unwrap());
    let old_sealed = sealed_keys(&sb);
    let old_files = data_snapshot(&sb.vault());

    let done = new_key(PASS, NEW).succeed(&sb);
    let key = done.key.unwrap();
    assert_ne!(key, old_key);
    let before = Access {
        pass: PASS,
        key: Some(&old_key),
    };
    let after = Access {
        pass: NEW,
        key: Some(&key),
    };
    assert!(is_changed(&sb, before, after, &ENTRIES));
    assert_opens_none(&sb, PASS, &ENTRIES);

    // What an older envbro finds is the same, in other files.
    let (new_ids, new_index) = ids(old_build_index(&sb, NEW).unwrap());
    assert_eq!(new_index, old_index);
    assert_eq!(new_ids.len(), ENTRIES.len());
    assert!(new_ids.is_disjoint(&old_ids), "{new_ids:?}");
    assert_eq!(sealed_keys(&sb).len(), 2);
    assert_gone(&sb, &old_sealed.iter().collect::<Vec<_>>());
    for (path, bytes) in data_snapshot(&sb.vault()) {
        let is_old = old_files.values().any(|old| *old == bytes);
        assert!(!is_old, "{} is as before", path.display());
        let is_index = path == Path::new("vault.json");
        assert!(is_index || !old_files.contains_key(&path), "{path:?}");
        let mode = fs::metadata(sb.vault().join(&path)).unwrap().permissions();
        assert_eq!(mode.mode() & 0o077, 0, "{path:?}");
    }

    // Somebody who had the old key gets nowhere with it: not with the old sealed keys, either.
    let mut keys = old_sealed;
    keys.extend(sealed_keys(&sb));
    set_sealed_keys(&sb, keys);
    for (project, env, _) in ENTRIES {
        assert!(sb.read(PASS, project, env).is_err());
    }
    assert!(!sb.list_with(PASS).status.success());

    // The user has to know what this doesn't help with. How that is said is left open.
    let printed = done.printed.to_lowercase();
    let says = |words: &[&str]| words.iter().any(|word| printed.contains(word));
    assert!(says(&["copy", "copies", "backup"]), "{printed}");
    assert!(says(&["leak", "secrets", "values"]), "{printed}");
}

#[test]
fn a_vault_without_a_recovery_key_gets_the_offer() {
    let vault = vault_with(&ENTRIES);
    for accept in [true, false] {
        let sb = copy(&vault);
        let done = new_key_and_offer(PASS, NEW, accept).succeed(&sb);
        assert_eq!(done.key.is_some(), accept, "{}", done.printed);
        assert_opens_all(&sb, NEW, &ENTRIES);
        assert_opens_none(&sb, PASS, &ENTRIES);
        assert_eq!(sealed_keys(&sb).len(), if accept { 2 } else { 1 });
        assert!(done.key.is_none_or(|key| recovers(&sb, &key)));
    }
}

#[test]
fn a_vault_without_secrets_gets_a_new_key_too() {
    let sb = vault_with(&ENTRIES[..1]);
    let out = sb.run(PASS, &["rm", "web", "dev", "--force"]);
    assert!(out.status.success(), "{out:?}");
    let key = create_recovery_key(&sb, PASS);
    let new = new_key(PASS, NEW).succeed(&sb).key.unwrap();
    assert!(opens(&sb, NEW) && !opens(&sb, PASS));
    assert!(recovers(&sb, &new) && !recovers(&sb, &key));
    let out = sb.register_out(NEW, "web", "dev", ENTRIES[0].2);
    assert!(out.status.success(), "{out:?}");
    assert_opens_all(&sb, NEW, &ENTRIES[..1]);
}

/// What it would write could never be opened.
#[test]
fn a_process_from_before_the_new_key_has_to_stop() {
    let (sb, _) = vault();
    let path = sb.source("TOKEN=canary-new\n");
    let args = ["register", "web", "dev", "--path", &path];
    let mut process = Terminal::start(&sb, &args, |_| ());
    process.wait_for("Are you sure you want to change");
    new_key(PASS, NEW).succeed(&sb);
    let before = data_snapshot(&sb.vault());
    process.answer("y");
    let done = end(&mut process);
    assert!(!done.status.success(), "{}", done.printed);
    assert!(done.printed.contains(REPLACED), "{}", done.printed);
    assert!(data_snapshot(&sb.vault()) == before);
    assert_opens_all(&sb, NEW, &ENTRIES);
}

#[test]
fn an_entry_that_can_not_be_read_stops_everything() {
    let (vault, key) = vault();
    let others = files(&vault.vault());
    vault.register("web", "broken", "A=1\nB=2\n");
    let mut new = files(&vault.vault());
    new.retain(|file| !others.contains(file));
    assert_eq!(new.len(), 1, "{new:?}");
    let entry = new[0].strip_prefix(vault.vault()).unwrap();

    for what in ["changed", "cut off", "missing", "unreadable"] {
        let sb = copy(&vault);
        let file = sb.vault().join(entry);
        let mut bytes = fs::read(&file).unwrap();
        fs::remove_file(&file).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        match what {
            "changed" => fs::write(&file, bytes).unwrap(),
            "cut off" => fs::write(&file, "short").unwrap(),
            "missing" => (),
            // As good as a file without permissions, also for root.
            _ => fs::create_dir(&file).unwrap(),
        }
        let before = data_snapshot(&sb.vault());
        let done = run_as_far_as_it_goes(&sb, &NEW_KEY, PASS, NEW);
        assert!(!done.status.success(), "{what}: {}", done.printed);
        let printed = &done.printed;
        assert!(printed.contains("web/broken"), "{what}: {printed}");
        assert!(data_snapshot(&sb.vault()) == before, "{what}: wrote");
        assert_opens_all(&sb, PASS, &ENTRIES);
        assert!(!opens(&sb, NEW));
        assert!(recovers(&sb, &key));
    }
}

// Interruptions.

const BIG: usize = 2_000_000;
/// Stops a `BIG` write after 512 KiB or 1 MiB, because a block has 512 bytes, or 1024 in the `sh` of
/// macOS. The other entries are smaller than that.
const PARTIAL: u32 = 1024;
const _: () = assert!(PARTIAL as usize * 1024 < BIG);

/// The first and the last one of these are small, and `web/prod` is `BIG`.
struct Large {
    contents: Vec<(String, String)>,
    sb: Sandbox,
    key: String,
}

impl Large {
    fn new() -> Self {
        let content = |n: usize| match n {
            0 | 5 => format!("N={n}\n"),
            3 => noise(3, BIG),
            n => noise(n as u64, 300_000),
        };
        let contents: Vec<_> = (0..6).map(|n| (format!("env{n}"), content(n))).collect();
        let sb = Sandbox::new();
        for (env, content) in &contents {
            sb.register("web", env, content);
        }
        let key = create_recovery_key(&sb, PASS);
        Self { contents, sb, key }
    }

    fn entries(&self) -> Vec<Entry<'_>> {
        let entries = self.contents.iter();
        entries.map(|(env, c)| ("web", &env[..], &c[..])).collect()
    }

    fn before(&self) -> Access<'_> {
        Access {
            pass: PASS,
            key: Some(&self.key),
        }
    }

    /// Every command that changes who gets in.
    fn dialogs(&self) -> [Dialog; 4] {
        [
            new_key(PASS, NEW),
            passphrase(PASS, NEW),
            recover(&self.key, NEW),
            replace_recovery_key(PASS),
        ]
    }

    /// `shown` is the recovery key that the command showed.
    fn after<'a>(&'a self, dialog: &Dialog, shown: Option<&'a str>) -> Access<'a> {
        let is_recovery_key = dialog.args == ["recovery-key"];
        Access {
            pass: if is_recovery_key { PASS } else { NEW },
            key: shown.or(Some(&self.key)),
        }
    }

    /// Also cleans up what the interruption left behind.
    #[track_caller]
    fn check(&self, sb: &Sandbox, dialog: &Dialog, shown: Option<&str>) -> bool {
        let mut secrets = vec![PASS, NEW, &self.key];
        secrets.extend(shown);
        assert_not_in_sandbox(sb, &secrets);

        let after = self.after(dialog, shown);
        let changed = is_changed(sb, self.before(), after, &self.entries());
        let pass = if changed { after.pass } else { PASS };
        let out = sb.register_out(pass, "web", "sweeper", "A=1\n");
        assert!(out.status.success(), "{out:?}");
        let left = sb.disk_usage().saturating_sub(self.sb.disk_usage());
        assert!(left < 256 * 1024, "{left} bytes were left behind");
        assert_eq!(old_build_contents(sb, pass).len(), self.contents.len() + 1);
        changed
    }
}

/// A write that fails as on a full disk, or that envbro doesn't survive: at once, inside a small
/// file, inside a big one.
#[test]
fn a_write_that_stops_changes_nothing() {
    let large = &Large::new();
    thread::scope(|scope| {
        for dialog in large.dialogs() {
            let all =
                [0, 1, PARTIAL].map(|blocks| [(Stop::Failed, blocks), (Stop::Killed, blocks)]);
            let mut stops = all.concat();
            if dialog.args != NEW_KEY {
                // The others only write `vault.json`.
                stops = vec![(Stop::Killed, 0), (Stop::Failed, 1)];
            }
            for (stop, blocks) in stops {
                let dialog = dialog.clone();
                scope.spawn(move || {
                    let sb = copy(&large.sb);
                    let done = dialog.run_limited(&sb, stop, blocks);
                    let what = format!("{:?}, {stop:?} at {blocks}", dialog.args);
                    assert!(!done.status.success(), "{what}: {}", done.printed);
                    let changed = large.check(&sb, &dialog, done.key.as_deref());
                    assert!(!changed, "{what}: {}", done.printed);
                });
            }
        }
    });
}

/// The new entries can be written, but not the new `vault.json`, or the other way round.
#[test]
fn a_folder_that_can_not_be_written_changes_nothing() {
    let (vault, key) = vault();
    for folder in ["", "entries"] {
        let sb = copy(&vault);
        let path = sb.vault().join(folder);
        let chmod = |mode| fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        chmod(0o500);
        let done = new_key(PASS, NEW).run(&sb);
        chmod(0o700);
        let before = Access {
            pass: PASS,
            key: Some(&key),
        };
        let after = Access {
            pass: NEW,
            key: done.key.as_deref(),
        };
        let changed = is_changed(&sb, before, after, &ENTRIES);
        // It works for root.
        assert_eq!(changed, done.status.success(), "{}", done.printed);
    }
}

/// Every file of the vault with its size.
fn state(sb: &Sandbox) -> BTreeSet<(PathBuf, u64)> {
    let size = |f: &PathBuf| f.metadata().map(|m| m.len()).unwrap_or(0);
    files(&sb.vault())
        .into_iter()
        .map(|f| (f.clone(), size(&f)))
        .collect()
}

/// Kills envbro `after` this time since the last answer, or since the first change of the vault.
#[track_caller]
fn killed(sb: &Sandbox, dialog: &Dialog, after: Duration, on_change: bool) -> Option<String> {
    let (mut terminal, last) = dialog.start_up_to_last(sb);
    let before = state(sb);
    last.reply(&mut terminal);
    let started = Instant::now();
    while on_change
        && state(sb) == before
        && terminal.child.try_wait().unwrap().is_none()
        && started.elapsed() < TIMEOUT
    {
        thread::sleep(Duration::from_micros(100));
    }
    thread::sleep(after);
    recovery_keys(&terminal.stop()).pop()
}

#[test]
fn a_killed_command_leaves_a_vault_that_opens() {
    let large = &Large::new();
    for dialog in &large.dialogs() {
        let sb = copy(&large.sb);
        let (mut terminal, last) = dialog.start_up_to_last(&sb);
        let started = Instant::now();
        last.reply(&mut terminal);
        assert!(end(&mut terminal).status.success());
        let normal = started.elapsed();

        // Only `--new-key` takes long enough for more.
        let count = if dialog.args == NEW_KEY { 5 } else { 1 };
        let mut moments: Vec<_> = (1..=count)
            .map(|i| (normal * i / (count + 1), false))
            .collect();
        let after_change = [0, 1, 3, 8, 20].iter().take(count as usize);
        moments.extend(after_change.map(|ms| (Duration::from_millis(*ms), true)));
        thread::scope(|scope| {
            for (after, on_change) in moments {
                scope.spawn(move || {
                    let sb = copy(&large.sb);
                    let shown = killed(&sb, dialog, after, on_change);
                    large.check(&sb, dialog, shown.as_deref());
                });
            }
        });
    }
}

/// Stops envbro again and again on its way, and looks at the vault as it is at that moment.
#[cfg(target_os = "linux")]
#[test]
fn the_vault_opens_at_every_moment() {
    use rustix::process::{kill_process, Pid, Signal};
    let large = &Large::new();
    for dialog in &large.dialogs() {
        let sb = copy(&large.sb);
        let (mut terminal, last) = dialog.start_up_to_last(&sb);
        let shown = recovery_keys(&terminal.seen()).pop();
        let shown = shown.as_deref();
        let pid = Pid::from_child(&terminal.child);
        last.reply(&mut terminal);

        let mut moments = vec![];
        let mut seen = BTreeSet::from([state(&sb)]);
        while terminal.child.try_wait().unwrap().is_none() {
            // Nobody has waited for it, so it is still the same process.
            kill_process(pid, Signal::STOP).unwrap();
            let is_stopped = || {
                let stat = fs::read_to_string(format!("/proc/{}/stat", pid.as_raw_nonzero()));
                let stat = stat.unwrap();
                let state = stat.rsplit(") ").next().unwrap().chars().next().unwrap();
                "TZX".contains(state)
            };
            while !is_stopped() {
                thread::sleep(Duration::from_micros(50));
            }
            if seen.insert(state(&sb)) {
                moments.push(copy(&sb));
            }
            kill_process(pid, Signal::CONT).unwrap();
            thread::sleep(Duration::from_micros(300));
        }
        assert!(end(&mut terminal).status.success());
        assert!(large.check(&sb, dialog, shown), "{:?}", dialog.args);

        // Evenly spread, with the last two.
        let step = moments.len().div_ceil(6).max(1);
        thread::scope(|scope| {
            for (n, sb) in moments.iter().enumerate() {
                if n % step == 0 || n + 2 > moments.len() {
                    scope.spawn(move || large.check(sb, dialog, shown));
                }
            }
        });
    }
}

#[test]
fn processes_that_write_meanwhile_lose_nothing() {
    let (vault, _) = vault();
    for round in 0..4 {
        let sb = &copy(&vault);
        let dialog = new_key(PASS, NEW);
        let (mut terminal, last) = dialog.start_up_to_last(sb);
        let stored = thread::scope(|scope| {
            let writers: Vec<_> = (0..4)
                .map(|n| {
                    scope.spawn(move || {
                        // From before the last answer to after it is all done.
                        thread::sleep(Duration::from_millis(15 * n * round));
                        let env = format!("env{n}");
                        let out = sb.register_out(PASS, "busy", &env, &format!("N={n}\n"));
                        // Too late: either it was unlocked before, or not at all.
                        let refused = ["Wrong passphrase", REPLACED];
                        let refused = refused.iter().any(|error| text(&out).contains(error));
                        assert_ne!(out.status.success(), refused, "{out:?}");
                        out.status.success().then_some((env, format!("N={n}\n")))
                    })
                })
                .collect();
            last.reply(&mut terminal);
            let done = end(&mut terminal);
            assert!(done.status.success(), "{}", done.printed);
            let stored = writers.into_iter().filter_map(|w| w.join().unwrap());
            stored.collect::<Vec<_>>()
        });
        assert_opens_none(sb, PASS, &ENTRIES);
        assert_opens_all(sb, NEW, &ENTRIES);
        for (env, content) in &stored {
            assert_opens_all(sb, NEW, &[("busy", env, content)]);
        }
    }
}
