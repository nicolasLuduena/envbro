//! Ticket #25: an interrupted write leaves the vault readable, and leftovers get cleaned up.
//!
//! Interruptions come in two forms. A file size limit stops envbro in the middle of a chosen
//! write, every time: either the kernel kills it there, or the write fails as on a full disk.
//! SIGKILL at various moments covers the rest. After either, only outcomes that no timing can
//! excuse are failures: a write happened entirely or not at all, and nothing else changed.
#![cfg(unix)]

mod support;

use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use support::*;

const BIG: usize = 4_000_000;
/// In blocks of 512 bytes: stops a `BIG` write after 1 MiB.
const PARTIAL: u32 = 2048;

#[derive(Clone, Copy, Debug)]
enum Stop {
    /// Killed by the kernel in the write that crosses the limit.
    Killed,
    /// That write fails with an error, as on a full disk.
    Failed,
}

/// Runs envbro so that it can't write any file past `blocks` * 512 bytes.
fn limited(sb: &Sandbox, stop: Stop, blocks: u32, args: &[&str]) -> Output {
    let trap = match stop {
        Stop::Killed => "",
        Stop::Failed => "trap '' XFSZ; ",
    };
    let mut cmd = assert_cmd::Command::new("sh");
    cmd.arg("-c")
        .arg(format!(
            "{trap}ulimit -c 0 && ulimit -f {blocks} && exec \"$0\" \"$@\""
        ))
        .arg(BIN)
        .args(args);
    sb.finish(cmd, PASS, &sb.vault().parent().unwrap().join("src"))
}

fn limited_register(sb: &Sandbox, stop: Stop, blocks: u32, env: &str, content: &str) -> Output {
    let path = sb.source(content);
    let describe = describe_args(content);
    let mut args = vec!["register", "web", env, "--path", &path, "-f"];
    args.extend(describe.iter().map(String::as_str));
    limited(sb, stop, blocks, &args)
}

/// Every place where a write can stop: at once, inside a small file, inside a big one.
fn stops() -> Vec<(Stop, u32)> {
    [0, 1, PARTIAL]
        .iter()
        .flat_map(|b| [(Stop::Killed, *b), (Stop::Failed, *b)])
        .collect()
}

/// Names of the greatest length allowed. Together they make any index of the vault bigger than one
/// block, while entries stay smaller.
fn neighbours(sb: &Sandbox) -> Vec<(String, String)> {
    let all: Vec<_> = (0..10)
        .map(|i| {
            (
                format!("{:x<64}", format!("neighbour{i}-")),
                format!("N={i}"),
            )
        })
        .collect();
    assert!(all.iter().map(|(env, _)| env.len()).sum::<usize>() > 512);
    for (env, content) in &all {
        sb.register("web", env, content);
    }
    all
}

#[track_caller]
fn assert_neighbours(sb: &Sandbox, all: &[(String, String)]) {
    for (env, content) in all {
        sb.assert_content("web", env, content);
    }
}

#[test]
fn interrupted_register_adds_the_entry_or_nothing() {
    let sb = Sandbox::new();
    let neighbours = neighbours(&sb);

    for (n, (stop, blocks)) in stops().into_iter().enumerate() {
        for content in ["SMALL=1".to_owned(), noise(n as u64, BIG)] {
            let env = format!("fresh{n}-{}", content.len());
            let out = limited_register(&sb, stop, blocks, &env, &content);
            let entry = sb.entry("web", &env);
            assert!(
                entry.as_ref().is_none_or(|e| *e == content),
                "{stop:?} at {blocks}: damaged entry"
            );
            if out.status.success() {
                assert!(
                    entry.is_some(),
                    "{stop:?} at {blocks}: success but no entry"
                );
            }
            let (env, content) = &neighbours[n % neighbours.len()];
            sb.assert_content("web", env, content);
        }
    }

    assert_neighbours(&sb, &neighbours);
    sb.register("web", "afterwards", "B=2");
    sb.assert_content("web", "afterwards", "B=2");
}

#[test]
fn interrupted_replace_keeps_the_old_or_the_new_entry() {
    let sb = Sandbox::new();
    let neighbours = neighbours(&sb);
    let mut current = "OLD=1".to_owned();
    sb.register("web", "replaced", &current);

    for (n, (stop, blocks)) in stops().into_iter().enumerate() {
        for content in [format!("SMALL={n}"), noise(n as u64, BIG)] {
            let out = limited_register(&sb, stop, blocks, "replaced", &content);
            let entry = sb.entry("web", "replaced");
            let entry = entry.unwrap_or_else(|| panic!("{stop:?} at {blocks}: entry lost"));
            assert!(
                entry == content || (entry == current && !out.status.success()),
                "{stop:?} at {blocks}: neither the old nor the new content"
            );
            current = entry;
        }
    }

    assert_neighbours(&sb, &neighbours);
    sb.register("web", "replaced", "B=2");
    sb.assert_content("web", "replaced", "B=2");
}

#[test]
fn interrupted_remove_keeps_or_removes_the_entry() {
    let sb = Sandbox::new();
    let neighbours = neighbours(&sb);

    for (stop, blocks) in stops() {
        sb.register("web", "doomed", "OLD=1");
        let out = limited(&sb, stop, blocks, &["rm", "web", "doomed", "-f"]);
        match sb.entry("web", "doomed") {
            None => {}
            Some(content) => {
                assert_eq!(content, "OLD=1");
                assert!(!out.status.success(), "{stop:?} at {blocks}: not removed");
            }
        }
    }

    assert_neighbours(&sb, &neighbours);
}

/// The vault's key is created by the first write. Half of a key must not brick the vault.
#[test]
fn interrupted_first_register_leaves_a_usable_vault() {
    for (stop, blocks) in stops() {
        let sb = Sandbox::new();
        let content = noise(1, BIG);
        limited_register(&sb, stop, blocks, "firstever", &content);
        let entry = sb.entry("web", "firstever");
        assert!(entry.is_none_or(|e| e == content), "{stop:?} at {blocks}");
        sb.register("web", "firstever", "A=1");
        sb.assert_content("web", "firstever", "A=1");
    }
}

/// Starts a register and kills it: `after` a fixed time, or that long after it first changes the
/// vault, which is where the interesting moments are.
fn killed_register(sb: &Sandbox, env: &str, content: &str, after: Duration, on_change: bool) {
    fn state(sb: &Sandbox) -> Vec<(PathBuf, u64)> {
        let mut all: Vec<_> = files(&sb.vault())
            .into_iter()
            .map(|f| {
                let len = f.metadata().map(|m| m.len()).unwrap_or(0);
                (f, len)
            })
            .collect();
        all.sort();
        all
    }

    let path = sb.source(content);
    let before = state(sb);
    let mut child = Command::new(BIN)
        .args(["register", "web", env, "--path", &path, "-f"])
        .args(describe_args(content))
        .envs(sb.envs(PASS))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    if on_change {
        let started = Instant::now();
        while state(sb) == before
            && child.try_wait().unwrap().is_none()
            && started.elapsed() < TIMEOUT
        {
            thread::sleep(Duration::from_micros(100));
        }
    }
    thread::sleep(after);
    child.kill().unwrap();
    child.wait().unwrap();
}

#[test]
fn killed_register_leaves_the_vault_readable_and_clean() {
    let sb = Sandbox::new();
    sb.register("web", "stable", "A=1");
    sb.register("web", "replaced", "V=0");
    let clean = sb.disk_usage();

    let started = Instant::now();
    sb.register("web", "timing", &noise(99, BIG));
    let normal = started.elapsed();
    let out = sb.run(PASS, &["rm", "web", "timing", "-f"]);
    assert!(out.status.success(), "{out:?}");

    let mut moments: Vec<(Duration, bool)> = (1..=6).map(|i| (normal * i / 7, false)).collect();
    moments.extend([0, 1, 2, 5, 10, 25].map(|ms| (Duration::from_millis(ms), true)));

    let mut current = "V=0".to_owned();
    for (n, (after, on_change)) in moments.into_iter().enumerate() {
        let content = noise(n as u64, BIG);
        let env = format!("killed{n}");
        // Alternate between adding an entry and replacing one.
        if n % 2 == 0 {
            killed_register(&sb, &env, &content, after, on_change);
            let entry = sb.entry("web", &env);
            assert!(entry.is_none_or(|e| e == content), "damaged entry");
        } else {
            killed_register(&sb, "replaced", &content, after, on_change);
            let entry = sb.entry("web", "replaced").expect("replaced entry lost");
            assert!(entry == content || entry == current, "damaged entry");
            current = entry;
        }
        sb.assert_not_on_disk(&content[1000..1100]);
        sb.assert_content("web", "stable", "A=1");
        if sb.is_listed(&env) {
            let out = sb.run(PASS, &["rm", "web", &env, "-f"]);
            assert!(out.status.success(), "{out:?}");
        }
    }

    sb.register("web", "replaced", "V=0");
    assert_cleaned_up(&sb, clean);
    sb.assert_content("web", "stable", "A=1");
    sb.assert_content("web", "replaced", "V=0");
}

/// Uses every command once, so it doesn't matter which of them cleans up, then checks that the
/// vault is about as small as it was.
#[track_caller]
fn assert_cleaned_up(sb: &Sandbox, clean: u64) {
    sb.register("web", "sweeper", "S=1");
    sb.register("web", "sweeper", "S=2");
    sb.assert_content("web", "sweeper", "S=2");
    let out = sb.run(PASS, &["rm", "web", "sweeper", "-f"]);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(sb.entry("web", "sweeper"), None);

    let left = sb.disk_usage().saturating_sub(clean);
    assert!(left < 256 * 1024, "{left} bytes were left behind");
}

#[test]
fn leftovers_of_interrupted_writes_are_cleaned_up() {
    let sb = Sandbox::new();
    sb.register("web", "stable", "A=1");
    let clean = sb.disk_usage();

    for (n, stop) in [Stop::Killed, Stop::Failed, Stop::Killed]
        .into_iter()
        .enumerate()
    {
        let env = format!("partial{n}");
        limited_register(&sb, stop, PARTIAL, &env, &noise(n as u64, BIG));
        if sb.is_listed(&env) {
            let out = sb.run(PASS, &["rm", "web", &env, "-f"]);
            assert!(out.status.success(), "{out:?}");
        }
    }

    assert_cleaned_up(&sb, clean);
    sb.assert_content("web", "stable", "A=1");
}

#[test]
fn replaced_and_removed_entries_leave_no_data_behind() {
    let sb = Sandbox::new();
    sb.register("web", "stable", "A=1");
    let clean = sb.disk_usage();

    sb.register("web", "shrinks", &noise(1, BIG));
    sb.register("web", "shrinks", "B=2");
    sb.register("web", "goes", &noise(2, BIG));
    let out = sb.run(PASS, &["rm", "web", "goes", "-f"]);
    assert!(out.status.success(), "{out:?}");

    assert_cleaned_up(&sb, clean);
    sb.assert_content("web", "stable", "A=1");
    sb.assert_content("web", "shrinks", "B=2");
}

/// Data another process is still writing looks a lot like a leftover.
#[test]
fn cleaning_up_spares_writes_in_progress() {
    let sb = Sandbox::new();
    sb.register("web", "stable", "A=1");
    for round in 0..2u64 {
        limited_register(&sb, Stop::Killed, PARTIAL, "partial", &noise(round, BIG));
        thread::scope(|s| {
            for i in 0..5u64 {
                let sb = &sb;
                s.spawn(move || {
                    let content = noise(100 * round + i, 500_000 * i as usize + 100);
                    sb.register("web", &format!("busy{round}-{i}"), &content);
                });
            }
        });
        for i in 0..5u64 {
            let content = noise(100 * round + i, 500_000 * i as usize + 100);
            sb.assert_content("web", &format!("busy{round}-{i}"), &content);
        }
    }
    sb.assert_content("web", "stable", "A=1");
}
