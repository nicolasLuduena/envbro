//! Ticket #25: several envbro processes can read and write the same vault at once.
//!
//! These assert what must hold whatever the timing, so they can't fail by bad luck.

mod support;

use std::io::Read;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::sync::Barrier;
use std::thread;
use support::*;

/// Runs the jobs at the same time and gives back their results in order.
fn at_once<T: Send, F: Fn(usize) -> T + Sync>(count: usize, job: F) -> Vec<T> {
    let barrier = Barrier::new(count);
    thread::scope(|s| {
        let handles: Vec<_> = (0..count)
            .map(|i| {
                let (barrier, job) = (&barrier, &job);
                s.spawn(move || {
                    barrier.wait();
                    job(i)
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    })
}

#[test]
fn concurrent_registers_are_all_kept() {
    let sb = Sandbox::new();
    sb.register("web", "existing", "A=1");

    at_once(6, |i| {
        sb.register("web", &format!("parallel{i}"), &format!("N={i}"))
    });

    sb.assert_content("web", "existing", "A=1");
    for i in 0..6 {
        sb.assert_content("web", &format!("parallel{i}"), &format!("N={i}"));
    }
}

/// The first use creates the vault's key: only one process may win, and all must end up using it.
#[test]
fn concurrent_first_registers_share_one_key() {
    for _ in 0..3 {
        let sb = Sandbox::new();
        at_once(5, |i| {
            sb.register(&format!("proj{i}"), &format!("first{i}"), &format!("N={i}"))
        });
        for i in 0..5 {
            sb.assert_content(&format!("proj{i}"), &format!("first{i}"), &format!("N={i}"));
        }
    }
}

#[test]
fn concurrent_first_registers_settle_on_one_passphrase() {
    for _ in 0..3 {
        let sb = Sandbox::new();
        let passes = [PASS, WRONG];
        let added = at_once(6, |i| {
            sb.register_out(passes[i % 2], "web", &format!("race{i}"), &format!("N={i}"))
                .status
                .success()
        });

        let winners: Vec<usize> = (0..6).filter(|i| added[*i]).collect();
        assert!(!winners.is_empty(), "nobody could create the vault");
        let winner = winners[0] % 2;
        for (i, was_added) in added.into_iter().enumerate() {
            let env = format!("race{i}");
            if was_added {
                assert_eq!(i % 2, winner, "entries added with two passphrases");
                let got = sb.read(passes[winner], "web", &env);
                assert_eq!(got.ok(), Some(format!("N={i}")));
                assert!(sb.read(passes[1 - winner], "web", &env).is_err());
            } else {
                assert_ne!(i % 2, winner, "the vault's own passphrase was rejected");
                assert!(!sb.is_listed(&env), "failed register left {env}");
            }
        }
    }
}

#[test]
fn readers_and_writers_do_not_disturb_each_other() {
    let sb = Sandbox::new();
    let versions: Vec<String> = (0..4).map(|v| noise(v, 200_000)).collect();
    sb.register("web", "stable", "A=1");
    sb.register("web", "hot", &versions[0]);
    for i in 0..3 {
        sb.register("web", &format!("doomed{i}"), "OLD=1");
    }

    at_once(6, |i| {
        if i < 3 {
            sb.register("web", "hot", &versions[i + 1]);
            sb.register("web", &format!("added{i}"), &format!("N={i}"));
            let out = sb.run(PASS, &["rm", "web", &format!("doomed{i}"), "-f"]);
            assert!(out.status.success(), "rm failed: {out:?}");
        } else {
            for _ in 0..3 {
                sb.assert_content("web", "stable", "A=1");
                assert!(sb.is_listed("stable"));
                let hot = sb.read(PASS, "web", "hot").unwrap();
                assert!(versions.contains(&hot), "read a half-replaced entry");
            }
        }
    });

    sb.assert_content("web", "stable", "A=1");
    let hot = sb.read(PASS, "web", "hot").unwrap();
    assert!(versions[1..].contains(&hot));
    for i in 0..3 {
        sb.assert_content("web", &format!("added{i}"), &format!("N={i}"));
        assert_eq!(sb.entry("web", &format!("doomed{i}")), None);
    }
}

/// `envbro show | less`: a process that stays open for minutes must not lock the others out.
#[test]
fn paused_reader_does_not_block_others() {
    let sb = Sandbox::new();
    // Far more than a pipe holds, so `show` stops halfway until somebody reads on.
    let big = noise(1, 2_000_000);
    sb.register("web", "big", &big);
    sb.register("web", "small", "A=1");

    let mut child = Command::new(BIN)
        .args(["show", "web", "big"])
        .envs(sb.envs(PASS))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stdout = child.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut first = [0u8; 1];
        let read = stdout.read_exact(&mut first);
        let _ = tx.send((read, first[0], stdout));
    });
    let Ok((read, first, mut stdout)) = rx.recv_timeout(TIMEOUT) else {
        child.kill().unwrap();
        panic!("show printed nothing");
    };

    // Collected first, so that the paused process is always cleaned up.
    let register = sb.register_out(PASS, "web", "meanwhile", "B=2");
    let small = sb.read(PASS, "web", "small");
    let list = sb.list();
    let replace = sb.register_out(PASS, "web", "big", "C=3");
    let still_paused = child.try_wait().unwrap().is_none();

    let mut rest = vec![first];
    let drained = stdout.read_to_end(&mut rest);
    let status = child.wait().unwrap();

    read.unwrap();
    drained.unwrap();
    assert!(still_paused, "show wasn't paused, the test proves nothing");
    assert!(register.status.success(), "{register:?}");
    assert_eq!(small.ok().as_deref(), Some("A=1"));
    assert!(list.status.success(), "{list:?}");
    assert!(replace.status.success(), "{replace:?}");
    assert!(status.success());
    assert!(
        String::from_utf8(rest).unwrap().contains(&big),
        "the paused show lost part of the entry"
    );
    sb.assert_content("web", "big", "C=3");
    sb.assert_content("web", "meanwhile", "B=2");
}
