//! Ticket #25: several envbro processes can read and write the same vault at once.
//!
//! These assert what must hold whatever the timing, so they can't fail by bad luck.

mod support;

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
                let listed = sb.list_with(passes[winner]);
                assert!(listed.status.success(), "{listed:?}");
                assert!(!text(&listed).contains(&env), "failed register left {env}");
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

/// `show` at a terminal that is scrolled back or stopped with Ctrl-S: a process that stays open for
/// minutes must not lock the others out.
#[cfg(target_os = "linux")]
#[test]
fn paused_reader_does_not_block_others() {
    let sb = Sandbox::new();
    // Far more than a terminal holds, so `show` stops halfway until somebody reads on.
    let big = noise(1, 2_000_000);
    sb.register("web", "big", &big);
    sb.register("web", "small", "A=1");

    let mut show = terminal::Terminal::start(&sb, Some(PASS), &sb.vault(), &["show", "web", "big"]);
    show.wait_for("NOISE=");

    let register = sb.register_out(PASS, "web", "meanwhile", "B=2");
    let small = sb.read(PASS, "web", "small");
    let list = sb.list();
    let replace = sb.register_out(PASS, "web", "big", "C=3");
    let still_paused = show.child.try_wait().unwrap().is_none();
    let (status, shown) = show.exit();

    assert!(still_paused, "show wasn't paused, the test proves nothing");
    assert!(register.status.success(), "{register:?}");
    assert_eq!(small.ok().as_deref(), Some("A=1"));
    assert!(list.status.success(), "{list:?}");
    assert!(replace.status.success(), "{replace:?}");
    assert!(status.success());
    assert!(
        shown.contains(&big),
        "the paused show lost part of the entry"
    );
    sb.assert_content("web", "big", "C=3");
    sb.assert_content("web", "meanwhile", "B=2");
}

/// Ticket #23: `run` lasts as long as its command, which may be a server.
#[cfg(unix)]
#[test]
fn a_running_command_does_not_block_others() {
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};
    use std::sync::mpsc;

    let sb = Sandbox::new();
    sb.register("web", "dev", "A=old-server-value");
    let mut child = Command::new(BIN)
        .args(["run", "web/dev", "--", "sh", "-c"])
        // Ends when stdin does.
        .arg("echo started; cat >/dev/null; [ \"$A\" = old-server-value ]")
        .envs(sb.envs(PASS))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let stdin = child.stdin.take();
    let stdout = child.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut line = String::new();
        let _ = BufReader::new(stdout).read_line(&mut line);
        let _ = tx.send(line);
    });
    let line = rx.recv_timeout(TIMEOUT);

    // Collected first, so that the command is always ended.
    let replace = sb.register_out(PASS, "web", "dev", "A=2");
    let added = sb.register_out(PASS, "web", "new", "B=2");
    let list = sb.list();
    let still_runs = child.try_wait().unwrap().is_none();
    drop(stdin);
    let started = std::time::Instant::now();
    let status = loop {
        match child.try_wait().unwrap() {
            Some(status) => break status,
            None if started.elapsed() > TIMEOUT => {
                child.kill().unwrap();
                panic!("run hung");
            }
            None => thread::sleep(std::time::Duration::from_millis(5)),
        }
    };

    assert_eq!(line.as_deref(), Ok("started\n"));
    assert!(still_runs, "the command had ended, the test proves nothing");
    for out in [&replace, &added, &list] {
        assert!(out.status.success(), "{out:?}");
    }
    assert!(status.success(), "{status:?}");
    sb.assert_content("web", "dev", "A=2");
}
