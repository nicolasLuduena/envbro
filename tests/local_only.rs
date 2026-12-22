//! Ticket #25: sharing and Iroh are gone, envbro is local only.

mod support;

use std::fs;
use std::path::Path;
use support::*;

#[test]
fn cargo_lock_has_no_iroh_crate() {
    let lock =
        fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.lock")).unwrap();
    let iroh: Vec<_> = lock
        .lines()
        .filter_map(|l| l.strip_prefix("name = \"")?.strip_suffix('"'))
        .filter(|name| *name == "iroh" || name.starts_with("iroh-") || name.starts_with("iroh_"))
        .collect();
    assert!(lock.contains("name = \"envbro\""));
    assert!(iroh.is_empty(), "Iroh crates in Cargo.lock: {iroh:?}");
}

#[test]
fn network_module_is_gone() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    assert!(!src.join("network").exists());
    assert!(!src.join("network.rs").exists());
}

#[test]
fn share_command_is_gone() {
    let sb = Sandbox::new();

    let help = sb.run(PASS, &["--help"]);
    assert!(help.status.success());
    let commands: Vec<String> = String::from_utf8_lossy(&help.stdout)
        .lines()
        .filter_map(|l| l.split_whitespace().next().map(str::to_owned))
        .collect();
    assert!(commands.iter().any(|c| c == "register"));
    assert!(!commands.iter().any(|c| c == "share"), "{commands:?}");

    // Succeeds for any command that exists, even a hidden one.
    let out = sb.run(PASS, &["share", "--help"]);
    assert!(!out.status.success(), "share still exists: {out:?}");
}

#[test]
fn register_has_no_ticket_or_filename() {
    let sb = Sandbox::new();

    let help = sb.run(PASS, &["register", "--help"]);
    assert!(help.status.success());
    let help = text(&help);
    assert!(help.contains("--path"));
    assert!(!help.contains("--ticket"), "{help}");
    assert!(!help.contains("--filename"), "{help}");

    let path = sb.source("A=1");
    for flag in ["--ticket", "--filename"] {
        let out = sb.run(
            PASS,
            &[
                "register",
                "proj",
                "flagged",
                "--path",
                &path,
                "--describe",
                "A=what A is for",
                flag,
                "value",
            ],
        );
        assert!(!out.status.success(), "{flag} is still accepted: {out:?}");
    }
    assert!(!sb.is_listed("flagged"));
}

/// Watches the sockets of each envbro process while it runs. Sampling can miss a short-lived
/// socket but never invents one.
#[cfg(target_os = "linux")]
#[test]
fn commands_open_no_network_sockets() {
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    fn network_sockets(pid: u32) -> Vec<String> {
        let proc_dir = Path::new("/proc").join(pid.to_string());
        let Ok(fds) = fs::read_dir(proc_dir.join("fd")) else {
            return vec![];
        };
        let inodes: Vec<String> = fds
            .flatten()
            .filter_map(|fd| fs::read_link(fd.path()).ok())
            .filter_map(|l| {
                let l = l.to_str()?.to_owned();
                Some(l.strip_prefix("socket:[")?.strip_suffix(']')?.to_owned())
            })
            .collect();
        if inodes.is_empty() {
            return vec![];
        }
        // Unix sockets (async runtimes use a pair for signals) are not in these tables.
        ["tcp", "tcp6", "udp", "udp6"]
            .iter()
            .flat_map(|table| {
                let rows = fs::read_to_string(proc_dir.join("net").join(table)).unwrap_or_default();
                rows.lines()
                    .skip(1)
                    .filter(|row| {
                        row.split_whitespace()
                            .nth(9)
                            .is_some_and(|inode| inodes.iter().any(|i| i == inode))
                    })
                    .map(|row| format!("{table}: {row}"))
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    let sb = Sandbox::new();
    let path = sb.source("A=1");
    let cwd = tempfile::tempdir().unwrap();
    let commands: [&[&str]; 8] = [
        &[
            "register",
            "proj",
            "dev",
            "--path",
            &path,
            "--describe",
            "A=what A is for",
        ],
        &["list"],
        &["show", "proj", "dev"],
        &["set", "proj", "dev", "-f"],
        &[
            "describe",
            "proj/dev",
            "A",
            "--description",
            "something else",
        ],
        &["find", "something"],
        &["run", "proj/dev", "--", "true"],
        &["rm", "proj", "dev", "-f"],
    ];
    for args in commands {
        // `show` only works at a terminal, whose buffer easily holds what it prints.
        if args[0] == "show" {
            let mut terminal = terminal::Terminal::start(&sb, Some(PASS), cwd.path(), args);
            let started = Instant::now();
            let mut seen = vec![];
            while terminal.child.try_wait().unwrap().is_none() && started.elapsed() < TIMEOUT {
                seen.extend(network_sockets(terminal.child.id()));
                std::thread::sleep(Duration::from_millis(1));
            }
            let (status, printed) = terminal.exit();
            assert!(status.success(), "envbro {args:?} failed: {printed}");
            assert!(seen.is_empty(), "envbro {args:?} opened {seen:?}");
            continue;
        }
        let mut child = Command::new(BIN)
            .args(args)
            .current_dir(cwd.path())
            .envs(sb.envs(PASS))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let started = Instant::now();
        let mut seen = vec![];
        let status = loop {
            seen.extend(network_sockets(child.id()));
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if started.elapsed() > TIMEOUT {
                child.kill().unwrap();
                child.wait().unwrap();
                panic!("envbro {args:?} hung");
            }
            std::thread::sleep(Duration::from_millis(1));
        };
        assert!(status.success(), "envbro {args:?} failed");
        assert!(seen.is_empty(), "envbro {args:?} opened {seen:?}");
    }
}
