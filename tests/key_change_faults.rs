//! Stops the commands that change who can open the vault at every single file operation: it fails, or
//! envbro is killed right before it if it would change something. After each, the vault opens either as before or
//! completely as after, and envbro has told the user which.
//!
//! It is traced with `ptrace`, so this is the envbro that users run, without a word about tests in it.
//! `tests/new_vault_key.rs` covers other systems, at chosen moments.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

#[path = "support/recovery.rs"]
mod recovery;
mod support;
#[path = "support/unix_terminal.rs"]
mod unix_terminal;

use envbro::recovery::RecoveryKey;
use envbro::security::Secret;
use envbro::vault::Vault;
use libc::{c_long, pid_t, user_regs_struct};
use recovery::*;
use secrecy::SecretString;
use serde_json::Value;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use support::*;

const ENTRIES: [Entry; 2] = [
    ("web", "dev", "TOKEN=canary-dev\n"),
    ("web", "prod", "TOKEN=canary-prod\n"),
];

/// With those that only musl uses.
const FILE_OPERATIONS: [c_long; 19] = [
    libc::SYS_open,
    libc::SYS_openat,
    libc::SYS_read,
    libc::SYS_write,
    libc::SYS_stat,
    libc::SYS_lstat,
    libc::SYS_statx,
    libc::SYS_fstat,
    libc::SYS_newfstatat,
    libc::SYS_fsync,
    libc::SYS_fdatasync,
    libc::SYS_rename,
    libc::SYS_renameat,
    libc::SYS_unlink,
    libc::SYS_unlinkat,
    libc::SYS_mkdir,
    libc::SYS_flock,
    libc::SYS_getdents64,
    libc::SYS_ftruncate,
];

#[derive(Clone, Copy, Debug, PartialEq)]
enum Fault {
    None,
    Killed,
    Error(i32),
}

/// glibc and musl don't agree about it.
#[cfg(target_env = "musl")]
type Request = libc::c_int;
#[cfg(not(target_env = "musl"))]
type Request = libc::c_uint;

fn ptrace(request: Request, pid: pid_t, data: usize) {
    // SAFETY: `data` is a number or points to registers, as the request needs it.
    let done = unsafe { libc::ptrace(request, pid, null_mut::<u8>(), data) };
    assert_eq!(done, 0, "{}", std::io::Error::last_os_error());
}

/// Waits until it stops, and returns with which signal. `None` if it has ended, which is then still
/// there to find out for `Child`.
fn wait(pid: pid_t) -> Option<i32> {
    let options = libc::WEXITED | libc::WSTOPPED;
    // SAFETY: only writes to `info`, which is made of numbers and pointers that nobody uses.
    let info = unsafe {
        let mut info: libc::siginfo_t = std::mem::zeroed();
        let id = pid.unsigned_abs();
        let done = libc::waitid(libc::P_PID, id, &mut info, options | libc::WNOWAIT);
        assert_eq!(done, 0, "{}", std::io::Error::last_os_error());
        info
    };
    if [libc::CLD_EXITED, libc::CLD_KILLED, libc::CLD_DUMPED].contains(&info.si_code) {
        return None;
    }
    let mut status = 0;
    // SAFETY: only writes to `status`.
    assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
    Some(libc::WSTOPSIG(status))
}

fn registers(pid: pid_t) -> user_regs_struct {
    // SAFETY: it is only made of numbers.
    let mut registers: user_regs_struct = unsafe { std::mem::zeroed() };
    ptrace(libc::PTRACE_GETREGS, pid, &raw mut registers as usize);
    registers
}

/// Whether it is about a file, and not about the terminal.
fn is_file_operation(registers: &user_regs_struct) -> bool {
    let call = registers.orig_rax as c_long;
    let has_descriptor = [libc::SYS_read, libc::SYS_write, libc::SYS_fstat].contains(&call);
    FILE_OPERATIONS.contains(&call) && !(has_descriptor && registers.rdi <= 2)
}

/// Whether it may change what is on the disk.
fn is_change(registers: &user_regs_struct) -> bool {
    let creates = |flags: u64| flags & libc::O_CREAT as u64 != 0;
    match registers.orig_rax as c_long {
        libc::SYS_open => creates(registers.rsi),
        libc::SYS_openat => creates(registers.rdx),
        call => ![
            libc::SYS_read,
            libc::SYS_stat,
            libc::SYS_lstat,
            libc::SYS_statx,
            libc::SYS_fstat,
            libc::SYS_newfstatat,
            libc::SYS_flock,
            libc::SYS_getdents64,
        ]
        .contains(&call),
    }
}

/// Lets a program that has stopped go on until it ends, with a fault at the file operation number
/// `at`. Returns for each one whether it is a change, up to when envbro says that the vault is changed.
fn go_on(pid: pid_t, fault: Fault, at: usize) -> Vec<bool> {
    const SYSCALL: i32 = libc::SIGTRAP | 0x80;
    let mut operations = vec![];
    let mut signal = 0;
    loop {
        ptrace(libc::PTRACE_SYSCALL, pid, signal);
        signal = match wait(pid) {
            None => return operations,
            Some(SYSCALL) => 0,
            Some(other) => other as usize,
        };
        if signal != 0 {
            continue;
        }
        let mut registers = registers(pid);
        // What Linux puts there before it makes the call.
        let is_before = registers.rax as i64 == -i64::from(libc::ENOSYS);
        let is_message = registers.orig_rax as c_long == libc::SYS_write && registers.rdi == 2;
        if is_before && is_message && (1..at).contains(&operations.len()) {
            // It says that the vault is changed. What follows is about the background process of
            // `envbro unlock`, and looks at every process there is.
            ptrace(libc::PTRACE_DETACH, pid, 0);
            return operations;
        }
        if !is_before || !is_file_operation(&registers) {
            continue;
        }
        operations.push(is_change(&registers));
        if operations.len() != at {
            continue;
        }
        match fault {
            Fault::None => {}
            Fault::Killed => {
                // SAFETY: nobody has waited for its end yet, so it is still the same process.
                assert_eq!(unsafe { libc::kill(pid, libc::SIGKILL) }, 0);
                assert_eq!(wait(pid), None);
                return operations;
            }
            Fault::Error(error) => {
                // No such call, so nothing happens.
                registers.orig_rax = u64::MAX;
                ptrace(libc::PTRACE_SETREGS, pid, &raw const registers as usize);
                ptrace(libc::PTRACE_SYSCALL, pid, 0);
                assert_eq!(wait(pid), Some(SYSCALL));
                registers.rax = i64::from(-error) as u64;
                ptrace(libc::PTRACE_SETREGS, pid, &raw const registers as usize);
            }
        }
    }
}

/// Runs the command, with a fault after its last question. Returns also what [`go_on`] does.
fn run(sb: &Sandbox, dialog: &Dialog, fault: Fault, at: usize) -> (Done, Vec<bool>) {
    let (mut terminal, last) = dialog.start_up_to_last(sb);
    let pid = pid_t::try_from(terminal.child.id()).unwrap();
    last.reply(&mut terminal);
    // Now it derives a key from what was typed, which takes far longer than this.
    let options = libc::PTRACE_O_TRACESYSGOOD as usize;
    ptrace(libc::PTRACE_SEIZE, pid, options);
    ptrace(libc::PTRACE_INTERRUPT, pid, 0);
    assert_eq!(wait(pid), Some(libc::SIGTRAP));
    let operations = go_on(pid, fault, at);
    (end(&mut terminal), operations)
}

/// Which of the secrets opens the vault, and all of its entries.
fn opens(sb: &Sandbox, secret: Secret) -> bool {
    let Ok(unlocked) = Vault::at(sb.vault()).unlock_with(secret) else {
        return false;
    };
    for (project, env, content) in ENTRIES {
        let stored = unlocked.get(project, env).unwrap().unwrap();
        assert_eq!(stored.file.text().unwrap(), content);
    }
    true
}

/// Whether the vault is changed, which it has to be completely or not at all. `sealed` is what it had
/// before, first the one of the passphrase: with the same sealed keys, the same secrets open it, and
/// without one, its secret doesn't. To try them all takes much longer.
#[track_caller]
fn check(sb: &Sandbox, sealed: &[Value], before: Access, after: Access, what: &str) -> bool {
    let opens_with = |pass: &str| opens(sb, Secret::Passphrase(&SecretString::from(pass)));
    let recovers = |key: Option<&str>| {
        let key = RecoveryKey::parse(key.unwrap()).unwrap();
        opens(sb, Secret::RecoveryKey(&key))
    };
    if sealed_keys(sb) == sealed {
        assert!(opens_with(before.pass), "{what}");
        return false;
    }
    assert!(opens_with(after.pass) && recovers(after.key), "{what}");
    if before.pass != after.pass {
        assert_gone(sb, &[&sealed[0]]);
    }
    if before.key != after.key {
        assert_gone(sb, &[&sealed[1]]);
    }
    true
}

#[test]
fn a_fault_at_any_file_operation_leaves_a_vault_that_opens() {
    let vault = &vault_with(&ENTRIES);
    let key = &create_recovery_key(vault, PASS);
    let before = Access {
        pass: PASS,
        key: Some(key),
    };
    let sealed = &sealed_keys(vault);
    let mut cases = vec![];
    for dialog in [
        new_key(PASS, NEW),
        passphrase(PASS, NEW),
        recover(key, NEW),
        replace_recovery_key(PASS),
    ] {
        let (done, operations) = run(&copy(vault), &dialog, Fault::None, usize::MAX);
        assert!(done.status.success(), "{}", done.printed);
        let changes = operations.iter().filter(|is_change| **is_change).count();
        let least = if dialog.args.len() > 1 { 15 } else { 5 };
        assert!(changes > least, "only {changes} changes");
        for (n, is_change) in operations.into_iter().enumerate() {
            // As on a disk that gets full.
            let error = if is_change { libc::ENOSPC } else { libc::EIO };
            cases.push((dialog.clone(), Fault::Error(error), n + 1));
            if is_change {
                cases.push((dialog.clone(), Fault::Killed, n + 1));
            }
        }
    }

    let next = AtomicUsize::new(0);
    let changed = AtomicUsize::new(0);
    let threads = thread::available_parallelism().unwrap().get().min(8);
    thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                while let Some((dialog, fault, at)) =
                    cases.get(next.fetch_add(1, Ordering::Relaxed))
                {
                    let sb = copy(vault);
                    let (done, _) = run(&sb, dialog, *fault, *at);
                    let what = format!("{:?}, {fault:?} at {at}: {}", dialog.args, done.printed);
                    let shown = done.key;
                    let after = Access {
                        pass: if dialog.args == ["recovery-key"] {
                            PASS
                        } else {
                            NEW
                        },
                        key: shown.as_deref().or(Some(key)),
                    };
                    let is_changed = check(&sb, sealed, before, after, &what);
                    changed.fetch_add(is_changed.into(), Ordering::Relaxed);
                    if *fault != Fault::Killed {
                        assert_eq!(done.status.success(), is_changed, "{what}");
                    }

                    // The next change removes what was left behind, and only that.
                    let pass = if is_changed { after.pass } else { PASS };
                    let out = sb.register_out(pass, "web", "later", "A=1\n");
                    assert!(out.status.success(), "{what}: {out:?}");
                    assert_eq!(sealed_keys(&sb) != *sealed, is_changed, "{what}");
                    let left = files(&sb.vault());
                    // With `vault.json` and `lock`.
                    assert_eq!(left.len(), ENTRIES.len() + 1 + 2, "{what}: {left:?}");
                }
            });
        }
    });
    let changed = changed.into_inner();
    println!("{changed} of {} are changed", cases.len());
    assert!(changed > 20 && changed < cases.len() - 20, "{changed}");
}
