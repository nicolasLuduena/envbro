//! Stops the commands that change who can open the vault at every single file operation: it fails, or
//! envbro is killed right before it if it would change something. After each, the vault opens either
//! as before or completely as after, and if envbro wasn't killed, its exit code says which.
//!
//! No test can cut the power. So these look at the order in which envbro makes files last, and put the
//! old `vault.json` back where a power loss could do that.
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
use std::collections::HashSet;
use std::fs;
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};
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
    /// The file system can't make folders last, whenever envbro asks for it.
    NoFolderSync,
}

/// A call that is about a file.
#[derive(Clone, Debug)]
struct Operation {
    call: c_long,
    /// Whether it may change what is on the disk.
    is_change: bool,
    /// Without the folder of the vault, which is empty itself. For a rename, the old one.
    path: String,
}

impl Operation {
    fn of(pid: pid_t, registers: &user_regs_struct, vault: &Path) -> Self {
        let descriptor = || {
            let link = fs::read_link(format!("/proc/{pid}/fd/{}", registers.rdi));
            link.unwrap_or_default()
        };
        let path = match registers.orig_rax as c_long {
            libc::SYS_open | libc::SYS_rename | libc::SYS_unlink | libc::SYS_mkdir => {
                text_at(pid, registers.rdi).into()
            }
            libc::SYS_openat | libc::SYS_unlinkat | libc::SYS_renameat => {
                text_at(pid, registers.rsi).into()
            }
            _ => descriptor(),
        };
        let path = path.strip_prefix(vault).unwrap_or(&path);
        Self {
            call: registers.orig_rax as c_long,
            is_change: is_change(registers),
            path: path.to_str().unwrap().to_owned(),
        }
    }

    fn is_sync(&self) -> bool {
        [libc::SYS_fsync, libc::SYS_fdatasync].contains(&self.call)
    }

    fn is_folder_sync(&self) -> bool {
        self.is_sync() && ["", "entries"].contains(&&*self.path)
    }

    fn is_rename(&self) -> bool {
        [libc::SYS_rename, libc::SYS_renameat].contains(&self.call)
    }
}

/// What the program has at this address, up to a NUL.
fn text_at(pid: pid_t, address: u64) -> String {
    let memory = fs::File::open(format!("/proc/{pid}/mem")).unwrap();
    let mut bytes = vec![0; 1024];
    // Less if the memory ends there.
    let len = memory.read_at(&mut bytes, address).unwrap();
    let text = bytes[..len].split(|byte| *byte == 0).next().unwrap();
    String::from_utf8(text.to_vec()).unwrap()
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
/// `at`. Returns all of them, up to when envbro says that the vault is changed.
fn go_on(pid: pid_t, vault: &Path, fault: Fault, at: usize) -> Vec<Operation> {
    const SYSCALL: i32 = libc::SIGTRAP | 0x80;
    let mut operations: Vec<Operation> = vec![];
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
        let operation = Operation::of(pid, &registers, vault);
        let fault = match fault {
            Fault::NoFolderSync if operation.is_folder_sync() => Fault::Error(libc::EINVAL),
            fault if operations.len() + 1 == at => fault,
            _ => Fault::None,
        };
        operations.push(operation);
        match fault {
            Fault::None | Fault::NoFolderSync => {}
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
fn run(sb: &Sandbox, dialog: &Dialog, fault: Fault, at: usize) -> (Done, Vec<Operation>) {
    let (mut terminal, last) = dialog.start_up_to_last(sb);
    let pid = pid_t::try_from(terminal.child.id()).unwrap();
    // Once it reads the answer, it does nothing until there is one. So each run starts here.
    let started = Instant::now();
    while terminal.settings() == terminal.before {
        assert!(started.elapsed() < Duration::from_secs(10), "no question");
        thread::sleep(Duration::from_millis(2));
    }
    let options = libc::PTRACE_O_TRACESYSGOOD as usize;
    ptrace(libc::PTRACE_SEIZE, pid, options);
    ptrace(libc::PTRACE_INTERRUPT, pid, 0);
    assert_eq!(wait(pid), Some(libc::SIGTRAP));
    last.reply(&mut terminal);
    let operations = go_on(pid, &sb.vault(), fault, at);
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

const EVERYWHERE: usize = usize::MAX;

/// Whether envbro claims that the change is there for good.
fn is_for_good(done: &Done) -> bool {
    done.status.success() && !done.printed.contains("a power loss could undo it")
}

/// If envbro doesn't claim that the change is there for good, a power loss may bring the old
/// `vault.json` back, and then every entry has to be there.
#[track_caller]
fn check_power_loss(sb: &Sandbox, old: &[u8], done: &Done, what: &str) {
    // Without an exit code there is no claim. For that, the order is what counts.
    if done.status.code().is_some() && !is_for_good(done) {
        let undone = copy(sb);
        fs::write(undone.vault().join("vault.json"), old).unwrap();
        let pass = SecretString::from(PASS);
        assert!(opens(&undone, Secret::Passphrase(&pass)), "{what}");
    }
}

/// The faults for a command: each operation fails, or envbro is killed before it if it is a change.
fn faults(operations: &[Operation]) -> Vec<(Fault, usize)> {
    let mut faults = vec![];
    for (n, operation) in operations.iter().enumerate() {
        // As on a disk that gets full.
        let error = if operation.is_change {
            libc::ENOSPC
        } else {
            libc::EIO
        };
        faults.push((Fault::Error(error), n + 1));
        if operation.is_change {
            faults.push((Fault::Killed, n + 1));
        }
    }
    faults
}

/// Whether the operation number `at` is the sync after which a power loss can't undo the change.
fn makes_it_last(operations: &[Operation], at: usize) -> bool {
    let mut before = operations[..at - 1].iter().rev();
    let last = before.find(|o| o.is_rename() || o.is_folder_sync());
    operations[at - 1].is_folder_sync() && last.is_some_and(Operation::is_rename)
}

/// Calls `work` for each of them, several at a time.
fn for_each<T: Sync>(cases: &[T], work: impl Fn(&T) + Sync) {
    let next = AtomicUsize::new(0);
    let threads = thread::available_parallelism().unwrap().get().min(8);
    thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                while let Some(case) = cases.get(next.fetch_add(1, Ordering::Relaxed)) {
                    work(case);
                }
            });
        }
    });
}

/// Commands that change an entry, with `file` for the new one. The passphrase is their only question.
fn changes_of_entries(file: &str) -> [Dialog; 2] {
    let dialog = |args: &[&str]| Dialog {
        args: args.iter().map(|arg| arg.to_string()).collect(),
        asks: vec![Ask::Hidden("Passphrase", PASS.into())],
    };
    [
        dialog(&["rm", "web", "dev", "--force"]),
        dialog(&["register", "web", "dev", "--force", "--path", file]),
    ]
}

/// What has to last before something else goes, or needs it.
#[track_caller]
fn check_order(operations: &[Operation], what: &str) {
    let is_new_file = |path: &str| path.starts_with("entries/") || path == "vault.json.tmp";
    let mut unsaved = HashSet::new();
    // Something may have replaced `vault.json` and then been killed.
    let mut may_go_back = true;
    let mut removed = 0;
    for operation in operations {
        let path = operation.path.as_str();
        if operation.is_sync() {
            unsaved.remove(path);
            may_go_back &= !path.is_empty();
        } else if operation.is_rename() {
            assert!(unsaved.is_empty(), "{what}: {unsaved:?} may get lost");
            may_go_back = true;
        } else if [libc::SYS_unlink, libc::SYS_unlinkat].contains(&operation.call) {
            if path.starts_with("entries/") {
                assert!(!may_go_back, "{what}: the old vault.json may need {path}");
                removed += 1;
            }
        } else if operation.is_change && is_new_file(path) {
            unsaved.insert(path);
            if path.starts_with("entries/") {
                unsaved.insert("entries");
            }
        }
    }
    assert!(!may_go_back, "{what}: the change may get lost");
    assert!(removed > 0, "{what}: nothing was removed");
}

#[test]
fn everything_lasts_before_something_needs_it_or_the_old_goes() {
    let vault = &vault_with(&ENTRIES);
    let key = &create_recovery_key(vault, PASS);
    // From an attempt that was interrupted.
    fs::write(vault.vault().join("entries").join("0".repeat(32)), "half").unwrap();
    let file = vault.source("TOKEN=other\n");
    let mut cases = changes_of_entries(&file).to_vec();
    cases.extend([
        new_key(PASS, NEW),
        passphrase(PASS, NEW),
        recover(key, NEW),
        replace_recovery_key(PASS),
    ]);
    for_each(&cases, |dialog| {
        let what = format!("{:?}", dialog.args);
        let sb = copy(vault);
        let (done, operations) = run(&sb, dialog, Fault::None, EVERYWHERE);
        assert!(done.status.success(), "{what}: {}", done.printed);
        check_order(&operations, &what);

        // Where folders can't be synced, it has to work all the same, and leave nothing behind.
        let other = copy(vault);
        let (done, operations) = run(&other, dialog, Fault::NoFolderSync, EVERYWHERE);
        assert!(operations.iter().any(Operation::is_folder_sync), "{what}");
        assert!(is_for_good(&done), "{what}: {}", done.printed);
        let left = |sb: &Sandbox| files(&sb.vault()).len();
        assert_eq!(left(&other), left(&sb), "{what}");
    });
}

/// `rm` and `register` tell with their exit code that a change isn't there for good.
#[test]
fn a_fault_while_an_entry_changes_does_not_cost_the_old_one() {
    let vault = &vault_with(&ENTRIES);
    let file = vault.source("TOKEN=other\n");
    let old = &fs::read(vault.vault().join("vault.json")).unwrap();
    let mut cases = vec![];
    for dialog in changes_of_entries(&file) {
        let (done, operations) = run(&copy(vault), &dialog, Fault::None, EVERYWHERE);
        assert!(done.status.success(), "{}", done.printed);
        for (fault, at) in faults(&operations) {
            cases.push((dialog.clone(), fault, at, makes_it_last(&operations, at)));
        }
    }
    assert_eq!(cases.iter().filter(|case| case.3).count(), 2 * 2);
    for_each(&cases, |(dialog, fault, at, is_sync)| {
        let sb = copy(vault);
        let (done, _) = run(&sb, dialog, *fault, *at);
        let what = format!("{:?}, {fault:?} at {at}: {}", dialog.args, done.printed);
        check_power_loss(&sb, old, &done, &what);
        if *is_sync {
            assert!(!is_for_good(&done), "{what}");
        }
        if *fault != Fault::Killed {
            assert!(!sb.vault().join("vault.json.tmp").exists(), "{what}");
        }
    });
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
    let old = &fs::read(vault.vault().join("vault.json")).unwrap();
    let mut cases = vec![];
    for dialog in [
        new_key(PASS, NEW),
        passphrase(PASS, NEW),
        recover(key, NEW),
        replace_recovery_key(PASS),
    ] {
        let (done, operations) = run(&copy(vault), &dialog, Fault::None, EVERYWHERE);
        assert!(done.status.success(), "{}", done.printed);
        let changes = operations.iter().filter(|o| o.is_change).count();
        let least = if dialog.args.len() > 1 { 15 } else { 5 };
        assert!(changes > least, "only {changes} changes");
        for (fault, at) in faults(&operations) {
            cases.push((dialog.clone(), fault, at, makes_it_last(&operations, at)));
        }
    }

    assert_eq!(cases.iter().filter(|case| case.3).count(), 4 * 2);
    let changed = AtomicUsize::new(0);
    for_each(&cases, |(dialog, fault, at, is_sync)| {
        let sb = copy(vault);
        let (done, _) = run(&sb, dialog, *fault, *at);
        let what = format!("{:?}, {fault:?} at {at}: {}", dialog.args, done.printed);
        let shown = done.key.clone();
        let after = Access {
            pass: if dialog.args == ["recovery-key"] {
                PASS
            } else {
                NEW
            },
            key: shown.as_deref().or(Some(key)),
        };
        check_power_loss(&sb, old, &done, &what);
        let is_changed = check(&sb, sealed, before, after, &what);
        changed.fetch_add(is_changed.into(), Ordering::Relaxed);
        if *fault != Fault::Killed {
            assert_eq!(done.status.success(), is_changed, "{what}");
            // It may have a sealed key that the user doesn't know of.
            assert!(!sb.vault().join("vault.json.tmp").exists(), "{what}");
        }
        if *is_sync {
            assert!(!is_for_good(&done), "{what}");
        }

        // The next change removes what was left behind, and only that.
        let pass = if is_changed { after.pass } else { PASS };
        let out = sb.register_out(pass, "web", "later", "A=1\n");
        assert!(out.status.success(), "{what}: {out:?}");
        assert_eq!(sealed_keys(&sb) != *sealed, is_changed, "{what}");
        let left = files(&sb.vault());
        // With `vault.json` and `lock`.
        assert_eq!(left.len(), ENTRIES.len() + 1 + 2, "{what}: {left:?}");
    });
    let changed = changed.into_inner();
    println!("{changed} of {} are changed", cases.len());
    assert!(changed > 20 && changed < cases.len() - 20, "{changed}");
}
