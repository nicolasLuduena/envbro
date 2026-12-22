//! Keeps what envbro has in memory, such as passphrases and keys, out of core dumps.

use anyhow::{Context, Result};
use rustix::process::{getrlimit, setrlimit, Resource, Rlimit};
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::sync::OnceLock;

static BEFORE: OnceLock<Rlimit> = OnceLock::new();

/// For this process. Unlike what the background process does, this leaves it readable for others: it
/// has to find out which command asks.
pub fn turn_off() -> Result<()> {
    let before = BEFORE.get_or_init(|| getrlimit(Resource::Core));
    // Linux hands a dump to a program such as `systemd-coredump` even if the limit is 0, but not if
    // it is 1. A file would need more than that anywhere.
    let limit = Rlimit {
        current: Some(before.maximum.map_or(1, |maximum| maximum.min(1))),
        maximum: before.maximum,
    };
    setrlimit(Resource::Core, limit).context("Failed to turn off core dumps")
}

/// For a command of the user, whose core dumps are none of envbro's business.
pub fn leave_as_before(command: &mut Command) {
    if let Some(before) = BEFORE.get() {
        // SAFETY: only makes a system call, which is allowed between fork and exec.
        unsafe {
            command.pre_exec(|| Ok(setrlimit(Resource::Core, *before)?));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_command_gets_the_limit_from_before() {
        let before = getrlimit(Resource::Core);
        turn_off().unwrap();
        assert!(getrlimit(Resource::Core)
            .current
            .is_some_and(|now| now <= 1));

        let limit = |change: fn(&mut Command)| {
            let mut command = Command::new("sh");
            command.args(["-c", "ulimit -S -c"]);
            change(&mut command);
            String::from_utf8(command.output().unwrap().stdout).unwrap()
        };
        let (changed, restored) = (limit(|_| {}), limit(leave_as_before));
        // The shell counts in blocks.
        assert_eq!(changed.trim(), "0");
        assert_eq!(restored.trim() == "unlimited", before.current.is_none());
        assert_eq!(
            restored.trim() == "0",
            before.current.is_some_and(|now| now < 512)
        );
    }
}
