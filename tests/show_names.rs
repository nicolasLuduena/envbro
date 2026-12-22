//! Names that aren't UTF-8 for `envbro show` at a terminal, the only place where it can work.
#![cfg(target_os = "linux")]

mod support;

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use support::terminal::{assert_harmless, Terminal};
use support::{Sandbox, PASS};

#[test]
fn show_rejects_names_that_are_not_utf_8() {
    let sb = Sandbox::new();
    sb.register("web", "dev", "A=value-canary");
    for (project, env) in [
        (&b"web\xff"[..], &b"dev"[..]),
        (b"web", b"dev\xff"),
        (b"w\xc3b", b"dev"),
        (b"web", b"\x9b8mdev"),
    ] {
        let cwd = sb.vault();
        let mut terminal = Terminal::start_with(&sb, Some(PASS), &cwd, &["show"], |cmd| {
            cmd.args([project, env].map(OsStr::from_bytes));
        });
        let (status, printed) = terminal.exit();
        assert!(!status.success(), "{printed:?}");
        assert_ne!(status.code(), Some(101), "{printed:?}");
        assert!(printed.contains("ASCII letters"), "{printed:?}");
        assert!(!printed.contains("value-canary"), "{printed:?}");
        assert_harmless(&printed);
    }
}
