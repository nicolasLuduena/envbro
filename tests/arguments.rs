//! Errors about arguments quote them, whatever they are, but never let them control the terminal.

mod support;

use support::{Sandbox, BIN, PASS};

/// As if at a terminal: into a pipe, clap removes escape codes by itself.
fn error(args: &[&str]) -> String {
    let sb = Sandbox::new();
    let mut cmd = assert_cmd::Command::new(BIN);
    cmd.args(args).env("CLICOLOR_FORCE", "1");
    let out = sb.finish(cmd, PASS, &sb.vault());
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    String::from_utf8(out.stderr).unwrap()
}

#[test]
fn control_characters_are_shown_escaped_in_any_argument() {
    for args in [
        &["zebra\x1b[2J"][..],
        &["list", "zebra\x1b[2J"],
        &["show", "web", "dev", "zebra\x1b[2J"],
        &["show", "zebra\x1b[2J", "dev"],
        &["show", "--zebra\x1b[2J", "dev"],
        &["rm", "web", "dev", "--force=zebra\x1b[2J"],
    ] {
        let error = error(args);
        assert!(error.contains(r"zebra\u{1b}[2J"), "{args:?}: {error:?}");
        assert!(!error.contains("\x1b[2J"), "{args:?}: {error:?}");
    }
}

#[test]
fn other_characters_are_shown_as_typed() {
    let error = error(&["show", r#"C:\"wéb" app"#, "dev"]);
    assert!(error.contains(r#"C:\"wéb" app"#), "{error:?}");
}
