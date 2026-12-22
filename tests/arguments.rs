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

/// Otherwise the error would seem to be about a valid name, or about other characters.
#[test]
fn an_error_shows_exactly_which_characters_were_typed() {
    for (project, shown) in [
        ("we\u{3164}b", r"'we\u{3164}b'"),
        ("we\u{2800}b", r"'we\u{2800}b'"),
        // Looks like an ASCII `e`.
        ("w\u{435}b", r"'w\u{435}b'"),
        (r"web\u{1b}", r"'web\\u{1b}'"),
        ("my app", "'my app'"),
    ] {
        let error = plain(&error(&["show", project, "dev"]));
        assert!(error.contains(shown), "{project:?}: {error:?}");
    }
}

#[test]
fn a_project_to_list_may_look_like_an_option() {
    for args in [
        &["list", "-p", "-web"][..],
        &["list", "--project", "-web"],
        &["list", "--project", "--web"],
        &["list", "--project", "--help"],
    ] {
        let error = plain(&error(args));
        let quoted = format!("'{}'", args[2]);
        assert!(error.contains(&quoted), "{args:?}: {error:?}");
        assert!(error.contains("a name has"), "{args:?}: {error:?}");
    }
}

fn plain(error: &str) -> String {
    console::strip_ansi_codes(error).into_owned()
}

#[cfg(unix)]
#[test]
fn the_help_of_a_command_that_is_not_valid_unicode_names_it() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let sb = Sandbox::new();
    let mut cmd = assert_cmd::Command::new(BIN);
    cmd.arg("help").arg(OsStr::from_bytes(b"zebra\xff"));
    let out = sb.finish(cmd, PASS, &sb.vault());
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    let error = String::from_utf8(out.stderr).unwrap();
    assert!(error.contains(r"zebra\u{fffd}"), "{error:?}");
}
