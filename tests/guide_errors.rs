//! The guide of `envbro help` quotes the errors about the passphrase, so that an agent recognizes
//! them. They have to be the ones that envbro prints.

mod support;

use support::{text, Sandbox, PASS, WRONG};

const MISSING: &str = "ENVBRO_PASSPHRASE is not set";

#[track_caller]
fn assert_in_guide(sb: &Sandbox, error: &str) {
    let guide = text(&sb.run(PASS, &["help"]));
    assert!(guide.contains(&format!("- `{error}`: ")), "{guide}");
}

#[test]
fn the_guide_quotes_the_error_about_a_missing_passphrase() {
    let sb = Sandbox::new();
    sb.register("web", "dev", "A=1");
    let out = sb.list_locked();
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(text(&out).contains(MISSING), "{out:?}");
    assert_in_guide(&sb, MISSING);
}

#[test]
fn the_guide_quotes_the_error_about_a_wrong_passphrase() {
    let sb = Sandbox::new();
    sb.register("web", "dev", "A=1");
    for args in [&["find"][..], &["run", "web/dev", "--", "true"]] {
        let out = sb.run(WRONG, args);
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        assert!(text(&out).contains("Wrong passphrase"), "{out:?}");
    }
    assert_in_guide(&sb, "Wrong passphrase");
}

/// Questions go to stderr, so envbro can't ask for the value here, though nothing is wrong with the
/// passphrase.
#[cfg(target_os = "linux")]
#[test]
fn a_value_that_cannot_be_asked_for_is_another_error() {
    use std::fs::{self, File};
    use support::terminal::Terminal;

    let sb = Sandbox::new();
    sb.register("web", "dev", "A=1");
    let log = sb.vault().parent().unwrap().join("log");
    let args = ["add", "npm/publish", "NPM_TOKEN", "--description", "x"];
    let mut terminal = Terminal::start_with(&sb, Some(PASS), &sb.vault(), &args, |cmd| {
        cmd.stderr(File::create(&log).unwrap());
    });
    let (status, printed) = terminal.exit();
    assert_eq!(status.code(), Some(1), "{printed:?}");
    let error = fs::read_to_string(&log).unwrap();
    assert!(error.contains("the value of NPM_TOKEN"), "{error}");
    assert!(error.contains("on stdin"), "{error}");
    assert!(!error.contains("PASSPHRASE"), "{error}");
}
