//! Ticket #23, criterion 6: without a terminal no command prints a value, whatever the options.

mod support;

use std::fs;
use std::process::Output;
use support::*;

const VALUES: [&str; 3] = ["old-canary", "new-canary", "mine-canary"];

fn stored() -> Sandbox {
    let sb = Sandbox::new();
    sb.register("web", "dev", "SAME_KEY=same\nAPI_TOKEN=old-canary\n");
    sb
}

/// Runs with the most talkative log settings too.
fn all(sb: &Sandbox, cwd: &std::path::Path, args: &[&str]) -> Vec<Output> {
    ["", "trace"]
        .into_iter()
        .map(|log| {
            let mut cmd = assert_cmd::Command::new("env");
            if !log.is_empty() {
                cmd.arg(format!("RUST_LOG={log}"));
            }
            cmd.arg(BIN).args(args);
            sb.finish(cmd, PASS, cwd)
        })
        .collect()
}

#[cfg(unix)]
#[test]
fn show_only_works_at_a_terminal() {
    let sb = stored();
    for out in all(&sb, &sb.vault(), &["show", "web", "dev"]) {
        assert!(!out.status.success(), "{out:?}");
        assert_ne!(out.status.code(), Some(101), "{out:?}");
        assert_no_values(&out, &VALUES);
        let error = text(&out).to_lowercase();
        assert!(
            ["terminal", "tty", "interactive"]
                .iter()
                .any(|w| error.contains(w)),
            "doesn't say why: {out:?}"
        );
    }
}

#[cfg(unix)]
#[test]
fn register_prints_no_values() {
    for force in [&[][..], &["--force"]] {
        let sb = stored();
        let path = sb.source("SAME_KEY=same\nAPI_TOKEN=new-canary\n");
        let args = [&["register", "web", "dev", "--path", &path], force].concat();
        for out in all(&sb, &sb.vault(), &args) {
            assert_no_values(&out, &VALUES);
            assert_eq!(out.status.success(), !force.is_empty(), "{out:?}");
        }
        // Not replaced without a confirmation, which nobody could give.
        let expected = if force.is_empty() { "old" } else { "new" };
        let content = format!("SAME_KEY=same\nAPI_TOKEN={expected}-canary\n");
        sb.assert_content("web", "dev", &content);
    }
}

#[cfg(unix)]
#[test]
fn set_prints_no_values() {
    let sb = stored();
    for force in [&[][..], &["--force"]] {
        let cwd = tempfile::tempdir().unwrap();
        let local = cwd.path().join("app.env");
        let args = [&["set", "web", "dev"], force].concat();

        // With another file in the way, then without.
        fs::write(&local, "SAME_KEY=same\nAPI_TOKEN=mine-canary\n").unwrap();
        for out in all(&sb, cwd.path(), &args) {
            assert_no_values(&out, &VALUES);
            assert_eq!(out.status.success(), !force.is_empty(), "{out:?}");
        }
        let expected = if force.is_empty() { "mine" } else { "old" };
        let content = fs::read_to_string(&local).unwrap();
        assert!(content.contains(&format!("{expected}-canary")), "{force:?}");

        fs::remove_file(&local).unwrap();
        for out in all(&sb, cwd.path(), &args) {
            assert!(out.status.success(), "{out:?}");
            assert_no_values(&out, &VALUES);
        }
        let content = fs::read_to_string(&local).unwrap();
        assert!(content.contains("old-canary"), "{force:?}");
    }
}

#[cfg(unix)]
#[test]
fn the_new_commands_print_no_values_in_their_logs() {
    let sb = stored();
    for args in [
        &["find", "API_TOKEN"][..],
        &["find", "--json", "API_TOKEN"],
        &["run", "web/dev", "--", "printenv"],
        &["describe", "web/dev", "API_TOKEN", "--description", "x"],
        &["list"],
        &["rm", "web", "dev", "--force"],
    ] {
        let outs = all(&sb, &sb.vault(), args);
        assert!(outs[0].status.success(), "{:?}", outs[0]);
        for out in outs {
            assert_no_values(&out, &VALUES);
        }
    }

    let sb = stored();
    let mut cmd = assert_cmd::Command::new("env");
    cmd.args(["RUST_LOG=trace", BIN, "add", "web/dev", "OTHER_TOKEN"])
        .args(["--description", "x"])
        .write_stdin("new-canary");
    let out = sb.finish(cmd, PASS, &sb.vault());
    assert!(out.status.success(), "{out:?}");
    assert_no_values(&out, &VALUES);
}

/// Whether `add` replaces the value of a key that is already there is left open.
#[test]
fn adding_a_key_again_prints_no_values() {
    let sb = stored();
    let args = ["add", "web/dev", "API_TOKEN", "--description", "again"];
    let out = sb.feed(PASS, &args, "new-canary");
    assert_no_values(&out, &VALUES);
    assert_ne!(out.status.code(), Some(101), "{out:?}");
    let content = sb.read(PASS, "web", "dev").unwrap();
    let kept = if out.status.success() { "new" } else { "old" };
    assert!(content.contains(&format!("{kept}-canary")), "{out:?}");
    assert!(content.contains("SAME_KEY=same"));
}
