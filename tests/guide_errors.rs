//! The guide of `envbro help` quotes the errors about the passphrase, so that an agent recognizes
//! them. They have to be the ones that envbro prints.

mod support;

use support::{text, Sandbox, BIN, PASS, WRONG};

#[track_caller]
fn assert_in_guide(sb: &Sandbox, error: &str) {
    let guide = text(&sb.run(PASS, &["help"]));
    assert!(guide.contains(&format!("- `{error}`: ")), "{guide}");
}

#[test]
fn the_guide_quotes_the_error_about_a_missing_passphrase() {
    let sb = Sandbox::new();
    sb.register("web", "dev", "A=1");
    for args in [&["find"][..], &["run", "web/dev", "--", "true"]] {
        let mut cmd = std::process::Command::new(BIN);
        cmd.args(args)
            .envs(sb.envs(""))
            .env_remove("ENVBRO_PASSPHRASE");
        let out = assert_cmd::Command::from_std(cmd).output().unwrap();
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        assert!(text(&out).contains("not a terminal"), "{out:?}");
    }
    assert_in_guide(&sb, "not a terminal");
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
