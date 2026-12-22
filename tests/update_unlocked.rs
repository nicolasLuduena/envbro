//! `envbro update` (ticket #22) while the background process of `envbro unlock` (ticket #24) runs
//! from the file that gets replaced.
#![cfg(all(target_os = "linux", debug_assertions))]

#[path = "support/desktop.rs"]
mod desktop;
mod support;

use desktop::*;
use std::fs;
use std::process::Command;
use std::time::Duration;
use support::BIN;

/// Answers as if the latest release were 9.0.0, made of `release` next to its directory.
const CURL: &str = r#"
while [ $# -gt 0 ]; do
    case "$1" in
        --output) output=$2 ;;
        --url) url=$2 ;;
    esac
    shift
done
case "$url" in
    */latest) printf %s "${url%/latest}/tag/v9.0.0" ;;
    *) cat "$(dirname "$0")/../release/${url##*/}" > "$output" ;;
esac
"#;

/// Runs a copy of envbro instead of the one that was built.
fn copied(d: &Desktop, args: &[&str]) -> Command {
    let built = d.command(args);
    let mut cmd = Command::new(d.path("opt/envbro"));
    cmd.args(args)
        .env_clear()
        .envs(built.get_envs().filter_map(|(k, v)| Some((k, v?))))
        .current_dir(built.get_current_dir().unwrap());
    cmd
}

#[test]
fn the_vault_stays_unlocked_and_the_new_version_can_use_and_lock_it() {
    let d = Desktop::new();
    for dir in ["opt", "release"] {
        fs::create_dir(d.path(dir)).unwrap();
    }
    // In a child process, so that no other test inherits a file that is open for writing.
    let setup = r#"
        cp "$1" opt/envbro
        asset=release/envbro-$(uname -m)-unknown-linux-musl
        cp "$1" "$asset"
        # Still runs, but isn't the same file.
        echo >> "$asset"
        cd release && sha256sum envbro-* > SHA256SUMS
    "#;
    let status = Command::new("sh")
        .args(["-ec", setup, "sh", BIN])
        .current_dir(d.path(""))
        .status()
        .unwrap();
    assert!(status.success());
    script(&d.path("bin/curl"), &format!("#!/bin/sh{CURL}"));
    // `Terminal` starts the built envbro with `setsid -c <envbro> <arguments>`.
    let setsid = r#"#!/bin/sh
        root=${0%/bin/setsid}
        shift 2
        touch "$root/started-the-copy"
        exec /usr/bin/setsid -c "$root/opt/envbro" "$@"
    "#;
    script(&d.path("bin/setsid"), setsid);

    let background = d.unlock(&[]);
    // /proc doesn't tell which file it runs from, because it protects its memory.
    assert!(d.path("started-the-copy").exists());

    let mut update = spawn(copied(&d, &["update"]), "");
    let prompt = d.prompt_or(|| update.is_done());
    assert!(prompt.is_none(), "asked: {}", prompt.unwrap().text);
    let out = update.finish();
    assert!(out.status.success(), "{out:?}");
    let asset = fs::read_dir(d.path("release"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| !path.ends_with("SHA256SUMS"))
        .unwrap();
    assert!(fs::read(d.path("opt/envbro")).unwrap() == fs::read(asset).unwrap());

    assert!(!background.process.is_gone(Duration::from_millis(500)));

    let check = format!("test \"$TOKEN\" = {DEV}");
    let use_it = ["run", "web/dev", "--", "sh", "-c", &check];
    let (text, out) = d.ask_for(copied(&d, &use_it), Answer::Approve);
    assert!(out.status.success(), "{out:?}");
    assert!(text.contains("use web/dev, for: sh -c"), "{text}");

    let out = spawn(copied(&d, &["lock"]), "").finish();
    assert!(out.status.success(), "{out:?}");
    background.wait_until_locked();
    assert!(background.process.is_gone(PATIENCE));

    // And the new version can start one of its own.
    let background = d.unlock(&[]);
    let (_, out) = d.ask_for(copied(&d, &use_it), Answer::Approve);
    assert!(out.status.success(), "{out:?}");
    background.process.kill();
}
