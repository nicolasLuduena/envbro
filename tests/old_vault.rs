//! Ticket #25: a vault from the Iroh days is detected and left alone. There is no conversion.

mod support;

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::Output;
use support::*;

const HASH: &str = "d74981efa70a0c880b8d8c1985d075dbcbf679b99a5f9914e5aaf96b831a9e24";

/// Lays out an old vault holding `web/dev`. The database is only a stand-in: nothing may open it.
fn old_vault() -> (Sandbox, BTreeMap<PathBuf, Vec<u8>>) {
    let sb = Sandbox::new();
    let iroh = sb.vault().join("iroh-data");
    fs::create_dir_all(iroh.join("data")).unwrap();
    fs::create_dir_all(iroh.join("temp")).unwrap();
    fs::write(iroh.join("blobs.db"), noise(1, 300_000)).unwrap();
    fs::write(
        iroh.join("data").join(format!("{HASH}.data")),
        noise(2, 50_000),
    )
    .unwrap();
    fs::write(iroh.join("temp").join("unfinished"), noise(3, 1_000)).unwrap();
    fs::write(
        sb.vault().join("manifest.json"),
        format!(r#"{{"projects":{{"web":{{"dev":{{"filename":".env","hash":"{HASH}"}}}}}}}}"#),
    )
    .unwrap();
    let files = snapshot(&sb.vault());
    assert_eq!(files.len(), 4);
    (sb, files)
}

/// New files next to the old ones are fine.
#[track_caller]
fn assert_untouched(sb: &Sandbox, old: &BTreeMap<PathBuf, Vec<u8>>) {
    let now = snapshot(&sb.vault());
    for (path, bytes) in old {
        match now.get(path) {
            None => panic!("{} is gone", path.display()),
            Some(b) => assert!(b == bytes, "{} was changed", path.display()),
        }
    }
    for dir in ["iroh-data/data", "iroh-data/temp"] {
        assert!(sb.vault().join(dir).is_dir(), "{dir} is gone");
    }
}

/// The user must learn that the env files have to be registered again.
#[track_caller]
fn assert_explained(out: &Output) {
    assert_text_explains(&text(out));
}

#[track_caller]
fn assert_text_explains(text: &str) {
    let text = text.to_lowercase();
    assert!(
        text.contains("regist")
            && ["again", "re-regist", "reregist"]
                .iter()
                .any(|w| text.contains(w)),
        "doesn't say to register the env files again: {text:?}"
    );
}

#[test]
fn old_entries_are_not_opened_but_explained() {
    let (sb, old) = old_vault();
    for args in [
        &["set", "web", "dev", "-f"][..],
        &["rm", "web", "dev", "-f"],
    ] {
        let out = sb.run(PASS, args);
        assert!(!out.status.success(), "{args:?} succeeded: {out:?}");
        assert_explained(&out);
        assert_untouched(&sb, &old);
    }
    // `show` only works at a terminal.
    #[cfg(target_os = "linux")]
    {
        let (shown, printed) = terminal::show(&sb, PASS, "web", "dev");
        assert!(!shown, "show succeeded: {printed}");
        assert_text_explains(&printed);
        assert_untouched(&sb, &old);
    }
}

/// `list` has nothing to unlock there.
#[test]
fn list_explains_an_old_vault_without_a_passphrase() {
    let (sb, old) = old_vault();
    assert_explained(&sb.list_locked());
    assert_untouched(&sb, &old);
}

#[test]
fn iroh_data_alone_marks_an_old_vault() {
    let (sb, mut old) = old_vault();
    fs::remove_file(sb.vault().join("manifest.json")).unwrap();
    old.remove(&PathBuf::from("manifest.json"));
    assert_explained(&sb.list_locked());
    assert_untouched(&sb, &old);
}

/// Whether registering works right next to the old data or is refused is left open. Refusing
/// needs the explanation, and accepting has to really work. The old files survive both.
#[test]
fn registering_never_touches_the_old_files() {
    let (sb, old) = old_vault();
    let out = sb.register_out(PASS, "web", "dev", "A=1");
    assert_untouched(&sb, &old);
    if !out.status.success() {
        assert_explained(&out);
        return;
    }

    sb.assert_content("web", "dev", "A=1");
    sb.register("web", "dev", "A=2");
    sb.assert_content("web", "dev", "A=2");
    let out = sb.run(PASS, &["rm", "web", "dev", "-f"]);
    assert!(out.status.success(), "{out:?}");
    assert_untouched(&sb, &old);
}

#[test]
fn a_new_vault_is_not_mistaken_for_an_old_one() {
    let sb = Sandbox::new();
    sb.register("web", "dev", "A=1");
    assert!(!sb.vault().join("iroh-data").exists());
    let out = sb.list();
    assert!(out.status.success(), "{out:?}");
    assert!(!text(&out).to_lowercase().contains("again"), "{out:?}");
}
