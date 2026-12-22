//! `register --force` skips the question. It also gets past an entry that is lost anyway, but not
//! past one that just can't be read right now.

mod support;

use std::fs;
use support::{files, text, Sandbox, PASS};

#[test]
fn force_is_offered_and_works_when_the_data_is_lost() {
    for lose in ["damaged", "missing", "folder missing"] {
        let sb = Sandbox::new();
        sb.register("web", "dev", "A=1");
        let entries = sb.vault().join("entries");
        let entry = files(&entries).remove(0);
        match lose {
            "damaged" => fs::write(entry, "garbage").unwrap(),
            "missing" => fs::remove_file(entry).unwrap(),
            _ => fs::remove_dir_all(entries).unwrap(),
        }

        let path = sb.source("A=2");
        let out = sb.run(PASS, &["register", "web", "dev", "--path", &path]);
        assert!(!out.status.success(), "{lose}: {out:?}");
        assert!(text(&out).contains("--force"), "{lose}: {out:?}");
        sb.register("web", "dev", "A=2");
        sb.assert_content("web", "dev", "A=2");
    }
}

/// A folder in place of the file stands for any failed read, and fails for root too.
#[test]
fn force_never_replaces_an_entry_that_may_be_intact() {
    let sb = Sandbox::new();
    sb.register("web", "dev", "A=1");
    let entry = files(&sb.vault().join("entries")).remove(0);
    let aside = sb.vault().join("aside");
    fs::rename(&entry, &aside).unwrap();
    fs::create_dir(&entry).unwrap();

    let path = sb.source("A=2");
    for force in [&[][..], &["--force"]] {
        let args = [&["register", "web", "dev", "--path", &path], force].concat();
        let out = sb.run(PASS, &args);
        assert!(!out.status.success(), "{out:?}");
        assert!(!text(&out).contains("--force"), "{out:?}");
    }

    fs::remove_dir(&entry).unwrap();
    fs::rename(&aside, &entry).unwrap();
    sb.assert_content("web", "dev", "A=1");
}

#[cfg(unix)]
#[test]
fn force_is_not_offered_where_it_would_fail_too() {
    for name in ["lock", "entries"] {
        let sb = Sandbox::new();
        sb.register("web", "dev", "A=1");
        let aside = sb.vault().join("aside");
        fs::rename(sb.vault().join(name), &aside).unwrap();
        std::os::unix::fs::symlink(&aside, sb.vault().join(name)).unwrap();

        let path = sb.source("A=2");
        let out = sb.run(PASS, &["register", "web", "dev", "--path", &path]);
        assert!(!out.status.success(), "{name}: {out:?}");
        assert!(!text(&out).contains("--force"), "{name}: {out:?}");
    }
}
