//! Ticket #23: every key has a description and other metadata, and `find` finds keys by it.
//!
//! Names the ticket left open, as these tests use them:
//!
//! - `envbro add <project/env> <KEY> [metadata options]` adds one key. Its value is read from stdin.
//! - `envbro describe <project/env> <KEY> [metadata options]` gives a stored key metadata.
//! - Metadata options: `--description`, `--account`, `--access`, `--applies-to`, `--expires`
//!   (`YYYY-MM-DD`) and `--tag` (repeatable).
//! - `envbro find --json <words>` prints an array of objects with `secret` (`project/env`), `key`,
//!   `description`, `account`, `access`, `applies_to`, `expires` and `tags`.

mod support;

use support::*;

/// Three GitHub keys that differ in account, access and purpose, and one key of something else.
fn github_keys() -> Sandbox {
    let sb = Sandbox::new();
    let options = |all: &'static str| all.split('|').collect::<Vec<_>>();
    sb.add(
        "github/envbro-release",
        "GITHUB_TOKEN",
        "value-canary-release",
        &options(
            "--description|publishing releases|--account|nicolasLuduena|--access|\
             read/write, envbro repo only|--applies-to|nicolasLuduena/envbro|\
             --expires|2099-03-01|--tag|push|--tag|cicd",
        ),
    );
    sb.add(
        "github/triage",
        "GITHUB_TOKEN",
        "value-canary-triage",
        &options(
            "--description|labelling issues|--account|helperbot|--access|\
             issues only|--applies-to|workstation",
        ),
    );
    sb.add(
        "github/mirror",
        "MIRROR_TOKEN",
        "value-canary-mirror",
        &options("--description|cloning everything|--account|nicolasLuduena|--access|readonly"),
    );
    sb.add("payments/live", "STRIPE_KEY", "value-canary-stripe", &[]);
    sb
}

const VALUES: [&str; 4] = [
    "value-canary-release",
    "value-canary-triage",
    "value-canary-mirror",
    "value-canary-stripe",
];

fn secrets(found: &[serde_json::Value]) -> Vec<&str> {
    let mut all: Vec<_> = found.iter().map(|f| field(f, "secret").unwrap()).collect();
    all.sort();
    all
}

#[test]
fn find_tells_similar_keys_apart() {
    let sb = github_keys();

    let out = sb.run(PASS, &["find", "github"]);
    assert!(out.status.success(), "{out:?}");
    assert_no_values(&out, &VALUES);
    let printed = String::from_utf8(out.stdout.clone()).unwrap();
    for word in [
        "github/envbro-release",
        "nicolasLuduena",
        "read/write, envbro repo only",
        "publishing releases",
        "2099-03-01",
        "github/triage",
        "helperbot",
        "issues only",
        "labelling issues",
        "GITHUB_TOKEN",
        "github/mirror",
        "MIRROR_TOKEN",
        "readonly",
        "cloning everything",
    ] {
        assert!(printed.contains(word), "no {word:?} in: {printed}");
    }
    assert!(!printed.contains("STRIPE_KEY"), "{printed}");

    // Each of the three can be asked for by what makes it different.
    for (word, secret) in [
        ("releases", "github/envbro-release"),
        ("helperbot", "github/triage"),
        ("readonly", "github/mirror"),
    ] {
        let out = sb.run(PASS, &["find", word]);
        assert!(out.status.success(), "{out:?}");
        assert_no_values(&out, &VALUES);
        let printed = String::from_utf8(out.stdout).unwrap();
        assert!(printed.contains(secret), "{word}: {printed}");
        for other in ["github/envbro-release", "github/triage", "github/mirror"] {
            assert!(
                other == secret || !printed.contains(other),
                "{word} also finds {other}: {printed}"
            );
        }
    }
}

/// The example of the ticket. Whether a key has to match all words or only some is left open, so
/// here one key matches all of them.
#[test]
fn find_takes_several_words() {
    let sb = github_keys();
    for args in [
        &["find", "github", "push", "envbro"][..],
        &["find", "releases", "nicolasLuduena"],
    ] {
        let out = sb.run(PASS, args);
        assert!(out.status.success(), "{out:?}");
        let printed = String::from_utf8(out.stdout).unwrap();
        for word in ["github/envbro-release", "GITHUB_TOKEN"] {
            assert!(printed.contains(word), "{args:?}: no {word:?} in {printed}");
        }
        assert!(!printed.contains("STRIPE_KEY"), "{args:?}: {printed}");
    }
}

#[test]
fn find_searches_names_and_every_kind_of_metadata() {
    let sb = github_keys();
    for (word, secret) in [
        ("payments", "payments/live"),
        ("STRIPE_KEY", "payments/live"),
        ("mirror", "github/mirror"),
        ("labelling", "github/triage"),
        ("helperbot", "github/triage"),
        ("readonly", "github/mirror"),
        ("workstation", "github/triage"),
        ("cicd", "github/envbro-release"),
    ] {
        assert_eq!(secrets(&sb.find(&[word])), [secret], "{word}");
    }
}

#[test]
fn find_json_has_every_field_and_no_value() {
    let sb = github_keys();
    let found = sb.find(&["publishing"]);
    assert_eq!(found.len(), 1);
    let release = &found[0];
    for (name, value) in [
        ("secret", "github/envbro-release"),
        ("key", "GITHUB_TOKEN"),
        ("description", "publishing releases"),
        ("account", "nicolasLuduena"),
        ("access", "read/write, envbro repo only"),
        ("applies_to", "nicolasLuduena/envbro"),
        ("expires", "2099-03-01"),
    ] {
        assert_eq!(field(release, name), Some(value), "{release}");
    }
    let mut tags: Vec<_> = release["tags"].as_array().unwrap().iter().collect();
    tags.sort_by_key(|t| t.as_str());
    assert_eq!(tags, ["cicd", "push"], "{release}");

    // Nothing is made up for what was not given.
    let stripe = sb.found("payments/live", "STRIPE_KEY");
    assert_eq!(
        field(&stripe, "description"),
        Some("what STRIPE_KEY is for")
    );
    for name in ["account", "access", "applies_to", "expires"] {
        assert_eq!(field(&stripe, name), None, "{stripe}");
    }
    assert!(stripe["tags"].as_array().is_none_or(|t| t.is_empty()));

    let out = sb.run(PASS, &["find", "--json", "github"]);
    assert_no_values(&out, &VALUES);
}

/// The value would be found out by trying, and `find` is for the metadata.
#[test]
fn find_does_not_search_the_values() {
    let sb = github_keys();
    for word in ["value-canary-release", "canary"] {
        assert!(sb.find(&[word]).is_empty(), "{word} found something");
    }
}

#[test]
fn find_without_a_match_prints_no_key() {
    let sb = github_keys();
    let out = sb.run(PASS, &["find", "nosuchthing"]);
    for word in ["GITHUB_TOKEN", "MIRROR_TOKEN", "STRIPE_KEY"] {
        assert!(!text(&out).contains(word), "{out:?}");
    }
    assert!(sb.find(&["nosuchthing"]).is_empty());
}

#[test]
fn metadata_belongs_to_a_key_not_to_a_file() {
    let sb = Sandbox::new();
    let path = sb.source("DATABASE_URL=canary-one\nMAIL_PASSWORD=canary-two\n");
    let out = sb.run(
        PASS,
        &[
            "register",
            "web",
            "dev",
            "--path",
            &path,
            "--describe",
            "DATABASE_URL=the customers database",
            // The text may have a `=` of its own.
            "--describe",
            "MAIL_PASSWORD=newsletters, mode=bulk",
        ],
    );
    assert!(out.status.success(), "{out:?}");

    let database = sb.find(&["customers"]);
    assert_eq!(database.len(), 1, "{database:?}");
    assert_eq!(field(&database[0], "secret"), Some("web/dev"));
    assert_eq!(field(&database[0], "key"), Some("DATABASE_URL"));
    let mail = sb.found("web/dev", "MAIL_PASSWORD");
    assert_eq!(
        field(&mail, "description"),
        Some("newsletters, mode=bulk"),
        "{mail}"
    );
}

#[test]
fn keys_added_one_by_one_share_an_env_file() {
    let sb = Sandbox::new();
    sb.register("web", "dev", "FIRST_KEY=canary-one\n");
    sb.add("web/dev", "SECOND_KEY", "canary-two", &[]);
    sb.add("web/fresh", "THIRD_KEY", "canary-three", &[]);

    let content = sb.read(PASS, "web", "dev").unwrap();
    for word in ["FIRST_KEY", "canary-one", "SECOND_KEY", "canary-two"] {
        assert!(content.contains(word), "no {word} in the file");
    }
    assert!(!content.contains("THIRD_KEY"));
    for (secret, key) in [
        ("web/dev", "FIRST_KEY"),
        ("web/dev", "SECOND_KEY"),
        ("web/fresh", "THIRD_KEY"),
    ] {
        let found = sb.found(secret, key);
        let description = format!("what {key} is for");
        assert_eq!(field(&found, "description"), Some(&description[..]));
    }
    assert!(sb.is_listed("fresh"));
}

/// Criterion 4, for `add`: nothing is stored, not even an empty vault with this passphrase.
#[test]
fn add_needs_a_description() {
    let sb = Sandbox::new();
    let missing: [&[&str]; 4] = [
        &[],
        &["--description", ""],
        &["--description", " \t "],
        &["--account", "someone", "--tag", "ci"],
    ];
    for options in missing {
        let args = [&["add", "web/dev", "API_TOKEN"], options].concat();
        let out = sb.feed(PASS, &args, "value-canary");
        assert!(!out.status.success(), "{args:?} succeeded: {out:?}");
        assert!(
            text(&out).contains("--description"),
            "doesn't say what to add: {out:?}"
        );
        assert_no_values(&out, &["value-canary"]);
        assert!(data_snapshot(&sb.vault()).is_empty(), "{args:?} left data");
    }

    sb.add("web/dev", "API_TOKEN", "value-canary", &[]);
    let before = data_snapshot(&sb.vault());
    for options in missing {
        let args = [&["add", "web/dev", "OTHER_TOKEN"], options].concat();
        let out = sb.feed(PASS, &args, "other-canary");
        assert!(!out.status.success(), "{args:?} succeeded: {out:?}");
        assert!(data_snapshot(&sb.vault()) == before, "{args:?} stored data");
    }
    let found = sb.find(&["OTHER_TOKEN"]);
    assert!(found.iter().all(|f| f["key"] != "OTHER_TOKEN"));
}

/// Criterion 4, for whole files.
#[test]
fn register_needs_a_description_for_every_new_key() {
    let sb = Sandbox::new();
    let path =
        sb.source("# mine\nALPHA_KEY=canary-a\nexport BETA_KEY=canary-b\nGAMMA_KEY=canary-c");
    let base = ["register", "web", "dev", "--path", &path];
    for (options, missing) in [
        (&[][..], &["ALPHA_KEY", "BETA_KEY", "GAMMA_KEY"][..]),
        (
            &["--describe", "ALPHA_KEY=a"],
            &["BETA_KEY", "GAMMA_KEY"][..],
        ),
        (
            &[
                "--describe",
                "ALPHA_KEY=a",
                "--describe",
                "BETA_KEY= ",
                "--describe",
                "GAMMA_KEY=c",
            ],
            &["BETA_KEY"],
        ),
        // A typo in the option is not a description of the key.
        (
            &[
                "--describe",
                "ALPHA_KEY=a",
                "--describe",
                "BETA_KEY=b",
                "--describe",
                "GAMMA_KEYS=c",
            ],
            &["GAMMA_KEY"],
        ),
    ] {
        for force in [&[][..], &["--force"]] {
            let args = [&base[..], options, force].concat();
            let out = sb.run(PASS, &args);
            assert!(!out.status.success(), "{args:?} succeeded: {out:?}");
            for word in missing.iter().chain(&["--describe"]) {
                assert!(text(&out).contains(word), "no {word} in: {out:?}");
            }
            assert_no_values(&out, &["canary-a", "canary-b", "canary-c"]);
            assert!(data_snapshot(&sb.vault()).is_empty(), "{args:?} left data");
        }
    }
}

#[test]
fn replacing_a_file_only_asks_about_its_new_keys() {
    let sb = Sandbox::new();
    sb.register("web", "dev", "OLD_KEY=canary-1\nGONE_KEY=canary-2");
    let out = sb.run(
        PASS,
        &[
            "describe",
            "web/dev",
            "OLD_KEY",
            "--description",
            "the original purpose",
            "--account",
            "robot",
        ],
    );
    assert!(out.status.success(), "{out:?}");
    let before = data_snapshot(&sb.vault());

    let path = sb.source("OLD_KEY=canary-3\nNEW_KEY=canary-4");
    let base = ["register", "web", "dev", "--path", &path, "--force"];
    let out = sb.run(PASS, &base);
    assert!(!out.status.success(), "{out:?}");
    assert!(text(&out).contains("NEW_KEY"), "{out:?}");
    assert!(text(&out).contains("--describe"), "{out:?}");
    assert!(
        data_snapshot(&sb.vault()) == before,
        "a refused file was stored"
    );
    sb.assert_content("web", "dev", "OLD_KEY=canary-1\nGONE_KEY=canary-2");

    let out = sb.run(
        PASS,
        &[&base[..], &["--describe", "NEW_KEY=something new"]].concat(),
    );
    assert!(out.status.success(), "{out:?}");
    sb.assert_content("web", "dev", "OLD_KEY=canary-3\nNEW_KEY=canary-4");
    let old = sb.found("web/dev", "OLD_KEY");
    assert_eq!(field(&old, "description"), Some("the original purpose"));
    assert_eq!(field(&old, "account"), Some("robot"));
    let new = sb.found("web/dev", "NEW_KEY");
    assert_eq!(field(&new, "description"), Some("something new"));
    assert_eq!(field(&new, "account"), None);
    assert!(sb
        .find(&["GONE_KEY"])
        .iter()
        .all(|f| f["key"] != "GONE_KEY"));

    // Only values changed: no option needed at all.
    let path = sb.source("OLD_KEY=canary-5\nNEW_KEY=canary-6");
    let out = sb.run(PASS, &["register", "web", "dev", "--path", &path, "-f"]);
    assert!(out.status.success(), "{out:?}");
    let old = sb.found("web/dev", "OLD_KEY");
    assert_eq!(field(&old, "description"), Some("the original purpose"));
}

/// Descriptions are per key, so there has to be a key on every line that has content. The line that
/// can't be read may well be part of a secret.
#[test]
fn register_refuses_what_is_not_an_env_file() {
    // The same without the bad line is fine.
    Sandbox::new().register("web", "dev", "GOOD_KEY=1\n");
    let sb = Sandbox::new();
    for content in [
        "GOOD_KEY=1\nstray-line-canary\n",
        "stray-line-canary",
        "GOOD_KEY=1\n=stray-line-canary\n",
        "GOOD_KEY=-----BEGIN KEY-----\nstray-line-canary\n-----END KEY-----\n",
    ] {
        let path = sb.source(content);
        let args = [
            "register",
            "web",
            "dev",
            "--path",
            &path,
            "--force",
            "--describe",
            "GOOD_KEY=what it is for",
        ];
        let out = sb.run(PASS, &args);
        assert!(!out.status.success(), "{content:?} was accepted: {out:?}");
        assert_ne!(out.status.code(), Some(101), "{out:?}");
        assert_no_values(&out, &["stray-line-canary"]);
        assert!(
            data_snapshot(&sb.vault()).is_empty(),
            "{content:?} left data"
        );
    }
}

/// Comments, blank lines, quotes and `export` are part of env files, and what is stored is still
/// the file as it was.
#[test]
fn register_understands_env_files_and_keeps_them_as_they_are() {
    let sb = Sandbox::new();
    let content = "# comment\n\n  # indented\nexport ONE_KEY=1\nTWO_KEY=\"a # b\"\r\n\
                   THREE_KEY='c # d'\nFOUR_KEY=\nFIVE_KEY=a=b==\n\n";
    let path = sb.source(content);
    let mut args = vec!["register", "web", "dev", "--path", &path];
    let keys = ["ONE_KEY", "TWO_KEY", "THREE_KEY", "FOUR_KEY", "FIVE_KEY"];
    let describe = keys.map(|key| format!("--describe={key}=about {key}"));
    args.extend(describe.iter().map(String::as_str));
    let out = sb.run(PASS, &args);
    assert!(out.status.success(), "{out:?}");
    sb.assert_content("web", "dev", content);
    for key in keys {
        let found = sb.found("web/dev", key);
        assert_eq!(
            field(&found, "description"),
            Some(&format!("about {key}")[..])
        );
    }
}

#[test]
fn describe_changes_metadata_and_nothing_else() {
    let sb = Sandbox::new();
    sb.register("web", "dev", "ONE_KEY=canary-1\nTWO_KEY=canary-2");
    let describe = |options: &[&str]| {
        let args = [&["describe", "web/dev", "ONE_KEY"], options].concat();
        let out = sb.run(PASS, &args);
        assert_no_values(&out, &["canary-1", "canary-2"]);
        out.status.success()
    };

    assert!(describe(&[
        "--description",
        "updated purpose",
        "--account",
        "robot",
        "--access",
        "write",
        "--applies-to",
        "production",
        "--expires",
        "2099-12-31",
        "--tag",
        "blue",
    ]));
    let one = sb.found("web/dev", "ONE_KEY");
    for (name, value) in [
        ("description", "updated purpose"),
        ("account", "robot"),
        ("access", "write"),
        ("applies_to", "production"),
        ("expires", "2099-12-31"),
    ] {
        assert_eq!(field(&one, name), Some(value), "{one}");
    }
    assert_eq!(one["tags"], serde_json::json!(["blue"]));
    let two = sb.found("web/dev", "TWO_KEY");
    assert_eq!(field(&two, "description"), Some("what TWO_KEY is for"));
    assert_eq!(field(&two, "account"), None);
    sb.assert_content("web", "dev", "ONE_KEY=canary-1\nTWO_KEY=canary-2");

    // Refusing this for want of a description is as good as keeping the old one. Losing it isn't.
    let changed = describe(&["--account", "somebody"]);
    let one = sb.found("web/dev", "ONE_KEY");
    assert_eq!(field(&one, "description"), Some("updated purpose"));
    let account = if changed { "somebody" } else { "robot" };
    assert_eq!(field(&one, "account"), Some(account));
    describe(&["--description", " "]);
    let one = sb.found("web/dev", "ONE_KEY");
    assert_eq!(field(&one, "description"), Some("updated purpose"));
}

#[test]
fn describe_needs_a_stored_key() {
    let sb = Sandbox::new();
    sb.register("web", "dev", "ONE_KEY=canary-1");
    let before = data_snapshot(&sb.vault());
    for (secret, key) in [
        ("web/dev", "TWO_KEY"),
        ("web/prod", "ONE_KEY"),
        ("api/dev", "ONE_KEY"),
    ] {
        let out = sb.run(PASS, &["describe", secret, key, "--description", "x"]);
        assert!(!out.status.success(), "{secret} {key}: {out:?}");
        assert!(data_snapshot(&sb.vault()) == before, "{secret} {key}");
    }
}

#[test]
fn an_expiry_that_is_no_date_is_refused() {
    let sb = Sandbox::new();
    sb.register("web", "dev", "ONE_KEY=canary-1");
    let before = data_snapshot(&sb.vault());
    for date in ["soon", "2099-02-30", "2099-13-01", "2099-00-10"] {
        for args in [
            &["describe", "web/dev", "ONE_KEY"][..],
            &["add", "web/dev", "TWO_KEY"],
        ] {
            let args = [args, &["--description", "x", "--expires", date]].concat();
            let out = sb.feed(PASS, &args, "canary-2");
            assert!(!out.status.success(), "{args:?} succeeded: {out:?}");
            assert_ne!(out.status.code(), Some(101), "{out:?}");
            assert_no_values(&out, &["canary-2"]);
            assert!(data_snapshot(&sb.vault()) == before, "{args:?} stored data");
        }
    }
    sb.add(
        "web/dev",
        "LEAP_KEY",
        "canary-3",
        &["--expires", "2096-02-29"],
    );
    let leap = sb.found("web/dev", "LEAP_KEY");
    assert_eq!(field(&leap, "expires"), Some("2096-02-29"));
}

/// The dates keep a few days off the limits, so neither midnight nor the time zone matters.
#[test]
fn find_warns_about_expiry_on_stderr_only() {
    let sb = Sandbox::new();
    for (key, days, warned) in [
        ("LONG_GONE", -400, true),
        ("JUST_GONE", -3, true),
        ("SOON_GONE", 3, true),
        ("STILL_SOON", 12, true),
        ("NOT_YET", 17, false),
        ("NOT_AT_ALL", 4000, false),
    ] {
        let date = date_in(days);
        sb.add("web/dev", key, "value-canary", &["--expires", &date]);
        for args in [&["find", key][..], &["find", "--json", key]] {
            let out = sb.run(PASS, args);
            assert!(out.status.success(), "{out:?}");
            let warnings = String::from_utf8_lossy(&out.stderr);
            let has_warning = warnings.to_lowercase().contains("expir") && warnings.contains(key);
            assert_eq!(has_warning, warned, "{args:?}, {date}: {out:?}");
            assert_no_values(&out, &["value-canary"]);
        }
        assert_eq!(field(&sb.found("web/dev", key), "expires"), Some(&date[..]));
    }
    sb.add("web/dev", "NO_DATE", "value-canary", &[]);
    let out = sb.run(PASS, &["find", "NO_DATE"]);
    let warnings = String::from_utf8_lossy(&out.stderr).to_lowercase();
    assert!(!warnings.contains("expir"), "{out:?}");
}

/// Criterion 3. The key names count as well, and so do the names of the files.
#[test]
fn nothing_about_a_key_is_readable_in_the_files() {
    let sb = Sandbox::new();
    sb.register("shopfront", "testing", "DATABASE_URL=value-canary-1");
    sb.add(
        "github/envbro-release",
        "GITHUB_TOKEN",
        "value-canary-2",
        &[
            "--description",
            "publishing releases",
            "--account",
            "nicolasLuduena",
            "--access",
            "read-write",
            "--applies-to",
            "production-host",
            "--expires",
            "2099-03-01",
            "--tag",
            "nightly",
        ],
    );
    let out = sb.run(
        PASS,
        &[
            "describe",
            "shopfront/testing",
            "DATABASE_URL",
            "--description",
            "customer records",
        ],
    );
    assert!(out.status.success(), "{out:?}");
    // Reading must not leave anything behind either.
    sb.found("github/envbro-release", "GITHUB_TOKEN");
    assert!(sb.list().status.success());

    for dir in ["vault", "home", "tmp"] {
        assert_unreadable(
            &sb.vault().parent().unwrap().join(dir),
            &[
                "shopfront",
                "testing",
                "DATABASE_URL",
                "value-canary",
                "customer",
                "records",
                "what DATABASE",
                "github",
                "envbro-release",
                "publishing",
                "releases",
                "nicolasLuduena",
                "read-write",
                "production-host",
                "2099-03-01",
                "nightly",
                PASS,
            ],
        );
    }
}

/// Unlike a project, a key ends up as a name in the environment of a process.
#[test]
fn add_and_describe_refuse_impossible_names() {
    let sb = Sandbox::new();
    sb.register("web", "dev", "ONE_KEY=canary-1");
    let before = data_snapshot(&sb.vault());
    for (secret, key) in [
        ("web", "KEY"),
        ("", "KEY"),
        ("/", "KEY"),
        ("web/", "KEY"),
        ("/dev", "KEY"),
        ("web/dev/x", "KEY"),
        ("web/..", "KEY"),
        ("../web/dev", "KEY"),
        ("web/dev ", "KEY"),
        ("web dev", "KEY"),
        ("web/dev", ""),
        ("web/dev", "A=B"),
        ("web/dev", "A B"),
        ("web/dev", "A\nB"),
    ] {
        for command in ["add", "describe"] {
            let args = [command, secret, key, "--description", "x"];
            let out = sb.feed(PASS, &args, "canary-2");
            assert!(!out.status.success(), "{args:?} succeeded: {out:?}");
            assert_ne!(out.status.code(), Some(101), "{args:?}: {out:?}");
            assert!(data_snapshot(&sb.vault()) == before, "{args:?} stored data");
        }
    }
}

/// Whether control characters are refused or shown some other way is left open.
#[test]
fn control_characters_in_metadata_are_never_printed() {
    let sb = Sandbox::new();
    sb.add("web/dev", "PLAIN_KEY", "value-canary", &[]);
    sb.found("web/dev", "PLAIN_KEY");
    let nasty = [
        "zebra\x1b]0;owned\x07",
        "zebra\x1b[8mx",
        "zebra\u{9b}31m",
        "zebra\rx",
        "zebra\x7f",
        "zebra\x08\x08",
        // Would look like another match.
        "zebra\nforged/entry   FORGED_KEY",
    ];
    for (n, text) in nasty.iter().enumerate() {
        for option in [
            "--description",
            "--account",
            "--access",
            "--applies-to",
            "--tag",
        ] {
            let key = format!("KEY{n}{}", option.replace('-', "_").to_uppercase());
            let mut args = vec!["add", "web/dev", &key, option, text];
            if option != "--description" {
                args.extend(["--description", "zebra"]);
            }
            let out = sb.feed(PASS, &args, "value-canary");
            assert_clean(&out);
            let stored = out.status.success();
            assert_ne!(out.status.code(), Some(101), "{out:?}");

            for args in [&["find", &key][..], &["find", "--json", &key]] {
                let out = sb.run(PASS, args);
                assert_clean(&out);
                let printed = String::from_utf8(out.stdout.clone()).unwrap();
                assert!(printed.contains(&key) || !stored, "{key} lost: {out:?}");
                assert!(
                    !printed
                        .lines()
                        .any(|l| l.trim().starts_with("forged/entry")),
                    "a line break got through: {out:?}"
                );
            }
        }
    }
}

/// No control characters other than line breaks, tabs, and the colors envbro gives its log lines.
#[track_caller]
fn assert_clean(out: &std::process::Output) {
    for stream in [&out.stdout, &out.stderr] {
        let printed = std::str::from_utf8(stream).unwrap();
        let mut rest = printed;
        while let Some(at) = rest.find(|c: char| c.is_control() && c != '\n' && c != '\t') {
            rest = &rest[at..];
            let style = rest.strip_prefix("\x1b[").and_then(|code| {
                let end = code.find(|c: char| !c.is_ascii_digit() && c != ';')?;
                // 8 conceals text, which envbro has no use for.
                (&code[..end] != "8").then(|| code[end..].strip_prefix('m'))?
            });
            rest = style.unwrap_or_else(|| panic!("control character in {printed:?}"));
        }
    }
}
