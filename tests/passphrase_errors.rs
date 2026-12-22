//! With `ENVBRO_PASSPHRASE`, commands look at the same things in the same order as they did before
//! the background process of ticket #24, so they still fail with the same errors.

mod support;

use support::{Sandbox, PASS, WRONG};

/// `(arguments, stdin, error)`
const CASES: &[(&[&str], &str, &str)] = &[
    (
        &["add", "web/dev", "TOKEN"],
        "x",
        "web/dev already has a value for TOKEN (--force replaces it)",
    ),
    (
        &["add", "web/dev", "TOKEN", "--description", " "],
        "",
        "web/dev already has a value for TOKEN (--force replaces it)",
    ),
    (
        &["add", "web/dev", "NEW"],
        "",
        "Say what NEW is for with --description TEXT",
    ),
    (
        &["add", "web/dev", "TOKEN", "-f", "--description", " "],
        "",
        "Say what TOKEN is for with --description TEXT",
    ),
    (
        &["add", "web/dev", "NEW", "--description", "x"],
        "",
        "The value is empty. Give it on stdin",
    ),
    (
        &["describe", "web/none", "TOKEN"],
        "",
        "Environment not found",
    ),
    (
        &["describe", "web/dev", "NONE"],
        "",
        "web/dev has no key NONE",
    ),
    (
        &["describe", "web/dev", "TOKEN"],
        "",
        "Nothing to change. Say what TOKEN is for with --description TEXT",
    ),
    (&["rm", "web", "none"], "", "Environment not found"),
    (
        &["rm", "web", "dev"],
        "",
        "Removing needs --force without a terminal",
    ),
    (
        &[
            "register",
            "web",
            "new",
            "--path",
            "new.env",
            "--describe",
            "NEW= ",
        ],
        "",
        "Nothing was stored, because these keys need a description of what they are for: NEW. Add \
         --describe KEY=TEXT for each of them",
    ),
    (
        &[
            "register",
            "web",
            "dev",
            "--path",
            "new.env",
            "--describe",
            "NEW= ",
        ],
        "",
        "web/dev is stored with other content (--force replaces it)",
    ),
    (
        &[
            "register",
            "web",
            "new",
            "--path",
            "new.env",
            "--describe",
            "NONE=x",
        ],
        "",
        "--describe is given for NONE, which is not a key in the file",
    ),
];

#[test]
fn errors_with_a_passphrase_are_the_same_as_ever() {
    let sb = Sandbox::new();
    sb.add("web/dev", "TOKEN", "x", &[]);
    std::fs::write(sb.vault().join("../src/new.env"), "NEW=x").unwrap();
    let error = |pass, args, input: &str| {
        let out = sb.feed(pass, args, input);
        assert!(!out.status.success(), "{args:?}: {out:?}");
        let text = String::from_utf8(out.stderr).unwrap();
        text.lines().next().unwrap_or_default().to_owned()
    };
    let wrong = error(WRONG, &["list"], "");
    for (args, input, expected) in CASES {
        assert_eq!(
            error(PASS, args, input),
            format!("Error: {expected}"),
            "{args:?}"
        );
        // That comes before all of them.
        assert_eq!(error(WRONG, args, input), wrong, "{args:?}");
    }
}
