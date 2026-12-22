//! Ticket #23: `envbro run <project/env> -- <command>` without a terminal. The command gets the
//! secrets as environment variables, and envbro masks them in what it prints.
//!
//! How a masked value looks is left open. To see what a command really got, these tests compare it
//! inside the command and look at the exit status.
#![cfg(unix)]

mod support;

use std::io::{BufRead, BufReader};
use std::process::{Command, Output, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};
use support::*;

const TOKEN: &str = "sk-live-canary-0123456789abcdef";

fn sandbox() -> Sandbox {
    let sb = Sandbox::new();
    sb.register("web", "dev", &format!("API_TOKEN={TOKEN}\n"));
    sb
}

/// Runs a shell script with the secrets of `web/dev`, and `args` as `$1` and so on.
fn sh(sb: &Sandbox, script: &str, args: &[&str]) -> Output {
    let run = ["run", "web/dev", "--", "sh", "-c", script, "sh"];
    sb.run(PASS, &[&run[..], args].concat())
}

/// The values of these variables, compared inside the command.
#[track_caller]
fn assert_gets(sb: &Sandbox, key: &str, value: &str) {
    let out = sh(sb, &format!("[ \"${{{key}}}\" = \"$1\" ]"), &[value]);
    assert!(out.status.success(), "{key} is not {value:?}: {out:?}");
}

#[test]
fn printenv_shows_masked_values() {
    let sb = Sandbox::new();
    sb.register(
        "web",
        "dev",
        &format!("API_TOKEN={TOKEN}\nDB_PASSWORD=\"canary with spaces\"\n"),
    );
    let out = sb.run(PASS, &["run", "web/dev", "--", "printenv"]);
    assert!(out.status.success(), "{out:?}");
    assert_no_values(&out, &[TOKEN, "canary with spaces", PASS]);
    let printed = String::from_utf8_lossy(&out.stdout);
    for word in ["API_TOKEN=", "DB_PASSWORD="] {
        assert!(printed.contains(word), "no {word}: {printed}");
    }
    let out = sb.run(PASS, &["run", "web/dev", "--", "printenv", "API_TOKEN"]);
    assert!(out.status.success(), "{out:?}");
    assert_no_values(&out, &[TOKEN]);
}

#[test]
fn the_command_gets_the_values_of_an_env_file() {
    let sb = Sandbox::new();
    sb.register(
        "web",
        "dev",
        "# a comment\n\nexport EXPORTED=one-canary\nDOUBLE=\"two canaries\"\n\
         SINGLE='three canaries'\nHASH=\"four # canaries\"\nEQUALS=five=canary==\n\
         URL=https://user:canary@host/path?a=b&c=d\nEMPTY=\nLAST=\"last canary\"",
    );
    for (key, value) in [
        ("EXPORTED", "one-canary"),
        ("DOUBLE", "two canaries"),
        ("SINGLE", "three canaries"),
        ("HASH", "four # canaries"),
        ("EQUALS", "five=canary=="),
        ("URL", "https://user:canary@host/path?a=b&c=d"),
        ("EMPTY", ""),
        ("LAST", "last canary"),
    ] {
        assert_gets(&sb, key, value);
    }
    // Set and empty is not the same as missing.
    let out = sh(&sb, "[ \"${EMPTY+set}\" = set ]", &[]);
    assert!(out.status.success(), "{out:?}");
}

/// Whatever the value is, it is neither changed nor read as more lines of an env file.
#[test]
fn added_values_arrive_unchanged() {
    let sb = Sandbox::new();
    let values = [
        "plain-canary",
        "two  spaces canary",
        " canary with spaces around ",
        "\tcanary\ttabs",
        "canary # not a comment",
        "\"double-quoted-canary\"",
        "'single-quoted-canary'",
        "canary's \"both\" quotes",
        "canary $HOME ${HOME} $(id) `id`",
        "canary \\n back\\slash \\\\ \\\"",
        "canary=with=equals",
        "ñandú-canary-\u{1f511}",
        "first canary line\nOTHER_KEY=injected\n\nlast canary line",
    ];
    for (n, value) in values.iter().enumerate() {
        sb.add("web/dev", &format!("KEY_{n}"), value, &[]);
    }
    for (n, value) in values.iter().enumerate() {
        assert_gets(&sb, &format!("KEY_{n}"), value);
    }
    let out = sh(&sb, "[ -z \"${OTHER_KEY+set}\" ]", &[]);
    assert!(out.status.success(), "a value became a key: {out:?}");
    let out = sb.run(PASS, &["run", "web/dev", "--", "printenv"]);
    assert_no_values(&out, &values);
}

/// `echo value | envbro add` ends in a line break. Whether that counts is left open, but the
/// value itself is masked either way.
#[test]
fn a_value_piped_from_echo_is_masked() {
    let sb = Sandbox::new();
    sb.add("web/dev", "API_TOKEN", &format!("{TOKEN}\n"), &[]);
    let out = sh(&sb, "printf '<%s>' \"$(printenv API_TOKEN)\"", &[]);
    assert!(out.status.success(), "{out:?}");
    assert!(out.stdout.starts_with(b"<") && out.stdout.ends_with(b">"));
    assert_no_values(&out, &[TOKEN]);
}

#[test]
fn the_command_does_not_get_the_passphrase() {
    let sb = sandbox();
    let out = sh(&sb, "[ -z \"${ENVBRO_PASSPHRASE+set}\" ]", &[]);
    assert!(out.status.success(), "{out:?}");
    // Nor under any other name. Comparing inside, as printing it could be masked.
    let out = sh(&sb, "! printenv | grep -qF \"$1\"", &[PASS]);
    assert!(out.status.success(), "the passphrase is in the environment");
}

/// The rest of its environment is the command's business, and the secret wins over what was set.
#[test]
fn the_command_keeps_its_environment() {
    let sb = sandbox();
    let mut cmd = assert_cmd::Command::new(BIN);
    cmd.args(["run", "web/dev", "--", "sh", "-c"])
        .arg("[ \"$MINE\" = kept ] && [ \"$API_TOKEN\" = \"$1\" ] && [ \"$PWD\" -ef \"$2\" ]")
        .args(["sh", TOKEN])
        .arg(sb.vault())
        .env("MINE", "kept")
        .env("API_TOKEN", "from outside");
    let out = sb.finish(cmd, PASS, &sb.vault());
    assert!(out.status.success(), "{out:?}");
}

#[test]
fn arguments_arrive_unchanged() {
    let sb = sandbox();
    let args = ["a b", "", "--json", "-f", "--", "$HOME", "*", "--help"];
    let run = ["run", "web/dev", "--", "printf", "<%s>"];
    let out = sb.run(PASS, &[&run[..], &args].concat());
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "<a b><><--json><-f><--><$HOME><*><--help>"
    );
}

#[test]
fn run_returns_the_exit_status() {
    let sb = sandbox();
    for code in [0, 1, 7, 101, 255] {
        let out = sh(&sb, "exit $1", &[&code.to_string()]);
        assert_eq!(out.status.code(), Some(code), "{out:?}");
    }
    let out = sh(&sb, "kill -TERM $$", &[]);
    assert!(!out.status.success(), "killed command succeeded: {out:?}");
}

#[test]
fn stdout_and_stderr_stay_apart_and_only_values_are_masked() {
    let sb = sandbox();
    let out = sh(
        &sb,
        "echo \"out $API_TOKEN end\"; echo \"err $API_TOKEN end\" >&2; echo plain",
        &[],
    );
    assert!(out.status.success(), "{out:?}");
    assert_no_values(&out, &[TOKEN]);
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stdout.starts_with("out "), "{stdout:?}");
    assert!(stdout.ends_with(" end\nplain\n"), "{stdout:?}");
    assert!(!stdout.contains("err"), "{stdout:?}");
    // envbro may log something of its own there.
    assert!(stderr.contains("err "), "{stderr:?}");
    assert!(stderr.contains(" end\n"), "{stderr:?}");
}

#[test]
fn without_a_terminal_the_command_has_none_either() {
    let sb = sandbox();
    let out = sh(&sb, "[ ! -t 0 ] && [ ! -t 1 ] && [ ! -t 2 ]", &[]);
    assert!(out.status.success(), "{out:?}");
}

/// Fails if 8 characters in a row of the value got through.
#[track_caller]
fn assert_no_part(out: &Output, value: &str) {
    let printed = text(out);
    for part in value.as_bytes().windows(8) {
        let part = std::str::from_utf8(part).unwrap();
        assert!(!printed.contains(part), "{part:?} got through: {printed:?}");
    }
}

#[test]
fn a_value_printed_in_pieces_is_masked() {
    let sb = sandbox();
    for (redirect, script) in [
        ("", "head=${API_TOKEN%??????????}; printf %s \"$head\"; sleep 0.4; printf %s \"${API_TOKEN#\"$head\"}\""),
        // Each character in a write of its own.
        ("", "echo \"$API_TOKEN\" | fold -w1 | while read -r c; do printf %s \"$c\"; sleep 0.01; done"),
        (" >&2", "echo \"$API_TOKEN\" | fold -w1 | while read -r c; do printf %s \"$c\"; sleep 0.01; done"),
    ] {
        let script = format!("{{ printf '<<'; {script}; printf '>>'; }}{redirect}");
        let out = sh(&sb, &script, &[]);
        assert!(out.status.success(), "{out:?}");
        assert_no_part(&out, TOKEN);
        let printed = text(&out);
        assert!(printed.contains("<<") && printed.ends_with(">>"), "{printed:?}");
    }
}

/// Enough for a value to lie across the end of any buffer, on both streams at once.
#[test]
fn values_in_long_output_are_all_masked_and_nothing_is_lost() {
    let sb = sandbox();
    let script = "awk 'BEGIN { for (i = 0; i < 20000; i++) {
        print \"line\", i, ENVIRON[\"API_TOKEN\"], \"end\"
        print \"line\", i, ENVIRON[\"API_TOKEN\"], \"end\" > \"/dev/stderr\"
    } }'";
    let out = sh(&sb, script, &[]);
    assert!(out.status.success(), "{:?}", out.status);
    for stream in [&out.stdout, &out.stderr] {
        let printed = String::from_utf8_lossy(stream);
        assert!(!printed.contains(TOKEN), "a value got through");
        assert!(!printed.contains(&TOKEN[..12]), "part of one got through");
        let mut lines = printed.lines().filter(|l| l.starts_with("line "));
        for i in 0..20_000 {
            let line = lines.next().unwrap_or_else(|| panic!("line {i} is lost"));
            assert!(
                line.starts_with(&format!("line {i} ")) && line.ends_with(" end"),
                "line {i} is damaged: {line:?}"
            );
        }
        assert_eq!(lines.next(), None);
    }
}

/// A private key is not less secret when a program prints it line by line.
#[test]
fn values_with_several_lines_are_masked() {
    let sb = Sandbox::new();
    let lines = [
        "-----BEGIN CANARY KEY-----",
        "MIICanaryFirstLine0123456789",
        "MIICanarySecondLine987654321",
        "MIICanaryThirdLineABCDEFGHIJ",
        "-----END CANARY KEY-----",
    ];
    sb.add("web/dev", "PRIVATE_KEY", &lines.join("\n"), &[]);
    for script in [
        "printenv PRIVATE_KEY",
        "printenv",
        "printf '%s' \"$PRIVATE_KEY\" >&2",
        "printf '%s\\n' \"$PRIVATE_KEY\" | sed 's/^/    /'",
        "printf '%s\\n' \"$PRIVATE_KEY\" | sed 's/$/\\r/'",
        "printf '%s\\n' \"$PRIVATE_KEY\" | sed -n 3p",
        "printf '%s\\n' \"$PRIVATE_KEY\" | while read -r l; do echo \"$l\"; sleep 0.05; done",
    ] {
        let out = sh(&sb, script, &[]);
        assert!(out.status.success(), "{out:?}");
        assert!(!text(&out).is_empty());
        assert_no_values(&out, &lines[1..4]);
    }
}

#[test]
fn a_value_that_starts_with_another_one_is_masked_entirely() {
    let sb = Sandbox::new();
    // In both orders, by name and in the file.
    sb.register(
        "web",
        "dev",
        "A_KEY=canary-base\nB_KEY=canary-base-and-the-rest\n\
         C_KEY=canary-other-and-its-end\nD_KEY=canary-other\n",
    );
    for key in ["A_KEY", "B_KEY", "C_KEY", "D_KEY"] {
        let out = sb.run(PASS, &["run", "web/dev", "--", "printenv", key]);
        assert!(out.status.success(), "{out:?}");
        assert_no_values(&out, &["canary-", "and-the-rest", "and-its-end"]);
    }
}

/// Text that only starts like a value has to come out in the end, and an empty value is nowhere.
#[test]
fn other_output_is_not_changed() {
    let sb = Sandbox::new();
    sb.register("web", "dev", &format!("API_TOKEN={TOKEN}\nEMPTY_KEY=\n"));
    for output in [
        "hello\n",
        "no line break",
        "",
        "ends like the value: sk-live-can",
        "sk-live-sk-live-sk-live-\n\n\n",
    ] {
        let out = sb.run(PASS, &["run", "web/dev", "--", "printf", "%s", output]);
        assert!(out.status.success(), "{out:?}");
        assert_eq!(String::from_utf8_lossy(&out.stdout), output);
    }
    let out = sh(&sb, r"printf '\377\376\000\033[31m\r\n\303'", &[]);
    assert_eq!(out.stdout, b"\xff\xfe\x00\x1b[31m\r\n\xc3");
}

#[test]
fn the_command_reads_stdin() {
    let sb = sandbox();
    let input = noise(1, 300_000).into_bytes();
    let out = sb.feed(PASS, &["run", "web/dev", "--", "cat"], input.clone());
    assert!(out.status.success(), "{:?}", out.status);
    assert!(out.stdout == input, "got {} bytes", out.stdout.len());
}

/// The log of a server has to be seen while it runs.
#[test]
fn output_is_shown_before_the_command_ends() {
    let sb = sandbox();
    let mut child = Command::new(BIN)
        .args(["run", "web/dev", "--", "sh", "-c"])
        // Ends when stdin does.
        .arg("echo ready; cat >/dev/null")
        .envs(sb.envs(PASS))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let stdin = child.stdin.take();
    let stdout = child.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut line = String::new();
        let _ = BufReader::new(stdout).read_line(&mut line);
        let _ = tx.send(line);
    });
    let line = rx.recv_timeout(Duration::from_secs(30));
    drop(stdin);
    let started = Instant::now();
    while child.try_wait().unwrap().is_none() {
        if started.elapsed() > TIMEOUT {
            child.kill().unwrap();
            panic!("run hung");
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(line.as_deref(), Ok("ready\n"));
}

/// Criterion 2: no value, not even in errors or logs, and no command that lacks its secrets.
#[test]
fn a_failed_run_starts_nothing_and_prints_no_value() {
    let sb = sandbox();
    let marker = sb.vault().parent().unwrap().join("started");
    let touch = ["--", "touch", marker.to_str().unwrap()];
    for (pass, secret) in [
        (PASS, "web/missing"),
        (PASS, "missing/dev"),
        (WRONG, "web/dev"),
        ("", "web/dev"),
        (PASS, "web"),
        (PASS, ""),
        (PASS, "web/"),
        (PASS, "/dev"),
        (PASS, "web/dev/"),
        (PASS, "web/dev/API_TOKEN/x"),
        (PASS, "web/dev "),
        (PASS, "../web/dev"),
    ] {
        let out = sb.run(pass, &[&["run", secret], &touch[..]].concat());
        assert!(!out.status.success(), "{secret:?}: {out:?}");
        assert_ne!(out.status.code(), Some(101), "{secret:?}: {out:?}");
        assert_no_values(&out, &[TOKEN]);
        assert!(!marker.exists(), "{secret:?} started the command");
    }

    for command in [
        &["no-such-command-here"][..],
        &["/"],
        &[""],
        &[],
        &["/dev/null"],
    ] {
        let out = sb.run(PASS, &[&["run", "web/dev", "--"], command].concat());
        assert!(!out.status.success(), "{command:?}: {out:?}");
        assert_ne!(out.status.code(), Some(101), "{command:?}: {out:?}");
        assert_no_values(&out, &[TOKEN]);
    }
}

/// No operating system can pass this on, so it ends in an error somewhere.
#[test]
fn a_value_no_command_can_get_is_not_printed() {
    let sb = Sandbox::new();
    sb.add("web/plain", "PLAIN_KEY", "value-canary", &[]);
    let out = sb.run(PASS, &["run", "web/plain", "--", "true"]);
    assert!(out.status.success(), "{out:?}");
    let args = ["add", "web/dev", "NUL_KEY", "--description", "x"];
    let out = sb.feed(PASS, &args, "canary-before\0canary-after");
    assert_no_values(&out, &["canary-before", "canary-after"]);
    assert_ne!(out.status.code(), Some(101), "{out:?}");
    if out.status.success() {
        let out = sb.run(PASS, &["run", "web/dev", "--", "true"]);
        assert!(!out.status.success(), "{out:?}");
        assert_ne!(out.status.code(), Some(101), "{out:?}");
        assert_no_values(&out, &["canary-before", "canary-after"]);
    }
}

/// The dates keep a few days off the limits, so neither midnight nor the time zone matters.
#[test]
fn run_warns_about_expiry_and_still_runs() {
    let sb = Sandbox::new();
    for (env, days, warned) in [("gone", -3, true), ("soon", 12, true), ("later", 17, false)] {
        let secret = format!("web/{env}");
        let date = date_in(days);
        sb.add(&secret, "DATED_KEY", TOKEN, &["--expires", &date]);
        sb.add(&secret, "UNDATED_KEY", "value-canary", &[]);
        let out = sb.run(
            PASS,
            &["run", &secret, "--", "sh", "-c", "echo ran; exit 3"],
        );
        assert_eq!(out.status.code(), Some(3), "{out:?}");
        assert_eq!(out.stdout, b"ran\n", "{out:?}");
        let warnings = String::from_utf8_lossy(&out.stderr);
        let has_warning =
            warnings.to_lowercase().contains("expir") && warnings.contains("DATED_KEY");
        assert_eq!(has_warning, warned, "{date}: {out:?}");
        assert!(!warnings.contains("UNDATED_KEY"), "{out:?}");
        assert_no_values(&out, &[TOKEN, "value-canary"]);
    }
}
