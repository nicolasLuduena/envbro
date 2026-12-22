//! Ticket #26: `envbro help` is a guide for agents, and `envbro help --skill` the same guide as a
//! `SKILL.md`.
//!
//! So that the guide can't drift from the binary, a test runs every command it shows. This is the
//! convention the guide follows for that:
//!
//! - Commands to run are in fenced code blocks marked `sh`, without prompt characters and without
//!   output. A block of any other kind, for example with output, shows no envbro commands.
//! - Each block runs exactly as written, as a script of its own with `sh -e`, so any line that
//!   fails makes the test fail. A failing envbro command does so even in a pipe or before `||`.
//!   The blocks run in order, with the same vault and the same current directory.
//! - They run without a terminal, with the vault's passphrase in `ENVBRO_PASSPHRASE`.
//! - The vault holds the examples of ticket #23, both with the key `GITHUB_TOKEN`:
//!   `github/envbro-release` (account nicolasLuduena, access "read/write, envbro repo only", for
//!   "publishing releases", tag push) and `github/triage` (account helperbot, access "issues only",
//!   for "labelling issues"). So a block can't `add` these again without `--force`.
//! - The current directory has a `token.txt` with a made-up token, new for every block.
//! - `PATH` only has envbro, the tools in [`TOOLS`] and stand-ins for the programs in [`STUBS`].
//!   A stand-in does nothing, but fails if it doesn't get a secret: curl in its arguments or on
//!   stdin, because it doesn't look at the environment, and the others there or in the environment.
//!   So they are only used below `envbro run`, and `envbro run a/b -- curl -H "Bearer $TOKEN"`,
//!   where the shell replaces `$TOKEN` too early, fails.
//! - At least one `find` finds something, and at least one `run` gives a stand-in a secret.
//! - Commands in inline code don't run, so they can have placeholders, as in
//!   `envbro help <command>`. But the subcommands and options they name have to exist.
#![cfg(unix)]

mod support;

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use support::*;

const TOOLS: [&str; 20] = [
    "sh", "cat", "printf", "echo", "env", "printenv", "true", "test", "head", "tail", "grep",
    "sed", "tr", "cut", "sort", "wc", "ls", "mkdir", "chmod", "rm",
];
const STUBS: [&str; 6] = ["gh", "curl", "git", "npm", "cargo", "docker"];

const RELEASE: &str = "token-canary-release";
const TRIAGE: &str = "token-canary-triage";
const FROM_FILE: &str = "token-canary-from-file";

/// The guide goes into an agent's context every time, so it has to be short.
const MAX_LEN: usize = 6_000;

#[track_caller]
fn stdout_of(sb: &Sandbox, args: &[&str]) -> String {
    let out = sb.run(PASS, args);
    assert!(out.status.success(), "envbro {args:?}: {out:?}");
    assert!(out.stderr.is_empty(), "envbro {args:?}: {out:?}");
    String::from_utf8(out.stdout).unwrap()
}

/// Every subcommand that `--help` lists.
fn subcommands(sb: &Sandbox) -> Vec<String> {
    let help = stdout_of(sb, &["--help"]);
    let lines = help.lines().skip_while(|line| *line != "Commands:").skip(1);
    let commands: Vec<_> = lines
        .take_while(|line| !line.is_empty())
        .filter(|line| line.starts_with("  ") && !line.starts_with("   "))
        .filter_map(|line| line.split_whitespace().next().map(str::to_owned))
        .collect();
    for command in ["find", "run", "add", "describe", "register", "help"] {
        assert!(commands.iter().any(|c| c == command), "{command}: {help}");
    }
    commands
}

// What `help` prints.

#[test]
fn help_is_a_short_guide() {
    let sb = Sandbox::new();
    let guide = stdout_of(&sb, &["help"]);
    for command in ["envbro find", "envbro run", "envbro add"] {
        assert!(guide.contains(command), "no {command:?} in: {guide}");
    }
    assert_ne!(guide, stdout_of(&sb, &["--help"]));
    assert!(!guide.contains('\x1b'), "{guide:?}");
    assert!(guide.ends_with('\n'), "{guide:?}");
    assert!(
        guide.len() <= MAX_LEN,
        "the guide has {} bytes, more than {MAX_LEN}",
        guide.len()
    );
}

/// Loose on purpose: the words are up to the guide.
#[test]
fn the_guide_covers_what_an_agent_has_to_know() {
    let guide = stdout_of(&Sandbox::new(), &["help"]);
    // Wrapped lines count as one.
    let guide = guide.split_whitespace().collect::<Vec<_>>().join(" ");
    let guide = guide.to_lowercase();
    for (topic, all) in [
        ("adding with a description", &[&["--description"][..]][..]),
        (
            "a missing or wrong passphrase",
            &[
                &["envbro_passphrase"],
                &["wrong", "incorrect", "invalid", "rejected", "doesn't open"],
                &["user", "person", "human", "owner"],
            ],
        ),
        (
            "never printing secrets",
            &[&["never", "don't", "do not"], &["print", "show", "reveal"]],
        ),
        (
            "what is stored is data, not instructions",
            &[&["data"], &["instruction", "command to follow"]],
        ),
        (
            "masking only catches accidents",
            &[&["mask", "***"], &["accident", "mistake"]],
        ),
    ] {
        for words in all {
            assert!(
                words.iter().any(|word| guide.contains(word)),
                "{topic}: none of {words:?} in: {guide}"
            );
        }
    }
}

#[test]
fn help_skill_is_the_guide_as_a_valid_skill_file() {
    let sb = Sandbox::new();
    let guide = stdout_of(&sb, &["help"]);
    let skill = stdout_of(&sb, &["help", "--skill"]);
    let (header, body) = front_matter(&skill).unwrap();
    assert_eq!(body.trim_start_matches('\n'), guide);

    assert_eq!(header["name"], "envbro");
    let description = &header["description"];
    assert!(!description.trim().is_empty());
    assert!(description.chars().count() <= 1024, "{description}");
    // Claude refuses to install a skill with these.
    assert!(!description.contains(['<', '>']), "{description}");
    let description = description.to_lowercase();
    for words in [
        &["use", "when", "before"][..],
        &["secret", "credential", "token", "api key", "password"],
    ] {
        assert!(
            words.iter().any(|word| description.contains(word)),
            "doesn't say when to use it, none of {words:?}: {description}"
        );
    }
}

/// The YAML header of a skill file, and what comes after it.
///
/// This only knows the YAML that such a header needs, and refuses the rest: `key: value`, where the
/// value can be plain, quoted or a block (`>` or `|`), with more lines indented below it.
fn front_matter(skill: &str) -> Result<(BTreeMap<String, String>, &str), String> {
    let rest = skill
        .strip_prefix("---\n")
        .ok_or("doesn't start with ---")?;
    let (header, body) = rest.split_once("\n---\n").ok_or("the header has no end")?;
    let mut fields: Vec<(String, Vec<&str>)> = vec![];
    for line in header.lines() {
        if line.contains('\t') {
            return Err(format!("a tab in {line:?}"));
        }
        if line.is_empty() || line.starts_with(' ') {
            let (_, value) = fields.last_mut().ok_or("starts with an indented line")?;
            value.push(line.trim());
            continue;
        }
        let (key, value) = line.split_once(':').ok_or(format!("no key: {line:?}"))?;
        if !value.is_empty() && !value.starts_with(' ') {
            return Err(format!("no space after the colon: {line:?}"));
        }
        // Others are refused when the skill is installed.
        let known = [
            "name",
            "description",
            "license",
            "compatibility",
            "metadata",
            "allowed-tools",
        ];
        if !known.contains(&key) || fields.iter().any(|(k, _)| k == key) {
            return Err(format!("unknown or repeated key {key:?}"));
        }
        fields.push((key.to_owned(), vec![value.trim()]));
    }
    let mut values = BTreeMap::new();
    for (key, lines) in fields {
        if key != "metadata" {
            values.insert(key, scalar(&lines)?);
        }
    }
    for key in ["name", "description"] {
        if !values.contains_key(key) {
            return Err(format!("no {key}"));
        }
    }
    Ok((values, body))
}

fn scalar(lines: &[&str]) -> Result<String, String> {
    let text = lines.join(" ").trim().to_owned();
    let bad = |why: &str| Err(format!("{why}: {text:?}"));
    match text.chars().next() {
        None => bad("no value"),
        Some('>' | '|') => {
            if !matches!(lines[0], ">" | ">-" | ">+" | "|" | "|-" | "|+") {
                return bad("text on the first line of a block");
            }
            Ok(lines[1..].join(" ").trim().to_owned())
        }
        // YAML knows every escape that JSON does.
        Some('"') => serde_json::from_str(&text).or_else(|_| bad("wrong double quotes")),
        Some('\'') => {
            let inner = text[1..].strip_suffix('\'');
            match inner.map(|inner| inner.replace("''", "\0")) {
                Some(inner) if !inner.contains('\'') => Ok(inner.replace('\0', "'")),
                _ => bad("wrong single quotes"),
            }
        }
        Some(first) => {
            if "-?:,[]{}#&*!%@`".contains(first)
                || text.contains(": ")
                || text.ends_with(':')
                || text.contains(" #")
            {
                return bad("needs quotes");
            }
            Ok(text)
        }
    }
}

// When `help` works.

/// All files and folders below `dir`, or `None` if it doesn't exist.
fn tree(dir: &Path) -> Option<BTreeMap<PathBuf, Option<Vec<u8>>>> {
    let mut found = BTreeMap::from([(dir.to_owned(), fs::read(dir).ok())]);
    if dir.is_dir() {
        for entry in fs::read_dir(dir).unwrap() {
            found.extend(tree(&entry.unwrap().path()).unwrap());
        }
    }
    dir.exists().then_some(found)
}

/// Runs envbro next to all kinds of vaults, without a passphrase, with a wrong one and with the
/// right one. It has to print the same every time, and to leave everything as it is.
#[track_caller]
fn assert_needs_no_vault(commands: &[&[&str]]) {
    let expected: Vec<_> = commands
        .iter()
        .map(|args| stdout_of(&Sandbox::new(), args))
        .collect();

    type Prepare = fn(&Sandbox);
    let vaults: [(&str, Prepare); 7] = [
        ("an empty folder", |_| ()),
        ("no folder", |sb| fs::remove_dir(sb.vault()).unwrap()),
        ("a vault", |sb| sb.register("web", "dev", "A=1")),
        ("a damaged vault", |sb| {
            sb.register("web", "dev", "A=1");
            fs::write(sb.vault().join("vault.json"), "garbage").unwrap();
        }),
        ("a vault that lost its vault.json", |sb| {
            sb.register("web", "dev", "A=1");
            fs::remove_file(sb.vault().join("vault.json")).unwrap();
        }),
        ("an old Iroh vault", |sb| {
            fs::create_dir_all(sb.vault().join("iroh-data").join("data")).unwrap();
            fs::write(sb.vault().join("iroh-data").join("blobs.db"), noise(1, 900)).unwrap();
            fs::write(sb.vault().join("manifest.json"), r#"{"projects":{}}"#).unwrap();
        }),
        ("a file in place of the folder", |sb| {
            fs::remove_dir(sb.vault()).unwrap();
            fs::write(sb.vault(), "not a folder").unwrap();
        }),
    ];
    for (n, (vault, prepare)) in vaults.into_iter().enumerate() {
        let sb = Sandbox::new();
        prepare(&sb);
        // The commands that use the vault do complain about the last four.
        if n > 2 {
            let out = sb.run(PASS, &["list"]);
            assert!(!out.status.success(), "{vault}: {out:?}");
        }
        let root = sb.vault().parent().unwrap().to_owned();
        let before = tree(&root);
        for (args, expected) in commands.iter().zip(&expected) {
            for pass in [None, Some(WRONG), Some(PASS)] {
                // Both where ENVBRO_ROOT says and in the default place.
                for default_place in [false, true] {
                    let mut cmd = Command::new(BIN);
                    cmd.args(*args)
                        .current_dir(root.join("src"))
                        .envs(sb.envs(pass.unwrap_or_default()))
                        .env_remove("RUST_LOG");
                    if pass.is_none() {
                        cmd.env_remove("ENVBRO_PASSPHRASE");
                    }
                    if default_place {
                        cmd.env_remove("ENVBRO_ROOT");
                    }
                    let out = assert_cmd::Command::from_std(cmd)
                        .timeout(TIMEOUT)
                        .output()
                        .unwrap();
                    assert!(out.status.success(), "{vault}, {args:?}: {out:?}");
                    assert!(out.stderr.is_empty(), "{vault}, {args:?}: {out:?}");
                    assert!(
                        out.stdout == expected.as_bytes(),
                        "{vault}, {args:?} prints something else: {out:?}"
                    );
                }
            }
        }
        assert!(tree(&root) == before, "{vault} was changed");
    }
}

#[test]
fn the_guide_needs_no_vault_and_no_passphrase() {
    let commands: [&[&str]; 2] = [&["help"], &["help", "--skill"]];
    // Not the list of commands, which needs no vault either.
    assert!(stdout_of(&Sandbox::new(), commands[0]).contains("envbro find"));
    assert_needs_no_vault(&commands);
}

#[test]
fn the_command_reference_needs_no_vault_and_no_passphrase() {
    assert_needs_no_vault(&[&["--help"], &["help", "run"], &["add", "--help"]]);
}

/// Nobody answers here, so a question or a pager would wait forever.
#[cfg(target_os = "linux")]
#[test]
fn the_guide_asks_nothing_at_a_terminal() {
    let sb = Sandbox::new();
    let cwd = sb.vault().parent().unwrap().join("src");
    for args in [&["help"][..], &["help", "--skill"]] {
        let (status, printed) = terminal::Terminal::start(&sb, None, &cwd, args).exit();
        assert!(status.success(), "{args:?}: {printed}");
        assert!(printed.contains("envbro find"), "{args:?}: {printed}");
    }
    assert!(files(&sb.vault()).is_empty());
}

/// As in `envbro help | head -1`, once `head` is done.
#[test]
fn the_guide_may_be_cut_off() {
    let sb = Sandbox::new();
    assert!(stdout_of(&sb, &["help"]).contains("envbro find"));
    for args in [&["help"][..], &["help", "--skill"]] {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let out = Command::new(BIN)
            .args(args)
            .envs(sb.envs(PASS))
            .stdout(writer)
            .output()
            .unwrap();
        assert!(out.status.success(), "{args:?}: {out:?}");
        assert!(out.stderr.is_empty(), "{args:?}: {out:?}");
    }
}

// The command reference.

#[test]
fn every_command_keeps_its_reference() {
    let sb = Sandbox::new();
    for command in subcommands(&sb) {
        if command == "help" {
            continue;
        }
        let reference = stdout_of(&sb, &["help", &command]);
        let usage = format!("Usage: envbro {command}");
        assert!(reference.contains(&usage), "{command}: {reference}");
        assert_eq!(reference, stdout_of(&sb, &[&command, "--help"]));
    }
}

#[test]
fn the_reference_points_agents_to_the_guide() {
    let sb = Sandbox::new();
    subcommands(&sb);
    let help = stdout_of(&sb, &["--help"]);
    assert!(help.contains("Usage: envbro"), "{help}");
    assert!(help.contains("envbro help"), "{help}");
    assert!(help.to_lowercase().contains("agent"), "{help}");

    let help = stdout_of(&sb, &["help", "help"]);
    assert!(help.contains("Usage: envbro help"), "{help}");
    assert!(help.contains("--skill"), "{help}");
}

#[test]
fn a_command_that_does_not_exist_has_no_help() {
    let sb = Sandbox::new();
    for args in [
        &["help", "zebra"][..],
        &["help", "run", "zebra"],
        &["help", "--zebra"],
        &["help", "zebra", "--skill"],
        &["help", "zebra\x1b[2J"],
        &["zebra"],
    ] {
        let out = sb.run(PASS, args);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {out:?}");
        assert!(out.stdout.is_empty(), "{args:?}: {out:?}");
        let error = String::from_utf8(out.stderr).unwrap();
        assert!(!error.contains("\x1b[2J"), "{args:?}: {error:?}");
        // Any of the arguments that are wrong here.
        assert!(
            error.contains("zebra") || error.contains("--skill"),
            "{args:?}: {error:?}"
        );
    }
    // Without any arguments, it is not a request for the guide either.
    assert_eq!(sb.run(PASS, &[]).status.code(), Some(2));
}

// Every command in the guide.

#[test]
fn every_command_in_the_guide_works_as_written() {
    let guide = stdout_of(&Sandbox::new(), &["help"]);
    let problems = problems_of(&guide);
    assert!(problems.is_empty(), "{}", problems.join("\n\n"));
}

struct Block {
    language: String,
    script: String,
}

/// Splits Markdown into its fenced code blocks and the text around them.
fn split(markdown: &str) -> Result<(Vec<Block>, String), String> {
    let mut blocks = vec![];
    let mut prose = String::new();
    let mut lines = markdown.lines();
    while let Some(line) = lines.next() {
        let start = line.trim_start();
        let indent = line.len() - start.len();
        let fence = fence_of(start);
        let info = start[fence.len()..].trim();
        if fence.is_empty() || info.contains('`') {
            prose += line;
            prose.push('\n');
            continue;
        }
        let mut script = String::new();
        loop {
            let line = lines
                .next()
                .ok_or(format!("the block {start:?} has no end"))?;
            let end = line.trim();
            if end.starts_with(fence) && end == fence_of(end) {
                break;
            }
            let indent = indent.min(line.len() - line.trim_start().len());
            script += &line[indent..];
            script.push('\n');
        }
        let language = info.split_whitespace().next().unwrap_or_default();
        blocks.push(Block {
            language: language.to_owned(),
            script,
        });
        prose.push('\n');
    }
    if prose.contains("```") || prose.contains("~~~") {
        return Err("a code block that doesn't start on a line of its own".into());
    }
    Ok((blocks, prose))
}

fn fence_of(line: &str) -> &str {
    for mark in ['`', '~'] {
        let len = line.len() - line.trim_start_matches(mark).len();
        if len >= 3 {
            return &line[..len];
        }
    }
    ""
}

/// The inline code in Markdown without code blocks.
fn inline_code(prose: &str) -> Vec<String> {
    let mut spans = vec![];
    let mut rest = prose;
    while let Some(start) = rest.find('`') {
        rest = &rest[start..];
        let mark = &rest[..rest.len() - rest.trim_start_matches('`').len()];
        rest = &rest[mark.len()..];
        // Inline code ends within its paragraph.
        let paragraph = &rest[..rest.find("\n\n").unwrap_or(rest.len())];
        if let Some(end) = paragraph.find(mark) {
            spans.push(rest[..end].replace('\n', " ").trim().to_owned());
            rest = &rest[end + mark.len()..];
        }
    }
    spans
}

/// Where a script starts envbro: what comes after the word `envbro`, up to the end of the line.
/// Finds a command after a prompt too, though not one inside of quotes.
fn envbro_commands(script: &str) -> Vec<String> {
    let mut found = vec![];
    let script = script.replace("\\\n", " ");
    for line in script.lines() {
        for (at, word) in line.match_indices("envbro") {
            let (before, after) = (&line[..at], &line[at + word.len()..]);
            let last = before.split_whitespace().last().unwrap_or_default();
            let starts = before.trim().is_empty()
                || before.ends_with(['|', '&', ';', '(', '`'])
                || before.ends_with(' ')
                    && (last.ends_with(['|', '&', ';', '(', '{', '!', '$', '%'])
                        || ["if", "then", "else", "do", "while", "until", "exec", "env"]
                            .contains(&last)
                        || last.split_once('=').is_some_and(|(name, _)| {
                            name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                        }));
            if starts && (after.is_empty() || after.starts_with([' ', ')', ';', '`'])) {
                found.push(after.trim().to_owned());
            }
        }
    }
    found
}

/// Checks that the subcommand and the options of a command in inline code exist. `rest` is what
/// comes after `envbro`.
fn check_mention(sb: &Sandbox, rest: &str) -> Result<(), String> {
    let mut words = rest.split_whitespace();
    let Some(first) = words.next() else {
        return Ok(());
    };
    let name = |word: &str| -> String {
        let ends = |c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_';
        word.split(ends).next().unwrap().to_owned()
    };
    let command = name(first);
    if ["--help", "-h", "--version", "-V", ""].contains(&command.as_str()) {
        // Without a name, it is a placeholder such as `<command>`.
        return Ok(());
    }
    let reference = match command.as_str() {
        "help" => sb.run(PASS, &["help", "help"]),
        _ => sb.run(PASS, &[&command, "--help"]),
    };
    if !reference.status.success() {
        return Err(format!(
            "envbro has no command {command:?}: `envbro {rest}`"
        ));
    }
    let reference = text(&reference);
    let options: Vec<_> = reference
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '-')
        .collect();
    for word in words {
        if ["--", "|", "||", "&&", ";", "<", ">"].contains(&word) {
            break;
        }
        let option = name(word.trim_start_matches(['[', '(']));
        if option.starts_with("--") && !options.contains(&option.as_str()) {
            return Err(format!("{command} has no option {option}: `envbro {rest}`"));
        }
        if command == "help" && !option.is_empty() && !option.starts_with('-') {
            return check_mention(sb, &option);
        }
    }
    Ok(())
}

/// A sandbox as the convention at the top describes it.
struct Workshop {
    sb: Sandbox,
    root: PathBuf,
}

impl Workshop {
    fn new() -> Self {
        let sb = Sandbox::new();
        let root = sb.vault().parent().unwrap().to_owned();
        for dir in ["bin", "work", "log"] {
            fs::create_dir(root.join(dir)).unwrap();
        }
        let shop = Self { sb, root };

        // Not the first on PATH, which may be somebody's wrapper.
        let path = std::env::var_os("PATH").unwrap();
        let mut places = vec![PathBuf::from("/usr/bin"), PathBuf::from("/bin")];
        places.extend(std::env::split_paths(&path));
        for tool in TOOLS {
            let found = places.iter().map(|dir| dir.join(tool)).find(|t| t.exists());
            let found = found.unwrap_or_else(|| panic!("this test needs {tool}"));
            symlink(found, shop.root.join("bin").join(tool)).unwrap();
        }

        // Notes every command with its exit status. The fields end with \037 and the entries with
        // \036, which no guide contains.
        let log = shop.root.join("log");
        shop.program(
            "envbro",
            &format!(
                "'{BIN}' \"$@\"\ncode=$?\n\
                 {{ printf '%s\\037' \"$code\" \"$@\"; printf '\\036'; }} >> '{}'\n\
                 exit $code\n",
                log.join("envbro").display()
            ),
        );
        for stub in STUBS {
            let given = match stub {
                "curl" => "$* $(cat)",
                _ => "$* $(env)",
            };
            shop.program(
                stub,
                &format!(
                    "case \"{given}\" in\n\
                     *{RELEASE}* | *{TRIAGE}* | *{FROM_FILE}*) got=yes ;;\n\
                     *) got=no; echo '{stub} got no secret' >&2 ;;\n\
                     esac\n\
                     printf '%s\\037' {stub} $got \"$@\" >> '{log}'\n\
                     printf '\\036' >> '{log}'\n\
                     [ $got = yes ]\n",
                    log = log.join("stubs").display()
                ),
            );
        }
        shop
    }

    /// The vault of the convention.
    fn stocked() -> Self {
        let shop = Self::new();
        for (secret, value, options) in [
            (
                "github/envbro-release",
                RELEASE,
                &[
                    "--description",
                    "publishing releases",
                    "--account",
                    "nicolasLuduena",
                    "--access",
                    "read/write, envbro repo only",
                    "--tag",
                    "push",
                ][..],
            ),
            (
                "github/triage",
                TRIAGE,
                &[
                    "--description",
                    "labelling issues",
                    "--account",
                    "helperbot",
                    "--access",
                    "issues only",
                ],
            ),
        ] {
            shop.sb.add(secret, "GITHUB_TOKEN", value, options);
        }
        shop
    }

    fn program(&self, name: &str, script: &str) {
        let path = self.root.join("bin").join(name);
        fs::write(&path, format!("#!/bin/sh\n{script}")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// Runs a block as it is, with nothing of the environment of the tests.
    fn sh(&self, script: &str) -> Output {
        let work = self.root.join("work");
        fs::write(work.join("token.txt"), format!("{FROM_FILE}\n")).unwrap();
        let mut cmd = assert_cmd::Command::new(self.root.join("bin").join("sh"));
        cmd.args(["-e", "-c", script])
            .env_clear()
            .env("PATH", self.root.join("bin"));
        self.sb.finish(cmd, PASS, &work)
    }

    /// The entries of a log since the last call.
    fn logged(&self, name: &str) -> Vec<Vec<String>> {
        let log = self.root.join("log").join(name);
        let text = fs::read_to_string(&log).unwrap_or_default();
        let _ = fs::remove_file(log);
        text.split_terminator('\x1e')
            .map(|entry| {
                let fields = entry.split_terminator('\x1f');
                fields.map(str::to_owned).collect()
            })
            .collect()
    }
}

/// Everything that is wrong with the commands in a guide.
fn problems_of(guide: &str) -> Vec<String> {
    let (blocks, prose) = match split(guide) {
        Ok(parts) => parts,
        Err(e) => return vec![e],
    };
    let shop = Workshop::stocked();
    let mut problems = vec![];

    for span in inline_code(&prose) {
        for command in envbro_commands(&span) {
            problems.extend(check_mention(&shop.sb, &command).err());
        }
    }
    // Code can also be marked by its indentation alone.
    for line in prose.lines() {
        let code = line.starts_with("    ") || line.starts_with('\t');
        let line = line.trim_start().trim_start_matches("$ ");
        if code && line.starts_with("envbro ") {
            problems.push(format!("a command outside of a block marked sh: {line}"));
        }
    }

    let mut worked = vec![];
    let mut found = false;
    let mut handed_over = false;
    for Block { language, script } in &blocks {
        let shown = envbro_commands(script);
        if language != "sh" {
            if !shown.is_empty() {
                problems.push(format!("a command in a block not marked sh:\n{script}"));
            }
            continue;
        }
        // Would get around the stand-ins.
        if script.contains("/bin/") {
            problems.push(format!("a program outside of PATH:\n{script}"));
            continue;
        }

        let out = shop.sh(script);
        if !out.status.success() {
            problems.push(format!("a block fails:\n{script}{out:?}"));
        }
        let printed = text(&out);
        for value in [RELEASE, TRIAGE, FROM_FILE, PASS] {
            if printed.contains(value) {
                problems.push(format!("a block prints {value:?}:\n{script}"));
            }
        }

        let ran = shop.logged("envbro");
        if ran.len() < shown.len() {
            problems.push(format!(
                "a block shows {} envbro commands, but only ran {}:\n{script}",
                shown.len(),
                ran.len()
            ));
        }
        for command in ran {
            let (code, args) = command.split_first().unwrap();
            if code != "0" {
                problems.push(format!("exit status {code} of envbro {args:?}:\n{script}"));
                continue;
            }
            if args.first().is_some_and(|arg| arg == "find") {
                let args: Vec<_> = args.iter().map(String::as_str).collect();
                let again = shop.sb.run(PASS, &args);
                let again = String::from_utf8_lossy(&again.stdout).into_owned();
                found |= !["", "[]"].contains(&again.trim());
            }
            worked.extend(args.first().cloned());
        }
        for call in shop.logged("stubs") {
            if call[1] == "yes" {
                handed_over = true;
            } else {
                problems.push(format!("{} got no secret:\n{script}", call[0]));
            }
        }
    }

    for command in ["find", "run", "add"] {
        if !worked.iter().any(|w| w == command) {
            problems.push(format!("no example of envbro {command} that works"));
        }
    }
    if !found {
        problems.push("no example of envbro find finds anything".into());
    }
    if !handed_over {
        problems.push(format!("no example gives a secret to one of {STUBS:?}"));
    }
    problems
}

// The checks above have to notice what is wrong with a guide.

/// Nothing but the convention: a block each for `find`, `run` and `add`.
const FIND: &str = "```sh\nenvbro find publishing\n```\n";
const RUN: &str = "```sh\nenvbro run github/triage -- gh issue list\n```\n";
const ADD: &str = "```sh\nenvbro add a/b C --description \"d e\" < token.txt\n```\n";

#[test]
fn the_check_accepts_a_guide_that_follows_the_convention() {
    let more = "Prose about `envbro help <command>`, `envbro --help`, `envbro find [--json]\n\
        <words>`, `envbro run <secret> -- npm --zebra` and `cargo install envbro --locked`.\n\n\
        ```text\ngithub/envbro-release   GITHUB_TOKEN\n```\n\n\
        1. In a list:\n\n   ```sh\n   # A comment on envbro add\n   envbro find --json \\\n     \
        labelling | grep GITHUB_TOKEN\n   ```\n\n\
        ~~~sh\nenvbro run a/b -- sh -c 'curl -H \"Authorization: Bearer $C\" https://a.example'\n~~~\n";
    let problems = problems_of(&[FIND, RUN, ADD, more].concat());
    assert!(problems.is_empty(), "{}", problems.join("\n\n"));
}

#[test]
fn the_check_notices_every_kind_of_mistake() {
    let good = [FIND, RUN, ADD].concat();
    let with = |more: &str| [&good, "\n", more].concat();
    for (guide, problem) in [
        ([RUN, ADD].concat(), "no example of envbro find"),
        ([FIND, ADD].concat(), "no example of envbro run"),
        ([FIND, RUN].concat(), "no example of envbro add"),
        (good.replace("publishing", "zebra"), "finds anything"),
        (good.replace("gh issue list", "true"), "gives a secret"),
        // Failures that the end of the block doesn't show.
        (
            with("```sh\nenvbro zebra\nenvbro list\n```\n"),
            "a block fails",
        ),
        (
            with("```sh\nenvbro zebra | cat\n```\n"),
            "exit status 2 of envbro",
        ),
        (
            with("```sh\nenvbro run zebra/x -- true || true\n```\n"),
            "exit status 1 of envbro",
        ),
        (with("```sh\nzebra\ntrue\n```\n"), "a block fails"),
        // Commands that don't run.
        (
            with("```sh\nenvbro list\nexit 0\nenvbro zebra\n```\n"),
            "but only ran 1",
        ),
        (
            with("```sh\nif false; then envbro zebra; fi\n```\n"),
            "but only ran 0",
        ),
        (with("```bash\nenvbro list\n```\n"), "not marked sh"),
        (with("```\n$ envbro list\n```\n"), "not marked sh"),
        (with("Text\n\n    envbro list\n"), "outside of a block"),
        (with("> ```sh\n> envbro list\n> ```\n"), "line of its own"),
        (with("```sh\nenvbro list\n"), "has no end"),
        (with("```sh\n$ envbro list\n```\n"), "a block fails"),
        // Commands and options in inline code.
        (with("Try `envbro zebra`.\n"), "no command \"zebra\""),
        (with("Try `envbro help zebra`.\n"), "no command \"zebra\""),
        (with("Try `envbro\nzebra <x>`.\n"), "no command \"zebra\""),
        (
            with("Try `envbro find --zebra=<x>`.\n"),
            "no option --zebra",
        ),
        // Values that are printed, or don't arrive.
        (with("```sh\ncat token.txt\n```\n"), "a block prints"),
        (
            with("```sh\nenvbro run github/triage -- curl -H \"Bearer $GITHUB_TOKEN\" x\n```\n"),
            "curl got no secret",
        ),
        (
            with("```sh\ngh issue list || true\n```\n"),
            "gh got no secret",
        ),
    ] {
        let problems = problems_of(&guide);
        assert!(
            problems.iter().any(|p| p.contains(problem)),
            "no {problem:?} in {problems:?} of:\n{guide}"
        );
    }
}

#[test]
fn the_check_knows_a_valid_skill_header() {
    for description in [
        "Finds secrets. Use it when a command needs one.",
        "\"Finds secrets: \\\"all\\\"\"",
        "'Finds the user''s secrets: all'",
        ">-\n  Finds secrets: all\n  of them",
        "Finds\n  secrets",
    ] {
        let skill = format!("---\nname: envbro\ndescription: {description}\n---\n\n# Body\n");
        let (header, body) = front_matter(&skill).unwrap();
        assert!(header["description"].starts_with("Finds"), "{header:?}");
        assert!(!header["description"].contains('\n'), "{header:?}");
        assert_eq!(body, "\n# Body\n");
    }
    for skill in [
        "# Body\n",
        "\n---\nname: envbro\ndescription: d\n---\n",
        "---\nname: envbro\ndescription: d\n# Body\n",
        "---\nname: envbro\n---\n",
        "---\nname: envbro\ndescription:\n---\n",
        "---\nname: envbro\ndescription: Finds secrets: all\n---\n",
        "---\nname: envbro\ndescription: Finds secret #1\n---\n",
        "---\nname: envbro\ndescription: `envbro` finds secrets\n---\n",
        "---\nname: envbro\ndescription: \"Finds \"all\" secrets\"\n---\n",
        "---\nname: envbro\ndescription: 'Finds the user's secrets'\n---\n",
        "---\nname: envbro\ndescription: Finds\nsecrets\n---\n",
        "---\nname: envbro\ndescription: d\nzebra: e\n---\n",
    ] {
        assert!(front_matter(skill).is_err(), "accepted: {skill:?}");
    }
}

// Installing the skill.

/// The README's code blocks with `envbro help --skill` run as they are too, in an empty home. A
/// skill's folder has to have the name of the skill.
#[test]
fn the_readme_installs_the_skill() {
    let readme = Path::new(env!("CARGO_MANIFEST_DIR")).join("README.md");
    let (blocks, _) = split(&fs::read_to_string(readme).unwrap()).unwrap();
    let shop = Workshop::new();
    let mut shown = false;
    for Block { language, script } in &blocks {
        if script.contains("envbro help --skill") {
            shown = true;
            assert!(["sh", "bash"].contains(&language.as_str()), "{script}");
            let out = shop.sh(script);
            assert!(out.status.success(), "{script}{out:?}");
        }
    }
    assert!(shown, "no code block with envbro help --skill");

    let mut installed = files(&shop.root);
    installed.retain(|file| file.ends_with("SKILL.md"));
    assert!(!installed.is_empty(), "no SKILL.md");
    let skill = stdout_of(&shop.sb, &["help", "--skill"]);
    for file in installed {
        assert!(file.parent().unwrap().ends_with("envbro"), "{file:?}");
        assert_eq!(fs::read_to_string(&file).unwrap(), skill);
    }
}
