//! What the tests of ticket #27 share: a person who answers the questions of the commands, and
//! checks of who gets into a vault.
#![allow(dead_code)]

use crate::support::{copy_dir, data_snapshot, files, text, Sandbox, BIN, PASS};
use crate::unix_terminal::Terminal;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{Command, ExitStatus};

/// The passphrase that the vault gets.
pub const NEW: &str = "a brand new staple";
pub const THIRD: &str = "yet another passphrase";

pub const LAST_GROUP: &str = "Type the last group";
pub const OFFER: &str = "Create a recovery key";
pub const REPLACED: &str = "The vault was replaced since it was unlocked";
pub const OTHER_VAULT: &str = "doesn't open this vault";

/// A question, and the answer to it.
#[derive(Clone, Debug)]
pub enum Ask {
    /// Typed without being shown.
    Hidden(&'static str, String),
    /// A single key, without Enter.
    Key(&'static str, char),
    /// A recovery key was shown, and its last group has to be typed.
    LastGroup,
}
use Ask::{Hidden, Key, LastGroup};

/// A command with the questions that it has to ask, in this order and no others.
#[derive(Clone, Debug)]
pub struct Dialog {
    pub args: Vec<String>,
    pub asks: Vec<Ask>,
}

pub struct Done {
    pub status: ExitStatus,
    /// Everything on the screen.
    pub printed: String,
    /// The recovery key that was shown.
    pub key: Option<String>,
}

fn dialog(args: &[&str], asks: Vec<Ask>) -> Dialog {
    let args = args.iter().map(|arg| arg.to_string()).collect();
    Dialog { args, asks }
}

fn new_passphrase(new: &str) -> [Ask; 2] {
    ["New passphrase", "Repeat the passphrase"].map(|prompt| Hidden(prompt, new.into()))
}

fn current(pass: &str) -> Ask {
    Hidden("Current passphrase", pass.into())
}

pub fn passphrase(old: &str, new: &str) -> Dialog {
    let [first, second] = new_passphrase(new);
    dialog(&["passphrase"], vec![current(old), first, second])
}

/// `passphrase --new-key` for a vault that has a recovery key.
pub fn new_key(old: &str, new: &str) -> Dialog {
    let mut asks = passphrase(old, new).asks;
    asks.push(LastGroup);
    dialog(&["passphrase", "--new-key"], asks)
}

/// `passphrase --new-key` for a vault without a recovery key.
pub fn new_key_and_offer(old: &str, new: &str, accept: bool) -> Dialog {
    let mut asks = passphrase(old, new).asks;
    asks.extend(offer(accept));
    dialog(&["passphrase", "--new-key"], asks)
}

pub fn offer(accept: bool) -> Vec<Ask> {
    match accept {
        true => vec![Key(OFFER, 'y'), LastGroup],
        false => vec![Key(OFFER, 'n')],
    }
}

pub fn recover(key: &str, new: &str) -> Dialog {
    let [first, second] = new_passphrase(new);
    let key = Hidden("Recovery key", key.into());
    dialog(&["recover"], vec![key, first, second])
}

/// `recovery-key` for a vault that has none.
pub fn recovery_key(pass: &str) -> Dialog {
    dialog(&["recovery-key"], vec![current(pass), LastGroup])
}

/// `recovery-key` for a vault that has one.
pub fn replace_recovery_key(pass: &str) -> Dialog {
    let asks = vec![current(pass), Key("Replace", 'y'), LastGroup];
    dialog(&["recovery-key"], asks)
}

impl Dialog {
    pub fn args(&self) -> Vec<&str> {
        self.args.iter().map(String::as_str).collect()
    }

    pub fn start(&self, sb: &Sandbox) -> Terminal {
        at_terminal(sb, &self.args())
    }

    /// Starts it, and answers the first `count` questions.
    #[track_caller]
    pub fn start_up_to(&self, sb: &Sandbox, count: usize) -> Terminal {
        let mut terminal = self.start(sb);
        for ask in &self.asks[..count] {
            ask.answer(&mut terminal);
        }
        terminal
    }

    /// Starts it, and answers all questions but the last one, which is there.
    #[track_caller]
    pub fn start_up_to_last(&self, sb: &Sandbox) -> (Terminal, &Ask) {
        let (last, _) = self.asks.split_last().unwrap();
        let mut terminal = self.start_up_to(sb, self.asks.len() - 1);
        last.wait_for(&mut terminal);
        (terminal, last)
    }

    #[track_caller]
    pub fn finish(&self, terminal: &mut Terminal) -> Done {
        for ask in &self.asks {
            ask.answer(terminal);
        }
        end(terminal)
    }

    /// Whether it works or not.
    #[track_caller]
    pub fn run(&self, sb: &Sandbox) -> Done {
        self.finish(&mut self.start(sb))
    }

    /// Has to work.
    #[track_caller]
    pub fn succeed(&self, sb: &Sandbox) -> Done {
        let done = self.run(sb);
        assert!(done.status.success(), "{:?}: {}", self.args, done.printed);
        done
    }

    /// As on a disk that is full after this many blocks of any file: the write that crosses the
    /// limit fails, or the kernel kills envbro in the middle of it. A block has 512 bytes, or 1024
    /// in the `sh` of macOS.
    #[track_caller]
    pub fn run_limited(&self, sb: &Sandbox, stop: Stop, blocks: u32) -> Done {
        let trap = match stop {
            Stop::Killed => "",
            Stop::Failed => "trap '' XFSZ; ",
        };
        let mut cmd = Command::new("sh");
        cmd.arg("-c")
            .arg(format!(
                "{trap}ulimit -c 0 && ulimit -f {blocks} && exec \"$0\" \"$@\""
            ))
            .arg(BIN)
            .args(&self.args);
        self.finish(&mut Terminal::start_command(sb, cmd, no_passphrase))
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Stop {
    Killed,
    Failed,
}

impl Ask {
    #[track_caller]
    pub fn wait_for(&self, terminal: &mut Terminal) {
        terminal.wait_for(match self {
            Hidden(prompt, _) | Key(prompt, _) => prompt,
            LastGroup => LAST_GROUP,
        });
    }

    /// Once the question is there.
    #[track_caller]
    pub fn reply(&self, terminal: &mut Terminal) {
        match self {
            Hidden(_, answer) => terminal.enter_hidden(answer),
            Key(_, key) => terminal.answer(&key.to_string()),
            LastGroup => {
                let key = shown_key(&terminal.seen());
                terminal.answer(&format!("{}\r", last_group(&key)));
            }
        }
    }

    #[track_caller]
    pub fn answer(&self, terminal: &mut Terminal) {
        self.wait_for(terminal);
        self.reply(terminal);
    }
}

/// Waits until envbro has ended by itself.
#[track_caller]
pub fn end(terminal: &mut Terminal) -> Done {
    let (status, printed) = terminal.exit();
    let key = recovery_keys(&printed).pop();
    assert_ne!(status.code(), Some(101), "{printed}");
    // Otherwise a command that doesn't exist would pass as one that refuses.
    assert!(!printed.contains("Usage:"), "{printed}");
    Done {
        status,
        printed,
        key,
    }
}

/// Without `ENVBRO_PASSPHRASE`.
pub fn at_terminal(sb: &Sandbox, args: &[&str]) -> Terminal {
    Terminal::start(sb, args, no_passphrase)
}

fn no_passphrase(cmd: &mut Command) {
    cmd.env_remove("ENVBRO_PASSPHRASE");
}

/// Gives the vault a recovery key, its first one.
#[track_caller]
pub fn create_recovery_key(sb: &Sandbox, pass: &str) -> String {
    recovery_key(pass).succeed(sb).key.unwrap()
}

/// Any command but `recover`, for a vault with which something is wrong: it may find that out before
/// any of its questions. Accepts what is offered.
#[track_caller]
pub fn run_as_far_as_it_goes(sb: &Sandbox, args: &[&str], pass: &str, new: &str) -> Done {
    let mut terminal = at_terminal(sb, args);
    // Other commands may use that word for something else.
    let replace = match args {
        ["recovery-key"] => "Replace",
        _ => OFFER,
    };
    let questions = [
        "Current passphrase",
        "New passphrase",
        "Repeat the passphrase",
        OFFER,
        replace,
        LAST_GROUP,
    ];
    // Each one only once: a question may appear again when it is answered, as `[hidden]`.
    let mut from = 0;
    while let Some(n) = terminal.wait_for_any(&questions[from..]) {
        match from + n {
            0 => terminal.enter_hidden(pass),
            1 | 2 => terminal.enter_hidden(new),
            // Only one of the two is asked.
            3 | 4 => {
                terminal.answer("y");
                from = questions.len() - 1;
                continue;
            }
            _ => LastGroup.reply(&mut terminal),
        }
        from += n + 1;
    }
    end(&mut terminal)
}

/// Ctrl-C, as long as envbro waits for an answer.
#[track_caller]
pub fn interrupt(terminal: &mut Terminal) -> Done {
    terminal.answer("\x03");
    let done = end(terminal);
    assert!(!done.status.success(), "{}", done.printed);
    assert!(
        matches!(done.status.signal(), None | Some(libc::SIGINT)),
        "{:?}",
        done.status
    );
    done
}

/// The recovery keys on a screen: each stands alone on a line, as groups of the same length.
pub fn recovery_keys(screen: &str) -> Vec<String> {
    plain(screen)
        .split(['\r', '\n'])
        .map(str::trim)
        .filter(|line| is_recovery_key(line))
        .map(str::to_owned)
        .collect()
}

/// The one recovery key on a screen. It may be there more than once.
#[track_caller]
pub fn shown_key(screen: &str) -> String {
    let mut keys = recovery_keys(screen);
    keys.dedup();
    assert_eq!(keys.len(), 1, "one recovery key alone on a line: {screen}");
    keys.remove(0)
}

fn is_recovery_key(line: &str) -> bool {
    let groups: Vec<_> = line.split('-').collect();
    let is_group = |group: &&str| {
        let mut chars = group.bytes();
        group.len() == groups[0].len()
            && !group.is_empty()
            && chars.all(|c| c.is_ascii_digit() || c.is_ascii_uppercase())
    };
    // So that a word or a date is none. How long a key has to be is for a test to say.
    groups.len() > 1 && line.len() > 15 && groups.iter().all(is_group)
}

pub fn last_group(key: &str) -> &str {
    key.rsplit('-').next().unwrap()
}

/// Without colors and other escape codes.
pub fn plain(screen: &str) -> String {
    let mut plain = String::new();
    let mut rest = screen.chars();
    while let Some(c) = rest.next() {
        if c != '\x1b' {
            plain.push(c);
        } else if rest.next() == Some('[') {
            // Its last character is the first one from `@` to `~`.
            rest.find(|c| ('@'..='~').contains(c));
        }
    }
    plain
}

/// The ways in which a recovery key can be written.
pub fn spellings(key: &str) -> [String; 4] {
    let joined = key.replace('-', "");
    [
        key.to_owned(),
        key.to_lowercase(),
        joined.to_lowercase(),
        joined,
    ]
}

/// Another sandbox with a copy of the vault as it is now.
pub fn copy(sb: &Sandbox) -> Sandbox {
    let new = Sandbox::new();
    copy_dir(&sb.vault(), &new.vault());
    new
}

/// A vault from `tests/fixtures`.
pub fn fixture(name: &str) -> Sandbox {
    let sb = Sandbox::new();
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name);
    copy_dir(&path, &sb.vault());
    sb
}

/// Whether the passphrase opens the vault. Any other error than a wrong passphrase is a failure.
#[track_caller]
pub fn opens(sb: &Sandbox, pass: &str) -> bool {
    let out = sb.list_with(pass);
    assert!(
        out.status.success() || text(&out).contains("Wrong passphrase"),
        "{out:?}"
    );
    out.status.success()
}

/// Whether the recovery key opens the vault, tried on a copy.
#[track_caller]
pub fn recovers(sb: &Sandbox, key: &str) -> bool {
    try_to_recover(&copy(sb), key, THIRD).status.success()
}

/// `recover` with a well-formed recovery key, which may be one that doesn't open the vault.
#[track_caller]
pub fn try_to_recover(sb: &Sandbox, key: &str, new: &str) -> Done {
    let before = data_snapshot(&sb.vault());
    let mut terminal = at_terminal(sb, &["recover"]);
    if terminal.wait_for_any(&["no recovery key", "Recovery key"]) == Some(1) {
        terminal.enter_hidden(key);
        let next = ["New passphrase", OTHER_VAULT, "no recovery key"];
        if terminal.wait_for_any(&next) == Some(0) {
            let [first, second] = new_passphrase(new);
            first.reply(&mut terminal);
            second.answer(&mut terminal);
        }
    }
    let done = end(&mut terminal);
    if done.status.success() {
        assert!(old_build_index(sb, new).is_some(), "{}", done.printed);
    } else {
        let errors = [OTHER_VAULT, "no recovery key"];
        let refused = errors.iter().any(|error| done.printed.contains(error));
        assert!(refused, "{}", done.printed);
        assert!(data_snapshot(&sb.vault()) == before, "refused, but wrote");
    }
    done
}

/// Project, environment, and the content of a file called `app.env`.
pub type Entry<'a> = (&'a str, &'a str, &'a str);

/// The passphrase opens every one of these secrets.
#[track_caller]
pub fn assert_opens_all(sb: &Sandbox, pass: &str, entries: &[Entry]) {
    for (project, env, content) in entries {
        match sb.read(pass, project, env) {
            Ok(read) => assert!(read == *content, "{project}/{env} has other content"),
            Err(out) => panic!("{project}/{env} can't be read: {out:?}"),
        }
    }
}

/// The passphrase opens none of these secrets, neither here nor in an older envbro, which goes by
/// what is in the file.
#[track_caller]
pub fn assert_opens_none(sb: &Sandbox, pass: &str, entries: &[Entry]) {
    assert!(!opens(sb, pass));
    for (project, env, _) in entries {
        let out = sb.read(pass, project, env).unwrap_err();
        assert!(text(&out).contains("Wrong passphrase"), "{out:?}");
    }
    assert!(old_build_index(sb, pass).is_none(), "an older envbro opens");
}

/// What gets a person into a vault.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Access<'a> {
    pub pass: &'a str,
    pub key: Option<&'a str>,
}

/// After an interrupted change, the vault has to open either as before or completely as after it,
/// and every secret has to be there. Returns whether it is changed.
#[track_caller]
pub fn is_changed(sb: &Sandbox, before: Access, after: Access, entries: &[Entry]) -> bool {
    // Much faster than to start envbro for each passphrase. The one that has to work gets that too.
    let opens = |pass| old_build_index(sb, pass).is_some();
    let changed = match before.pass == after.pass {
        false => opens(after.pass),
        true => after.key.is_some_and(|key| recovers(sb, key)),
    };
    let access = if changed { after } else { before };
    if before.pass != after.pass {
        assert_eq!(opens(before.pass), !changed, "the old passphrase");
    }
    for key in [before.key, after.key.filter(|key| before.key != Some(key))] {
        let Some(key) = key else { continue };
        let works = recovers(sb, key);
        assert_eq!(works, access.key == Some(key), "recovery key: {access:?}");
    }
    let contents = old_build_contents(sb, access.pass);
    for (project, env, content) in entries {
        let read = contents.get(&(project.to_string(), env.to_string()));
        assert!(
            read.is_some_and(|read| read == content.as_bytes()),
            "{project}/{env}"
        );
    }
    let last = entries.last().unwrap();
    assert_opens_all(sb, access.pass, std::slice::from_ref(last));
    changed
}

// What is in the file.

pub fn vault_json(sb: &Sandbox) -> Value {
    let bytes = fs::read(sb.vault().join("vault.json")).unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

pub fn sealed_keys(sb: &Sandbox) -> Vec<Value> {
    vault_json(sb)["keys"].as_array().unwrap().clone()
}

pub fn set_sealed_keys(sb: &Sandbox, keys: Vec<Value>) {
    let mut json = vault_json(sb);
    json["keys"] = keys.into();
    let json = serde_json::to_vec_pretty(&json).unwrap();
    fs::write(sb.vault().join("vault.json"), json).unwrap();
}

/// The encrypted key itself, which is never the same twice.
pub fn sealed(key: &Value) -> &str {
    key["key"].as_str().unwrap()
}

/// None of these is left in the file, whatever it says about them.
#[track_caller]
pub fn assert_gone(sb: &Sandbox, keys: &[&Value]) {
    let json = vault_json(sb).to_string();
    for key in keys {
        assert!(!json.contains(sealed(key)), "a sealed key is still there");
    }
}

/// Everything that a sealed key had before this ticket.
const OLD_FIELDS: [&str; 3] = ["argon2id", "salt", "key"];

/// The fields that say which sealed key is which, if there are any.
pub fn marks(key: &Value) -> serde_json::Map<String, Value> {
    let mut marks = key.as_object().unwrap().clone();
    marks.retain(|name, _| !OLD_FIELDS.contains(&name.as_str()));
    marks
}

pub fn with_marks(key: &Value, marks: &serde_json::Map<String, Value>) -> Value {
    let mut new = key.as_object().unwrap().clone();
    new.retain(|name, _| OLD_FIELDS.contains(&name.as_str()));
    new.extend(marks.clone());
    new.into()
}

/// Opens the vault as envbro did before this ticket, and returns the index. `None` if the
/// passphrase opens no sealed key. Fails if such an envbro can't read the file.
#[track_caller]
pub fn old_build_index(sb: &Sandbox, pass: &str) -> Option<Value> {
    old_build(sb, pass).map(|(_, index)| index)
}

/// The contents of all entries, as such an envbro reads them, by project and environment.
#[track_caller]
pub fn old_build_contents(sb: &Sandbox, pass: &str) -> BTreeMap<(String, String), Vec<u8>> {
    let (key, index) = old_build(sb, pass).expect("an older envbro opens the vault");
    let mut contents = BTreeMap::new();
    for (project, envs) in index["projects"].as_object().unwrap() {
        for (env, entry) in envs.as_object().unwrap() {
            let file = sb
                .vault()
                .join("entries")
                .join(entry["id"].as_str().unwrap());
            let context = json!(["envbro entry", project, env, entry["filename"]]).to_string();
            let content = decrypt(&key, &fs::read(file).unwrap(), context.as_bytes());
            let content = content.unwrap_or_else(|| panic!("{project}/{env} doesn't open"));
            contents.insert((project.clone(), env.clone()), content);
        }
    }
    contents
}

/// The vault key and the index.
#[track_caller]
fn old_build(sb: &Sandbox, pass: &str) -> Option<(Vec<u8>, Value)> {
    let json = vault_json(sb);
    let mut fields: Vec<_> = json.as_object().unwrap().keys().collect();
    fields.sort();
    assert_eq!(fields, ["index", "keys", "version"], "fields of vault.json");
    assert_eq!(json["version"], 2);

    let keys = json["keys"].as_array().unwrap();
    // It refuses more.
    assert!(keys.len() <= 8, "{} sealed keys", keys.len());
    let vault_key = keys.iter().find_map(|key| unseal(key, pass))?;
    let index = decrypt(&vault_key, &bytes(&json["index"]), b"envbro index");
    let index = serde_json::from_slice(&index.expect("the index opens")).unwrap();
    Some((vault_key, index))
}

/// The vault key, if the passphrase opens this sealed key.
pub fn unseal(sealed: &Value, pass: &str) -> Option<Vec<u8>> {
    let cost = |name| u32::try_from(sealed["argon2id"][name].as_u64().unwrap()).unwrap();
    let [memory, iterations, parallelism] = ["memory_kib", "iterations", "parallelism"].map(cost);
    assert!(memory <= 1 << 20 && iterations <= 64 && parallelism <= 64);
    let params = Params::new(memory, iterations, parallelism, Some(32)).unwrap();
    let salt = bytes(&sealed["salt"]);
    assert_eq!(salt.len(), 16);
    let mut key = [0; 32];
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(pass.as_bytes(), &salt, &mut key)
        .unwrap();
    let sealed = bytes(&sealed["key"]);
    assert_eq!(sealed.len(), 12 + 32 + 16);
    decrypt(&key, &sealed, b"envbro vault key, version 2")
}

/// The sealed keys of a vault that has both: that of the passphrase and that of the recovery key.
#[track_caller]
pub fn both_sealed_keys(sb: &Sandbox, pass: &str) -> (Value, Value) {
    let (mut pass, mut key): (Vec<_>, Vec<_>) = sealed_keys(sb)
        .into_iter()
        .partition(|sealed| unseal(sealed, pass).is_some());
    assert_eq!((pass.len(), key.len()), (1, 1), "sealed keys");
    (pass.remove(0), key.remove(0))
}

fn bytes(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().unwrap()).unwrap()
}

fn decrypt(key: &[u8], data: &[u8], context: &[u8]) -> Option<Vec<u8>> {
    let (nonce, msg) = data.split_at(12);
    let cipher = Aes256Gcm::new_from_slice(key).unwrap();
    let aad = context;
    cipher
        .decrypt(Nonce::from_slice(nonce), Payload { msg, aad })
        .ok()
}

/// Fails if one of these is readable in any file in the sandbox, or in the name of one.
#[track_caller]
pub fn assert_not_in_sandbox(sb: &Sandbox, secrets: &[&str]) {
    for file in files(sb.vault().parent().unwrap()) {
        let bytes = fs::read(&file).unwrap();
        // Much faster than a comparison of bytes in a debug build.
        let content = String::from_utf8_lossy(&bytes);
        let name = file.to_str().unwrap();
        for secret in secrets {
            assert!(!content.contains(secret), "in the file {name}");
            assert!(!name.contains(secret), "in the name {name}");
        }
    }
}

/// A vault with the passphrase [`PASS`] and entries of different sizes.
pub fn vault_with(entries: &[Entry]) -> Sandbox {
    let sb = Sandbox::new();
    for (project, env, content) in entries {
        sb.register(project, env, content);
    }
    assert!(opens(&sb, PASS));
    sb
}
