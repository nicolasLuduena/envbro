use crate::access::OpenVault;
use crate::escape::{escape, escape_json, escape_lines, tell, unescape};
use crate::info::{InfoChange, KeyInfo};
use crate::name::Key;
use crate::vault::{EnvFile, Expect, Keys, LostEntry, StoredEntry};
use anyhow::{anyhow, bail, Context, Result};
use console::Style;
use dialoguer::{theme::ColorfulTheme, Confirm, Input, Password};
use jiff::civil::Date;
use serde::Serialize;
use similar::{ChangeTag, TextDiff};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs;
use std::io::{ErrorKind, IsTerminal, Read, Write};
use std::path::Path;
use tracing::{info, warn};
use zeroize::Zeroizing;

/// What Linux allows for `KEY=value` and the NUL at its end.
const MAX_VARIABLE_LEN: usize = 128 * 1024;
/// The guide for agents, with the header of a skill file. `tests/guide.rs` runs its commands.
const SKILL: &str = include_str!("guide.md");

pub struct RegisterArgs<'a> {
    pub project: &'a str,
    pub env: &'a str,
    /// By key.
    pub descriptions: BTreeMap<Key, String>,
    pub force: bool,
}

pub struct AddArgs<'a> {
    pub project: &'a str,
    pub env: &'a str,
    pub key: &'a Key,
    pub info: InfoChange,
    pub force: bool,
}

pub struct DescribeArgs<'a> {
    pub project: &'a str,
    pub env: &'a str,
    pub key: &'a Key,
    pub info: InfoChange,
}

pub struct FindArgs<'a> {
    pub words: &'a [String],
    pub json: bool,
}

pub struct RunArgs<'a> {
    pub project: &'a str,
    pub env: &'a str,
    pub command: &'a [OsString],
}

pub struct SetArgs<'a> {
    pub project: &'a str,
    pub env: &'a str,
    pub force: bool,
}

pub struct RmArgs<'a> {
    pub project: &'a str,
    pub env: &'a str,
    pub force: bool,
}

pub struct ListArgs<'a> {
    pub project: Option<&'a str>,
}

pub struct ShowArgs<'a> {
    pub project: &'a str,
    pub env: &'a str,
}

/// Reads the local file to register.
pub fn read_env_file(path: &Path) -> Result<EnvFile> {
    if !path.is_file() {
        bail!("Target file doesn't exist or is not a file");
    }
    let content = fs::read(path).context("Failed to read target file")?;
    std::str::from_utf8(&content).context("Target file is not valid UTF-8")?;
    let filename = path
        .file_name()
        .context("Invalid target filename")?
        .to_string_lossy()
        .to_string();
    Ok(EnvFile { filename, content })
}

// For the background process, the user has to touch the fingerprint reader. The functions `before_*`
// look for whatever will make the command fail anyway, and are only called before asking for that. What
// depends on the vault has to wait, even if the background process knows it: only the user can let a
// command know what is stored.

pub fn before_register(args: &RegisterArgs<'_>, new: &EnvFile) -> Result<()> {
    let variables = new.variables()?;
    let keys = variables.iter().map(|v| &v.key).collect();
    check_described(&args.descriptions, &keys)?;
    let mut described = args.descriptions.iter();
    if let Some((key, _)) = described.find(|(_, text)| text.trim().is_empty()) {
        bail!("The description of {key} is empty. Say what it is for with --describe {key}=TEXT");
    }
    Ok(())
}

/// Returns the value, unless [`add`] has to ask questions before that one.
pub fn before_add(args: &AddArgs<'_>) -> Result<Option<Zeroizing<String>>> {
    let AddArgs { key, info, .. } = args;
    if can_ask() {
        return Ok(None);
    }
    if info.description.is_some() {
        check_description(key, info, None)?;
    } else if !args.force {
        bail!(
            "A new key needs --description TEXT, which says what it is for. If {key} is there \
             already, --force replaces its value"
        );
    }
    read_value(key).map(Some)
}

pub fn before_describe(args: &DescribeArgs<'_>) -> Result<()> {
    if args.info.is_empty() && !can_ask() {
        bail!(nothing_to_change(args.key));
    }
    Ok(())
}

pub fn before_remove(args: &RmArgs<'_>) -> Result<()> {
    if !args.force && !can_ask() {
        bail!(REMOVING_NEEDS_FORCE);
    }
    Ok(())
}

const REMOVING_NEEDS_FORCE: &str = "Removing needs --force without a terminal";

fn nothing_to_change(key: &Key) -> String {
    format!("Nothing to change. Say what {key} is for with --description TEXT")
}

fn check_described(descriptions: &BTreeMap<Key, String>, keys: &BTreeSet<&Key>) -> Result<()> {
    if let Some(key) = descriptions.keys().find(|key| !keys.contains(key)) {
        bail!("--describe is given for {key}, which is not a key in the file");
    }
    Ok(())
}

/// Without a `vault` there is none yet. `create` makes one, once nothing else can go wrong.
pub fn register(
    args: RegisterArgs<'_>,
    new: &EnvFile,
    vault: Option<OpenVault>,
    create: impl FnOnce() -> Result<OpenVault>,
) -> Result<()> {
    let RegisterArgs { project, env, .. } = args;
    let variables = new.variables()?;
    let keys: BTreeSet<&Key> = variables.iter().map(|v| &v.key).collect();
    check_described(&args.descriptions, &keys)?;

    let stored = match &vault {
        // What is stored doesn't matter then, unless it may be intact and only can't be read now.
        Some(vault) if args.force => match vault.check(project, env) {
            Err(e) if e.is::<LostEntry>() => {
                warn!("Can't show what changes: {e:#}");
                None
            }
            checked => checked.map(|()| None)?,
        },
        Some(vault) => vault.get(project, env).map_err(|e| {
            // Any other error may pass, and the stored env would still be there.
            if e.is::<LostEntry>() {
                return e.context("Can't show what would change (--force replaces it anyway)");
            }
            e
        })?,
        None => None,
    };
    if let Some(StoredEntry { file: old, .. }) = &stored {
        if old.content != new.content {
            if !can_ask() {
                bail!("{project}/{env} is stored with other content (--force replaces it)");
            }
            println!("What you have stored now vs What will be stored if you continue:");
            print_diff(old.text()?, new.text()?);
            if !confirm("Are you sure you want to change the stored env?")? {
                return Ok(());
            }
        }
    }

    let known = match &vault {
        Some(vault) => vault.keys(project, env)?.unwrap_or_default(),
        None => Keys::new(),
    };
    let mut descriptions = args.descriptions;
    if can_ask() {
        for key in &keys {
            if !known.contains_key(*key) && !descriptions.contains_key(*key) {
                descriptions.insert((*key).clone(), ask_description(key, "")?);
            }
        }
    }
    let text = new.text()?;
    let undescribed: Vec<_> = variables
        .iter()
        .filter(|v| match descriptions.get(&v.key) {
            Some(description) => description.trim().is_empty(),
            None => !known.contains_key(&v.key),
        })
        .map(|v| match v.may_be_no_key() {
            true => format!("the one on line {} (is it part of a value?)", v.line(text)),
            false => v.key.to_string(),
        })
        .collect();
    if !undescribed.is_empty() {
        bail!(
            "Nothing was stored, because these keys need a description of what they are for: {}. \
             Add --describe KEY=TEXT for each of them",
            undescribed.join(", ")
        );
    }

    let expect = match &stored {
        _ if args.force => Expect::Anything,
        Some(shown) => Expect::Entry(&shown.id),
        None => Expect::Nothing,
    };
    let changes = descriptions.into_iter().map(|(key, description)| {
        let description = Some(description);
        let change = InfoChange {
            description,
            ..Default::default()
        };
        (key, change)
    });
    vault
        .map_or_else(create, Ok)?
        .put(project, env, new, changes.collect(), expect)?;
    info!("Environment {project}/{env} registered successfully");

    Ok(())
}

/// Adds one key. `vault` and `create` are as in [`register`], and `value` is from [`before_add`].
pub fn add(
    args: AddArgs<'_>,
    value: Option<Zeroizing<String>>,
    vault: Option<OpenVault>,
    create: impl FnOnce() -> Result<OpenVault>,
) -> Result<()> {
    let AddArgs {
        project, env, key, ..
    } = args;
    let mut known = match &vault {
        Some(vault) => vault.keys(project, env)?.unwrap_or_default(),
        None => Keys::new(),
    };
    let old = known.remove(key);
    if old.is_some() && !args.force {
        if !can_ask() {
            bail!("{project}/{env} already has a value for {key} (--force replaces it)");
        }
        if !confirm(&format!(
            "{project}/{env} already has a value for {key}. Replace it?"
        ))? {
            return Ok(());
        }
    }

    let replace = args.force || old.is_some();
    let mut info = args.info;
    let old = old.as_ref().and_then(Option::as_ref);
    if can_ask() && (info.description.is_none() || !args.force) {
        // An agent may have suggested it for the person to confirm.
        let suggested = info.description.as_ref();
        let suggested = suggested.or(old.map(|old| &old.description));
        let suggested = suggested.map(String::as_str).unwrap_or_default();
        info.description = Some(ask_description(key, suggested)?);
    }
    check_description(key, &info, old)?;
    let value = value.map_or_else(|| read_value(key), Ok)?;
    vault
        .map_or_else(create, Ok)?
        .put_key(project, env, key, &value, info, replace)?;
    info!("Added {key} to {project}/{env}");

    Ok(())
}

pub fn describe(args: DescribeArgs<'_>, vault: &OpenVault) -> Result<()> {
    let DescribeArgs {
        project, env, key, ..
    } = args;
    let mut known = vault.keys(project, env)?.context("Environment not found")?;
    let Some(old) = known.remove(key) else {
        if known.is_empty() {
            check_readable(vault, project, env)?;
        }
        bail!("{project}/{env} has no key {key}");
    };

    let mut info = args.info;
    let old = old.as_ref();
    if can_ask() && info.is_empty() {
        let suggested = old.map(|old| old.description.as_str()).unwrap_or_default();
        info.description = Some(ask_description(key, suggested)?);
    }
    if info.is_empty() {
        bail!(nothing_to_change(key));
    }
    check_description(key, &info, old)?;
    vault.describe(project, env, key, info)?;
    info!("Described {key} in {project}/{env}");

    Ok(())
}

/// A key that `find` found.
#[derive(Serialize)]
struct Match<'a> {
    secret: String,
    key: &'a Key,
    description: Option<&'a str>,
    account: Option<&'a str>,
    access: Option<&'a str>,
    applies_to: Option<&'a str>,
    expires: Option<Date>,
    tags: &'a [String],
}

/// Prints the keys that any of the words applies to, starting with those that most apply to.
pub fn find(args: FindArgs<'_>, vault: Option<&OpenVault>) -> Result<()> {
    // An agent may quote all of them together.
    let words = args.words.iter().flat_map(|arg| arg.split_whitespace());
    let words: Vec<_> = words.map(str::to_lowercase).collect();
    let projects = list_all(vault)?;
    let mut found = vec![];
    for (project, envs) in &projects {
        for (env, keys) in envs {
            for (key, info) in keys {
                let secret = format!("{project}/{env}");
                let text = searchable_text(&secret, key, info.as_ref());
                let score = words.iter().filter(|word| text.contains(*word)).count();
                if score > 0 || words.is_empty() {
                    found.push((score, secret, key, info.as_ref()));
                }
            }
        }
    }
    found.sort_by_key(|(score, ..)| Reverse(*score));

    let text = if args.json {
        let matches: Vec<_> = found
            .iter()
            .map(|(_, secret, key, info)| Match {
                secret: secret.clone(),
                key,
                description: info.map(|info| info.description.as_str()),
                account: info.and_then(|info| info.account.as_deref()),
                access: info.and_then(|info| info.access.as_deref()),
                applies_to: info.and_then(|info| info.applies_to.as_deref()),
                expires: info.and_then(|info| info.expires),
                tags: info.map(|info| info.tags.as_slice()).unwrap_or_default(),
            })
            .collect();
        escape_json(&serde_json::to_string_pretty(&matches)?) + "\n"
    } else {
        let keys = found.iter();
        let keys: Vec<_> = keys
            .map(|(_, s, key, info)| key_text(s, key, *info))
            .collect();
        keys.join("\n")
    };
    // Before anything is printed: whoever reads that may take their time, and the background process
    // doesn't wait for so long.
    let mut unknown = vec![];
    for (project, envs) in &projects {
        for (env, _) in envs.iter().filter(|(_, keys)| keys.is_empty()) {
            let checked = vault.map(|vault| check_readable(vault, project, env));
            unknown.extend(checked.and_then(Result::err));
        }
    }

    print(&text)?;
    if found.is_empty() {
        tell("No keys found");
    }
    for (_, secret, key, info) in &found {
        warn_about_expiry(secret, key, *info);
    }
    for e in unknown {
        tell(&format!("Warning: some keys can't be found. {e:#}"));
    }

    Ok(())
}

/// Prints the guide for agents, or a skill file with it.
pub fn help(skill: bool) -> Result<()> {
    let (_, guide) = SKILL
        .split_once("\n---\n\n")
        .context("The guide has no skill header")?;
    print(if skill { SKILL } else { guide })
}

/// It is fine if nobody reads all of it, as in `envbro find | head`.
fn print(text: &str) -> Result<()> {
    match std::io::stdout().write_all(text.as_bytes()) {
        Err(e) if e.kind() == ErrorKind::BrokenPipe => Ok(()),
        printed => Ok(printed?),
    }
}

/// Explains why an entry seems to have no keys, unless that is true. In a vault from an older envbro
/// an entry can be any text.
fn check_readable(vault: &OpenVault, project: &str, env: &str) -> Result<()> {
    let secret = format!("{}/{}", escape(project), escape(env));
    let unknown = || format!("The keys of {secret} are unknown");
    match vault.check(project, env) {
        Err(e) if e.is::<LostEntry>() => {
            return Err(e.context(format!(
                "{}. Restore its file from a copy of the vault, register it again with --force, or \
                 remove it with `envbro rm --force`",
                unknown()
            )))
        }
        checked => checked.with_context(unknown)?,
    }
    vault.check_env_file(project, env).with_context(|| {
        format!(
            "{}. To fix that, write its env file with `envbro set`, correct it and register it \
             again",
            unknown()
        )
    })
}

fn searchable_text(secret: &str, key: &Key, info: Option<&KeyInfo>) -> String {
    let mut parts = vec![secret, key];
    if let Some(info) = info {
        parts.push(&info.description);
        let optional = [&info.account, &info.access, &info.applies_to];
        parts.extend(optional.into_iter().flatten().map(String::as_str));
        parts.extend(info.tags.iter().map(String::as_str));
    }
    parts.join("\n").to_lowercase()
}

fn key_text(secret: &str, key: &Key, info: Option<&KeyInfo>) -> String {
    // Only envbro puts more than one space in a row, so that no text can pass for another field.
    let clean = |text: &str| {
        let words: Vec<_> = text.split_whitespace().map(escape).collect();
        words.join(" ")
    };
    let mut text = format!("{}   {}\n", escape(secret), escape(key));
    let Some(info) = info else {
        return text + "  (no description yet)\n";
    };
    let field = |name: &str, text: Option<&String>| text.map(|t| format!("{name}: {}", clean(t)));
    let tags = (!info.tags.is_empty()).then(|| info.tags.join(", "));
    let lines = [
        vec![
            field("account", info.account.as_ref()),
            field("access", info.access.as_ref()),
            field("where", info.applies_to.as_ref()),
        ],
        vec![
            field("for", Some(&info.description)),
            info.expires.map(|date| format!("expires: {date}")),
            field("tags", tags.as_ref()),
        ],
    ];
    for fields in lines {
        let fields: Vec<_> = fields.into_iter().flatten().collect();
        if !fields.is_empty() {
            text += &format!("  {}\n", fields.join("   "));
        }
    }
    text
}

fn warn_about_expiry(secret: &str, key: &Key, info: Option<&KeyInfo>) {
    if let Some(warning) = info.and_then(KeyInfo::expiry_warning) {
        let (key, secret) = (escape(key), escape(secret));
        tell(&format!("Warning: {key} in {secret} {warning}"));
    }
}

/// Returns the exit code of the command.
#[cfg(unix)]
pub fn run(args: RunArgs<'_>, vault: OpenVault) -> Result<u8> {
    let RunArgs { project, env, .. } = args;
    let secret = format!("{project}/{env}");
    let file = get_existing(&vault, project, env)?.file;
    for (key, info) in vault.keys(project, env)?.unwrap_or_default() {
        warn_about_expiry(&secret, &key, info.as_ref());
    }
    // The command may run for days, and doesn't need the vault's key for that.
    drop(vault);
    let variables = file
        .variables()
        .with_context(|| format!("Can't use {secret} as environment variables"))?;
    let variables: Vec<_> = variables
        .into_iter()
        .map(|v| (v.key.to_string(), v.value))
        .collect();
    crate::run::run(args.command, &variables)
}

#[cfg(not(unix))]
pub fn run(_: RunArgs<'_>, _: OpenVault) -> Result<u8> {
    bail!("envbro run doesn't work on this system yet")
}

pub fn set_env(args: SetArgs<'_>, vault: &OpenVault) -> Result<()> {
    let stored = get_existing(vault, args.project, args.env)?.file;
    let target_file_path = std::env::current_dir()?.join(&stored.filename);
    let new_content = stored.text()?;

    if target_file_path.exists() {
        let old_content =
            fs::read_to_string(&target_file_path).context("Failed to read existing local file")?;

        if old_content != new_content && !args.force {
            if !can_ask() {
                bail!(
                    "{} is already here with other content (--force replaces it)",
                    escape(&stored.filename)
                );
            }
            println!("What you have now vs What you will have if you continue:");
            print_diff(&old_content, new_content);
            if !confirm("Are you sure you want to change the env you have right now?")? {
                return Ok(());
            }
        }
    }

    // Decrypted secrets: owner-only on creation; an existing file keeps its mode.
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&target_file_path)
            .and_then(|mut f| f.write_all(new_content.as_bytes()))
            .context("Failed to write target env file")?;
    }
    #[cfg(not(unix))]
    fs::write(&target_file_path, new_content.as_bytes())
        .context("Failed to write target env file")?;
    info!("{} set to {}", args.env, escape(&stored.filename));

    Ok(())
}

pub fn remove(args: RmArgs<'_>, vault: &OpenVault) -> Result<()> {
    // With --force the content isn't needed, so a damaged entry can be removed too.
    let shown = if args.force {
        None
    } else {
        let stored = get_existing(vault, args.project, args.env)?;
        if !can_ask() {
            bail!(REMOVING_NEEDS_FORCE);
        }
        let content = String::from_utf8_lossy(&stored.file.content);
        if !confirm(&format!(
            "Are you sure you want to remove this?:\n\n{}",
            escape_lines(&content)
        ))? || !confirm("Are you sure? (Final confirmation)")?
        {
            return Ok(());
        }
        Some(stored.id)
    };

    let expect = shown.as_deref().map_or(Expect::Anything, Expect::Entry);
    vault.delete(args.project, args.env, expect)?;
    info!("Removed env: {}", args.env);

    Ok(())
}

pub fn list(args: ListArgs<'_>, vault: Option<&OpenVault>) -> Result<()> {
    let projects = list_all(vault)?;
    if let Some(p) = args.project {
        println!("{}", p);
        match projects.get(p) {
            Some(envs) => print_envs(envs),
            None => println!("  (no environments)"),
        }
    } else if projects.is_empty() {
        println!("No projects found.");
    } else {
        for (p, envs) in &projects {
            println!("{}", escape(p));
            print_envs(envs);
        }
    }

    Ok(())
}

/// Asks for the vault only if it may show something.
pub fn show(args: ShowArgs<'_>, unlock: impl FnOnce() -> Result<OpenVault>) -> Result<()> {
    if !at_terminal() {
        bail!(
            "envbro show prints secrets, so it only works at a terminal. \
             To use them in a command: envbro run {}/{} -- <command>",
            args.project,
            args.env
        );
    }
    let stored = get_existing(&unlock()?, args.project, args.env)?.file;
    println!(
        "{}",
        escape_lines(&String::from_utf8_lossy(&stored.content))
    );

    Ok(())
}

/// Without a vault there is nothing in it.
fn list_all(vault: Option<&OpenVault>) -> Result<BTreeMap<String, BTreeMap<String, Keys>>> {
    vault.map_or_else(|| Ok(BTreeMap::new()), OpenVault::list)
}

fn get_existing(vault: &OpenVault, project: &str, env: &str) -> Result<StoredEntry> {
    vault.get(project, env)?.context("Environment not found")
}

fn print_envs(envs: &BTreeMap<String, Keys>) {
    for env in envs.keys() {
        println!("  {}", escape(env));
    }
}

/// Whether a person sees what is printed. Values are for nobody else.
fn at_terminal() -> bool {
    std::io::stdin().is_terminal() && std::io::stdout().is_terminal()
}

fn can_ask() -> bool {
    at_terminal() && std::io::stderr().is_terminal()
}

pub(crate) fn confirm(question: &str) -> Result<bool> {
    Ok(Confirm::with_theme(&ColorfulTheme::default())
        .with_prompt(question)
        // What comes next may be another question.
        .report(false)
        .interact()?)
}

/// Fails if that leaves the key without a description.
fn check_description(key: &Key, change: &InfoChange, old: Option<&KeyInfo>) -> Result<()> {
    let info = change.apply(old).map(|_| ());
    info.with_context(|| format!("Say what {key} is for with --description TEXT"))
}

/// The person can take the suggestion as it is or change it.
fn ask_description(key: &Key, suggested: &str) -> Result<String> {
    let shown = escape(suggested);
    let description: String = Input::with_theme(&ColorfulTheme::default())
        .with_prompt(format!("What is {key} for?"))
        .with_initial_text(&shown)
        .validate_with(|text: &String| {
            if text.trim().is_empty() {
                return Err("Say what the key is for, so that it can be found");
            }
            Ok(())
        })
        .interact_text()?;
    if description == shown {
        return Ok(suggested.to_owned());
    }
    // The person didn't escape them.
    Ok(unescape(&description, suggested))
}

/// Asks for the value, or takes what is piped in, up to a line break at the end.
fn read_value(key: &Key) -> Result<Zeroizing<String>> {
    let max_len = MAX_VARIABLE_LEN.saturating_sub(key.len() + "=\0".len());
    let too_long =
        || anyhow!("The value is longer than {max_len} bytes, the most that {key} can have");
    let stdin = std::io::stdin();
    let mut value = if stdin.is_terminal() {
        // Where the question would go.
        if !std::io::stderr().is_terminal() {
            bail!(
                "Can't ask for the value of {key}, because stderr is not a terminal. Give it on \
                 stdin"
            );
        }
        let prompt = Password::new().with_prompt(format!("Value of {key}"));
        Zeroizing::new(prompt.interact()?)
    } else {
        // Room for all of it, because moving it would leave a copy in memory.
        let limit = max_len + "\r\n".len() + 1;
        let mut bytes = Zeroizing::new(Vec::with_capacity(limit));
        stdin.lock().take(limit as u64).read_to_end(&mut bytes)?;
        if bytes.len() == limit {
            return Err(too_long());
        }
        let text = std::str::from_utf8(&bytes).ok();
        Zeroizing::new(text.context("The value is not valid UTF-8")?.to_owned())
    };
    if value.ends_with('\n') {
        value.pop();
        if value.ends_with('\r') {
            value.pop();
        }
    }
    if value.is_empty() {
        bail!("The value is empty. Give it on stdin");
    }
    if value.len() > max_len {
        return Err(too_long());
    }
    if value.contains('\0') {
        bail!("The value has a NUL character, which no environment variable can hold");
    }
    Ok(value)
}

// Helper to show diff
fn print_diff(old: &str, new: &str) {
    let diff = TextDiff::from_lines(old, new);
    for change in diff.iter_all_changes() {
        let (sign, style) = match change.tag() {
            ChangeTag::Delete => ("-", Style::new().red()),
            ChangeTag::Insert => ("+", Style::new().green()),
            ChangeTag::Equal => (" ", Style::new().dim()),
        };
        let line = escape_lines(&change.to_string_lossy());
        print!("{}{}", style.apply_to(sign).bold(), style.apply_to(line));
    }
}
