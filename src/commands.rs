use crate::vault::{EnvFile, Expect, LostEntry, StoredEntry, UnlockedVault, Vault};
use anyhow::{bail, Context, Result};
use console::Style;
use dialoguer::{theme::ColorfulTheme, Confirm};
use similar::{ChangeTag, TextDiff};
use std::fs;
use std::path::Path;
use tracing::{info, warn};

pub struct RegisterArgs<'a> {
    pub project: &'a str,
    pub env: &'a str,
    pub force: bool,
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

pub fn register(args: RegisterArgs<'_>, new: &EnvFile, vault: &UnlockedVault) -> Result<()> {
    let stored = match vault.get(args.project, args.env) {
        // Any other error may pass, and the stored env would still be there.
        Err(e) if e.is::<LostEntry>() => {
            if !args.force {
                return Err(e.context("Can't show what would change (--force replaces it anyway)"));
            }
            warn!("Can't show what changes: {e:#}");
            None
        }
        stored => stored?,
    };
    if let Some(StoredEntry { file: old, .. }) = &stored {
        if old.content != new.content {
            println!("What you have stored now vs What will be stored if you continue:");
            print_diff(&text(old)?, &text(new)?);

            if !args.force
                && !Confirm::with_theme(&ColorfulTheme::default())
                    .with_prompt("Are you sure you want to change the stored env?")
                    .interact()?
            {
                return Ok(());
            }
        }
    }

    let expect = match &stored {
        _ if args.force => Expect::Anything,
        Some(shown) => Expect::Entry(&shown.id),
        None => Expect::Nothing,
    };
    vault.put(args.project, args.env, new, expect)?;
    info!(
        "Environment {}/{} registered successfully",
        args.project, args.env
    );

    Ok(())
}

pub fn set_env(args: SetArgs<'_>, vault: &UnlockedVault) -> Result<()> {
    let stored = get_existing(vault, args.project, args.env)?.file;
    let target_file_path = std::env::current_dir()?.join(&stored.filename);
    let new_content = text(&stored)?;

    if target_file_path.exists() {
        let old_content =
            fs::read_to_string(&target_file_path).context("Failed to read existing local file")?;

        if old_content != new_content {
            println!("What you have now vs What you will have if you continue:");
            print_diff(&old_content, &new_content);

            if !args.force
                && !Confirm::with_theme(&ColorfulTheme::default())
                    .with_prompt("Are you sure you want to change the env you have right now?")
                    .interact()?
            {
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
    info!("{} set to {}", args.env, stored.filename);

    Ok(())
}

pub fn remove(args: RmArgs<'_>, vault: &UnlockedVault) -> Result<()> {
    // With --force the content isn't needed, so a damaged entry can be removed too.
    let shown = if args.force {
        None
    } else {
        let stored = get_existing(vault, args.project, args.env)?;
        if !Confirm::with_theme(&ColorfulTheme::default())
            .with_prompt(format!(
                "Are you sure you want to remove this?:\n\n{}",
                String::from_utf8_lossy(&stored.file.content)
            ))
            .interact()?
        {
            return Ok(());
        }

        if !Confirm::with_theme(&ColorfulTheme::default())
            .with_prompt("Are you sure? (Final confirmation)")
            .interact()?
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

pub fn list(args: ListArgs<'_>, vault: &Vault) -> Result<()> {
    let projects = vault.list()?;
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
            println!("{}", p);
            print_envs(envs);
        }
    }

    Ok(())
}

pub fn show(args: ShowArgs<'_>, vault: &UnlockedVault) -> Result<()> {
    let stored = get_existing(vault, args.project, args.env)?.file;
    println!("{}", String::from_utf8_lossy(&stored.content));

    Ok(())
}

fn get_existing(vault: &UnlockedVault, project: &str, env: &str) -> Result<StoredEntry> {
    vault.get(project, env)?.context("Environment not found")
}

fn text(file: &EnvFile) -> Result<String> {
    String::from_utf8(file.content.clone()).context("Env file is not valid UTF-8")
}

fn print_envs(envs: &[String]) {
    for env in envs {
        println!("  {}", env);
    }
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
        print!("{}{}", style.apply_to(sign).bold(), style.apply_to(change));
    }
}
