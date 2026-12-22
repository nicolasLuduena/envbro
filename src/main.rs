use anyhow::{bail, Result};
use clap::{CommandFactory, Parser, Subcommand};
use envbro::commands;
use envbro::name::Name;
use envbro::vault::{UnlockedVault, Vault};
use secrecy::SecretString;
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "envbro")]
#[command(about = "Drugs for your env files insecurities")]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Sets the environment for a project
    Set {
        /// Project name
        project: Name,
        /// Environment to set
        env: Name,
        /// Skip confirmation prompts
        #[arg(short, long)]
        force: bool,
    },
    /// Adds a new environment to a project
    Register {
        /// Project name
        project: Name,
        /// Environment name
        env: Name,
        /// Path to a local environment file
        #[arg(long)]
        path: PathBuf,
        /// Skip confirmation prompts
        #[arg(short, long)]
        force: bool,
    },
    /// Removes an environment from a project
    Rm {
        /// Project name
        project: Name,
        /// Environment name
        env: Name,
        /// Skip confirmation prompts
        #[arg(short, long)]
        force: bool,
    },
    /// Lists environments
    List {
        /// Filter by project
        // So that a name like `-web` gets an error about names, not about options.
        #[arg(short, long, allow_hyphen_values = true)]
        project: Option<Name>,
    },
    /// Shows environment file contents
    Show {
        /// Project name
        project: Name,
        /// Environment name
        env: Name,
    },
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .init();

    let cli = parse_args();

    let vault = Vault::from_env()?;
    if let Some(notice) = vault.old_vault_notice() {
        // Registering is the way out, so it goes ahead and starts a new vault next to the old one.
        if !vault.exists()? && !matches!(cli.command, Commands::Register { .. }) {
            bail!(notice);
        }
        // Not a log message, which RUST_LOG could hide.
        eprintln!("Warning: {notice}");
    }

    match cli.command {
        Commands::Set {
            project,
            env,
            force,
        } => commands::set_env(
            commands::SetArgs {
                project: &project,
                env: &env,
                force,
            },
            &unlock(&vault)?,
        ),
        Commands::Register {
            project,
            env,
            path,
            force,
        } => {
            // Before a new vault is created, and before asking for the passphrase.
            let env_file = commands::read_env_file(&path)?;
            let passphrase = read_passphrase(!vault.exists()?)?;
            commands::register(
                commands::RegisterArgs {
                    project: &project,
                    env: &env,
                    force,
                },
                &env_file,
                &vault.unlock_or_create(&passphrase)?,
            )
        }
        Commands::Rm {
            project,
            env,
            force,
        } => commands::remove(
            commands::RmArgs {
                project: &project,
                env: &env,
                force,
            },
            &unlock(&vault)?,
        ),
        Commands::List { project } => commands::list(
            commands::ListArgs {
                project: project.as_deref(),
            },
            &vault,
        ),
        Commands::Show { project, env } => commands::show(
            commands::ShowArgs {
                project: &project,
                env: &env,
            },
            &unlock(&vault)?,
        ),
    }
}

/// Exits if the arguments are wrong, which includes names that aren't valid.
fn parse_args() -> Cli {
    Cli::try_parse().unwrap_or_else(|e| {
        // clap's errors quote the arguments as they are. At a terminal, escape codes in them would
        // work, so the error to show is the one about the escaped arguments. It also gives away
        // characters that are invisible or look like others. Only a short option such as `-é` is
        // shown as `-\`, because clap reads those one character at a time.
        let escaped =
            std::env::args_os().map(|arg| arg.to_string_lossy().escape_default().to_string());
        Cli::try_parse_from(escaped)
            .err()
            // Escaping can't turn wrong arguments into good ones, but if it did, `e` isn't safe.
            .unwrap_or_else(|| Cli::command().error(e.kind(), "invalid arguments"))
            .exit()
    })
}

fn unlock(vault: &Vault) -> Result<UnlockedVault> {
    if !vault.exists()? {
        bail!("Environment not found");
    }
    vault.unlock(&read_passphrase(false)?)
}

/// A passphrase for a new vault is typed twice: from then on it is the only one that works.
fn read_passphrase(for_new_vault: bool) -> Result<SecretString> {
    if let Ok(passphrase) = std::env::var("ENVBRO_PASSPHRASE") {
        return Ok(passphrase.into());
    }
    let prompt = if for_new_vault {
        dialoguer::Password::new()
            .with_prompt("Passphrase for the new vault")
            .with_confirmation("Repeat the passphrase", "The passphrases don't match")
    } else {
        dialoguer::Password::new().with_prompt("Passphrase")
    };
    Ok(prompt.interact()?.into())
}
