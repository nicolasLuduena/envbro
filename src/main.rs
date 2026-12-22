use anyhow::{bail, Result};
use clap::{Parser, Subcommand};
use envbro::commands;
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
        project: String,
        /// Environment to set
        env: String,
        /// Skip confirmation prompts
        #[arg(short, long)]
        force: bool,
    },
    /// Adds a new environment to a project
    Register {
        /// Project name
        project: String,
        /// Environment name
        env: String,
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
        project: String,
        /// Environment name
        env: String,
        /// Skip confirmation prompts
        #[arg(short, long)]
        force: bool,
    },
    /// Lists environments
    List {
        /// Filter by project
        #[arg(short, long)]
        project: Option<String>,
    },
    /// Shows environment file contents
    Show {
        /// Project name
        project: String,
        /// Environment name
        env: String,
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

    let cli = Cli::parse();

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
            if env.contains('/') {
                bail!("Environment name cannot contain /");
            }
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
