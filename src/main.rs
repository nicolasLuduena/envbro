use anyhow::{bail, Context, Result};
use clap::{Args, CommandFactory, Parser, Subcommand};
use envbro::commands;
use envbro::info::{Expiry, InfoChange};
use envbro::name::{Key, Name, SecretName};
use envbro::vault::{UnlockedVault, Vault};
use secrecy::SecretString;
use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;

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
    /// Finds keys by what they are for
    ///
    /// Searches the names and descriptions of keys, not their values. Prints the keys that any of
    /// the words applies to, starting with the best match.
    Find {
        /// Words to search for. Without any, all keys are printed
        words: Vec<String>,
        /// Print a JSON array
        #[arg(long)]
        json: bool,
    },
    /// Runs a command with a secret in its environment
    ///
    /// The command gets every key of the secret as an environment variable. Their values are masked
    /// in what it prints.
    Run {
        /// Secret to use, as <project>/<environment>
        secret: SecretName,
        /// Command to run, with its arguments
        #[arg(last = true, required = true)]
        command: Vec<OsString>,
    },
    /// Adds one key to a secret
    ///
    /// The value is read from stdin, or asked for at a terminal.
    Add {
        /// Secret to add it to, as <project>/<environment>
        secret: SecretName,
        /// Name of the environment variable
        key: Key,
        #[command(flatten)]
        info: InfoOptions,
        /// Skip confirmation prompts, and replace the value if there is one
        #[arg(short, long)]
        force: bool,
    },
    /// Says what a stored key is for
    ///
    /// Only changes what the options give.
    Describe {
        /// Secret that has the key, as <project>/<environment>
        secret: SecretName,
        /// Name of the environment variable
        key: Key,
        #[command(flatten)]
        info: InfoOptions,
    },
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
        /// What a key in the file is for. Needed for each key that isn't stored yet
        #[arg(long, value_name = "KEY=TEXT", value_parser = parse_description_of_key)]
        describe: Vec<(Key, String)>,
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

#[derive(Args)]
struct InfoOptions {
    /// What the key is for, such as "publishing releases"
    #[arg(long, value_name = "TEXT")]
    description: Option<String>,
    /// Whose key it is
    #[arg(long, value_name = "TEXT")]
    account: Option<String>,
    /// What it can do, such as "read-only"
    #[arg(long, value_name = "TEXT")]
    access: Option<String>,
    /// The environment, repo or host it works for
    #[arg(long, value_name = "TEXT")]
    applies_to: Option<String>,
    /// Last day on which it works, or `never`
    #[arg(long, value_name = "YYYY-MM-DD")]
    expires: Option<Expiry>,
    /// Another word to find it by. Can be given several times
    #[arg(long = "tag", value_name = "TAG")]
    tags: Option<Vec<String>>,
}

impl From<InfoOptions> for InfoChange {
    fn from(options: InfoOptions) -> Self {
        Self {
            description: options.description,
            account: options.account,
            access: options.access,
            applies_to: options.applies_to,
            expires: options.expires,
            tags: options.tags,
        }
    }
}

fn parse_description_of_key(text: &str) -> Result<(Key, String)> {
    let (key, text) = text
        .split_once('=')
        .context("a description is given as KEY=TEXT")?;
    Ok((key.parse()?, text.to_owned()))
}

fn main() -> Result<ExitCode> {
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
        let starts_vault = matches!(
            cli.command,
            Commands::Register { .. } | Commands::Add { .. }
        );
        if !vault.exists()? && !starts_vault {
            bail!(notice);
        }
        // Not a log message, which RUST_LOG could hide.
        eprintln!("Warning: {notice}");
    }

    match cli.command {
        Commands::Find { words, json } => commands::find(
            commands::FindArgs {
                words: &words,
                json,
            },
            unlock_if_exists(&vault)?.as_ref(),
        ),
        Commands::Run { secret, command } => {
            let code = commands::run(
                commands::RunArgs {
                    project: &secret.project,
                    env: &secret.env,
                    command: &command,
                },
                unlock(&vault)?,
            )?;
            return Ok(ExitCode::from(code));
        }
        Commands::Add {
            secret,
            key,
            info,
            force,
        } => commands::add(
            commands::AddArgs {
                project: &secret.project,
                env: &secret.env,
                key: &key,
                info: info.into(),
                force,
            },
            unlock_if_exists(&vault)?,
            || create(&vault),
        ),
        Commands::Describe { secret, key, info } => commands::describe(
            commands::DescribeArgs {
                project: &secret.project,
                env: &secret.env,
                key: &key,
                info: info.into(),
            },
            &unlock(&vault)?,
        ),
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
            describe,
            force,
        } => {
            // Before asking for the passphrase.
            let env_file = commands::read_env_file(&path)?;
            commands::register(
                commands::RegisterArgs {
                    project: &project,
                    env: &env,
                    descriptions: describe.into_iter().collect(),
                    force,
                },
                &env_file,
                unlock_if_exists(&vault)?,
                || create(&vault),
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
            unlock_if_exists(&vault)?.as_ref(),
        ),
        Commands::Show { project, env } => commands::show(
            commands::ShowArgs {
                project: &project,
                env: &env,
            },
            || unlock(&vault),
        ),
    }?;
    Ok(ExitCode::SUCCESS)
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

fn unlock_if_exists(vault: &Vault) -> Result<Option<UnlockedVault>> {
    vault.exists()?.then(|| unlock(vault)).transpose()
}

fn create(vault: &Vault) -> Result<UnlockedVault> {
    vault.unlock_or_create(&read_passphrase(true)?)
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
