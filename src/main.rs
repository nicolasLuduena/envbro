mod update;

use anyhow::{bail, Context, Result};
use clap::{CommandFactory, Parser, Subcommand};
use envbro::access::{OpenVault, Purpose};
use envbro::commands;
#[cfg(unix)]
use envbro::core_dumps;
use envbro::escape::tell;
use envbro::info::InfoChange;
use envbro::keeper;
use envbro::name::{Key, Name, SecretName};
use envbro::passphrase;
use envbro::vault::Vault;
use secrecy::{ExposeSecret, SecretString};
use std::env::VarError;
use std::ffi::OsString;
use std::io::IsTerminal;
use std::path::PathBuf;
use std::process::ExitCode;

#[cfg(target_os = "linux")]
#[global_allocator]
static ALLOCATOR: keeper::WipingAllocator = keeper::WipingAllocator;

#[derive(Parser)]
#[command(name = "envbro")]
#[command(about = "Drugs for your env files insecurities")]
#[command(version)]
// `help` is the guide for agents instead.
#[command(disable_help_subcommand = true)]
#[command(after_help = "Agents: run `envbro help` first. It explains how to find and use secrets.")]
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
        info: InfoChange,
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
        info: InfoChange,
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
    /// Lets you approve requests with your fingerprint (Linux)
    ///
    /// Installs one file for polkit, which asks you for the fingerprint, or for your login password.
    /// Shows it first, and needs sudo.
    Setup {
        /// Remove it again, and lock the vault
        #[arg(long)]
        undo: bool,
    },
    /// Unlocks the vault until the screen locks (Linux)
    ///
    /// Asks for the passphrase and keeps the vault's key in the memory of a background process. Until
    /// the vault is locked again, commands need your approval instead of the passphrase. The vault is
    /// also locked when the machine sleeps, when you log out and by `envbro lock`.
    Unlock {
        /// After you approve the use of a secret, let any command use it for this long without
        /// asking [default: ask every time]
        #[arg(long, value_name = "MINUTES", value_parser = clap::value_parser!(u8).range(1..=60))]
        reuse_approval: Option<u8>,
    },
    /// Locks the vault, so that it needs the passphrase again (Linux)
    Lock,
    /// Changes the passphrase
    ///
    /// Asks for the current one, and for the new one twice. The recovery key stays the same. Only
    /// works at a terminal, and doesn't use ENVBRO_PASSPHRASE. Copies of the vault from before still
    /// open with the old passphrase.
    Passphrase {
        /// Also replace the vault's key and the recovery key, and encrypt everything again. For when
        /// the passphrase or the recovery key has leaked
        #[arg(long)]
        new_key: bool,
    },
    /// Sets a new passphrase with the recovery key, if you forgot the old one
    ///
    /// Only works at a terminal, and asks for the recovery key there.
    Recover,
    /// Creates a recovery key, or replaces it
    ///
    /// It opens the vault if you forget the passphrase, and is shown only once. Asks for the
    /// passphrase, and only works at a terminal. If the old one has leaked, use `envbro passphrase
    /// --new-key` instead.
    RecoveryKey,
    /// The background process of `unlock`
    #[command(hide = true)]
    Keeper,
    /// Prints the guide for agents, or the help of a command
    Help {
        /// Command to print the help of, instead of the guide
        command: Option<OsString>,
        /// Print the guide as a SKILL.md file, for agents that support skills
        #[arg(long, conflicts_with = "command")]
        skill: bool,
    },
    /// Updates envbro to the latest release
    Update,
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
        // It would panic if nobody reads stderr.
        .log_internal_errors(false)
        .init();

    let args: Vec<_> = std::env::args_os().collect();
    let cli = match parse_args(args.clone()) {
        Ok(cli) => cli,
        Err(e) => {
            let command = secrets_command(&args).filter(|_| e.use_stderr());
            let command = command.unwrap_or_else(|| e.exit());
            passphrase::check_terminal()?;
            bail!(
                "Wrong arguments. Never type the passphrase or the recovery key as an argument: your \
                 shell remembers it, and other programs can see it. envbro asks for it. For the \
                 options, run `envbro help {command}`"
            );
        }
    };

    // Needs neither the vault nor the passphrase.
    if let Commands::Update = cli.command {
        return update::run().map(|()| ExitCode::SUCCESS);
    }

    // Before anything looks at the vault, which may not exist or be damaged.
    if let Commands::Help { command, skill } = cli.command {
        if let Some(command) = command {
            // Always an error, which is how clap returns the help.
            if let Err(e) = parse_args(["envbro".into(), command, "--help".into()]) {
                e.exit();
            }
        } else {
            commands::help(skill)?;
        }
        return Ok(ExitCode::SUCCESS);
    }

    // Neither has to know which vault it is.
    match cli.command {
        Commands::Setup { undo } => return keeper::setup(undo).map(|()| ExitCode::SUCCESS),
        Commands::Lock => return keeper::lock().map(|()| ExitCode::SUCCESS),
        Commands::Keeper => return keeper::run_background().map(|()| ExitCode::SUCCESS),
        Commands::Passphrase { .. } | Commands::Recover | Commands::RecoveryKey => {
            passphrase::check_terminal()?
        }
        _ => {}
    }
    // Before anybody types a passphrase.
    #[cfg(unix)]
    core_dumps::turn_off()?;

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
        tell(&format!("Warning: {notice}"));
    }

    // The passphrase of a new vault, if somebody has typed it.
    let mut typed = None;
    match cli.command {
        Commands::Find { words, json } => commands::find(
            commands::FindArgs {
                words: &words,
                json,
            },
            open_if_exists(&vault, Purpose::Find)?.as_ref(),
        ),
        Commands::Run { secret, command } => {
            let code = commands::run(
                commands::RunArgs {
                    project: &secret.project,
                    env: &secret.env,
                    command: &command,
                },
                open(&vault, Purpose::Use(secret.clone()))?,
            )?;
            return Ok(ExitCode::from(code));
        }
        Commands::Add {
            secret,
            key,
            info,
            force,
        } => {
            let args = commands::AddArgs {
                project: &secret.project,
                env: &secret.env,
                key: &key,
                info,
                force,
            };
            let value = match will_ask(&vault)? {
                true => commands::before_add(&args)?,
                false => None,
            };
            let purpose = Purpose::Add(secret.clone(), key.clone());
            let opened = open_if_exists(&vault, purpose)?;
            commands::add(args, value, opened, || create(&vault, &mut typed))
        }
        Commands::Describe { secret, key, info } => {
            let args = commands::DescribeArgs {
                project: &secret.project,
                env: &secret.env,
                key: &key,
                info,
            };
            if will_ask(&vault)? {
                commands::before_describe(&args)?;
            }
            let purpose = Purpose::Describe(secret.clone(), key.clone());
            commands::describe(args, &open(&vault, purpose)?)
        }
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
            &open(&vault, Purpose::Set(secret(&project, &env)))?,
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
            let args = commands::RegisterArgs {
                project: &project,
                env: &env,
                descriptions: describe.into_iter().collect(),
                force,
            };
            if will_ask(&vault)? {
                commands::before_register(&args, &env_file)?;
            }
            let secret = secret(&project, &env);
            let opened = open_if_exists(&vault, Purpose::Register { secret, force })?;
            commands::register(args, &env_file, opened, || create(&vault, &mut typed))
        }
        Commands::Rm {
            project,
            env,
            force,
        } => {
            let args = commands::RmArgs {
                project: &project,
                env: &env,
                force,
            };
            if will_ask(&vault)? {
                commands::before_remove(&args)?;
            }
            let secret = secret(&project, &env);
            commands::remove(args, &open(&vault, Purpose::Remove { secret, force })?)
        }
        Commands::List { project } => commands::list(
            commands::ListArgs {
                project: project.as_deref(),
            },
            open_if_exists(&vault, Purpose::Find)?.as_ref(),
        ),
        Commands::Show { project, env } => commands::show(
            commands::ShowArgs {
                project: &project,
                env: &env,
            },
            || open(&vault, Purpose::Show(secret(&project, &env))),
        ),
        Commands::Unlock { reuse_approval } => keeper::unlock(&vault, reuse_approval),
        Commands::Passphrase { new_key: false } => passphrase::change(&vault),
        Commands::Passphrase { new_key: true } => passphrase::change_with_new_key(&vault),
        Commands::Recover => passphrase::recover(&vault),
        Commands::RecoveryKey => passphrase::new_recovery_key(&vault),
        Commands::Update
        | Commands::Help { .. }
        | Commands::Setup { .. }
        | Commands::Lock
        | Commands::Keeper => {
            unreachable!("handled above")
        }
    }?;
    if let Some(passphrase) = typed {
        passphrase::offer_recovery_key(&vault, &passphrase);
    }
    Ok(ExitCode::SUCCESS)
}

/// Fails if the arguments are wrong, which includes names that aren't valid. The error is safe to
/// show at a terminal.
fn parse_args(args: impl IntoIterator<Item = OsString>) -> Result<Cli, clap::Error> {
    let args: Vec<_> = args.into_iter().collect();
    Cli::try_parse_from(&args).map_err(|e| {
        // clap's errors quote the arguments as they are. At a terminal, escape codes in them would
        // work, so the error to show is the one about the escaped arguments. It also gives away
        // characters that are invisible or look like others. Only a short option such as `-é` is
        // shown as `-\`, because clap reads those one character at a time.
        let escaped = args
            .iter()
            .map(|arg| arg.to_string_lossy().escape_default().to_string());
        Cli::try_parse_from(escaped)
            .err()
            // Escaping can't turn wrong arguments into good ones, but if it did, `e` isn't safe.
            .unwrap_or_else(|| Cli::command().error(e.kind(), "invalid arguments"))
    })
}

/// The command, if it asks for a passphrase or a recovery key that somebody may have typed as an
/// argument instead. An error must not quote that, as clap's do.
fn secrets_command(args: &[OsString]) -> Option<&str> {
    let command = args.get(1)?.to_str()?;
    ["passphrase", "recover", "recovery-key"]
        .contains(&command)
        .then_some(command)
}

fn secret(project: &Name, env: &Name) -> SecretName {
    SecretName {
        project: project.clone(),
        env: env.clone(),
    }
}

/// Whether [`open`] will ask the background process, and so the user. If that one has unlocked another
/// vault, it says so instead.
fn will_ask(vault: &Vault) -> Result<bool> {
    Ok(!has_passphrase() && vault.exists()? && keeper::is_running())
}

fn has_passphrase() -> bool {
    std::env::var_os("ENVBRO_PASSPHRASE").is_some()
}

/// With `ENVBRO_PASSPHRASE`, or else with the user's approval if the vault is unlocked, or else with
/// the passphrase that the user types.
fn open(vault: &Vault, purpose: Purpose) -> Result<OpenVault> {
    if !vault.exists()? {
        bail!("Environment not found");
    }
    if !has_passphrase() {
        if let Some(client) = keeper::connect(vault, &purpose)? {
            return Ok(OpenVault::InBackground(client));
        }
    }
    let passphrase = read_passphrase(false)?;
    let unlocked = vault
        .unlock(&passphrase)
        .map_err(|e| match has_passphrase() {
            true => e,
            false => passphrase::explain(e, vault, passphrase.expose_secret()),
        })?;
    Ok(OpenVault::Here(unlocked.into()))
}

fn open_if_exists(vault: &Vault, purpose: Purpose) -> Result<Option<OpenVault>> {
    vault.exists()?.then(|| open(vault, purpose)).transpose()
}

/// Leaves the passphrase in `typed`, unless it came from `ENVBRO_PASSPHRASE`.
fn create(vault: &Vault, typed: &mut Option<SecretString>) -> Result<OpenVault> {
    let passphrase = read_passphrase(true)?;
    let vault = vault.unlock_or_create(&passphrase)?;
    *typed = (!has_passphrase()).then_some(passphrase);
    Ok(OpenVault::Here(vault.into()))
}

/// A passphrase for a new vault is typed twice: from then on it is the only one that works.
fn read_passphrase(for_new_vault: bool) -> Result<SecretString> {
    match std::env::var("ENVBRO_PASSPHRASE") {
        Ok(passphrase) => return Ok(passphrase.into()),
        // `VarError` would show the passphrase.
        Err(VarError::NotUnicode(_)) => bail!("ENVBRO_PASSPHRASE is not valid UTF-8"),
        Err(VarError::NotPresent) => {}
    }
    // Where the question would go.
    if !std::io::stderr().is_terminal() {
        if !for_new_vault && keeper::is_set_up() {
            bail!(keeper::LOCKED);
        }
        bail!(
            "ENVBRO_PASSPHRASE is not set, and there is no terminal to ask for the passphrase at"
        );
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
