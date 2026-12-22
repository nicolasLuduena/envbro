//! The side of the commands: starts and ends the background process, and asks it.

use super::background::{is_visible, stop_running, Start, Started};
use super::wire::{receive, runtime_dir, send, send_line, socket_path, to_line};
use super::wire::{Access, Peer, Reply, Request, MAX_MESSAGE, PROTOCOL};
use super::{setup, wire, LOCKED};
use crate::access::{Purpose, Step};
use crate::escape::tell;
use crate::passphrase::explain;
use crate::vault::Vault;
use anyhow::{bail, Context, Result};
use serde::de::DeserializeOwned;
use std::cell::RefCell;
use std::fs;
use std::io::{stderr, BufReader, IsTerminal};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};

/// A vault that the background process has unlocked, and what the user has approved to do with it.
pub struct Client(RefCell<BufReader<UnixStream>>);

impl Client {
    pub fn ask<T: DeserializeOwned>(&self, step: &Step<'_>) -> Result<T> {
        self.exchange(step)
    }

    fn exchange<T: DeserializeOwned>(&self, message: &impl serde::Serialize) -> Result<T> {
        let mut socket = self.0.borrow_mut();
        // If the other end is closed, what it has said before that may still explain why.
        let _ = send_line(socket.get_ref(), &to_line(message)?);
        let reply = receive::<Reply<T>>(&mut socket, MAX_MESSAGE);
        // At the end there is nothing to read, or an error if it didn't read everything.
        let reply = reply.ok().flatten().context(LOCKED)?;
        Ok(reply?)
    }
}

fn reach() -> Result<UnixStream> {
    Ok(wire::connect(&socket_path()?)?)
}

/// Whether there is a background process to ask.
pub fn is_running() -> bool {
    reach().is_ok()
}

/// Waits until the user has approved it. `None` if this vault isn't unlocked.
pub fn connect(vault: &Vault, purpose: &Purpose) -> Result<Option<Client>> {
    let Ok(socket) = reach() else {
        return Ok(None);
    };
    if !Peer::of(&socket)?.is_me() {
        bail!("Another user's program is at {}", socket_path()?.display());
    }
    let client = Client(RefCell::new(BufReader::new(socket)));
    let access = client.exchange(&Request {
        protocol: PROTOCOL,
        root: fs::canonicalize(vault.root())?,
        purpose: purpose.clone(),
    })?;
    Ok(match access {
        Access::Approved => Some(client),
        Access::OtherVault => None,
    })
}

/// Reads the passphrase at the terminal, always. So whoever has only the environment or the files
/// can't unlock the vault, and can't change `reuse_minutes` either.
pub fn unlock(vault: &Vault, reuse_minutes: Option<u8>) -> Result<()> {
    if !setup::is_done() {
        bail!("envbro can't ask for your fingerprint yet. Run `envbro setup` first");
    }
    if !vault.exists()? {
        bail!("There is no vault yet. `envbro add` starts one");
    }
    if !stderr().is_terminal() {
        bail!("envbro unlock asks for the passphrase, so it only works at a terminal");
    }
    let passphrase = dialoguer::Password::new().with_prompt("Passphrase");
    let start = Start {
        root: fs::canonicalize(vault.root())?,
        passphrase: passphrase.interact()?,
        reuse_minutes,
    };

    // This file, even if an update has replaced it by now.
    let mut background = Command::new("/proc/self/exe")
        .arg0("envbro")
        .arg("keeper")
        .current_dir("/")
        .env_remove("ENVBRO_PASSPHRASE")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .context("Failed to start the background process")?;
    // If it has ended, there is no answer either.
    let _ = background.stdin.take().map(|stdin| send(stdin, &start));
    let answer = background.stdout.take().context("No answer")?;
    let answer = receive::<Reply<Started>>(&mut BufReader::new(answer), MAX_MESSAGE);
    let started = match answer.ok().flatten() {
        Some(Ok(started)) => started,
        failed => {
            background.wait()?;
            if let Some(Err(error)) = failed {
                return Err(explain(error.into(), vault, &start.passphrase));
            }
            bail!("The background process ended before the vault was unlocked. Try again");
        }
    };
    drop(start);
    let is_visible = is_visible(background.id());
    if !matches!(is_visible, Ok(true)) {
        // Something may have locked the vault already.
        let has_ended = background.try_wait()?.is_some();
        background.kill()?;
        background.wait()?;
        if has_ended {
            bail!("The vault was locked again right away");
        }
        is_visible.context("The vault is locked again, because `envbro lock` wouldn't work")?;
        bail!(
            "The vault is locked again, because `envbro lock` wouldn't work: /proc hides the \
             background process here. That is what its option hidepid does"
        );
    }

    tell(
        "The vault is unlocked until the screen locks, the machine sleeps, you log out or you run \
         `envbro lock`. envbro asks for your approval when something needs it.",
    );
    if let Some(minutes) = reuse_minutes {
        tell(&format!(
            "After you approve the use of a secret, any command can use that secret for {minutes} \
             min without asking."
        ));
    }
    if !started.watches_compositor {
        tell(
            "Warning: envbro may not notice when the screen locks. It only does if the lock screen \
             tells logind, which not every one does. To be sure, let yours run `envbro lock`.",
        );
    }
    if std::env::var_os("ENVBRO_PASSPHRASE").is_some() {
        tell(
            "Warning: ENVBRO_PASSPHRASE is set here. Commands that have it use it and don't ask \
             for your approval.",
        );
    }
    Ok(())
}

/// When this returns, the key is gone.
pub fn lock() -> Result<()> {
    if stop_running()? {
        tell("The vault is locked");
    } else {
        tell(&format!(
            "Nothing to lock: there is no background process for {} (XDG_RUNTIME_DIR)",
            runtime_dir()?.display()
        ));
    }
    Ok(())
}
