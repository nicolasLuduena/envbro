//! The commands that change who can open the vault. They are for a person at a terminal, who types
//! what opens it now and what will.
//!
//! None of them asks the background process of `envbro unlock`, so an approval isn't enough to take
//! the vault over. Nor do they take the passphrase from `ENVBRO_PASSPHRASE`. But whoever has that can
//! type it at a terminal of their own.

use crate::escape::tell;
use crate::keeper;
use crate::prompt;
use crate::recovery::RecoveryKey;
use crate::security::{Secret, WRONG_PASSPHRASE};
use crate::vault::{UnlockedVault, Vault, NO_RECOVERY_KEY};
use anyhow::{anyhow, bail, Context, Error, Result};
use dialoguer::{Input, Password};
use secrecy::{ExposeSecret, SecretString};
use std::io::{stderr, stdin, IsTerminal, Write};
use zeroize::Zeroizing;

/// To call before anything else. stdout doesn't matter, because nothing is printed there.
pub fn check_terminal() -> Result<()> {
    if !stdin().is_terminal() || !stderr().is_terminal() {
        bail!(
            "This command is for the user of the vault, who has to type the passphrase or the \
             recovery key. So it only works at a terminal"
        );
    }
    Ok(())
}

/// Adds what helps somebody who has typed this passphrase, and maybe forgot the right one, to the
/// error of a vault that didn't open.
pub fn explain(e: Error, vault: &Vault, typed: &str) -> Error {
    if e.to_string() != WRONG_PASSPHRASE {
        return e;
    }
    if RecoveryKey::parse(typed).is_ok() {
        return anyhow!(
            "Wrong passphrase: this is a recovery key, which goes into `envbro recover`"
        );
    }
    match vault.may_have_recovery_key() {
        Ok(true) => anyhow!("{WRONG_PASSPHRASE}. Forgot it? Run `envbro recover`"),
        _ => e,
    }
}

/// `envbro passphrase`
pub fn change(vault: &Vault) -> Result<()> {
    let (unlocked, _) = unlock(vault)?;
    unlocked.check_changeable()?;
    let keeps_recovery_key = unlocked.has_recovery_key();
    if !unlocked.may_have_recovery_key() {
        tell(&format!(
            "{NO_RECOVERY_KEY}. `envbro recovery-key` creates one."
        ));
    } else if !keeps_recovery_key {
        tell(
            "Warning: something other than envbro has changed what vault.json says about the \
             recovery key. If you go on, a recovery key that you have stops working. Then create a \
             new one with `envbro recovery-key`.",
        );
    }
    let new = ask_other_passphrase(&unlocked)?;
    unlocked.change_passphrase(&new)?;

    tell("The passphrase is changed, and the old one doesn't open the vault any more.");
    if keeps_recovery_key {
        tell("The recovery key stays the same.");
    }
    tell_about_variable();
    lock("The passphrase is changed")
}

/// `envbro passphrase --new-key`
pub fn change_with_new_key(vault: &Vault) -> Result<()> {
    const IF_ENDED: &str = "Nothing is changed. The old passphrase still opens the vault.";

    let (unlocked, current) = unlock(vault)?;
    // Before the user answers questions for nothing.
    unlocked.check_readable()?;
    let had_recovery_key = unlocked.may_have_recovery_key();
    let new = ask_new_passphrase()?;
    // Fine if only the recovery key has leaked.
    let stays = new.expose_secret() == current.expose_secret();
    // The user may take what follows for something that can be skipped.
    tell(match had_recovery_key {
        true => {
            "\nNothing is changed yet. The old passphrase and recovery key work until you have \
             saved a new recovery key."
        }
        false => "\nNothing is changed yet. The old passphrase works until you have answered this.",
    });
    let recovery_key = if had_recovery_key || prompt::confirm(OFFER, IF_ENDED)? {
        Some(create_recovery_key(IF_ENDED)?)
    } else {
        None
    };
    unlocked.change_vault_key(&new, recovery_key.as_ref())?;

    let passphrase = if stays {
        "passphrase"
    } else {
        "new passphrase"
    };
    let opens = match (&recovery_key, had_recovery_key) {
        (Some(_), true) => format!("Only the {passphrase} and the new recovery key open"),
        (Some(_), false) => format!("Only the {passphrase} and the recovery key open"),
        (None, _) => format!("Only the {passphrase} opens"),
    };
    tell(&format!(
        "Everything is encrypted with a new key. {opens} the vault now."
    ));
    if recovery_key.is_none() {
        tell(CREATE_LATER);
    }
    let passphrase = if stays { "this" } else { "the old" };
    let or_key = if had_recovery_key {
        " and the old recovery key"
    } else {
        ""
    };
    tell(&format!(
        "\nThis doesn't help with what is already out there:\n\
         - Copies of the vault from before, such as backups, still open with {passphrase} \
         passphrase{or_key}. Delete those you don't need.\n\
         - If somebody may have opened the vault or a copy, the secrets in it have leaked. Replace \
         them where they were issued.\n",
    ));
    if !stays {
        tell_about_variable();
    }
    lock("The vault has a new key")
}

/// `envbro recover`
pub fn recover(vault: &Vault) -> Result<()> {
    check_exists(vault)?;
    if !vault.may_have_recovery_key()? {
        bail!(NO_RECOVERY_KEY);
    }
    let typed = Password::new().with_prompt("Recovery key").interact()?;
    // Before anything looks at the vault, and before the slow part.
    let recovery_key = RecoveryKey::parse(&Zeroizing::new(typed))?;
    let unlocked = vault.unlock_with(Secret::RecoveryKey(&recovery_key))?;
    unlocked.check_changeable()?;
    let new = ask_other_passphrase(&unlocked)?;
    unlocked.change_passphrase(&new)?;

    tell(
        "The vault has a new passphrase, and the old one doesn't open it any more. The recovery key \
         stays the same.",
    );
    tell_about_variable();
    lock("The passphrase is changed")
}

/// `envbro recovery-key`
pub fn new_recovery_key(vault: &Vault) -> Result<()> {
    const IF_ENDED: &str = "Nothing is changed.";

    let (unlocked, _) = unlock(vault)?;
    unlocked.check_changeable()?;
    let had_one = unlocked.may_have_recovery_key();
    if had_one
        && !prompt::confirm(
            "This vault has a recovery key already. Replace it, so that it stops working?",
            IF_ENDED,
        )?
    {
        tell("Nothing was changed");
        return Ok(());
    }
    save_new_recovery_key(&unlocked, IF_ENDED)?;
    if had_one {
        tell(
            "The old one doesn't open the vault any more, but still opens copies from before. If \
             somebody else may have it, run `envbro passphrase --new-key`.",
        );
    }
    Ok(())
}

/// For a person who has just created the vault with this passphrase. What they wanted to do is done, so
/// a failure is only a warning.
pub fn offer_recovery_key(vault: &Vault, passphrase: &SecretString) {
    let offer = || {
        // Another process may have been faster to create the vault.
        if vault.may_have_recovery_key()? {
            return Ok(());
        }
        if !prompt::confirm(OFFER, CREATE_LATER)? {
            tell(CREATE_LATER);
            return Ok(());
        }
        save_new_recovery_key(&vault.unlock(passphrase)?, CREATE_LATER)
    };
    if let Err(e) = offer() {
        tell(&format!(
            "Warning: the vault has no recovery key. Run `envbro recovery-key` to create one. {e:#}"
        ));
    }
}

const OFFER: &str = "Create a recovery key, which opens the vault if you forget the passphrase?";
const CREATE_LATER: &str = "To create a recovery key later, run `envbro recovery-key`.";

fn save_new_recovery_key(unlocked: &UnlockedVault, if_ended: &str) -> Result<()> {
    let recovery_key = create_recovery_key(if_ended)?;
    unlocked.change_recovery_key(&recovery_key)?;
    tell("The recovery key is saved. If you forget the passphrase, run `envbro recover`.");
    Ok(())
}

/// Shows it, and returns once the user has typed a part of it. Only then may it be saved: until
/// then, nobody might have it, and an old one has to go on working. `if_ended` is for a user who
/// presses Ctrl-C instead.
fn create_recovery_key(if_ended: &str) -> Result<RecoveryKey> {
    let recovery_key = RecoveryKey::generate();
    tell(
        "\nThis is the recovery key. Write it down or put it into a password manager. envbro won't \
         show it again, and whoever has it can open the vault. It stays on the screen until you \
         clear it:\n",
    );
    // stderr is a terminal. Nothing in between may keep a copy, as `format!` or a log would.
    let shown = recovery_key.grouped();
    let mut terminal = stderr().lock();
    [b"    ", shown.as_bytes(), b"\n\n"]
        .iter()
        .try_for_each(|part| terminal.write_all(part))
        .context("Failed to show the recovery key, so nothing was changed")?;
    drop(terminal);
    let if_ended = format!("This recovery key isn't saved, so it doesn't work. {if_ended}");
    loop {
        let typed: String = prompt::ask(&if_ended, || {
            Input::new()
                .with_prompt("Type the last group of it to save it")
                .allow_empty(true)
                .report(false)
                .interact_text()
        })?;
        let typed = Zeroizing::new(typed);
        // Such as an Enter after the `y` for the question before.
        if typed.trim().is_empty() {
            continue;
        }
        if typed.trim().eq_ignore_ascii_case(recovery_key.last_group()) {
            return Ok(recovery_key);
        }
        tell("That isn't the last group. The recovery key isn't saved yet.");
    }
}

fn check_exists(vault: &Vault) -> Result<()> {
    if !vault.exists()? {
        bail!("There is no vault yet. `envbro add` starts one");
    }
    Ok(())
}

/// Returns also the passphrase that the user has typed.
fn unlock(vault: &Vault) -> Result<(UnlockedVault, SecretString)> {
    check_exists(vault)?;
    let prompt = Password::new().with_prompt("Current passphrase");
    let typed = SecretString::from(prompt.interact()?);
    let unlocked = vault.unlock(&typed);
    let unlocked = unlocked.map_err(|e| explain(e, vault, typed.expose_secret()))?;
    Ok((unlocked, typed))
}

/// Never an empty one: the prompt asks again.
fn ask_new_passphrase() -> Result<SecretString> {
    let prompt = Password::new()
        .with_prompt("New passphrase")
        .with_confirmation("Repeat the passphrase", "The passphrases don't match");
    Ok(prompt.interact()?.into())
}

/// Fails if it is the one that the vault has.
fn ask_other_passphrase(unlocked: &UnlockedVault) -> Result<SecretString> {
    let new = ask_new_passphrase()?;
    if unlocked.has_passphrase(&new) {
        bail!("This is the vault's passphrase already, so nothing was changed");
    }
    Ok(new)
}

/// Says what else needs the new passphrase.
fn tell_about_variable() {
    if std::env::var_os("ENVBRO_PASSPHRASE").is_some() {
        tell(
            "ENVBRO_PASSPHRASE is set here. From now on it needs the new passphrase, here and \
             wherever else you set it.",
        );
    }
}

/// Ends the background process, which has unlocked the vault as it was before. `done` is what an error
/// has to start with.
fn lock(done: &str) -> Result<()> {
    match keeper::stop_running() {
        Ok(true) => tell("The vault is locked. To unlock it again, run `envbro unlock`."),
        Ok(false) => {}
        // Then there never was anything to lock. It fails without a desktop session, for example.
        Err(_) if !keeper::is_set_up() => {}
        Err(e) => {
            return Err(e.context(format!(
                "{done}, but the background process of `envbro unlock` may still have the vault's \
                 key. To end it, run `envbro lock` where you ran `envbro unlock`, or log out"
            )))
        }
    }
    Ok(())
}
