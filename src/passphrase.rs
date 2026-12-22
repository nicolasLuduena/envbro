//! The commands that change who can open the vault. They are for a person at a terminal, who types
//! what opens it now and what will.
//!
//! None of them asks the background process of `envbro unlock`, or takes the passphrase from
//! `ENVBRO_PASSPHRASE`: whoever has only those can use the vault, but not take it over.

use crate::commands::confirm;
use crate::escape::tell;
use crate::keeper;
use crate::recovery::RecoveryKey;
use crate::security::Secret;
use crate::vault::{UnlockedVault, Vault, NO_RECOVERY_KEY};
use anyhow::{bail, Context, Result};
use dialoguer::{Input, Password};
use secrecy::SecretString;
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

/// `envbro passphrase`
pub fn change(vault: &Vault) -> Result<()> {
    let unlocked = unlock(vault)?;
    unlocked.check_changeable()?;
    let new = ask_new_passphrase()?;
    unlocked.change_passphrase(&new)?;

    tell("The passphrase is changed, and the old one doesn't open the vault any more.");
    if unlocked.has_recovery_key() {
        tell("The recovery key stays the same.");
    } else if unlocked.may_have_recovery_key() {
        tell(
            "Warning: something other than envbro has changed what vault.json says about the \
             recovery key. So the recovery key doesn't open the vault any more, if there was one. \
             Run `envbro recovery-key` to create a new one.",
        );
    }
    after_new_passphrase()
}

/// `envbro passphrase --new-key`
pub fn change_with_new_key(vault: &Vault) -> Result<()> {
    let unlocked = unlock(vault)?;
    // Before the user answers questions for nothing.
    unlocked.check_readable()?;
    let had_recovery_key = unlocked.may_have_recovery_key();
    let new = ask_new_passphrase()?;
    let recovery_key = if had_recovery_key {
        tell("\nThe vault also gets a new recovery key. Until it is saved, the old one works.");
        Some(create_recovery_key()?)
    } else if confirm(OFFER)? {
        Some(create_recovery_key()?)
    } else {
        None
    };
    unlocked.change_vault_key(&new, recovery_key.as_ref())?;

    tell(match (&recovery_key, had_recovery_key) {
        (Some(_), true) => {
            "Everything is encrypted with a new key. Only the new passphrase and the new recovery \
             key open the vault now."
        }
        (Some(_), false) => {
            "Everything is encrypted with a new key. Only the new passphrase and the recovery key \
             open the vault now."
        }
        (None, _) => {
            "Everything is encrypted with a new key. Only the new passphrase opens the vault now."
        }
    });
    tell(
        "\nThis doesn't help with what is already out there:\n\
         - Copies of the vault from before, such as backups, still open with the old passphrase and \
         the old recovery key. Delete those you don't need.\n\
         - If somebody may have opened the vault or a copy, the secrets in it have leaked. Replace \
         them where they were issued.\n",
    );
    after_new_passphrase()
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
    let new = ask_new_passphrase()?;
    unlocked.change_passphrase(&new)?;

    tell(
        "The vault has a new passphrase, and the old one doesn't open it any more. The recovery key \
         stays the same.",
    );
    after_new_passphrase()
}

/// `envbro recovery-key`
pub fn new_recovery_key(vault: &Vault) -> Result<()> {
    check_exists(vault)?;
    let passphrase = ask_passphrase()?;
    let unlocked = vault.unlock(&passphrase)?;
    unlocked.check_changeable()?;
    let had_one = unlocked.may_have_recovery_key();
    if had_one
        && !confirm("This vault has a recovery key already. Replace it, so that it stops working?")?
    {
        tell("Nothing was changed");
        return Ok(());
    }
    save_new_recovery_key(&unlocked, &passphrase)?;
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
        if !vault.may_have_recovery_key()? && confirm(OFFER)? {
            save_new_recovery_key(&vault.unlock(passphrase)?, passphrase)?;
        }
        anyhow::Ok(())
    };
    if let Err(e) = offer() {
        tell(&format!(
            "Warning: the vault has no recovery key. Run `envbro recovery-key` to create one. {e:#}"
        ));
    }
}

const OFFER: &str = "Create a recovery key, which opens the vault if you forget the passphrase?";

fn save_new_recovery_key(unlocked: &UnlockedVault, passphrase: &SecretString) -> Result<()> {
    let recovery_key = create_recovery_key()?;
    unlocked.change_recovery_key(passphrase, &recovery_key)?;
    tell("The recovery key is saved. If you forget the passphrase, run `envbro recover`.");
    Ok(())
}

/// Shows it, and returns once the user has typed a part of it. Only then may it be saved: until
/// then, nobody might have it, and an old one has to go on working.
fn create_recovery_key() -> Result<RecoveryKey> {
    let recovery_key = RecoveryKey::generate();
    tell(
        "\nThis is the recovery key. Write it down or put it into a password manager. envbro won't \
         show it again, and whoever has it can open the vault:\n",
    );
    // stderr is a terminal. Nothing in between may keep a copy, as `format!` or a log would.
    let shown = recovery_key.grouped();
    let mut terminal = stderr().lock();
    [b"    ", shown.as_bytes(), b"\n\n"]
        .iter()
        .try_for_each(|part| terminal.write_all(part))
        .context("Failed to show the recovery key, so nothing was changed")?;
    drop(terminal);
    loop {
        let typed: String = Input::new()
            .with_prompt("Type the last group of it to save it")
            .allow_empty(true)
            .report(false)
            .interact_text()?;
        let typed = Zeroizing::new(typed);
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

fn unlock(vault: &Vault) -> Result<UnlockedVault> {
    check_exists(vault)?;
    vault.unlock(&ask_passphrase()?)
}

fn ask_passphrase() -> Result<SecretString> {
    let prompt = Password::new().with_prompt("Current passphrase");
    Ok(prompt.interact()?.into())
}

/// Never an empty one: the prompt asks again.
fn ask_new_passphrase() -> Result<SecretString> {
    let prompt = Password::new()
        .with_prompt("New passphrase")
        .with_confirmation("Repeat the passphrase", "The passphrases don't match");
    Ok(prompt.interact()?.into())
}

/// Locks what was unlocked with the old passphrase, and says what else needs the new one.
fn after_new_passphrase() -> Result<()> {
    if std::env::var_os("ENVBRO_PASSPHRASE").is_some() {
        tell(
            "ENVBRO_PASSPHRASE is set here. From now on it needs the new passphrase, here and \
             wherever else you set it.",
        );
    }
    match keeper::stop_running() {
        Ok(true) => tell("The vault is locked. To unlock it again, run `envbro unlock`."),
        Ok(false) => {}
        // Then there never was anything to lock. It fails without a desktop session, for example.
        Err(_) if !keeper::is_set_up() => {}
        Err(e) => return Err(e.context(
            "The passphrase is changed, but the background process of `envbro unlock` may still \
                 have the vault's key. To end it, run `envbro lock` where you ran `envbro unlock`, \
                 or log out",
        )),
    }
    Ok(())
}
