//! `envbro setup`: tells polkit what envbro asks for, which only root can do.

use super::background::stop_running;
use super::test_setting;
use crate::escape::tell;
use crate::prompt;
use anyhow::{bail, Context, Result};
use dialoguer::{theme::ColorfulTheme, Confirm};
use rustix::process::getuid;
use std::io::{stderr, stdin, IsTerminal, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};

/// One for each user, because the policy names the user whose processes may ask.
fn name() -> String {
    format!("io.github.nicolasluduena.envbro.u{}", getuid().as_raw())
}

/// What polkit calls a request of envbro.
pub fn action_id() -> String {
    format!("{}.approve", name())
}

/// The only file that setup installs. It is the same for every version of envbro, so an update
/// doesn't need another setup.
fn policy_path() -> PathBuf {
    let dir = test_setting("ENVBRO_TEST_POLICY_DIR");
    let dir = dir.unwrap_or("/usr/share/polkit-1/actions".into());
    PathBuf::from(dir).join(format!("{}.policy", name()))
}

pub fn is_done() -> bool {
    policy_path().exists()
}

/// Without the owner, polkit would let only root choose what the prompt says. `auth_self` asks every
/// time, and envbro itself remembers what may be used for longer.
fn policy() -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE policyconfig PUBLIC "-//freedesktop//DTD PolicyKit Policy Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/PolicyKit/1/policyconfig.dtd">
<!-- Installed by `envbro setup`, which can also undo it. -->
<policyconfig>
  <vendor>envbro</vendor>
  <action id="{id}">
    <description>Use the secrets in the envbro vault</description>
    <message>envbro wants to use the vault</message>
    <defaults>
      <allow_any>auth_self</allow_any>
      <allow_inactive>auth_self</allow_inactive>
      <allow_active>auth_self</allow_active>
    </defaults>
    <annotate key="org.freedesktop.policykit.owner">unix-user:{uid}</annotate>
  </action>
</policyconfig>
"#,
        id = action_id(),
        uid = getuid().as_raw(),
    )
}

/// Runs system tools with sudo and never envbro itself: other processes of the user may be able to
/// change that file.
pub fn run(undo: bool) -> Result<()> {
    if getuid().is_root() && std::env::var_os("SUDO_UID").is_some() {
        bail!("Run this without sudo, as the user whose vault it is. It runs sudo itself");
    }
    if !stdin().is_terminal() || !stderr().is_terminal() {
        bail!(
            "envbro setup changes the system, so it only works at a terminal, where it asks first"
        );
    }
    let path = policy_path();
    let file = path.to_str().context("The path of the policy isn't text")?;
    let policy = policy();
    let args = if undo {
        if !is_done() {
            tell("There is nothing to undo");
            return Ok(());
        }
        tell(&format!("This removes what `envbro setup` has installed, and locks the vault:\n\n  sudo rm -f {file}\n"));
        vec!["rm", "-f", file]
    } else {
        if std::fs::read_to_string(&path).is_ok_and(|installed| installed == policy) {
            tell("This is already done. To unlock the vault, run `envbro unlock`");
            return Ok(());
        }
        tell(&format!(
            "This lets envbro ask for your fingerprint, or your login password, before it uses the \
             vault. For that, polkit needs one file, which only root can write:\n\n{policy}\n  \
             sudo install -m 644 /dev/stdin {file}\n\n`envbro setup --undo` removes it again.\n"
        ));
        vec!["install", "-m", "644", "/dev/stdin", file]
    };
    // The answer needs an Enter, which would otherwise go to sudo.
    let agreed = prompt::ask("", || {
        Confirm::with_theme(&ColorfulTheme::default())
            .with_prompt("Run this command?")
            .default(false)
            .wait_for_newline(true)
            .interact()
    })?;
    if !agreed {
        tell("Nothing was changed");
        return Ok(());
    }

    let mut sudo = Command::new("sudo")
        .args(args)
        .stdin(Stdio::piped())
        .spawn()
        .context("Failed to run sudo")?;
    if !undo {
        // Fails if sudo does, and then the status says so.
        let _ = sudo
            .stdin
            .take()
            .map(|mut stdin| stdin.write_all(policy.as_bytes()));
    }
    let status = sudo.wait()?;
    if !status.success() {
        bail!("sudo failed ({status}), so nothing was changed");
    }
    if undo {
        stop_running()?;
        tell("Done. envbro needs the passphrase again");
    } else {
        tell("Done. To unlock the vault, run `envbro unlock`");
    }
    Ok(())
}
