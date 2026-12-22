//! Asks the user through polkit, and remembers what they have approved.

use super::{minute, test_setting};
use crate::access::Purpose;
use crate::escape::escape;
use crate::name::SecretName;
use anyhow::{bail, Context, Result};
use std::collections::HashMap;
use std::fs::File;
use std::io::Read;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::{channel, RecvTimeoutError};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};
use zbus::blocking::{connection, Connection};
use zbus::zvariant::Value;

/// In minutes.
const FIND_FOR: u32 = 10;
/// In minutes. A person may have to answer questions before the change is stored.
const CHANGE_WITHIN: u32 = 10;
/// Reading comes right after the approval.
const READ_WITHIN: Duration = Duration::from_secs(10);
/// So that a finger that is still on the reader doesn't approve the next request too.
const BETWEEN_PROMPTS: Duration = Duration::from_secs(1);
/// Of the command in a prompt, in characters. Desktops may show the prompt on a single line.
const MAX_COMMAND: usize = 80;
const MAX_KEY: usize = 40;

/// The bus of the system. Not from the environment, or an agent could offer another one that says
/// yes to everything.
pub fn connect_to_bus() -> Result<Connection> {
    let address = test_setting("ENVBRO_TEST_SYSTEM_BUS")
        .unwrap_or("unix:path=/var/run/dbus/system_bus_socket".into());
    connection::Builder::address(address.as_str())
        // Longer than a prompt may take.
        .map(|builder| builder.method_timeout(minute() + Duration::from_secs(10)))
        .and_then(|builder| builder.build())
        .context("Can't reach the system bus, which polkit and logind need")
}

pub struct Approvals {
    bus: Connection,
    /// How long an approval to use a secret lasts, in minutes.
    reuse: Option<u8>,
    find_until: Mutex<Option<Instant>>,
    use_until: Mutex<HashMap<SecretName, Instant>>,
    /// Held while the user is asked. Has when the last prompt was approved.
    prompt: Mutex<Option<Instant>>,
}

impl Approvals {
    pub fn new(bus: Connection, reuse: Option<u8>) -> Self {
        Self {
            bus,
            reuse,
            find_until: Mutex::default(),
            use_until: Mutex::default(),
            prompt: Mutex::default(),
        }
    }

    /// Fails unless the user approves this now or has done so before. Returns until when the
    /// client may do it. Gives up when the client `is_gone`.
    pub fn get(
        &self,
        purpose: &Purpose,
        client: u32,
        is_gone: impl Fn() -> bool,
    ) -> Result<Instant> {
        if let Some(until) = self.earlier(purpose) {
            return Ok(until);
        }
        let mut last = self.prompt.lock().unwrap();
        // Somebody else may have waited for the same.
        if let Some(until) = self.earlier(purpose) {
            return Ok(until);
        }
        if let Some(last) = *last {
            thread::sleep(BETWEEN_PROMPTS.saturating_sub(last.elapsed()));
        }
        if is_gone() {
            bail!("The command that asked has ended");
        }
        let details = prompt(purpose, &command_of(client)?, self.reuse);
        self.ask(&details, is_gone)?;
        let now = Instant::now();
        *last = Some(now);

        Ok(match purpose {
            Purpose::Find => {
                let until = now + minute() * FIND_FOR;
                *self.find_until.lock().unwrap() = Some(until);
                until
            }
            Purpose::Use(secret) => {
                if let Some(minutes) = self.reuse {
                    let until = now + minute() * minutes.into();
                    let mut approved = self.use_until.lock().unwrap();
                    approved.insert(secret.clone(), until);
                }
                now + READ_WITHIN
            }
            Purpose::Show(_) | Purpose::Set(_) => now + READ_WITHIN,
            Purpose::Add(..)
            | Purpose::Describe(..)
            | Purpose::Register { .. }
            | Purpose::Remove { .. } => now + minute() * CHANGE_WITHIN,
        })
    }

    /// What an earlier approval still allows. Only finding and using are ever approved for longer.
    fn earlier(&self, purpose: &Purpose) -> Option<Instant> {
        let now = Instant::now();
        match purpose {
            Purpose::Find => (*self.find_until.lock().unwrap()).filter(|until| *until > now),
            Purpose::Use(secret) => {
                let approved = self.use_until.lock().unwrap();
                let until = approved.get(secret).filter(|until| **until > now);
                until.map(|_| now + READ_WITHIN)
            }
            _ => None,
        }
    }

    fn ask(&self, details: &Details, is_gone: impl Fn() -> bool) -> Result<()> {
        // Without the user first. If polkit says yes to that, a rule on this machine lets any
        // process through, so its answer says nothing about the user.
        match check(&self.bus, details, None)? {
            Answer::Approved => bail!(
                "polkit allows this without asking the user, so envbro doesn't take it as an \
                 approval. Remove the rule for it in /etc/polkit-1/rules.d"
            ),
            Answer::Refused => bail!("polkit doesn't let the user approve this"),
            Answer::Declined | Answer::NotAsked => {}
        }

        static PROMPTS: AtomicU32 = AtomicU32::new(0);
        let id = format!("envbro-{}", PROMPTS.fetch_add(1, Ordering::Relaxed));
        let (sender, answer) = channel();
        {
            let (bus, details, id) = (self.bus.clone(), details.clone(), id.clone());
            thread::spawn(move || sender.send(check(&bus, &details, Some(&id))));
        }
        let until = Instant::now() + minute();
        let error = loop {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break "Nobody answered the prompt within a minute";
            }
            if is_gone() {
                break "The command that asked has ended";
            }
            match answer.recv_timeout(left.min(Duration::from_millis(100))) {
                Ok(answer) => match answer? {
                    Answer::Approved => return Ok(()),
                    Answer::Declined => bail!("The user declined the request"),
                    Answer::Refused => bail!(
                        "The request was not approved, for example after a wrong finger or password"
                    ),
                    Answer::NotAsked => bail!(
                        "There is no polkit agent to ask the user with. Only a desktop session has \
                         one. Without it, envbro needs ENVBRO_PASSPHRASE"
                    ),
                },
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => bail!("Failed to ask the user"),
            }
        };
        // From here on it is too late for an approval. This takes the prompt off the screen, which
        // has to happen before the next one.
        let cancelled = call(&self.bus, "CancelCheckAuthorization", &id);
        if cancelled.is_ok() {
            let _ = answer.recv_timeout(Duration::from_secs(5));
        }
        bail!(error)
    }
}

/// What a request to polkit is about, by name.
type Details = HashMap<&'static str, String>;

enum Answer {
    Approved,
    Declined,
    /// A wrong finger or password, or a rule against it.
    Refused,
    /// The user would have to approve, but wasn't asked.
    NotAsked,
}

/// Asks the user if there is an `id`, by which the prompt can be cancelled.
fn check(bus: &Connection, details: &Details, id: Option<&str>) -> Result<Answer> {
    const ALLOW_USER_INTERACTION: u32 = 1;
    let name = bus.unique_name().context("No name on the bus")?;
    // The background process itself, because it is the one that polkit has to give an answer, and
    // the user's session is where the prompt has to appear.
    let subject = HashMap::from([("name", Value::from(name.as_str()))]);
    let flags = if id.is_some() {
        ALLOW_USER_INTERACTION
    } else {
        0
    };
    let request = (
        ("system-bus-name", subject),
        super::setup::action_id(),
        details,
        flags,
        id.unwrap_or_default(),
    );
    let reply = call(bus, "CheckAuthorization", &request)?;
    let body = reply.body();
    let ((is_authorized, is_challenge, details),): ((bool, bool, HashMap<String, String>),) =
        body.deserialize()?;
    Ok(if is_authorized {
        Answer::Approved
    } else if is_challenge {
        Answer::NotAsked
    } else if details.contains_key("polkit.dismissed") {
        Answer::Declined
    } else {
        Answer::Refused
    })
}

fn call(
    bus: &Connection,
    method: &str,
    body: &(impl serde::Serialize + zbus::zvariant::DynamicType),
) -> Result<zbus::Message> {
    let reply = bus.call_method(
        Some("org.freedesktop.PolicyKit1"),
        "/org/freedesktop/PolicyKit1/Authority",
        Some("org.freedesktop.PolicyKit1.Authority"),
        method,
        body,
    );
    reply.map_err(|e| {
        let unregistered = matches!(
            &e,
            zbus::Error::MethodError(_, Some(text), _) if text.contains("is not registered")
        );
        anyhow::Error::new(e).context(if unregistered {
            "polkit doesn't know envbro. The user has to run `envbro setup` in a terminal"
        } else {
            "Failed to ask the user through polkit"
        })
    })
}

/// The details of a request to polkit, which puts the others into the message. It does that once,
/// so nothing in their values is replaced in turn.
///
/// The name of the secret comes before anything that others choose the length of.
fn prompt(purpose: &Purpose, command: &str, reuse: Option<u8>) -> Details {
    use Purpose::*;
    let message = match purpose {
        Find => "find secrets by name and description for $(minutes) min",
        Use(_) if reuse.is_some() => "use $(secret) for $(minutes) min",
        Use(_) => "use $(secret)",
        Show(_) => "show the values of $(secret)",
        Set(_) => "write the values of $(secret) to a file",
        Add(..) => "change $(secret), setting $(key)",
        Describe(..) => "change $(secret), describing $(key)",
        Register { force: true, .. } => "overwrite $(secret)",
        Register { force: false, .. } => "read and overwrite $(secret)",
        Remove { force: true, .. } => "remove $(secret)",
        Remove { force: false, .. } => "read and remove $(secret)",
    };
    let mut details = HashMap::from([
        (
            "polkit.message",
            format!("envbro: {message}, for: $(command)"),
        ),
        ("command", shorten(command, MAX_COMMAND)),
    ]);
    match purpose {
        Find => {}
        Use(secret)
        | Show(secret)
        | Set(secret)
        | Add(secret, _)
        | Describe(secret, _)
        | Register { secret, .. }
        | Remove { secret, .. } => {
            details.insert("secret", secret.to_string());
        }
    }
    if let Add(_, key) | Describe(_, key) = purpose {
        details.insert("key", shorten(key, MAX_KEY));
    }
    let minutes = match purpose {
        Find => Some(FIND_FOR),
        _ => reuse.map(u32::from),
    };
    if let Some(minutes) = minutes {
        details.insert("minutes", minutes.to_string());
    }
    details
}

/// The command line of the process that asks. For `envbro run` only the command to run, which is
/// what gets the secret.
///
/// Any program can choose what its command line looks like, so this is information, and no proof.
fn command_of(pid: u32) -> Result<String> {
    let mut line = vec![];
    File::open(format!("/proc/{pid}/cmdline"))
        .and_then(|file| file.take(64 * 1024).read_to_end(&mut line))
        .context("Can't tell which command asks")?;
    let line = String::from_utf8_lossy(&line);
    let command = command_text(&line);
    if command.is_empty() {
        bail!("Can't tell which command asks");
    }
    Ok(command)
}

/// `line` has a NUL after each argument.
fn command_text(line: &str) -> String {
    let args: Vec<_> = line.split_terminator('\0').collect();
    if let [_, "run", rest @ ..] = &args[..] {
        if let Some(at) = rest.iter().position(|arg| *arg == "--") {
            return clean(&rest[at + 1..].join(" "));
        }
    }
    let mut args = args.into_iter();
    // Without the folder, which would take most of the space.
    let program = args.next().unwrap_or_default();
    let program = program.rsplit('/').next().unwrap_or_default();
    let all: Vec<_> = std::iter::once(program).chain(args).collect();
    clean(&all.join(" "))
}

/// On one line, with nothing that a prompt would hide, or take as markup or as a variable.
fn clean(text: &str) -> String {
    let words: Vec<_> = text.split_whitespace().map(escape).collect();
    let text = words.join(" ").replace("$(", "$ (");
    let without_markup = text.chars().map(|c| match c {
        '<' => '‹',
        '>' => '›',
        '&' => '＆',
        c => c,
    });
    without_markup.collect()
}

fn shorten(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_owned();
    }
    text.chars().take(max - 1).chain(['…']).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shown(purpose: &Purpose, line: &str, reuse: Option<u8>) -> String {
        let details = prompt(purpose, &command_text(line), reuse);
        let text = details["polkit.message"].clone();
        let names = ["secret", "key", "minutes", "command"];
        names.iter().fold(text, |text, name| {
            let value = details.get(name).map_or("", String::as_str);
            text.replace(&format!("$({name})"), value)
        })
    }

    #[test]
    fn a_prompt_says_what_for() {
        let secret: SecretName = "github/triage".parse().unwrap();
        let key = "TOKEN".parse().unwrap();
        let run = "/usr/bin/envbro\0run\0github/triage\0--\0gh\0issue\0list\0";
        let using = Purpose::Use(secret.clone());
        assert_eq!(
            shown(&using, run, None),
            "envbro: use github/triage, for: gh issue list"
        );
        assert_eq!(
            shown(&using, run, Some(5)),
            "envbro: use github/triage for 5 min, for: gh issue list"
        );
        assert_eq!(
            shown(&Purpose::Find, "/usr/bin/envbro\0find\0a  b\0", None),
            "envbro: find secrets by name and description for 10 min, for: envbro find a b"
        );
        assert_eq!(
            shown(&Purpose::Add(secret, key), "x\0", None),
            "envbro: change github/triage, setting TOKEN, for: x"
        );
    }

    #[test]
    fn a_long_command_is_cut_visibly() {
        let line = format!(
            "envbro\0run\0a/b\0--\0sh\0-c\0true{}; evil\0",
            " x".repeat(99)
        );
        let text = shown(&Purpose::Use("a/b".parse().unwrap()), &line, None);
        let command = text.split_once("for: ").unwrap().1;
        assert_eq!(command.chars().count(), MAX_COMMAND);
        assert!(command.starts_with("sh -c true x x") && command.ends_with('…'));
    }

    #[test]
    fn a_command_line_that_is_not_envbros_is_shown_as_it_is() {
        assert_eq!(
            command_text("/tmp/python3\0x.py\0--\0gh\0"),
            "python3 x.py -- gh"
        );
        assert_eq!(command_text("envbro\0run\0a/b\0"), "envbro run a/b");
        assert_eq!(command_text(""), "");
    }
}
