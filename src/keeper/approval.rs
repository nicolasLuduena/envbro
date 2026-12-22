//! Asks the user through polkit, and remembers what they have approved.

use super::{minute, test_setting};
use crate::access::Purpose;
use crate::escape::escape;
use crate::name::SecretName;
use anyhow::{bail, Context, Result};
use rustix::process::Pid;
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Read;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::{channel, RecvTimeoutError};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};
use unicode_properties::{GeneralCategoryGroup, UnicodeGeneralCategory};
use zbus::blocking::{connection, Connection};
use zbus::zvariant::Value;

/// In minutes.
const FIND_FOR: u32 = 10;
/// In minutes. A person may have to answer questions before the change is stored.
const CHANGE_WITHIN: u32 = 10;
/// Reading comes right after the approval.
const READ_WITHIN: Duration = Duration::from_secs(10);
/// So that a finger that is on its way to the reader, or still on it, doesn't approve another request
/// than the one the user has read. Longer after each prompt in a row that wasn't approved, up to the
/// maximum, which is short enough to not keep the user from their own requests.
const BETWEEN_PROMPTS: Duration = Duration::from_secs(1);
const MAX_BETWEEN_PROMPTS: Duration = Duration::from_secs(3);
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
    /// Held while the user is asked.
    last: Mutex<LastPrompt>,
}

#[derive(Default)]
struct LastPrompt {
    /// When it went away, for whatever reason.
    ended: Option<Instant>,
    /// How many in a row weren't approved.
    in_vain: u32,
}

impl LastPrompt {
    /// Until the next prompt may appear.
    fn wait(&self) {
        if let Some(ended) = self.ended {
            let pause = BETWEEN_PROMPTS * (1 + self.in_vain);
            thread::sleep(
                pause
                    .min(MAX_BETWEEN_PROMPTS)
                    .saturating_sub(ended.elapsed()),
            );
        }
    }

    fn ends(&mut self, is_approved: bool) {
        self.ended = Some(Instant::now());
        self.in_vain = match is_approved {
            true => 0,
            false => self.in_vain.saturating_add(1).min(10),
        };
    }
}

/// What the vault has now of what a command wants to change.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Stored {
    Nothing,
    /// The secret, but not the key.
    Secret,
    Key,
}

impl Approvals {
    pub fn new(bus: Connection, reuse: Option<u8>) -> Self {
        Self {
            bus,
            reuse,
            find_until: Mutex::default(),
            use_until: Mutex::default(),
            last: Mutex::default(),
        }
    }

    /// Fails unless the user approves this now or has done so before. Returns until when the
    /// client may do it. Gives up when the client `is_gone`.
    pub fn get(
        &self,
        purpose: &Purpose,
        stored: Stored,
        client: Pid,
        is_gone: impl Fn() -> bool,
    ) -> Result<Instant> {
        if let Some(until) = self.earlier(purpose) {
            return Ok(until);
        }
        let mut last = self.last.lock().unwrap();
        // Somebody else may have waited for the same.
        if let Some(until) = self.earlier(purpose) {
            return Ok(until);
        }
        last.wait();
        if is_gone() {
            bail!("The command that asked has ended");
        }
        let details = prompt(purpose, stored, &command_of(client, purpose)?, self.reuse);
        // Only now: during the pause, another program could have got polkit to remember an approval.
        self.check_rules(&details)?;
        let answer = self.ask(&details, is_gone);
        if !matches!(answer, Ok(Answer::NotAsked)) {
            last.ends(matches!(answer, Ok(Answer::Approved { .. })));
        }
        match answer? {
            Answer::Approved { remembered_as } => {
                if let Some(id) = remembered_as {
                    // If this fails, the next request finds it.
                    let _ = self.forget_approval(&id);
                }
            }
            Answer::Declined => bail!("The user declined the request"),
            Answer::Refused => {
                bail!("The request was not approved, for example after a wrong finger or password")
            }
            Answer::NotAsked => bail!(
                "There is no polkit agent to ask the user with. Only a desktop session has one. \
                 Run `envbro unlock` in a terminal that was opened on the desktop. Without a \
                 desktop, envbro needs ENVBRO_PASSPHRASE"
            ),
        }
        let now = Instant::now();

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

    /// Fails if polkit answers this without the user, so that its answer to a prompt says something.
    fn check_rules(&self, details: &Details) -> Result<()> {
        // A rule can also make polkit remember an approval, maybe more than one.
        for _ in 0..10 {
            match check(&self.bus, details, None)? {
                Answer::Approved {
                    remembered_as: Some(id),
                } => self.forget_approval(&id)?,
                Answer::Approved { .. } => break,
                Answer::Refused => bail!("polkit doesn't let the user approve this"),
                Answer::Declined | Answer::NotAsked => return Ok(()),
            }
        }
        bail!(
            "polkit allows this without asking the user, so envbro doesn't take it as an approval. \
             Remove the rule for it in /etc/polkit-1/rules.d or /usr/share/polkit-1/rules.d"
        )
    }

    fn forget_approval(&self, id: &str) -> Result<()> {
        call(&self.bus, "RevokeTemporaryAuthorizationById", &id).map(|_| ())
    }

    fn ask(&self, details: &Details, is_gone: impl Fn() -> bool) -> Result<Answer> {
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
                Ok(answer) => return answer,
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => bail!("Failed to ask the user"),
            }
        };
        // From here on it is too late for an approval. This takes the prompt off the screen, which
        // has to happen before the next one.
        let cancelled = call(&self.bus, "CancelCheckAuthorization", &id);
        if cancelled.is_ok() {
            if let Ok(Ok(Answer::Approved {
                remembered_as: Some(id),
            })) = answer.recv_timeout(Duration::from_secs(5))
            {
                let _ = self.forget_approval(&id);
            }
        }
        bail!(error)
    }
}

/// What a request to polkit is about, by name.
type Details = HashMap<&'static str, String>;

enum Answer {
    Approved {
        /// If polkit will say yes to the next request without asking.
        remembered_as: Option<String>,
    },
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
    let ((is_authorized, is_challenge, mut details),): ((bool, bool, HashMap<String, String>),) =
        body.deserialize()?;
    Ok(if is_authorized {
        Answer::Approved {
            remembered_as: details.remove("polkit.temporary_authorization_id"),
        }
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
fn prompt(purpose: &Purpose, stored: Stored, command: &str, reuse: Option<u8>) -> Details {
    use Purpose::*;
    let message = match (purpose, stored) {
        // From then on it isn't only for this command.
        (Find, _) => {
            "let any command find secrets by name and description for $(minutes) min, asked by"
        }
        (Use(_), _) if reuse.is_some() => {
            "let any command use $(secret) for $(minutes) min, asked by"
        }
        (Use(_), _) => "use $(secret), for",
        (Show(_), _) => "show the values of $(secret), for",
        (Set(_), _) => "write the values of $(secret) to a file, for",
        (Add(..), Stored::Nothing) => "store $(secret) with $(key), for",
        (Add(..), Stored::Secret) => "change $(secret), adding $(key), for",
        (Add(..), Stored::Key) => "change $(secret), replacing the value of $(key), for",
        (Describe(..), _) => "change $(secret), describing $(key), for",
        (Register { .. }, Stored::Nothing) => "store $(secret), for",
        (Register { force: true, .. }, _) => "overwrite $(secret), for",
        (Register { force: false, .. }, _) => "read and overwrite $(secret), for",
        (Remove { force: true, .. }, _) => "remove $(secret), for",
        (Remove { force: false, .. }, _) => "read and remove $(secret), for",
    };
    let mut details = HashMap::from([
        ("polkit.message", format!("envbro: {message}: $(command)")),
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
fn command_of(pid: Pid, purpose: &Purpose) -> Result<String> {
    let of = format!("/proc/{}", pid.as_raw_nonzero());
    let mut line = vec![];
    File::open(format!("{of}/cmdline"))
        .and_then(|file| file.take(64 * 1024).read_to_end(&mut line))
        .context("Can't tell which command asks")?;
    let line = String::from_utf8_lossy(&line);
    let program = fs::read_link(format!("{of}/exe")).unwrap_or_default();
    let program = program.file_name().unwrap_or_default().to_string_lossy();
    // The file may have been replaced since it was started.
    let is_envbro = program.trim_end_matches(" (deleted)") == "envbro";
    let command = command_text(&line, is_envbro && matches!(purpose, Purpose::Use(_)));
    if command.is_empty() {
        bail!("Can't tell which command asks");
    }
    Ok(command)
}

/// `line` has a NUL after each argument.
fn command_text(line: &str, is_run: bool) -> String {
    let args: Vec<_> = line.split_terminator('\0').collect();
    if let ([_, "run", rest @ ..], true) = (&args[..], is_run) {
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
    let mut shown = String::new();
    for c in text.chars() {
        match c {
            '<' => shown.push('‹'),
            '>' => shown.push('›'),
            '&' => shown.push('＆'),
            // Accents. Many of them on one letter would cover the line above, with the secret's name.
            c if c.general_category_group() == GeneralCategoryGroup::Mark => {
                shown.extend(c.escape_unicode())
            }
            c => shown.push(c),
        }
    }
    shown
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

    fn shown(purpose: &Purpose, stored: Stored, line: &str, reuse: Option<u8>) -> String {
        let command = command_text(line, matches!(purpose, Purpose::Use(_)));
        let details = prompt(purpose, stored, &command, reuse);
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
        let run = "/usr/bin/envbro\0run\0github/triage\0--\0gh\0issue\0list\0";
        let using = Purpose::Use(secret.clone());
        assert_eq!(
            shown(&using, Stored::Secret, run, None),
            "envbro: use github/triage, for: gh issue list"
        );
        assert_eq!(
            shown(&using, Stored::Secret, run, Some(5)),
            "envbro: let any command use github/triage for 5 min, asked by: gh issue list"
        );
        let find = "/usr/bin/envbro\0find\0a  b\0";
        assert_eq!(
            shown(&Purpose::Find, Stored::Nothing, find, None),
            "envbro: let any command find secrets by name and description for 10 min, asked by: \
             envbro find a b"
        );
    }

    #[test]
    fn a_prompt_says_what_gets_lost() {
        let secret: SecretName = "github/triage".parse().unwrap();
        let add = Purpose::Add(secret.clone(), "TOKEN".parse().unwrap());
        let register = |force| Purpose::Register {
            secret: secret.clone(),
            force,
        };
        for (purpose, stored, text) in [
            (&add, Stored::Nothing, "store github/triage with TOKEN"),
            (&add, Stored::Secret, "change github/triage, adding TOKEN"),
            (
                &add,
                Stored::Key,
                "change github/triage, replacing the value of TOKEN",
            ),
            (&register(false), Stored::Nothing, "store github/triage"),
            (&register(true), Stored::Nothing, "store github/triage"),
            (
                &register(false),
                Stored::Secret,
                "read and overwrite github/triage",
            ),
            (&register(true), Stored::Secret, "overwrite github/triage"),
        ] {
            let expected = format!("envbro: {text}, for: x");
            assert_eq!(shown(purpose, stored, "x\0", None), expected);
        }
    }

    #[test]
    fn a_long_command_is_cut_visibly() {
        let line = format!(
            "envbro\0run\0a/b\0--\0sh\0-c\0true{}; evil\0",
            " x".repeat(99)
        );
        let using = Purpose::Use("a/b".parse().unwrap());
        let text = shown(&using, Stored::Secret, &line, None);
        let command = text.split_once("for: ").unwrap().1;
        assert_eq!(command.chars().count(), MAX_COMMAND);
        assert!(command.starts_with("sh -c true x x") && command.ends_with('…'));
    }

    #[test]
    fn a_command_has_nothing_that_covers_other_text() {
        assert_eq!(clean("caf\u{e9} 日本"), "caf\u{e9} 日本");
        assert_eq!(clean("e\u{301}\u{301}x"), r"e\u{301}\u{301}x");
        assert_eq!(clean("a\u{20dd}\u{202e}b"), r"a\u{20dd}\u{202e}b");
    }

    #[test]
    fn a_command_line_that_is_not_envbros_is_shown_as_it_is() {
        let line = "/tmp/python3\0run\0x.py\0--\0gh\0";
        assert_eq!(command_text(line, false), "python3 run x.py -- gh");
        assert_eq!(command_text(line, true), "gh");
        assert_eq!(command_text("envbro\0run\0a/b\0", true), "envbro run a/b");
        assert_eq!(command_text("", true), "");
    }

    #[test]
    fn prompts_come_slower_after_each_in_vain() {
        let mut last = LastPrompt::default();
        let mut wait = |is_approved| {
            last.ends(is_approved);
            let started = Instant::now();
            last.wait();
            started.elapsed().as_millis() / 100 * 100
        };
        let waited = [true, false, false, false, true].map(&mut wait);
        assert_eq!(waited, [1000, 2000, 3000, 3000, 1000]);
    }
}
