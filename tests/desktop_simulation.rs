//! The simulated desktop of `support/desktop.rs` answers like the real one. These tests don't need
//! what ticket #24 adds to envbro.
#![cfg(all(target_os = "linux", debug_assertions))]

#[path = "support/desktop.rs"]
mod desktop;
mod support;

use desktop::*;
use std::collections::HashMap;
use std::process::Command;
use std::time::Duration;
use std::{fs, thread};
use zbus::blocking::{connection, Connection, MessageIterator};
use zbus::zvariant::{OwnedFd, OwnedObjectPath, OwnedValue, Value};

type Decision = (bool, bool, HashMap<String, String>);

fn connect(d: &Desktop) -> Connection {
    let address = d.env["ENVBRO_TEST_SYSTEM_BUS"].as_str();
    let builder = connection::Builder::address(address).unwrap();
    builder.build().unwrap()
}

fn polkit(
    bus: &Connection,
    method: &str,
    body: &(impl serde::Serialize + zbus::zvariant::DynamicType),
) -> zbus::Result<zbus::Message> {
    let name = "org.freedesktop.PolicyKit1";
    let path = "/org/freedesktop/PolicyKit1/Authority";
    let interface = "org.freedesktop.PolicyKit1.Authority";
    bus.call_method(Some(name), path, Some(interface), method, body)
}

fn check(bus: &Connection, action: &str, flags: u32) -> zbus::Result<Decision> {
    let id = Value::from("c7");
    let subject = ("unix-session", HashMap::from([("session-id", id)]));
    let details = HashMap::from([
        ("polkit.message", "Use $(secret), not $(other)"),
        ("secret", "web/$(polkit.message)"),
    ]);
    let body = (subject, action, details, flags, "one");
    polkit(bus, "CheckAuthorization", &body)?
        .body()
        .deserialize()
}

fn login<T>(
    bus: &Connection,
    path: &str,
    interface: &str,
    method: &str,
    body: &(impl serde::Serialize + zbus::zvariant::DynamicType),
) -> T
where
    T: serde::de::DeserializeOwned + zbus::zvariant::Type,
{
    let name = "org.freedesktop.login1";
    let reply = bus.call_method(Some(name), path, Some(interface), method, body);
    reply.unwrap().body().deserialize().unwrap()
}

fn register(d: &Desktop) {
    let policy = format!(
        r#"<action id="{}"><annotate key="org.freedesktop.policykit.owner">unix-user:{}</annotate></action>"#,
        action(),
        uid()
    );
    fs::write(d.policy(), policy).unwrap();
}

#[test]
fn polkit_asks_and_takes_every_answer() {
    let d = Desktop::without_setup();
    let bus = connect(&d);
    let error = check(&bus, &action(), 0).unwrap_err().to_string();
    assert!(error.contains("is not registered"), "{error}");
    register(&d);

    let would_ask = HashMap::from([("polkit.result".to_owned(), "auth_self".to_owned())]);
    assert_eq!(check(&bus, &action(), 0).unwrap(), (false, true, would_ask));
    assert!(check(&bus, "another.action", 0).is_err());

    let dismissed = HashMap::from([("polkit.dismissed".to_owned(), "true".to_owned())]);
    for (answer, expected) in [
        (Answer::Approve, (true, false, HashMap::new())),
        (Answer::Dismiss, (false, false, dismissed)),
        (Answer::Fail, (false, false, HashMap::new())),
    ] {
        let bus = bus.clone();
        let waits = thread::spawn(move || check(&bus, &action(), 1));
        let prompt = d.prompt_or(|| false).unwrap();
        // Replaced once, and what is unknown stays.
        assert_eq!(prompt.text, "Use web/$(polkit.message), not $(other)");
        prompt.answer(answer);
        assert_eq!(waits.join().unwrap().unwrap(), expected);
    }

    for (rule, expected) in [
        (Polkit::HasNoAgent, (false, true)),
        (Polkit::AlwaysYes, (true, false)),
        (Polkit::AlwaysNo, (false, false)),
    ] {
        d.sim.set(rule);
        let (authorized, challenge, _) = check(&bus, &action(), 1).unwrap();
        assert_eq!((authorized, challenge), expected, "{rule:?}");
    }
    assert!(d.prompt_or(|| true).is_none());
}

#[test]
fn polkit_prompts_can_be_cancelled() {
    let d = Desktop::without_setup();
    register(&d);
    let bus = connect(&d);
    let waiting = bus.clone();
    let waits = thread::spawn(move || check(&waiting, &action(), 1));
    let prompt = d.prompt_or(|| false).unwrap();
    // The same id can't be used twice at once.
    assert!(check(&bus, &action(), 1).is_err());
    polkit(&bus, "CancelCheckAuthorization", &"one").unwrap();
    d.cancelled.recv_timeout(PATIENCE).unwrap();
    prompt.answer(Answer::Approve);
    let error = waits.join().unwrap().unwrap_err().to_string();
    assert!(error.contains("Error.Cancelled"), "{error}");
}

#[test]
fn logind_knows_the_session_and_delays_the_sleep() {
    let d = Desktop::without_setup();
    let bus = connect(&d);
    let manager = "org.freedesktop.login1.Manager";
    let root = "/org/freedesktop/login1";
    let user: OwnedObjectPath = login(&bus, root, manager, "GetUser", &uid());
    let properties = "org.freedesktop.DBus.Properties";
    let display = ("org.freedesktop.login1.User", "Display");
    let session = |bus| -> (String, OwnedObjectPath) {
        let value: OwnedValue = login(bus, &user, properties, "Get", &display);
        value.try_into().unwrap()
    };
    assert_eq!(session(&bus).1.as_str(), SESSION);
    *d.sim.has_session.lock().unwrap() = false;
    assert_eq!(session(&bus).1.as_str(), "/");
    let hint = "org.freedesktop.login1.Session";
    let all: HashMap<String, OwnedValue> = login(&bus, SESSION, properties, "GetAll", &hint);
    assert_eq!(all["LockedHint"], OwnedValue::from(false));

    let inhibit = ("sleep", "envbro", "locks the vault", "delay");
    let held: OwnedFd = login(&bus, root, manager, "Inhibit", &inhibit);
    let inhibitor = d.inhibitors.recv_timeout(PATIENCE).unwrap();
    assert!(!inhibitor.is_released(Duration::from_millis(50)));
    drop(held);
    assert!(inhibitor.is_released(PATIENCE));
}

#[test]
fn logind_signals_arrive() {
    let d = Desktop::without_setup();
    let bus = connect(&d);
    let rule = "type='signal',sender='org.freedesktop.login1'";
    let rule = zbus::MatchRule::try_from(rule).unwrap();
    let mut signals = MessageIterator::for_match_rule(rule, &bus, None).unwrap();
    d.sim.prepare_for_sleep(true);
    d.sim.remove_session(SESSION);
    d.sim.lock_session(SESSION);
    d.sim.hint(SESSION, true);
    let mut next = |name: &str| {
        let signal = signals.next().unwrap().unwrap();
        assert_eq!(signal.header().member().unwrap(), name);
        signal
    };
    assert!(next("PrepareForSleep")
        .body()
        .deserialize::<bool>()
        .unwrap());
    let removed = next("SessionRemoved");
    let (id, path): (String, OwnedObjectPath) = removed.body().deserialize().unwrap();
    assert_eq!((id.as_str(), path.as_str()), ("c7", SESSION));
    assert_eq!(next("Lock").header().path().unwrap().as_str(), SESSION);
    let changed = next("PropertiesChanged");
    type Changed = (String, HashMap<String, OwnedValue>, Vec<String>);
    let (interface, changed, _): Changed = changed.body().deserialize().unwrap();
    assert_eq!(interface, "org.freedesktop.login1.Session");
    assert_eq!(changed["LockedHint"], OwnedValue::from(true));
}

/// Also those that nobody waits for, such as what a failed test leaves behind.
#[test]
fn no_process_outlives_the_desktop() {
    let d = Desktop::without_setup();
    let script = "sleep 1000 >/dev/null 2>&1 & echo $!";
    let mut cmd = Command::new("sh");
    cmd.args(["-c", script]).envs(&d.env);
    let out = spawn(cmd, "").finish();
    let left = String::from_utf8(out.stdout).unwrap();
    let left = Process::of(left.trim().parse().unwrap()).unwrap();
    assert!(!left.is_gone(Duration::ZERO));
    drop(d);
    assert!(left.is_gone(Duration::ZERO));
}
