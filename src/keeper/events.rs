//! Notices when the vault has to be locked.

use anyhow::{bail, ensure, Context, Result};
use rustix::event::{poll, PollFd, PollFlags};
use rustix::io::Errno;
use rustix::process::{pidfd_open, Pid, PidfdFlags};
use std::collections::HashMap;
use std::sync::mpsc::channel;
use std::thread;
use std::time::Duration;
use wayland_client::globals::{registry_queue_init, GlobalListContents};
use wayland_client::protocol::wl_registry::{self, WlRegistry};
use wayland_client::{Dispatch, EventQueue, QueueHandle};
use zbus::blocking::{Connection, MessageIterator};
use zbus::message::Type;
use zbus::zvariant::{ObjectPath, OwnedFd, OwnedObjectPath, OwnedValue, Value};
use zbus::{MatchRule, Message};

const LOGIND: &str = "org.freedesktop.login1";
const MANAGER: &str = "org.freedesktop.login1.Manager";
const SESSION: &str = "org.freedesktop.login1.Session";
const PROPERTIES: &str = "org.freedesktop.DBus.Properties";
/// How long the compositor may take to say whether it tells about the lock screen.
const ANSWER_WITHIN: Duration = Duration::from_secs(3);

/// Calls `forget` when the screen is locked, as far as logind knows, when the user logs out or the
/// machine is about to sleep, and also when logind or the bus is gone, because then nothing says so
/// any more.
///
/// The machine doesn't sleep before the returned file is closed, or this process has ended. logind
/// waits for that, but not for long: 5 seconds, if nobody has changed it.
pub fn watch_logind(
    bus: &Connection,
    forget: impl FnOnce() + Clone + Send + 'static,
) -> Result<OwnedFd> {
    let session = screen_session(bus)?;
    let has_to_lock = {
        let session = session.clone();
        move |signal: &Message| has_to_lock(signal, &session)
    };
    let signals = MatchRule::builder().msg_type(Type::Signal).sender(LOGIND)?;
    watch(bus, signals.build(), has_to_lock, forget.clone())?;
    let restarts = MatchRule::builder()
        .msg_type(Type::Signal)
        .sender("org.freedesktop.DBus")?
        .member("NameOwnerChanged")?
        .arg(0, LOGIND)?;
    watch(bus, restarts.build(), |_| true, forget.clone())?;

    // From here on nothing can get lost, but the session may have ended before.
    let known = || format!("Can't tell when the session {} ends", session.as_str());
    let leader: u32 = get(bus, &session, SESSION, "Leader").with_context(known)?;
    let leader = i32::try_from(leader).ok().and_then(Pid::from_raw);
    let leader = pidfd_open(leader.with_context(known)?, PidfdFlags::empty());
    let leader = leader.with_context(known)?;
    let state: String = get(bus, &session, SESSION, "State").with_context(known)?;
    ensure!(state != "closing", "The session is ending");
    // This is how logind itself notices a logout. It says nothing about it before every process of
    // the session has ended, which includes this one.
    thread::spawn(move || {
        while let Err(Errno::INTR) = poll(&mut [PollFd::new(&leader, PollFlags::IN)], None) {}
        forget()
    });

    // If the machine is already about to sleep, logind refuses.
    let inhibit = ("sleep", "envbro", "Forget the key of the vault", "delay");
    let path = "/org/freedesktop/login1";
    let reply = bus
        .call_method(Some(LOGIND), path, Some(MANAGER), "Inhibit", &inhibit)
        .context("logind doesn't let envbro lock the vault before the machine sleeps")?;
    Ok(reply.body().deserialize()?)
}

/// Calls `forget` after the first of these signals that needs it, or when the bus is gone.
fn watch(
    bus: &Connection,
    rule: MatchRule<'static>,
    has_to_lock: impl Fn(&Message) -> bool + Send + 'static,
    forget: impl FnOnce() + Send + 'static,
) -> Result<()> {
    let signals = MessageIterator::for_match_rule(rule, bus, None)?;
    thread::spawn(move || {
        for signal in signals {
            match signal {
                Ok(signal) if !has_to_lock(&signal) => {}
                _ => break,
            }
        }
        forget()
    });
    Ok(())
}

/// The user's session with the screen, which is where polkit asks.
fn screen_session(bus: &Connection) -> Result<OwnedObjectPath> {
    let ask = || -> Result<OwnedObjectPath> {
        let uid = rustix::process::getuid().as_raw();
        let path = "/org/freedesktop/login1";
        let user = bus.call_method(Some(LOGIND), path, Some(MANAGER), "GetUser", &uid)?;
        let user: OwnedObjectPath = user.body().deserialize()?;
        let display = get(bus, &user, "org.freedesktop.login1.User", "Display")?;
        let (_, path): (String, OwnedObjectPath) = display;
        Ok(path)
    };
    let session = ask().context("Can't ask logind for the session with the screen")?;
    if session.as_str() == "/" {
        bail!("There is no session with a screen, where you could approve requests. Without one, envbro needs ENVBRO_PASSPHRASE");
    }
    Ok(session)
}

/// A property of something that logind knows.
fn get<T>(bus: &Connection, of: &OwnedObjectPath, interface: &str, name: &str) -> Result<T>
where
    T: TryFrom<OwnedValue, Error: std::error::Error + Send + Sync + 'static>,
{
    let which = (interface, name);
    let reply = bus.call_method(Some(LOGIND), of, Some(PROPERTIES), "Get", &which)?;
    Ok(reply.body().deserialize::<OwnedValue>()?.try_into()?)
}

fn has_to_lock(signal: &Message, session: &OwnedObjectPath) -> bool {
    let header = signal.header();
    let body = signal.body();
    let name = |name: Option<&str>| name.unwrap_or_default().to_owned();
    let interface = name(header.interface().map(|i| i.as_str()));
    let member = name(header.member().map(|m| m.as_str()));
    let is_session = header.path().is_some_and(|path| *path == **session);
    match (interface.as_str(), member.as_str()) {
        (MANAGER, "PrepareForSleep") => body.deserialize().unwrap_or(true),
        (MANAGER, "SessionRemoved") => body
            .deserialize::<(String, ObjectPath)>()
            .map_or(true, |(_, path)| path == **session),
        (SESSION, "Lock") => is_session,
        (PROPERTIES, "PropertiesChanged") if is_session => body
            .deserialize::<(String, HashMap<String, Value>, Vec<String>)>()
            .map_or(true, |(_, changed, _)| {
                changed.get("LockedHint") == Some(&Value::from(true))
            }),
        _ => false,
    }
}

/// Generated from a description of Hyprland's protocol, which hypridle uses as well.
#[allow(non_upper_case_globals, non_camel_case_types, clippy::all)]
mod protocol {
    pub mod interfaces {
        wayland_scanner::generate_interfaces!("./protocols/hyprland-lock-notify-v1.xml");
    }
    use interfaces::*;
    use wayland_client;
    wayland_scanner::generate_client_code!("./protocols/hyprland-lock-notify-v1.xml");
}
use protocol::hyprland_lock_notification_v1::{Event, HyprlandLockNotificationV1};
use protocol::hyprland_lock_notifier_v1::HyprlandLockNotifierV1;

struct Screen<F: FnOnce()> {
    /// Until it was called.
    forget: Option<F>,
}

/// Calls `forget` once when the compositor locks the screen, or is gone. Returns whether there is
/// one that tells when it locks the screen. Only Hyprland does.
///
/// logind knows nothing about a lock screen that only talks to the compositor, as Omarchy's does.
pub fn watch_compositor(forget: impl FnOnce() + Send + 'static) -> bool {
    let (sender, tells) = channel();
    // It may never answer, so that is up to the thread as well.
    thread::spawn(move || {
        let mut screen = Screen {
            forget: Some(forget),
        };
        let Ok((mut events, tells)) = ask_compositor(&mut screen) else {
            return;
        };
        let _ = sender.send(tells);
        while screen.forget.is_some() {
            if events.blocking_dispatch(&mut screen).is_err() {
                screen.lock();
            }
        }
    });
    tells.recv_timeout(ANSWER_WITHIN).unwrap_or(false)
}

fn ask_compositor<F: FnOnce() + 'static>(
    screen: &mut Screen<F>,
) -> Result<(EventQueue<Screen<F>>, bool)> {
    let compositor = wayland_client::Connection::connect_to_env()?;
    let (globals, mut events) = registry_queue_init::<Screen<F>>(&compositor)?;
    let queue = events.handle();
    let notifier = globals.bind::<HyprlandLockNotifierV1, _, _>(&queue, 1..=1, ());
    if let Ok(notifier) = &notifier {
        notifier.get_lock_notification(&queue, ());
        // If the screen is locked now, this already says so.
        events.roundtrip(screen)?;
    }
    Ok((events, notifier.is_ok()))
}

impl<F: FnOnce()> Screen<F> {
    fn lock(&mut self) {
        if let Some(forget) = self.forget.take() {
            forget()
        }
    }
}

impl<F: FnOnce() + 'static> Dispatch<HyprlandLockNotificationV1, ()> for Screen<F> {
    fn event(
        screen: &mut Self,
        _: &HyprlandLockNotificationV1,
        event: Event,
        _: &(),
        _: &wayland_client::Connection,
        _: &QueueHandle<Self>,
    ) {
        if let Event::Locked = event {
            screen.lock();
        }
    }
}

impl<F: FnOnce() + 'static> Dispatch<WlRegistry, GlobalListContents> for Screen<F> {
    fn event(
        _: &mut Self,
        _: &WlRegistry,
        _: wl_registry::Event,
        _: &GlobalListContents,
        _: &wayland_client::Connection,
        _: &QueueHandle<Self>,
    ) {
    }
}

impl<F: FnOnce() + 'static> Dispatch<HyprlandLockNotifierV1, ()> for Screen<F> {
    fn event(
        _: &mut Self,
        _: &HyprlandLockNotifierV1,
        _: protocol::hyprland_lock_notifier_v1::Event,
        _: &(),
        _: &wayland_client::Connection,
        _: &QueueHandle<Self>,
    ) {
    }
}
