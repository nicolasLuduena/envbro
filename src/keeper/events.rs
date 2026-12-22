//! Notices when the vault has to be locked.

use anyhow::{bail, Context, Result};
use std::collections::HashMap;
use std::thread;
use wayland_client::globals::{registry_queue_init, GlobalListContents};
use wayland_client::protocol::wl_registry::{self, WlRegistry};
use wayland_client::{Dispatch, QueueHandle};
use zbus::blocking::{Connection, MessageIterator};
use zbus::message::Type;
use zbus::zvariant::{ObjectPath, OwnedFd, OwnedObjectPath, Value};
use zbus::{MatchRule, Message};

const LOGIND: &str = "org.freedesktop.login1";
const MANAGER: &str = "org.freedesktop.login1.Manager";
const SESSION: &str = "org.freedesktop.login1.Session";
const PROPERTIES: &str = "org.freedesktop.DBus.Properties";

/// Calls `forget` once when logind says that the screen is locked, the session ends or the machine
/// is about to sleep, and also when the bus is gone, because then nothing says so any more.
///
/// The machine doesn't sleep before the returned file is closed, or this process has ended. logind
/// waits for that, but not for long: 5 seconds, if nobody has changed it.
pub fn watch_logind(bus: &Connection, forget: impl FnOnce() + Send + 'static) -> Result<OwnedFd> {
    let session = screen_session(bus)?;
    let signals = MatchRule::builder()
        .msg_type(Type::Signal)
        .sender(LOGIND)?
        .build();
    let signals = MessageIterator::for_match_rule(signals, bus, None)?;
    thread::spawn(move || {
        for signal in signals {
            match signal {
                Ok(signal) if !has_to_lock(&signal, &session) => {}
                _ => break,
            }
        }
        forget()
    });
    // After the signals are watched, so that none can get lost. If the machine is already about to
    // sleep, logind refuses.
    let inhibit = ("sleep", "envbro", "Forget the key of the vault", "delay");
    let reply = bus
        .call_method(
            Some(LOGIND),
            "/org/freedesktop/login1",
            Some(MANAGER),
            "Inhibit",
            &inhibit,
        )
        .context("logind doesn't let envbro lock the vault before the machine sleeps")?;
    Ok(reply.body().deserialize()?)
}

/// The user's session with the screen, which is where polkit asks.
fn screen_session(bus: &Connection) -> Result<OwnedObjectPath> {
    let ask = || -> zbus::Result<OwnedObjectPath> {
        let uid = rustix::process::getuid().as_raw();
        let path = "/org/freedesktop/login1";
        let user = bus.call_method(Some(LOGIND), path, Some(MANAGER), "GetUser", &uid)?;
        let user: OwnedObjectPath = user.body().deserialize()?;
        let display = ("org.freedesktop.login1.User", "Display");
        let reply = bus.call_method(Some(LOGIND), &user, Some(PROPERTIES), "Get", &display)?;
        let body = reply.body();
        let (_, path): (String, ObjectPath) = body.deserialize::<Value>()?.downcast()?;
        Ok(path.into())
    };
    let session = ask().context("Can't ask logind for the session with the screen")?;
    if session.as_str() == "/" {
        bail!("There is no session with a screen, where you could approve requests. Without one, envbro needs ENVBRO_PASSPHRASE");
    }
    Ok(session)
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

/// Calls `forget` once when the compositor locks the screen, or is gone. Fails if there is none, or
/// if it doesn't tell. Only Hyprland does.
///
/// logind knows nothing about a lock screen that only talks to the compositor, as Omarchy's does.
pub fn watch_compositor(forget: impl FnOnce() + Send + 'static) -> Result<()> {
    let compositor = wayland_client::Connection::connect_to_env()?;
    let (globals, mut events) = registry_queue_init::<Screen<_>>(&compositor)?;
    let queue = events.handle();
    let notifier: HyprlandLockNotifierV1 = globals.bind(&queue, 1..=1, ())?;
    notifier.get_lock_notification(&queue, ());
    let mut screen = Screen {
        forget: Some(forget),
    };
    // If the screen is locked now, this already says so.
    events.roundtrip(&mut screen)?;
    thread::spawn(move || {
        while screen.forget.is_some() {
            if events.blocking_dispatch(&mut screen).is_err() {
                screen.lock();
            }
        }
    });
    Ok(())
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
