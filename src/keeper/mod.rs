//! Unlocking with a fingerprint, on Linux only.
//!
//! `envbro unlock` leaves a background process behind that holds the vault's key in memory. Other
//! envbro processes tell it over a socket what they need the vault for. It asks the user through
//! polkit, and then does no more than what the user has approved. Everything on the socket may come
//! from an agent, so nothing there gives the key away or gets around the approval.
//!
//! It forgets the key by ending: on `envbro lock`, when the screen locks, when the user logs out,
//! before the machine sleeps and when logind, which tells about most of these, is gone.

#[cfg(target_os = "linux")]
mod approval;
#[cfg(target_os = "linux")]
mod background;
#[cfg(target_os = "linux")]
mod client;
#[cfg(not(target_os = "linux"))]
mod elsewhere;
#[cfg(target_os = "linux")]
mod events;
#[cfg(target_os = "linux")]
mod memory;
#[cfg(target_os = "linux")]
mod setup;
#[cfg(target_os = "linux")]
mod wire;

#[cfg(target_os = "linux")]
pub use self::{
    background::{run as run_background, stop_running},
    client::{connect, is_running, lock, unlock, Client},
    memory::WipingAllocator,
    setup::{is_done as is_set_up, run as setup},
};
#[cfg(not(target_os = "linux"))]
pub use elsewhere::*;

/// What a command says that can't open the vault, if the user has done the setup.
pub const LOCKED: &str =
    "The vault is locked. To unlock it, the user has to run `envbro unlock` in \
     a terminal and type the passphrase";

/// A setting that the tests have in place of the real one. A release build has none of them: they
/// would be a way around the approval.
#[cfg(target_os = "linux")]
fn test_setting(name: &str) -> Option<String> {
    #[cfg(debug_assertions)]
    return std::env::var(name).ok();
    #[cfg(not(debug_assertions))]
    {
        let _ = name;
        None
    }
}

/// How long a minute lasts.
#[cfg(target_os = "linux")]
fn minute() -> std::time::Duration {
    let millis = test_setting("ENVBRO_TEST_MINUTE_MS").and_then(|ms| ms.parse().ok());
    std::time::Duration::from_millis(millis.unwrap_or(60_000))
}
