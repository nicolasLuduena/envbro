//! Questions that are answered with single keys, and what Ctrl-C does there.

use crate::escape::tell;
use anyhow::Result;
use console::Term;
use dialoguer::theme::ColorfulTheme;
use dialoguer::Confirm;
use std::io::ErrorKind;

/// A question that a single key answers.
pub fn confirm(question: &str, if_ended: &str) -> Result<bool> {
    ask(if_ended, || {
        Confirm::with_theme(&ColorfulTheme::default())
            .with_prompt(question)
            // What comes next may be another question.
            .report(false)
            .interact()
    })
}

/// Asks something that reads single keys. Ctrl-C ends envbro as usual, but only after it has given the
/// terminal its cursor back, which such a question may hide, and has told the user `if_ended`.
pub fn ask<T>(if_ended: &str, question: impl FnOnce() -> dialoguer::Result<T>) -> Result<T> {
    let (answer, was_interrupted) = interrupt::noticed_during(question);
    let is_interrupted =
        |dialoguer::Error::IO(e): &dialoguer::Error| e.kind() == ErrorKind::Interrupted;
    if was_interrupted || answer.is_err() {
        let _ = Term::stderr().show_cursor();
    }
    if was_interrupted || answer.as_ref().is_err_and(is_interrupted) {
        // The question is still on this line.
        tell("");
        if !if_ended.is_empty() {
            tell(if_ended);
        }
        interrupt::end();
    }
    Ok(answer?)
}

#[cfg(unix)]
mod interrupt {
    use crate::run::is_ignored;
    use signal_hook::consts::SIGINT;
    use signal_hook::{flag, low_level};
    use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
    use std::sync::{Arc, OnceLock};

    struct Flags {
        /// Whether the signal does what it always does.
        ends: Arc<AtomicBool>,
        arrived: Arc<AtomicBool>,
    }

    static FLAGS: OnceLock<Flags> = OnceLock::new();

    /// Runs this without being ended by the signal, and tells whether it arrived.
    pub fn noticed_during<T>(work: impl FnOnce() -> T) -> (T, bool) {
        let flags = FLAGS.get_or_init(|| {
            let flags = Flags {
                ends: Arc::new(AtomicBool::new(true)),
                arrived: Default::default(),
            };
            // One that is ignored, as in a background job of a script, stays that way.
            if !is_ignored(SIGINT) {
                // Without these, the signal ends envbro at once, as it does elsewhere.
                let _ = flag::register_conditional_default(SIGINT, flags.ends.clone())
                    .and_then(|_| flag::register(SIGINT, flags.arrived.clone()));
            }
            flags
        });
        flags.ends.store(false, SeqCst);
        let result = work();
        flags.ends.store(true, SeqCst);
        (result, flags.arrived.swap(false, SeqCst))
    }

    /// As the signal does, so that a script that has started envbro ends too.
    pub fn end() {
        let _ = low_level::emulate_default_handler(SIGINT);
    }
}

#[cfg(not(unix))]
mod interrupt {
    pub fn noticed_during<T>(work: impl FnOnce() -> T) -> (T, bool) {
        (work(), false)
    }

    pub fn end() {}
}
