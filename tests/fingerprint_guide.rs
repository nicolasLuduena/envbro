//! Ticket #24: the guide of `envbro help` quotes the errors about the fingerprint, so that an agent
//! recognizes them. They have to be the ones that envbro prints.
#![cfg(all(target_os = "linux", debug_assertions))]

#[path = "support/desktop.rs"]
mod desktop;
mod support;

use desktop::*;
use std::time::Duration;
use support::text;

/// The guide has a point that starts with a part of this error, with these words in it.
#[track_caller]
fn assert_in_guide(d: &Desktop, error: &str, words: &str) {
    assert!(error.contains(words), "no {words:?} in: {error}");
    let guide = text(&d.start(&["help"]).finish());
    let quoted = guide
        .lines()
        .filter_map(|line| line.strip_prefix("- `")?.split_once("`: "))
        .any(|(quote, _)| quote.contains(words) && error.contains(quote));
    assert!(quoted, "no point about {error:?} in: {guide}");
}

#[test]
fn the_guide_quotes_the_error_about_a_locked_vault() {
    let d = Desktop::new();
    let error = text(&d.start(&["find"]).finish());
    assert_in_guide(&d, &error, "The vault is locked");
    let guide = text(&d.start(&["help"]).finish());
    assert!(guide.contains("envbro unlock"), "{guide}");
}

#[test]
fn the_guide_quotes_the_error_about_a_declined_prompt() {
    let d = Desktop::new();
    d.unlock(&[]);
    let (_, out) = d.ask(&["find"], Answer::Dismiss);
    assert_in_guide(&d, &text(&out), "declined");
}

#[test]
fn the_guide_quotes_the_error_about_no_answer() {
    let d = Desktop::with_minute(Duration::from_millis(300));
    d.unlock(&[]);
    let mut running = d.start(&["find"]);
    d.prompt(&mut running);
    assert_in_guide(&d, &text(&running.finish()), "Nobody answered");
}
