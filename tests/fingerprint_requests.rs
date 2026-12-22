//! Ticket #24: what the background process does for programs that talk to its socket themselves, and
//! for commands that ask questions while they have an approval. Also what setup installs.
#![cfg(all(target_os = "linux", debug_assertions))]

#[path = "support/desktop.rs"]
mod desktop;
mod support;

use desktop::*;
use serde_json::{json, Value};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};
use support::{copy_dir, data_snapshot, text};

/// A program that knows how envbro talks to its background process.
struct Client(BufReader<UnixStream>);

impl Client {
    fn new(d: &Desktop) -> Self {
        Self(BufReader::new(UnixStream::connect(d.socket()).unwrap()))
    }

    fn send(&self, message: &Value) {
        let _ = writeln!(self.0.get_ref(), "{message}");
    }

    /// `Null` when the connection was closed.
    fn receive(&mut self) -> Value {
        let mut line = String::new();
        let _ = self.0.read_line(&mut line);
        serde_json::from_str(&line).unwrap_or_default()
    }

    fn ask(&mut self, message: &Value) -> Value {
        self.send(message);
        self.receive()
    }

    /// Asks for this, and the user approves it.
    fn approved(d: &Desktop, purpose: Value) -> Self {
        let mut client = Self::new(d);
        client.send(&request(&d.sb.vault(), 1, purpose));
        d.prompt_or(|| false).unwrap().answer(Answer::Approve);
        assert_eq!(client.receive(), json!({"Ok": "Approved"}));
        client
    }
}

fn request(vault: &Path, protocol: u32, purpose: Value) -> Value {
    json!({"protocol": protocol, "root": vault, "purpose": purpose})
}

#[track_caller]
fn assert_error(reply: &Value, words: &str) {
    let error = reply["Err"]["chain"].to_string();
    assert!(error.contains(words), "no {words:?} in: {reply}");
}

fn put(filename: &str) -> Value {
    let file = json!({"filename": filename, "content": "413d31"});
    json!({"Put": {"secret": "web/dev", "file": file, "changes": {}, "expect": "Anything"}})
}

fn put_key(secret: &str, key: &str) -> Value {
    json!({"PutKey": {
        "secret": secret, "key": key, "value": "x", "replace": true,
        "change": {"description": "x"},
    }})
}

#[test]
fn an_approval_is_only_for_what_the_prompt_said() {
    let forced = |secret| json!({"secret": secret, "force": true});
    // With the steps that it allows of those below.
    let purposes = [
        (json!("Find"), &[0][..]),
        (json!({"Use": "web/dev"}), &[1]),
        (json!({"Show": "web/dev"}), &[1]),
        (json!({"Set": "web/dev"}), &[1]),
        (json!({"Add": ["web/dev", "NEW"]}), &[]),
        (json!({"Describe": ["web/dev", "NEW"]}), &[]),
        (json!({"Register": forced("web/new")}), &[]),
        (json!({"Remove": forced("web/new")}), &[]),
    ];
    // Side by side, because there is a pause after each touch.
    thread::scope(|scope| {
        for (purpose, allowed) in purposes {
            scope.spawn(move || assert_allows_only(&purpose, allowed));
        }
    });
}

#[track_caller]
fn assert_allows_only(purpose: &Value, allowed: &[usize]) {
    let d = Desktop::new();
    d.unlock(&[]);
    let before = data_snapshot(&d.sb.vault());
    let delete = |secret| json!({"Delete": {"secret": secret, "expect": "Anything"}});
    let change = json!({"description": "x"});
    let steps = [
        json!("List"),
        json!({"Get": "web/dev"}),
        json!({"Get": "web/prod"}),
        json!({"Keys": "web/prod"}),
        put("x.env"),
        put_key("web/dev", "TOKEN"),
        put_key("web/prod", "NEW"),
        json!({"Describe": {"secret": "web/dev", "key": "TOKEN", "change": change}}),
        delete("web/dev"),
        delete("web/prod"),
    ];
    for (n, step) in steps.iter().enumerate() {
        let mut client = if *purpose == "Find" && n > 0 {
            // Still approved.
            let mut client = Client::new(&d);
            let reply = client.ask(&request(&d.sb.vault(), 1, purpose.clone()));
            assert_eq!(reply, json!({"Ok": "Approved"}));
            client
        } else {
            Client::approved(&d, purpose.clone())
        };
        let reply = client.ask(step);
        if allowed.contains(&n) {
            assert!(reply.get("Ok").is_some(), "{purpose} {step}: {reply}");
        } else {
            assert_error(&reply, "not what the user has approved");
            // That ends it.
            assert_eq!(client.ask(&steps[0]), Value::Null, "{purpose} {step}");
        }
    }
    assert!(data_snapshot(&d.sb.vault()) == before, "the vault changed");
}

#[test]
fn an_approval_is_for_one_change() {
    let d = Desktop::new();
    d.unlock(&[]);
    let mut client = Client::approved(&d, json!({"Add": ["web/dev", "NEW"]}));
    let step = put_key("web/dev", "NEW");
    assert_eq!(client.ask(&step), json!({"Ok": null}));
    assert_eq!(client.ask(&step), Value::Null);
}

#[test]
fn an_approval_ends() {
    let minute = Duration::from_millis(500);
    let d = Desktop::with_minute(minute);
    d.unlock(&[]);
    let mut client = Client::approved(&d, json!("Find"));
    assert!(client.ask(&json!("List")).get("Ok").is_some());
    thread::sleep(10 * minute);
    let reply = client.ask(&json!("List"));
    assert_error(&reply, "too long ago");
}

/// `envbro set` would write such a file somewhere else.
#[test]
fn an_env_file_cannot_have_a_path_for_a_name() {
    let d = Desktop::new();
    d.unlock(&[]);
    for name in ["../x.env", "/tmp/x.env", "a/x.env", "..", "", "x.env/"] {
        let purpose = json!({"Register": {"secret": "web/dev", "force": true}});
        let mut client = Client::approved(&d, purpose);
        assert_error(&client.ask(&put(name)), "not valid");
    }
}

#[test]
fn a_request_of_another_version_asks_for_a_new_unlock() {
    let d = Desktop::new();
    d.unlock(&[]);
    for request in [
        request(&d.sb.vault(), 2, json!("Find")),
        request(&d.sb.vault(), 1, json!("Everything")),
        json!("?"),
    ] {
        assert_error(&Client::new(&d).ask(&request), "envbro unlock");
    }
    assert!(d.prompt_or(|| true).is_none(), "a prompt");
}

/// Another vault stays locked, also if its secrets have the same names.
#[test]
fn only_the_vault_that_was_unlocked_is_open() {
    let mut d = Desktop::new();
    let other = Desktop::new();
    d.unlock(&[]);
    let root = other.sb.vault().to_str().unwrap().to_owned();
    d.env.insert("ENVBRO_ROOT", root);
    d.assert_locked();
}

#[test]
fn a_request_ends_with_the_command_that_made_it() {
    let d = Desktop::new();
    d.unlock(&[]);
    let mut running = d.start(&["find"]);
    let prompt = d.prompt(&mut running);
    drop(running);
    assert!(d.cancelled.recv_timeout(PATIENCE).is_ok(), "still asks");
    prompt.answer(Answer::Approve);
    assert!(d.asks(&["find"]), "approved for a command that was gone");
}

/// Questions come after the touch, which is still the only one.
#[test]
fn commands_can_ask_questions_while_they_have_an_approval() {
    let d = Desktop::new();
    d.unlock(&[]);
    let file = d.path("src/new.env");
    fs::write(&file, "TOKEN=canary-other-value").unwrap();
    let path = file.to_str().unwrap();
    for (args, asked, shown) in [
        (
            &["register", "web", "dev", "--path", path][..],
            "read and overwrite web/dev",
            "canary-other-value",
        ),
        (&["rm", "web", "prod"], "read and remove web/prod", PROD),
    ] {
        let mut terminal = d.terminal(args);
        let prompt = d.prompt_or(|| false).unwrap();
        assert!(prompt.text.contains(asked), "{}", prompt.text);
        prompt.answer(Answer::Approve);
        let mut questions = 0;
        while terminal.waits() {
            terminal.enter("y");
            questions += 1;
        }
        assert!(questions > 0, "{}", terminal.seen());
        let (status, printed) = terminal.exit();
        assert!(status.success(), "{printed}");
        assert!(printed.contains(shown), "{printed}");
        assert!(d.prompt_or(|| true).is_none(), "a second prompt");
    }
    let found = text(&d.with_passphrase(&["list"]));
    assert!(found.contains("dev") && !found.contains("prod"), "{found}");
}

/// What a command does about a damaged file, it does here too.
#[test]
fn a_damaged_entry_can_be_replaced_or_removed_by_force() {
    let d = Desktop::new();
    d.unlock(&[]);
    for entry in fs::read_dir(d.sb.vault().join("entries")).unwrap() {
        fs::write(entry.unwrap().path(), "damaged").unwrap();
    }
    fs::write(d.path("src/new.env"), "TOKEN=x").unwrap();
    let register = ["register", "web", "dev", "--path", "new.env"];
    let out = d.ask(&register, Answer::Approve).1;
    assert_refused(&out, "--force replaces it anyway");
    let forced = [&register[..], &["-f"]].concat();
    for args in [&forced[..], &["rm", "web", "prod", "-f"]] {
        let out = d.ask(args, Answer::Approve).1;
        assert!(out.status.success(), "{args:?}: {out:?}");
    }
    assert!(d.asks(&["run", "web/dev", "--", "true"]));
}

/// Or polkit would ignore the file. The simulated one doesn't parse it.
#[test]
fn the_policy_is_well_formed_and_the_command_shown_is_the_one_run() {
    let d = Desktop::without_setup();
    let mut terminal = d.terminal(&["setup"]);
    assert!(terminal.waits(), "{}", terminal.seen());
    let plan = terminal.question();
    terminal.enter("y");
    let (status, printed) = terminal.exit();
    assert!(status.success(), "{printed}");
    let run = format!("sudo {}", d.sudo_log().trim_end().replace('\n', " "));
    assert!(plan.contains(&run), "no {run:?} in: {plan}");

    let policy = fs::read_to_string(d.policy()).unwrap();
    let mut document = quick_xml::Reader::from_str(&policy);
    document.config_mut().enable_all_checks(true);
    let mut path = vec![];
    let mut found = vec![];
    loop {
        use quick_xml::events::Event::*;
        let event = document.read_event();
        match event.unwrap_or_else(|e| panic!("{e} in: {policy}")) {
            Start(tag) => path.push(String::from_utf8(tag.name().0.to_vec()).unwrap()),
            End(_) => drop(path.pop()),
            Text(text) => found.push((path.join("/"), text.decode().unwrap().into_owned())),
            Eof => break,
            _ => {}
        }
    }
    let defaults = "policyconfig/action/defaults";
    let expected = (format!("{defaults}/allow_active"), "auth_self".to_owned());
    assert!(found.contains(&expected), "{found:?}");
}

// How often the user is asked, and for what.

/// A finger on its way to the reader must not approve what the user hasn't read.
#[test]
fn a_prompt_never_follows_another_one_at_once() {
    let d = Desktop::new();
    d.unlock(&[]);
    let waiting = |secret| {
        let client = Client::new(&d);
        client.send(&request(&d.sb.vault(), 1, json!({"Show": secret})));
        client
    };
    let first = waiting("web/dev");
    let shown = d.prompt_or(|| false).unwrap();
    let _others = ["web/prod"; 3].map(waiting);
    // Whether the command that asked is gone, or the user declines or fails.
    drop(first);
    let mut ended = Instant::now();
    drop(shown);
    for answer in [Answer::Dismiss, Answer::Fail] {
        let prompt = d.prompt_or(|| false).unwrap();
        assert!(ended.elapsed() >= Duration::from_secs(1), "too early");
        assert!(prompt.text.contains("web/prod"), "{}", prompt.text);
        ended = Instant::now();
        prompt.answer(answer);
    }
    // But the user's own requests don't have to wait for long.
    d.prompt_or(|| false).unwrap().answer(Answer::Dismiss);
    ended = Instant::now();
    assert!(d.asks(&["find"]));
    assert!(ended.elapsed() < Duration::from_secs(6), "too late");
}

#[test]
fn a_command_that_cannot_succeed_does_not_ask() {
    let d = Desktop::new();
    d.unlock(&[]);
    fs::write(d.path("src/new.env"), "NEW=x").unwrap();
    let empty = ["register", "web", "new", "--path", "new.env"];
    let empty = [&empty[..], &["--describe", "NEW= "]].concat();
    for args in [
        &["rm", "web", "dev"][..],
        &["describe", "web/dev", "TOKEN"],
        &["add", "web/dev", "NEW"],
        &["add", "web/dev", "TOKEN", "-f", "--description", " "],
        &empty,
    ] {
        let (asked, out) = d.approve(args);
        assert_eq!(asked, 0, "{args:?}");
        assert_refused(&out, "");
    }
    // Nor without a value.
    let mut running = spawn(
        d.command(&["add", "web/dev", "NEW", "--description", "x"]),
        "",
    );
    assert!(d.prompt_or(|| running.is_done()).is_none(), "a prompt");
    assert_refused(&running.finish(), "The value is empty");
}

#[test]
fn a_prompt_says_whether_something_gets_lost() {
    let d = Desktop::new();
    d.unlock(&[]);
    fs::write(d.path("src/new.env"), "NEW=x").unwrap();
    let register = ["register", "web", "new", "--path", "new.env"];
    let register = [&register[..], &["--describe", "NEW=x", "-f"]].concat();
    let add = ["add", "web/dev", "NEW", "--description", "x", "-f"];
    for (args, words) in [
        (&register[..], "store web/new"),
        (&register, "overwrite web/new"),
        (&add, "adding NEW"),
        (&add, "replacing the value of NEW"),
    ] {
        let (prompt, out) = d.ask(args, Answer::Approve);
        assert!(out.status.success(), "{args:?}: {out:?}");
        assert!(prompt.contains(words), "no {words:?} in: {prompt}");
    }
}

/// If it was stored between the touch and the change.
#[test]
fn nothing_is_read_or_lost_that_the_prompt_did_not_mention() {
    let d = Desktop::new();
    d.unlock(&[]);
    let mut add = Client::approved(&d, json!({"Add": ["web/dev", "NEW"]}));
    let register = json!({"Register": {"secret": "web/new", "force": false}});
    let mut register = Client::approved(&d, register);
    for secret in ["web/dev", "web/new"] {
        let out = d.with_passphrase(&["add", secret, "NEW", "--description", "x"]);
        assert!(out.status.success(), "{out:?}");
    }
    let before = data_snapshot(&d.sb.vault());
    assert_error(&add.ask(&put_key("web/dev", "NEW")), "already has a value");
    assert_eq!(
        register.ask(&json!({"Get": "web/new"})),
        json!({"Ok": null})
    );
    let mut step = put("x.env");
    step["Put"]["secret"] = json!("web/new");
    assert!(register.ask(&step).get("Err").is_some());
    assert!(data_snapshot(&d.sb.vault()) == before, "something changed");
}

/// Only envbro itself leaves out the part of its command line that the prompt shows already.
#[test]
fn another_program_cannot_look_like_envbro_run() {
    let d = Desktop::new();
    d.unlock(&[]);
    // A script with the name `run`.
    let script = "import socket, sys\n\
                  s = socket.socket(socket.AF_UNIX)\n\
                  s.connect(sys.argv[1])\n\
                  s.sendall(sys.argv[2].encode() + b'\\n')\n\
                  s.recv(9)\n";
    fs::write(d.path("src/run"), script).unwrap();
    for purpose in [json!({"Show": "web/dev"}), json!({"Use": "web/dev"})] {
        let request = request(&d.sb.vault(), 1, purpose).to_string();
        let mut cmd = Command::new("python3");
        cmd.arg("run").arg(d.socket()).arg(request);
        cmd.args(["--", "gh", "issue", "list"]);
        cmd.current_dir(d.path("src"));
        let mut running = spawn(cmd, "");
        let prompt = d.prompt(&mut running);
        assert!(prompt.text.contains("python3 run"), "{}", prompt.text);
        prompt.answer(Answer::Dismiss);
        running.finish();
    }
}

// Whether the key is gone.

#[test]
fn lock_works_whatever_happened_to_the_files() {
    let d = Desktop::new();
    let removed = |names: &[&str]| {
        let background = d.unlock(&["--reuse-approval", "60"]);
        for file in fs::read_dir(d.path("run")).unwrap() {
            let file = file.unwrap();
            let is_named = |name: &&str| file.file_name() == **name;
            if names.is_empty() || names.iter().any(is_named) {
                fs::remove_file(file.path()).unwrap();
            }
        }
        background
    };
    for names in [&["envbro.lock"][..], &["envbro.sock"], &[]] {
        let background = removed(names);
        let out = d.start(&["lock"]).finish();
        assert!(out.status.success(), "{out:?}");
        assert!(background.process.is_gone(Duration::ZERO), "{names:?}");
        d.assert_locked();
    }
    // `unlock` replaces it too.
    let first = removed(&[]);
    d.unlock(&[]);
    assert!(first.process.is_gone(Duration::ZERO), "two of them");
}

/// By an envbro that is newer than the background process.
#[test]
fn a_vault_with_a_newer_format_has_to_be_unlocked_again() {
    let d = Desktop::new();
    let background = d.unlock(&[]);
    let file = d.sb.vault().join("vault.json");
    let mut vault: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    vault["version"] = json!(99);
    fs::write(&file, vault.to_string()).unwrap();
    let request = request(&d.sb.vault(), 1, json!("Find"));
    assert_error(&Client::new(&d).ask(&request), "envbro unlock");
    assert!(background.process.is_gone(PATIENCE), "still there");
}

// What `unlock` says.

#[test]
fn unlock_shows_what_happens_to_the_vault() {
    let d = Desktop::new();
    fs::remove_dir_all(d.sb.vault()).unwrap();
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/vault-v1");
    copy_dir(&fixture, &d.sb.vault());
    let printed = d.unlock_printing(&[]).1;
    let notice = "Older versions of envbro can't open it now";
    assert!(printed.contains(notice), "{printed}");
    assert!(!d.unlock_printing(&[]).1.contains(notice));
}

#[test]
fn unlock_does_not_wait_for_a_compositor_that_hangs() {
    let mut d = Desktop::new();
    let _hangs = UnixListener::bind(d.path("run/wayland-9")).unwrap();
    d.env.insert("WAYLAND_DISPLAY", "wayland-9".into());
    let started = Instant::now();
    let printed = d.unlock_printing(&[]).1;
    assert!(printed.contains("screen locks. It only"), "{printed}");
    assert!(started.elapsed() < Duration::from_secs(30));
}

// Too much, or too slow.

#[test]
fn an_env_file_that_is_too_big_is_a_clear_error() {
    let d = Desktop::new();
    d.unlock(&[]);
    let big = format!("# {}\nBIG=1\n", "x".repeat(40 << 20));
    fs::write(d.path("src/big.env"), big).unwrap();
    let register = ["register", "web", "big", "--path", "big.env", "-f"];
    let register = [&register[..], &["--describe", "BIG=x"]].concat();
    let (_, out) = d.ask(&register, Answer::Approve);
    assert_refused(&out, "up to 32 MB");
    assert!(d.with_passphrase(&register).status.success());
    let (_, out) = d.ask(&["run", "web/big", "--", "true"], Answer::Approve);
    assert_refused(&out, "up to 32 MB");
}

#[test]
fn a_client_cannot_take_its_time_or_send_a_lot_before_an_approval() {
    let d = Desktop::new();
    d.unlock(&[]);
    let started = Instant::now();
    let mut slow = Client::new(&d);
    while slow.0.get_ref().write_all(b" ").is_ok() {
        assert!(started.elapsed() < Duration::from_secs(30), "no end");
        thread::sleep(Duration::from_millis(500));
    }
    assert_error(&slow.receive(), "envbro unlock");

    let mut big = Client::new(&d);
    let sent = big.0.get_ref().write_all(&vec![b' '; 4 << 20]);
    assert!(sent.is_err(), "took all of it");
    assert_error(&big.receive(), "envbro unlock");
}

/// Or an agent may go on asking. A frozen test checks the other errors.
#[test]
fn the_guide_quotes_the_error_about_a_wrong_finger() {
    let d = Desktop::new();
    d.unlock(&[]);
    let (_, out) = d.ask(&["find"], Answer::Fail);
    let error = "The request was not approved";
    assert_refused(&out, error);
    let guide = text(&d.start(&["help"]).finish());
    assert!(guide.contains(&format!("- `{error}`: ")), "{guide}");
}
