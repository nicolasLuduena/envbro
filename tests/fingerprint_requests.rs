//! Ticket #24: what the background process does for programs that talk to its socket themselves, and
//! for commands that ask questions while they have an approval. Also what setup installs.
#![cfg(all(target_os = "linux", debug_assertions))]

#[path = "support/desktop.rs"]
mod desktop;
mod support;

use desktop::*;
use rustix::io::Errno;
use rustix::net::{bind, connect, listen, socket_with};
use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
use rustix::pty::{grantpt, ioctl_tiocgptpeer, openpt, unlockpt, OpenptFlags};
use rustix::termios::{tcgetattr, LocalModes};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::symlink;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};
use support::{copy_dir, data_snapshot, text, PASS};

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

/// Another connection to the bus with the simulated polkit and logind.
fn bus(d: &Desktop) -> zbus::blocking::Connection {
    let address = d.env["ENVBRO_TEST_SYSTEM_BUS"].as_str();
    zbus::blocking::connection::Builder::address(address)
        .and_then(|builder| builder.build())
        .unwrap()
}

/// With a rule on this machine that makes polkit remember approvals, another program of the user can
/// get one for the background process, about whatever it says.
#[test]
fn an_approval_that_another_program_got_from_polkit_does_not_count() {
    let d = Desktop::new();
    let background = d.unlock(&[]);
    d.sim.set(Polkit::AsksAndKeeps);
    drop(Client::approved(&d, json!({"Show": "web/dev"})));
    // Has to wait now, because a prompt has just ended.
    let mut client = Client::new(&d);
    client.send(&request(&d.sb.vault(), 1, json!({"Show": "web/prod"})));
    thread::sleep(Duration::from_millis(300));

    let bus = bus(&d);
    let dbus = zbus::blocking::fdo::DBusProxy::new(&bus).unwrap();
    let mut names = dbus.list_names().unwrap().into_iter();
    let is_background = |name: &zbus::names::OwnedBusName| {
        let pid = dbus.get_connection_unix_process_id(name.as_ref());
        name.starts_with(':') && pid.is_ok_and(|pid| pid as i32 == background.process.pid)
    };
    let name = names.find(is_background).unwrap();
    thread::spawn(move || {
        let subject = HashMap::from([("name", zbus::zvariant::Value::from(name.as_str()))]);
        let details = HashMap::from([("polkit.message", "something harmless")]);
        let request = (("system-bus-name", subject), action(), details, 1u32, "x");
        let _ = bus.call_method(
            Some("org.freedesktop.PolicyKit1"),
            "/org/freedesktop/PolicyKit1/Authority",
            Some("org.freedesktop.PolicyKit1.Authority"),
            "CheckAuthorization",
            &request,
        );
    });
    let harmless = d.prompt_or(|| false).unwrap();
    assert_eq!(harmless.text, "something harmless");
    harmless.answer(Answer::Approve);

    let prompt = d.prompt_or(|| false).unwrap();
    assert!(prompt.text.contains("web/prod"), "{}", prompt.text);
    prompt.answer(Answer::Dismiss);
    assert_error(&client.receive(), "declined");
}

/// The user's no to one command says nothing about another one.
#[test]
fn other_commands_that_were_refused_allow_nothing() {
    let register = "register web new --path new.env --describe NEW=x";
    let others = [
        "set web dev",
        "add web/dev NEW --description x",
        "describe web/dev TOKEN --description x",
        "rm web dev -f",
        register,
    ];
    // Side by side, because the pauses get longer.
    thread::scope(|scope| {
        for other in others {
            scope.spawn(move || {
                let d = Desktop::new();
                d.unlock(&["--reuse-approval", "5"]);
                fs::write(d.path("src/new.env"), "NEW=x").unwrap();
                for args in [other, "run web/dev -- touch ran", "find"] {
                    let args: Vec<_> = args.split(' ').collect();
                    let out = d.ask(&args, Answer::Dismiss).1;
                    assert_refused(&out, "declined");
                }
                assert!(!d.path("src/ran").exists(), "{other}");
            });
        }
    });
}

/// With the passphrase, nobody is asked, so nothing is checked earlier than ever.
#[test]
fn the_background_process_changes_no_errors_of_commands_with_a_passphrase() {
    let d = Desktop::new();
    d.unlock(&[]);
    for (args, error) in [
        (&["add", "web/dev", "TOKEN"][..], "already has a value"),
        (&["describe", "web/none", "TOKEN"], "Environment not found"),
        (&["rm", "web", "none"], "Environment not found"),
    ] {
        assert_refused(&d.with_passphrase(args), error);
    }
}

#[test]
fn without_a_polkit_agent_the_error_says_where_to_unlock() {
    let d = Desktop::new();
    d.unlock(&[]);
    d.sim.set(Polkit::HasNoAgent);
    let (_, out) = d.approve(&["find"]);
    assert_refused(
        &out,
        "`envbro unlock` in a terminal that was opened on the desktop",
    );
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

/// A socket whose queue is full: connecting to it takes forever.
fn never_accepts(path: &Path) -> Vec<OwnedFd> {
    let address = SocketAddrUnix::new(path).unwrap();
    let flags = SocketFlags::CLOEXEC | SocketFlags::NONBLOCK;
    let new = || socket_with(AddressFamily::UNIX, SocketType::STREAM, flags, None).unwrap();
    let mut sockets = vec![new()];
    bind(&sockets[0], &address).unwrap();
    listen(&sockets[0], 0).unwrap();
    loop {
        sockets.push(new());
        match connect(sockets.last().unwrap(), &address) {
            Err(Errno::AGAIN) => return sockets,
            connected => connected.unwrap(),
        }
        assert!(sockets.len() < 1000, "never full");
    }
}

/// Another program of the user, which listens at this path.
fn start_listening(path: &Path) -> Running {
    let script = "import socket, sys, time\n\
                  s = socket.socket(socket.AF_UNIX)\n\
                  s.bind(sys.argv[1])\n\
                  s.listen()\n\
                  time.sleep(600)\n";
    let mut cmd = Command::new("python3");
    cmd.args(["-c", script]).arg(path);
    let program = spawn(cmd, "");
    let started = Instant::now();
    while UnixStream::connect(path).is_err() {
        assert!(started.elapsed() < PATIENCE, "didn't start");
        thread::sleep(Duration::from_millis(20));
    }
    program
}

/// Where commands reach the background process, any program of the user can put something else.
#[test]
fn lock_and_unlock_work_whatever_is_in_place_of_the_socket() {
    thread::scope(|scope| {
        for planted in ["full queue", "link to one", "other program", "pipe", "file"] {
            scope.spawn(move || assert_locks_despite(planted));
        }
    });
}

#[track_caller]
fn assert_locks_despite(planted: &str) {
    let d = Desktop::new();
    let socket = d.socket();
    let elsewhere = d.path("src/other.sock");
    let background = d.unlock(&[]);
    fs::remove_file(&socket).unwrap();
    let mut full = vec![];
    let mut other = None;
    match planted {
        "full queue" => full = never_accepts(&socket),
        "link to one" => full = never_accepts(&elsewhere),
        "other program" => other = Some(start_listening(&elsewhere)),
        "pipe" => {
            let made = Command::new("mkfifo").arg(&socket).status().unwrap();
            assert!(made.success());
        }
        _ => fs::write(&socket, "").unwrap(),
    }
    if fs::exists(&elsewhere).unwrap() {
        symlink(&elsewhere, &socket).unwrap();
    }

    let started = Instant::now();
    let out = d.start(&["lock"]).finish();
    assert!(out.status.success(), "{planted}: {out:?}");
    assert!(started.elapsed() < Duration::from_secs(6), "{planted}");
    assert!(background.process.is_gone(Duration::ZERO), "{planted}");
    // The other program could answer, but doesn't.
    if other.is_none() {
        d.assert_locked();
    }
    // It gets replaced.
    d.unlock(&[]);
    assert!(d.asks(&["run", "web/dev", "--", "true"]), "{planted}");
    assert!(!other.is_some_and(|mut o| o.is_done()), "it was ended");
    drop(full);
}

/// Like `d.command(args)`, but run by `unshare` with these arguments. `None` if this machine doesn't let
/// users do that.
fn command_apart(d: &Desktop, unshare: &[&str], args: &[&str]) -> Option<Command> {
    is_allowed(unshare).then(|| apart(d, unshare, args))
}

fn is_allowed(unshare: &[&str]) -> bool {
    let trial = Command::new("unshare").args(unshare).arg("true").output();
    let is_allowed = trial.unwrap().status.success();
    if !is_allowed {
        // `eprintln!` would only show if the test fails.
        let skipped = format!(
            "SKIPPED: `unshare {}` isn't allowed here\n",
            unshare.join(" ")
        );
        std::io::stderr().write_all(skipped.as_bytes()).unwrap();
    }
    is_allowed
}

fn apart(d: &Desktop, unshare: &[&str], args: &[&str]) -> Command {
    let mut cmd = Command::new("unshare");
    cmd.args(unshare);
    let inner = d.command(args);
    cmd.arg(inner.get_program()).args(inner.get_args());
    cmd.env_clear().current_dir(d.path("src"));
    cmd.env("PATH", "/usr/bin:/bin");
    for (name, value) in inner.get_envs() {
        if let Some(value) = value {
            cmd.env(name, value);
        }
    }
    cmd
}

#[test]
fn lock_works_from_another_network_namespace() {
    let d = Desktop::new();
    let Some(cmd) = command_apart(&d, &["--user", "--map-root-user", "--net"], &["lock"]) else {
        return;
    };
    let background = d.unlock(&[]);
    fs::remove_file(d.socket()).unwrap();
    let out = spawn(cmd, "").finish();
    assert!(out.status.success(), "{out:?}");
    assert!(background.process.is_gone(Duration::ZERO), "still there");
}

#[test]
fn lock_says_so_if_the_background_process_is_outside_its_container() {
    let d = Desktop::new();
    for (options, words) in [
        ("--mount-proc", "runs outside this container"),
        ("--kill-child", "processes of this container"),
    ] {
        let apart = ["--user", "--map-root-user", "--pid", "--fork", options];
        let Some(cmd) = command_apart(&d, &apart, &["lock"]) else {
            return;
        };
        let background = d.unlock(&[]);
        let out = spawn(cmd, "").finish();
        assert_refused(&out, words);
        assert!(!text(&out).contains("vault is locked"), "{out:?}");
        assert!(!background.process.is_gone(Duration::ZERO), "{options}");
        assert!(d.start(&["lock"]).finish().status.success());
        assert!(background.process.is_gone(Duration::ZERO), "{options}");
    }
}

/// With a `/proc` that hides processes whose memory is protected, runs the script with `$0` and `$@` for
/// the command. The leader of the user's session gets a stand-in there with the same number.
fn hiding(d: &Desktop, script: &str, args: &[&str]) -> Option<Command> {
    let (uid, gid) = (uid(), rustix::process::getgid().as_raw());
    let session = zbus::blocking::Proxy::new(
        &bus(d),
        "org.freedesktop.login1",
        SESSION,
        "org.freedesktop.login1.Session",
    );
    let leader: u32 = session.unwrap().get_property("Leader").unwrap();
    // The second namespace is there to be nobody special in the first one.
    let hide = format!(
        "mount -t proc -o hidepid=2 proc /proc && \
         echo $(({leader} - 1)) > /proc/sys/kernel/ns_last_pid && \
         {{ sleep 600 & }} && [ $! = {leader} ] && \
         exec unshare --user --map-user={uid} --map-group={gid} sh -c \"$0\" \"$@\""
    );
    let options = "--user --map-root-user --mount --pid --fork --kill-child sh -c";
    let mut unshare: Vec<_> = options.split(' ').collect();
    unshare.extend([&hide, "exec \"$0\" \"$@\""]);
    if !is_allowed(&unshare) {
        return None;
    }
    *unshare.last_mut()? = script;
    Some(apart(d, &unshare, args))
}

/// `envbro lock` goes by what is in `/proc`.
#[test]
fn unlock_fails_where_lock_could_not_find_the_background_process() {
    let d = Desktop::new();
    // At a terminal of its own.
    let script = "exec setsid -c \"$0\" \"$@\"";
    let Some(mut cmd) = hiding(&d, script, &["unlock"]) else {
        return;
    };
    let flags = OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC;
    let ours = openpt(flags).unwrap();
    grantpt(&ours).unwrap();
    unlockpt(&ours).unwrap();
    let theirs = fs::File::from(ioctl_tiocgptpeer(&ours, flags).unwrap());
    cmd.stdin(theirs.try_clone().unwrap());
    cmd.stdout(theirs.try_clone().unwrap()).stderr(theirs);
    let mut child = cmd.spawn().unwrap();
    drop(cmd);
    let mut terminal = fs::File::from(ours);
    let mut printed = String::new();
    let mut buffer = [0; 4096];
    // Fails at the end.
    while let Ok(n @ 1..) = terminal.read(&mut buffer) {
        let had_asked = printed.contains("Passphrase");
        printed += &String::from_utf8_lossy(&buffer[..n]);
        if !had_asked && printed.contains("Passphrase") {
            // What is typed before that gets lost.
            while tcgetattr(&terminal)
                .unwrap()
                .local_modes
                .contains(LocalModes::ECHO)
            {
                thread::sleep(Duration::from_millis(5));
            }
            writeln!(terminal, "{PASS}").unwrap();
        }
    }
    assert!(!child.wait().unwrap().success(), "{printed}");
    assert!(printed.contains("hidepid"), "{printed}");
    let background = d.inhibitors.try_iter().last().unwrap();
    assert!(background.is_released(PATIENCE), "still has the key");
    d.assert_locked();
}

/// Such as one that was started before `/proc` hid it.
#[test]
fn lock_says_so_if_the_process_at_the_socket_is_hidden() {
    let d = Desktop::new();
    let script = "python3 -c 'import ctypes, socket, sys, time\n\
                  ctypes.CDLL(None).prctl(4, 0, 0, 0, 0)\n\
                  s = socket.socket(socket.AF_UNIX)\n\
                  s.bind(sys.argv[1])\n\
                  s.listen()\n\
                  time.sleep(600)' \"$XDG_RUNTIME_DIR/envbro.sock\" &\n\
                  while ! [ -S \"$XDG_RUNTIME_DIR/envbro.sock\" ]; do sleep 0.05; done\n\
                  sleep 0.2; \"$0\" \"$@\"";
    let Some(cmd) = hiding(&d, script, &["lock"]) else {
        return;
    };
    let out = spawn(cmd, "").finish();
    assert_refused(&out, "hidepid");
    assert_refused(&out, "may still be unlocked");
}

#[test]
fn lock_says_where_it_found_nothing() {
    let mut d = Desktop::new();
    let background = d.unlock(&[]);
    let real = d.path("run");
    let other = d.path("src/run");
    fs::create_dir(&other).unwrap();
    let lock = |d: &Desktop| {
        let out = d.start(&["lock"]).finish();
        assert!(out.status.success(), "{out:?}");
        text(&out)
    };
    d.env
        .insert("XDG_RUNTIME_DIR", other.to_str().unwrap().into());
    let printed = lock(&d);
    assert!(printed.contains(other.to_str().unwrap()), "{printed}");
    assert!(!printed.contains("is locked"), "{printed}");
    assert!(!background.process.is_gone(Duration::ZERO));
    d.env
        .insert("XDG_RUNTIME_DIR", real.to_str().unwrap().into());
    assert!(lock(&d).contains("The vault is locked"));
    assert!(lock(&d).contains("Nothing to lock"));
}

#[test]
fn unlock_does_not_wait_forever_for_another_one() {
    let d = Desktop::new();
    let dir = fs::File::open(d.path("run")).unwrap();
    dir.lock().unwrap();
    let mut terminal = d.terminal(&["unlock"]);
    assert!(terminal.waits(), "{}", terminal.seen());
    terminal.enter(PASS);
    let (status, printed) = terminal.exit();
    assert!(!status.success(), "{printed}");
    assert!(printed.contains("XDG_RUNTIME_DIR"), "{printed}");
    d.assert_locked();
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

/// Only what gets stored may be that long, and only a person needs time.
#[test]
fn a_client_cannot_take_its_time_or_send_a_lot_after_an_approval_to_read() {
    thread::scope(|scope| {
        for purpose in [json!("Find"), json!({"Use": "web/dev"})] {
            scope.spawn(move || assert_reads_soon(&purpose));
        }
    });
}

#[track_caller]
fn assert_reads_soon(purpose: &Value) {
    let d = Desktop::new();
    d.unlock(&["--reuse-approval", "5"]);
    drop(Client::approved(&d, purpose.clone()));
    // Without another touch.
    let approved = || {
        let mut client = Client::new(&d);
        let reply = client.ask(&request(&d.sb.vault(), 1, purpose.clone()));
        assert_eq!(reply, json!({"Ok": "Approved"}));
        client
    };
    let mut idle = approved();
    let big = approved();
    let started = Instant::now();
    let sent = big.0.get_ref().write_all(&vec![b' '; 4 << 20]);
    assert!(sent.is_err(), "{purpose}: took all of it");
    assert_error(&idle.receive(), "took too long");
    assert_eq!(idle.receive(), Value::Null);
    assert!(started.elapsed() < Duration::from_secs(8), "{purpose}");
}

/// Such as a pager. The background process doesn't wait that long for the next step.
#[test]
fn find_has_no_false_warning_if_its_output_is_read_slowly() {
    let d = Desktop::new();
    let long = "x".repeat(100_000);
    let add = ["add", "web/dev", "LONG", "--description", &long];
    assert!(d.with_passphrase(&add).status.success());
    fs::write(d.path("src/none.env"), "# nothing\n").unwrap();
    let register = ["register", "web", "none", "--path", "none.env"];
    assert!(d.with_passphrase(&register).status.success());
    d.unlock(&[]);
    let mut child = d
        .command(&["find"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    d.prompt_or(|| false).unwrap().answer(Answer::Approve);
    thread::sleep(Duration::from_secs(7));
    assert!(child.try_wait().unwrap().is_none(), "all of it fit");
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "{:?}", out.status);
    let warnings = String::from_utf8_lossy(&out.stderr);
    assert!(!warnings.contains("can't be found"), "{warnings}");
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
