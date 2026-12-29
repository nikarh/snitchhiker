//! Prompts: a connection no rule decides waits while a client is asked; the answer (or the timeout) decides it, and
//! an answer can leave a rule behind.

use std::net::TcpListener;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use snitchhiker_client::{ADMIN_SOCKET, Client};
use snitchhiker_proto::v1;

use crate::daemon::Running;
use crate::util::{check, run};

const ASK: &str =
    "mode = \"enforce\"\nno_match = \"ask\"\nno_client = \"deny\"\non_timeout = \"deny\"\n";

fn listener() -> Result<(TcpListener, u16), String> {
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    Ok((listener, port))
}

/// mallory connecting to 127.0.0.1:`port` in the background; prints `connected` or `failed` and how long it took.
fn mallory_connect(port: u16, timeout_secs: u32) -> Result<Child, String> {
    let script = format!(
        "import socket, time\nt = time.monotonic()\ntry:\n    socket.create_connection(('127.0.0.1', {port}), timeout={timeout_secs})\n    print('connected', round(time.monotonic() - t, 2))\nexcept OSError as e:\n    print('failed', round(time.monotonic() - t, 2), e)"
    );
    Command::new("runuser")
        .args(["-u", "mallory", "--", "python3", "-c", &script])
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())
}

fn output(child: Child) -> Result<String, String> {
    let output = child.wait_with_output().map_err(|e| e.to_string())?;
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// A client of the admin socket, subscribed to prompts.
pub(crate) fn listening() -> Result<Client, String> {
    let mut client = Client::connect(Path::new(ADMIN_SOCKET), "e2e", "0")
        .map_err(|e| format!("connecting: {e}"))?;
    client
        .subscribe(v1::Topic::Prompts)
        .map_err(|e| e.to_string())?;
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(|e| e.to_string())?;
    Ok(client)
}

/// The next prompt notice about mallory's connections to `port` (resolutions, and prompts about other traffic, such as
/// the system's time daemon's or what an earlier scenario left connecting, are skipped).
pub(crate) fn next_prompt(client: &mut Client, port: u16) -> Result<v1::Prompt, String> {
    let mallory = nix::unistd::User::from_name("mallory")
        .map_err(|e| e.to_string())?
        .ok_or("no mallory user")?
        .uid
        .as_raw();
    loop {
        let notice = client
            .notice()
            .map_err(|e| format!("waiting for a prompt: {e}"))?;
        if let Some(v1::notice::Body::Prompt(prompt)) = notice.body
            && prompt.uid == mallory
            && prompt.port == u32::from(port)
        {
            return Ok(prompt);
        }
    }
}

/// The next resolution of one of `prompts`, by id (those of prompts about other traffic are skipped).
fn next_resolution(client: &mut Client, prompts: &[u64]) -> Result<v1::PromptResolved, String> {
    loop {
        let notice = client
            .notice()
            .map_err(|e| format!("waiting for a resolution: {e}"))?;
        if let Some(v1::notice::Body::PromptResolved(resolved)) = notice.body
            && prompts.contains(&resolved.id)
        {
            return Ok(resolved);
        }
    }
}

/// The prompts waiting about connections to `port`, once they hold `connections` between them, or after 20 seconds as
/// they are then. A held connection counts once: the kernel doesn't send its SYN again while the first is held.
fn waiting_prompts(
    client: &mut Client,
    port: u16,
    connections: u32,
) -> Result<Vec<v1::Prompt>, String> {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let listed = client
            .call(v1::request::Method::ListPrompts(v1::ListPrompts {}))
            .map_err(|e| e.to_string())?;
        let v1::response::Result::Prompts(listed) = listed else {
            return Err("not a prompt list".to_owned());
        };
        // The system's own traffic may be waiting too.
        let mut mine = listed.prompts;
        mine.retain(|p| p.port == u32::from(port));
        if mine.iter().map(|p| p.waiting).sum::<u32>() >= connections || Instant::now() > deadline {
            return Ok(mine);
        }
        thread::sleep(Duration::from_millis(50));
    }
}

pub fn an_answer_decides_and_leaves_a_rule() -> Result<(), String> {
    let (_listener, port) = listener()?;
    let mut daemon = Running::start("prompt-answer", ASK)?;
    let mut client = listening()?;
    let connecting = mallory_connect(port, 10)?;
    let prompt = next_prompt(&mut client, port)?;
    // The connection waits while nobody has answered.
    thread::sleep(Duration::from_millis(500));
    client
        .call(v1::request::Method::AnswerPrompt(v1::AnswerPrompt {
            id: prompt.id,
            action: v1::Action::Allow.into(),
            duration: v1::Duration::Forever.into(),
            suggestion: 0,
            conditions: None,
            folder: None,
        }))
        .map_err(|e| format!("answering: {e}"))?;
    let first = output(connecting)?;
    let resolution = next_resolution(&mut client, &[prompt.id])?;
    // The rule decides the next connection, without a prompt.
    let second = output(mallory_connect(port, 3)?)?;
    let rules = daemon.cli(&["rules"])?;
    daemon.stop()?;
    let found = format!("{prompt:?}\nfirst: {first}second: {second}{rules}");
    check(
        prompt.uid == 1001 && prompt.port == u32::from(port),
        "the prompt doesn't describe the connection",
        &found,
    )?;
    check(
        prompt
            .suggestions
            .first()
            .is_some_and(|s| !s.broad && s.label.contains(&port.to_string())),
        "the first suggestion isn't the narrow rule",
        &found,
    )?;
    check(
        first.starts_with("connected"),
        "the answered connection didn't go through",
        &found,
    )?;
    check(
        resolution.rule.is_some() && resolution.by == "e2e",
        "the resolution doesn't name the rule and who answered",
        &found,
    )?;
    check(
        second.starts_with("connected"),
        "the rule the answer made didn't decide the next connection",
        &found,
    )?;
    check(
        rules.contains(&format!(":{port}")),
        "the rule isn't listed",
        &rules,
    )?;
    // python3 is the program: its rule goes in its own folder, Apps/python3.x.
    check(
        rules.contains("Apps/python3"),
        "the rule isn't in the program's folder",
        &rules,
    )
}

pub fn unanswered_prompts_time_out() -> Result<(), String> {
    let (_listener, port) = listener()?;
    let mut daemon = Running::start(
        "prompt-timeout",
        "mode = \"enforce\"\nno_match = \"ask\"\nno_client = \"allow\"\non_timeout = \"deny\"\nprompt_timeout_secs = 2\n",
    )?;
    let mut client = listening()?;
    let start = Instant::now();
    let connecting = mallory_connect(port, 6)?;
    let prompt = next_prompt(&mut client, port)?;
    let resolution = next_resolution(&mut client, &[prompt.id])?;
    let waited = start.elapsed();
    let result = output(connecting)?;
    daemon.stop()?;
    let found = format!("{prompt:?}\n{resolution:?}\nafter {waited:?}: {result}");
    check(
        resolution.timed_out && resolution.id == prompt.id,
        "the prompt didn't time out",
        &found,
    )?;
    check(
        waited >= Duration::from_secs(2),
        "it timed out early",
        &found,
    )?;
    check(
        !result.starts_with("connected"),
        "a connection went through after its prompt timed out",
        &found,
    )
}

pub fn the_same_connections_share_a_prompt() -> Result<(), String> {
    let (_listener, port) = listener()?;
    let mut daemon = Running::start("prompt-coalesce", ASK)?;
    let mut client = listening()?;
    let first = mallory_connect(port, 30)?;
    let second = mallory_connect(port, 30)?;
    let prompt = next_prompt(&mut client, port)?;
    // Answered only once both wait: "once" doesn't decide a connection that comes after it.
    let mine = waiting_prompts(&mut client, port, 2)?;
    client
        .call(v1::request::Method::AnswerPrompt(v1::AnswerPrompt {
            id: prompt.id,
            action: v1::Action::Allow.into(),
            duration: v1::Duration::Once.into(),
            suggestion: 0,
            conditions: None,
            folder: None,
        }))
        .map_err(|e| e.to_string())?;
    let (first, second) = (output(first)?, output(second)?);
    let rules = daemon.cli(&["rules"])?;
    daemon.stop()?;
    let found = format!("{mine:?}\n{first}{second}{rules}");
    check(
        mine.len() == 1,
        "the connections got separate prompts",
        &found,
    )?;
    check(
        mine.first().is_some_and(|p| p.waiting >= 2),
        "the prompt doesn't count both",
        &found,
    )?;
    check(
        first.starts_with("connected") && second.starts_with("connected"),
        "one answer didn't decide both connections",
        &found,
    )?;
    check(
        !rules.contains(&format!(":{port}")),
        "an answer for once left a rule",
        &rules,
    )
}

pub fn without_listeners_no_client_decides() -> Result<(), String> {
    let (_listener, port) = listener()?;
    let mut daemon = Running::start(
        "prompt-nobody",
        "mode = \"enforce\"\nno_match = \"ask\"\nno_client = \"allow\"\n",
    )?;
    let result = output(mallory_connect(port, 3)?)?;
    daemon.stop()?;
    let seconds: f64 = result
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(f64::MAX);
    check(
        result.starts_with("connected") && seconds < 1.0,
        "with nobody to ask, no_client didn't decide at once",
        &result,
    )
}

/// mallory running a copy of curl at `exe` to 127.0.0.1:`port` (held, or waiting for an answer it never gets).
fn mallory_curl(exe: &str, port: u16) -> Result<Child, String> {
    Command::new("runuser")
        .args(["-u", "mallory", "--", exe, "-s", "-m", "15"])
        .arg(format!("http://127.0.0.1:{port}"))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| e.to_string())
}

pub fn versions_of_a_program_share_a_prompt() -> Result<(), String> {
    let (_listener, port) = listener()?;
    let dir = "/opt/e2e-tool/versions";
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    for version in ["1.0.0", "1.0.1"] {
        std::fs::copy("/usr/bin/curl", format!("{dir}/{version}")).map_err(|e| e.to_string())?;
    }
    let mut daemon = Running::start("prompt-versions", ASK)?;
    let mut client = listening()?;
    let mut old = mallory_curl(&format!("{dir}/1.0.0"), port)?;
    let opened = next_prompt(&mut client, port)?;
    let mut new = mallory_curl(&format!("{dir}/1.0.1"), port)?;
    // The second version joins: the prompt is sent again with both.
    let grown = next_prompt(&mut client, port)?;
    let listed = client
        .call(v1::request::Method::ListPrompts(v1::ListPrompts {}))
        .map_err(|e| e.to_string())?;
    // runuser stays the programs' parent: killing it leaves them connecting, into the next scenario.
    let _ = run("pkill", &["-f", dir]);
    let _ = (old.kill(), new.kill(), old.wait(), new.wait());
    daemon.stop()?;
    let v1::response::Result::Prompts(listed) = listed else {
        return Err("not a prompt list".to_owned());
    };
    let found = format!("{opened:?}\n{grown:?}\n{listed:?}");
    check(
        listed
            .prompts
            .iter()
            .filter(|p| p.port == u32::from(port))
            .count()
            == 1
            && grown.id == opened.id,
        "the versions got separate prompts",
        &found,
    )?;
    check(
        grown.exes.len() == 2
            && opened.program == "glob:/opt/e2e-tool/versions/*"
            && opened.name == "e2e-tool",
        "the prompt doesn't name the program and its versions",
        &found,
    )?;
    check(
        opened
            .suggestions
            .first()
            .is_some_and(|s| s.label.starts_with("e2e-tool → ") && s.label.ends_with("as mallory")),
        "the narrowest suggestion isn't named after the program, for its user",
        &found,
    )
}

pub fn a_rule_settles_the_prompts_it_decides() -> Result<(), String> {
    let (_first_listener, first_port) = listener()?;
    let (_second_listener, second_port) = listener()?;
    let mut daemon = Running::start("prompt-settle", ASK)?;
    let mut client = listening()?;
    let first = mallory_connect(first_port, 10)?;
    let prompt = next_prompt(&mut client, first_port)?;
    let second = mallory_connect(second_port, 10)?;
    let other = next_prompt(&mut client, second_port)?;
    // A rule for the program to 127.0.0.1 on any port: it decides the other prompt too.
    client
        .call(v1::request::Method::AnswerPrompt(v1::AnswerPrompt {
            id: prompt.id,
            action: v1::Action::Allow.into(),
            duration: v1::Duration::Forever.into(),
            suggestion: 0,
            conditions: Some(v1::Conditions {
                exe: vec![prompt.program.clone()],
                net: vec!["127.0.0.1".to_owned()],
                uid: vec![prompt.uid],
                protocol: vec!["tcp".to_owned()],
                ..v1::Conditions::default()
            }),
            folder: None,
        }))
        .map_err(|e| format!("answering: {e}"))?;
    let mut resolutions = Vec::new();
    while !resolutions
        .iter()
        .any(|r: &v1::PromptResolved| r.id == other.id)
        || !resolutions.iter().any(|r| r.id == prompt.id)
    {
        resolutions.push(next_resolution(&mut client, &[prompt.id, other.id])?);
    }
    let (first, second) = (output(first)?, output(second)?);
    daemon.stop()?;
    let found = format!("{prompt:?}\n{other:?}\n{resolutions:?}\n{first}{second}");
    let settled = resolutions.iter().find(|r| r.id == other.id);
    check(
        settled.is_some_and(|r| r.rule.is_some() && r.by.is_empty() && !r.timed_out),
        "the other prompt wasn't settled by the rule",
        &found,
    )?;
    check(
        first.starts_with("connected") && second.starts_with("connected"),
        "a connection the rule allows didn't go through",
        &found,
    )
}

pub fn a_prompt_is_given_more_time() -> Result<(), String> {
    let (_listener, port) = listener()?;
    let mut daemon = Running::start(
        "prompt-extend",
        "mode = \"enforce\"\nno_match = \"ask\"\nno_client = \"deny\"\non_timeout = \"deny\"\nprompt_timeout_secs = 2\n",
    )?;
    let mut client = listening()?;
    let connecting = mallory_connect(port, 15)?;
    let prompt = next_prompt(&mut client, port)?;
    let until_ms = prompt.expires_ms + 4000;
    client
        .call(v1::request::Method::ExtendPrompt(v1::ExtendPrompt {
            id: prompt.id,
            until_ms,
        }))
        .map_err(|e| format!("extending: {e}"))?;
    let extended = next_prompt(&mut client, port)?;
    // Past its first timeout, it still waits: the answer decides it.
    thread::sleep(Duration::from_secs(3));
    client
        .call(v1::request::Method::AnswerPrompt(v1::AnswerPrompt {
            id: prompt.id,
            action: v1::Action::Allow.into(),
            duration: v1::Duration::Once.into(),
            suggestion: 0,
            conditions: None,
            folder: None,
        }))
        .map_err(|e| format!("answering after the first timeout: {e}"))?;
    let result = output(connecting)?;
    daemon.stop()?;
    let found = format!("{prompt:?}\n{extended:?}\n{result}");
    check(
        extended.id == prompt.id && extended.expires_ms == until_ms,
        "the prompt wasn't sent again with its new time",
        &found,
    )?;
    check(
        result.starts_with("connected"),
        "the prompt timed out though it was given more time",
        &found,
    )
}
