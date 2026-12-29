//! Host rules: the daemon learns names from the DNS answers processes receive, and only from answers to queries they
//! sent.

use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::process::Command;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{Name, RData, Record, RecordType};

use crate::daemon::Running;
use crate::util::{check, eventually, run};

const RESOLVER: &str = "127.0.0.2:53";
const NAME: &str = "app.example.test";
const ADDRESS: &str = "127.0.0.9";

/// A resolver answering every A query for `NAME` with `ADDRESS`, until dropped.
struct Resolver {
    stop: Arc<AtomicBool>,
}

impl Resolver {
    fn start() -> Result<Self, String> {
        let socket = UdpSocket::bind(RESOLVER).map_err(|e| format!("resolver: {e}"))?;
        socket
            .set_read_timeout(Some(Duration::from_millis(100)))
            .map_err(|e| e.to_string())?;
        let stop = Arc::new(AtomicBool::new(false));
        let stopping = Arc::clone(&stop);
        thread::spawn(move || {
            let mut buffer = [0_u8; 512];
            while !stopping.load(Ordering::Relaxed) {
                let Ok((length, from)) = socket.recv_from(&mut buffer) else {
                    continue;
                };
                let Some(query) = buffer.get(..length).and_then(|b| Message::from_vec(b).ok())
                else {
                    continue;
                };
                let mut response =
                    Message::new(query.metadata.id, MessageType::Response, OpCode::Query);
                for question in &query.queries {
                    response.add_query(question.clone());
                    if question.name().to_utf8().trim_end_matches('.') == NAME {
                        response.add_answer(answer(NAME, ADDRESS));
                    }
                }
                if let Ok(bytes) = response.to_vec() {
                    let _ = socket.send_to(&bytes, from);
                }
            }
        });
        Ok(Self { stop })
    }
}

impl Drop for Resolver {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

fn answer(name: &str, address: &str) -> Record {
    Record::from_rdata(
        Name::from_str(&format!("{name}.")).unwrap_or_default(),
        60,
        RData::A(A(address
            .parse()
            .unwrap_or(std::net::Ipv4Addr::UNSPECIFIED))),
    )
}

/// Runs python as mallory: optionally resolves `NAME` through the test resolver first, then connects to `address`.
fn mallory(resolve: bool, address: &str, port: u16) -> Result<String, String> {
    let resolve = if resolve {
        format!(
            "q = struct.pack('>HHHHHH', 0x1234, 0x0100, 1, 0, 0, 0) + b''.join(bytes([len(l)]) + l.encode() for l in '{NAME}'.split('.')) + b'\\x00' + struct.pack('>HH', 1, 1)\n\
             u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\nu.settimeout(2)\nu.sendto(q, ('127.0.0.2', 53))\n\
             print('resolved', socket.inet_ntoa(u.recv(512)[-4:]))\n"
        )
    } else {
        String::new()
    };
    let script = format!(
        "import socket, struct\n{resolve}try:\n    socket.create_connection(('{address}', {port}), timeout=2)\n    print('connected')\nexcept OSError as e:\n    print('failed', e)"
    );
    let output = Command::new("runuser")
        .args(["-u", "mallory", "--", "python3", "-c", &script])
        .output()
        .map_err(|e| e.to_string())?;
    Ok(format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    ))
}

fn listen(address: &str) -> Result<(TcpListener, u16), String> {
    let listener = TcpListener::bind(format!("{address}:0")).map_err(|e| e.to_string())?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    Ok((listener, port))
}

fn start_with_rules(name: &str, port: u16) -> Result<Running, String> {
    let daemon = Running::start(name, "mode = \"enforce\"\nno_match = \"deny\"\n")?;
    daemon.cli(&[
        "rules",
        "add",
        "allow",
        "--exe",
        "glob:/usr/bin/python3*",
        "--net",
        "127.0.0.2",
        "--port",
        "53",
        "--protocol",
        "udp",
        "--name",
        "python to the test resolver",
    ])?;
    daemon.cli(&[
        "rules",
        "add",
        "allow",
        "--exe",
        "glob:/usr/bin/python3*",
        "--host",
        NAME,
        "--port",
        &port.to_string(),
        "--name",
        "python to the test host",
    ])?;
    thread::sleep(Duration::from_millis(300));
    Ok(daemon)
}

pub fn host_rules_match_resolved_names() -> Result<(), String> {
    let _resolver = Resolver::start()?;
    let (_named, port) = listen(ADDRESS)?;
    let (_unnamed, other_port) = listen("127.0.0.10")?;
    let mut daemon = start_with_rules("names", port)?;
    let named = mallory(true, ADDRESS, port)?;
    let unnamed = mallory(false, "127.0.0.10", other_port)?;
    thread::sleep(Duration::from_millis(500));
    let events = daemon.cli(&["events", "--limit", "20"])?;
    daemon.stop()?;
    check(
        named.contains("resolved 127.0.0.9") && named.contains("connected"),
        "a connection to a name a host rule allows was blocked",
        &format!("{named}\n{events}"),
    )?;
    check(
        !unnamed.contains("connected"),
        "a connection with no name went through",
        &unnamed,
    )?;
    check(
        events
            .lines()
            .any(|l| l.contains("allow") && l.contains(&format!("{NAME}:{port}"))),
        "the history doesn't show the connection's host name",
        &events,
    )
}

/// More DNS answers than the queue names are learned from has room for, while the daemon reads none: an alert says that
/// answers were lost, and none that connections were refused.
pub fn lost_answers_raise_an_alert() -> Result<(), String> {
    // The queue holds 4096.
    const ANSWERS: usize = 9000;
    let daemon = Running::start("names-lost", "mode = \"enforce\"\nno_match = \"allow\"\n")?;
    let resolver = UdpSocket::bind(RESOLVER).map_err(|e| format!("resolver: {e}"))?;
    let client = UdpSocket::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    // Decided once, then an exchange that both sides have taken part in: what follows waits for no decision.
    let mut buffer = [0_u8; 512];
    for socket in [&resolver, &client] {
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .map_err(|e| e.to_string())?;
    }
    client
        .send_to(b"question", RESOLVER)
        .map_err(|e| e.to_string())?;
    let (_, from) = resolver
        .recv_from(&mut buffer)
        .map_err(|e| format!("no question: {e}"))?;
    resolver
        .send_to(b"answer", from)
        .map_err(|e| e.to_string())?;
    client
        .recv_from(&mut buffer)
        .map_err(|e| format!("no answer: {e}"))?;
    let pid = daemon.pid()?.to_string();
    run("kill", &["-STOP", &pid])?;
    for _ in 0..ANSWERS {
        let _ = resolver.send_to(b"answer", from);
    }
    run("kill", &["-CONT", &pid])?;
    // Losses are looked for once a minute.
    let mut alerts = String::new();
    eventually(Duration::from_secs(90), || {
        alerts = daemon.cli(&["alerts"]).unwrap_or_default();
        alerts.contains("dropped DNS answers")
    });
    check(
        alerts.matches("dropped DNS answers").count() == 1
            && !alerts.contains("waiting for a decision"),
        "lost DNS answers didn't raise one alert about them",
        &alerts,
    )
}

pub fn unsolicited_answers_teach_nothing() -> Result<(), String> {
    let (_spoofed, port) = listen("127.0.0.11")?;
    let mut daemon = start_with_rules("spoofed", port)?;
    // An answer from the resolver's address to a port that never asked, claiming 127.0.0.11 is the allowed name.
    let resolver = UdpSocket::bind(RESOLVER).map_err(|e| format!("spoofing resolver: {e}"))?;
    let mut message = Message::new(7, MessageType::Response, OpCode::Query);
    message.add_query(Query::query(
        Name::from_str(&format!("{NAME}.")).map_err(|e| e.to_string())?,
        RecordType::A,
    ));
    message.add_answer(answer(NAME, "127.0.0.11"));
    let bytes = message.to_vec().map_err(|e| e.to_string())?;
    for port in [40_000_u16, 40_001, 40_002] {
        let _ = resolver.send_to(&bytes, SocketAddr::from(([127, 0, 0, 1], port)));
    }
    thread::sleep(Duration::from_millis(300));
    let spoofed = mallory(false, "127.0.0.11", port)?;
    daemon.stop()?;
    check(
        !spoofed.contains("connected"),
        "a spoofed DNS answer made a connection count as an allowed host",
        &spoofed,
    )
}

/// A name systemd-resolved answers from its own data (here `/etc/hosts`; its cache is the same) crosses no network:
/// the daemon learns it from resolved's monitor, and the connection to its address carries it.
pub fn names_from_systemd_resolved() -> Result<(), String> {
    const RESOLVED_NAME: &str = "monitored.snitchhiker.test";
    const RESOLVED_ADDRESS: &str = "127.0.0.12";
    let hosts = std::fs::read_to_string("/etc/hosts").map_err(|e| e.to_string())?;
    let line = format!("{RESOLVED_ADDRESS} {RESOLVED_NAME}\n");
    if !hosts.contains(&line) {
        std::fs::write("/etc/hosts", format!("{hosts}{line}")).map_err(|e| e.to_string())?;
    }
    crate::util::run("systemctl", &["start", "systemd-resolved"])?;
    let (_listener, port) = listen(RESOLVED_ADDRESS)?;
    let mut daemon = Running::start("resolved", "mode = \"monitor\"\n")?;
    // The daemon subscribes as it starts; give it a moment.
    thread::sleep(Duration::from_millis(500));
    let resolved = crate::util::run("resolvectl", &["query", RESOLVED_NAME])?;
    let connected = mallory(false, RESOLVED_ADDRESS, port)?;
    thread::sleep(Duration::from_millis(500));
    let events = daemon.cli(&["events", "--limit", "20"])?;
    daemon.stop()?;
    let _ = crate::util::run("systemctl", &["stop", "systemd-resolved"]);
    check(
        events
            .lines()
            .any(|l| l.contains(&format!("{RESOLVED_NAME}:{port}"))),
        "a name systemd-resolved gave isn't on the connection",
        &format!("{resolved}\n{connected}\n{events}"),
    )
}

/// While systemd-resolved is stopped, its socket's file may stay behind, refusing connections: the daemon waits for it
/// without using the processor, and follows resolved again once it is back.
pub fn resolved_is_followed_again_after_a_stop() -> Result<(), String> {
    const SOCKET: &str = "/run/systemd/resolve/io.systemd.Resolve.Monitor";
    // Its sockets are units of their own on newer systemds, which would start it again.
    let list = ["list-units", "--plain", "--no-legend", "systemd-resolved*"];
    crate::util::run("systemctl", &["start", "systemd-resolved"])?;
    let units = crate::util::run("systemctl", &list)?;
    let units: Vec<&str> = units
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .collect();
    crate::util::run("systemctl", &[&["stop"], units.as_slice()].concat())?;
    if !std::path::Path::new(SOCKET).exists() {
        std::fs::create_dir_all("/run/systemd/resolve").map_err(|e| e.to_string())?;
        drop(std::os::unix::net::UnixListener::bind(SOCKET).map_err(|e| e.to_string())?);
    }
    let refused = std::os::unix::net::UnixStream::connect(SOCKET).is_err();
    let mut daemon = Running::start("resolved-stopped", "mode = \"monitor\"\n")?;
    // Past its first tries.
    thread::sleep(Duration::from_secs(5));
    let before = processor_time()?;
    thread::sleep(Duration::from_secs(3));
    let used = processor_time()? - before;
    crate::util::run("systemctl", &[&["start"], units.as_slice()].concat())?;
    let log = format!("{}/daemon.log", daemon.dir());
    let followed = crate::util::eventually(Duration::from_secs(10), || {
        std::fs::read_to_string(&log)
            .is_ok_and(|log| log.contains("following systemd-resolved's answers"))
    });
    daemon.stop()?;
    check(refused, "the socket left behind takes connections", SOCKET)?;
    check(
        used < 100,
        "the daemon was busy while systemd-resolved was stopped",
        &format!("{used} hundredths of a second of processor time in 3 s"),
    )?;
    check(
        followed,
        "systemd-resolved wasn't followed again",
        &std::fs::read_to_string(&log).unwrap_or_default(),
    )
}

/// The processor time the daemon used so far, in hundredths of a second.
fn processor_time() -> Result<u64, String> {
    let pid =
        std::fs::read_to_string("/run/snitchhiker/snitchhikerd.pid").map_err(|e| e.to_string())?;
    let stat =
        std::fs::read_to_string(format!("/proc/{}/stat", pid.trim())).map_err(|e| e.to_string())?;
    // utime and stime, the 14th and 15th fields; the second one, the name, may have spaces.
    let fields = stat.rsplit_once(')').map_or("", |(_, rest)| rest);
    Ok(fields
        .split_whitespace()
        .skip(11)
        .take(2)
        .filter_map(|ticks| ticks.parse::<u64>().ok())
        .sum())
}

/// A name libc reads from `/etc/hosts` itself crosses no network and no resolver: only `getaddrinfo()`'s uprobes see
/// it, in the process, before it connects. A host rule then decides the connection; another process connecting to the
/// address without resolving the name isn't named by it.
pub fn names_from_getaddrinfo() -> Result<(), String> {
    const LIBC_NAME: &str = "libc.snitchhiker.test";
    const LIBC_ADDRESS: &str = "127.0.0.13";
    let hosts = std::fs::read_to_string("/etc/hosts").map_err(|e| e.to_string())?;
    let line = format!("{LIBC_ADDRESS} {LIBC_NAME}\n");
    if !hosts.contains(&line) {
        std::fs::write("/etc/hosts", format!("{hosts}{line}")).map_err(|e| e.to_string())?;
    }
    // Without resolved (masked: asking it would start it again), glibc answers from /etc/hosts itself: no monitor
    // tells of the name.
    let _ = crate::util::run(
        "systemctl",
        &["mask", "--runtime", "--now", "systemd-resolved"],
    );
    let (_listener, port) = listen(LIBC_ADDRESS)?;
    let mut daemon = Running::start("libc-names", "mode = \"enforce\"\nno_match = \"deny\"\n")?;
    daemon.cli(&[
        "rules",
        "add",
        "allow",
        "--exe",
        "glob:/usr/bin/python3*",
        "--host",
        LIBC_NAME,
        "--port",
        &port.to_string(),
        "--name",
        "python to the name in /etc/hosts",
    ])?;
    thread::sleep(Duration::from_millis(300));
    let connect = |target: &str| -> Result<String, String> {
        let script = format!(
            "import socket\ntry:\n    socket.create_connection(('{target}', {port}), timeout=2)\n    print('connected')\nexcept OSError as e:\n    print('failed', e)"
        );
        let output = Command::new("runuser")
            .args(["-u", "mallory", "--", "python3", "-c", &script])
            .output()
            .map_err(|e| e.to_string())?;
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    };
    let named = connect(LIBC_NAME)?;
    let unnamed = connect(LIBC_ADDRESS)?;
    thread::sleep(Duration::from_millis(500));
    let events = daemon.cli(&["events", "--limit", "20"])?;
    daemon.stop()?;
    let _ = crate::util::run("systemctl", &["unmask", "--runtime", "systemd-resolved"]);
    let found = format!("named: {named}unnamed: {unnamed}{events}");
    check(
        named.contains("connected"),
        "a connection to a name libc resolved wasn't decided by the host rule",
        &found,
    )?;
    check(
        !unnamed.contains("connected"),
        "another process's connection to the address took the name the first one resolved",
        &found,
    )?;
    check(
        events
            .lines()
            .any(|l| l.contains(&format!("{LIBC_NAME}:{port}"))),
        "the history doesn't show the name libc resolved",
        &events,
    )
}
