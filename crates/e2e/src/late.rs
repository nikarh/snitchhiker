//! Connections named by their first data: the server name of a TLS ClientHello, an HTTP request's Host, and the
//! server name in QUIC's Initial packets, for connections to addresses no DNS answer named (programs resolving over
//! HTTPS themselves). Host rules decide them.

use std::io::Read as _;
use std::net::{TcpListener, UdpSocket};
use std::process::Command;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use aws_lc_rs::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::hkdf;

use crate::daemon::Running;
use crate::util::check;

const SETTINGS: &str = "mode = \"enforce\"\nno_match = \"deny\"\n";

fn allow_python(daemon: &Running, host: &str, port: u16, protocol: &str) -> Result<(), String> {
    daemon.cli(&[
        "rules",
        "add",
        "allow",
        "--exe",
        "glob:/usr/bin/python3*",
        "--host",
        host,
        "--port",
        &port.to_string(),
        "--protocol",
        protocol,
        "--name",
        &format!("python to {host}"),
    ])?;
    Ok(())
}

/// A TCP listener counting the bytes each connection sends it, for a few seconds.
fn counting(address: &str, port: u16) -> Result<mpsc::Receiver<usize>, String> {
    let listener = TcpListener::bind((address, port))
        .map_err(|e| format!("listening on {address}:{port}: {e}"))?;
    let (sent, received) = mpsc::channel();
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let sent = sent.clone();
            thread::spawn(move || {
                let mut stream = stream;
                let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                let mut total = 0;
                let mut buffer = [0_u8; 4096];
                while let Ok(n) = stream.read(&mut buffer) {
                    if n == 0 {
                        break;
                    }
                    total += n;
                }
                let _ = sent.send(total);
            });
        }
    });
    Ok(received)
}

fn mallory_python(script: &str, args: &[&str]) -> Result<String, String> {
    let output = Command::new("runuser")
        .args(["-u", "mallory", "--", "python3", "-c", script])
        .args(args)
        .output()
        .map_err(|e| e.to_string())?;
    Ok(format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    ))
}

/// A TLS handshake begun with `name` (the server never answers): how it ended.
fn tls_hello(address: &str, name: &str) -> Result<String, String> {
    mallory_python(
        "import socket, ssl, sys\n\
         c = ssl.create_default_context(); c.check_hostname = False; c.verify_mode = ssl.CERT_NONE\n\
         s = socket.create_connection((sys.argv[1], 443), timeout=3)\n\
         t = c.wrap_socket(s, server_hostname=sys.argv[2], do_handshake_on_connect=False)\n\
         t.settimeout(2)\n\
         try:\n    t.do_handshake()\n    print('handshake')\nexcept Exception as e:\n    print(type(e).__name__)",
        &[address, name],
    )
}

pub fn tls_connections_are_named_by_their_server_name() -> Result<(), String> {
    const ADDRESS: &str = "127.0.0.14";
    let received = counting(ADDRESS, 443)?;
    let mut daemon = Running::start("late-tls", SETTINGS)?;
    allow_python(&daemon, "sni.snitchhiker.test", 443, "tcp")?;
    daemon.cli(&[
        "rules",
        "add",
        "deny",
        "--exe",
        "glob:/usr/bin/python3*",
        "--host",
        "blocked.snitchhiker.test",
        "--name",
        "python not to blocked",
    ])?;
    thread::sleep(Duration::from_millis(300));
    let allowed = tls_hello(ADDRESS, "sni.snitchhiker.test")?;
    let allowed_bytes = received.recv_timeout(Duration::from_secs(5)).unwrap_or(0);
    let blocked = tls_hello(ADDRESS, "blocked.snitchhiker.test")?;
    let blocked_bytes = received.recv_timeout(Duration::from_secs(5)).unwrap_or(0);
    thread::sleep(Duration::from_millis(500));
    let events = daemon.cli(&["events", "--limit", "20"])?;
    daemon.stop()?;
    let found = format!(
        "allowed: {allowed} ({allowed_bytes} bytes)\nblocked: {blocked} ({blocked_bytes} bytes)\n{events}"
    );
    check(
        allowed_bytes > 0,
        "the ClientHello of a connection a host rule allows didn't reach the server",
        &found,
    )?;
    check(
        blocked_bytes == 0 && !blocked.contains("handshake"),
        "the ClientHello of a connection a host rule denies reached the server",
        &found,
    )?;
    check(
        events
            .lines()
            .any(|l| l.contains("allow") && l.contains("sni.snitchhiker.test:443"))
            && events
                .lines()
                .any(|l| l.contains("deny") && l.contains("blocked.snitchhiker.test:443")),
        "the history doesn't show the connections with their server names",
        &found,
    )
}

pub fn http_connections_are_named_by_their_host() -> Result<(), String> {
    const ADDRESS: &str = "127.0.0.16";
    let received = counting(ADDRESS, 80)?;
    let mut daemon = Running::start("late-http", SETTINGS)?;
    allow_python(&daemon, "http.snitchhiker.test", 80, "tcp")?;
    thread::sleep(Duration::from_millis(300));
    let sent = mallory_python(
        "import socket, sys\n\
         s = socket.create_connection((sys.argv[1], 80), timeout=3)\n\
         s.sendall(b'GET / HTTP/1.1\\r\\nHost: http.snitchhiker.test\\r\\n\\r\\n')\n\
         s.settimeout(2)\n\
         try:\n    s.recv(1)\nexcept Exception as e:\n    print(type(e).__name__)",
        &[ADDRESS],
    )?;
    let bytes = received.recv_timeout(Duration::from_secs(5)).unwrap_or(0);
    let events = daemon.cli(&["events", "--limit", "20"])?;
    daemon.stop()?;
    let found = format!("{sent} ({bytes} bytes)\n{events}");
    check(
        bytes > 0,
        "the request of a connection a host rule allows didn't reach the server",
        &found,
    )?;
    check(
        events
            .lines()
            .any(|l| l.contains("allow") && l.contains("http.snitchhiker.test:80")),
        "the history doesn't show the connection with its host",
        &found,
    )
}

/// HKDF-Expand-Label with an empty context.
fn expand_label(prk: &hkdf::Prk, label: &str, out: &mut [u8]) {
    struct Length(usize);
    impl hkdf::KeyType for Length {
        fn len(&self) -> usize {
            self.0
        }
    }
    let full = format!("tls13 {label}");
    let length = u16::try_from(out.len()).unwrap_or(0).to_be_bytes();
    let label_length = [u8::try_from(full.len()).unwrap_or(0)];
    let info: [&[u8]; 4] = [&length, &label_length, full.as_bytes(), &[0]];
    if let Ok(okm) = prk.expand(&info, Length(out.len())) {
        let _ = okm.fill(out);
    }
}

/// A ClientHello naming `name`, after a large key share (so that it spans two QUIC packets).
fn client_hello(name: &str) -> Vec<u8> {
    let mut body = vec![3, 3];
    body.extend([7; 32]);
    body.push(0);
    body.extend([0, 2, 0x13, 0x01, 1, 0]);
    let mut extensions = Vec::new();
    extensions.extend([0, 51]);
    extensions.extend(1250_u16.to_be_bytes());
    extensions.extend([9; 1250]);
    let name_length = u16::try_from(name.len()).unwrap_or(0);
    extensions.extend([0, 0]);
    extensions.extend((name_length + 5).to_be_bytes());
    extensions.extend((name_length + 3).to_be_bytes());
    extensions.push(0);
    extensions.extend(name_length.to_be_bytes());
    extensions.extend(name.as_bytes());
    body.extend(u16::try_from(extensions.len()).unwrap_or(0).to_be_bytes());
    body.extend(extensions);
    let mut message = vec![1];
    message.extend(&u32::try_from(body.len()).unwrap_or(0).to_be_bytes()[1..]);
    message.extend(body);
    message
}

/// A QUIC version 1 client Initial carrying a CRYPTO frame (`offset`, `data`), padded to 1200 bytes.
fn quic_initial(dcid: &[u8], packet_number: u8, offset: usize, data: &[u8]) -> Vec<u8> {
    const SALT: [u8; 20] = [
        0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c,
        0xad, 0xcc, 0xbb, 0x7f, 0x0a,
    ];
    let initial = hkdf::Salt::new(hkdf::HKDF_SHA256, &SALT).extract(dcid);
    let mut client = [0_u8; 32];
    expand_label(&initial, "client in", &mut client);
    let client = hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, &client);
    let (mut key, mut iv, mut hp) = ([0_u8; 16], [0_u8; 12], [0_u8; 16]);
    expand_label(&client, "quic key", &mut key);
    expand_label(&client, "quic iv", &mut iv);
    expand_label(&client, "quic hp", &mut hp);
    let mut frames = vec![0x06];
    frames.extend((u16::try_from(offset).unwrap_or(0) | 0x4000).to_be_bytes());
    frames.extend((u16::try_from(data.len()).unwrap_or(0) | 0x4000).to_be_bytes());
    frames.extend(data);
    let mut header = vec![0xc0];
    header.extend(1_u32.to_be_bytes());
    header.push(u8::try_from(dcid.len()).unwrap_or(0));
    header.extend(dcid);
    header.extend([0, 0]);
    frames.resize(1200 - header.len() - 2 - 1 - 16, 0);
    header.extend((u16::try_from(1 + frames.len() + 16).unwrap_or(0) | 0x4000).to_be_bytes());
    let pn_at = header.len();
    header.push(packet_number);
    let mut nonce = iv;
    nonce[11] ^= packet_number;
    let Ok(key) = UnboundKey::new(&aead::AES_128_GCM, &key) else {
        return Vec::new();
    };
    let Ok(tag) = LessSafeKey::new(key).seal_in_place_separate_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(&header),
        &mut frames,
    ) else {
        return Vec::new();
    };
    let mut packet = header;
    packet.extend(frames);
    packet.extend(tag.as_ref());
    let Ok(hp) = aead::quic::HeaderProtectionKey::new(&aead::quic::AES_128, &hp) else {
        return Vec::new();
    };
    let Some(Ok(mask)) = packet
        .get(pn_at + 4..pn_at + 20)
        .map(|sample| hp.new_mask(sample))
    else {
        return Vec::new();
    };
    if let Some(first) = packet.first_mut() {
        *first ^= mask[0] & 0x0f;
    }
    if let Some(number) = packet.get_mut(pn_at) {
        *number ^= mask[1];
    }
    packet
}

pub fn quic_connections_are_named_by_their_initial_packets() -> Result<(), String> {
    const ADDRESS: &str = "127.0.0.15";
    let server = UdpSocket::bind((ADDRESS, 443)).map_err(|e| e.to_string())?;
    server
        .set_read_timeout(Some(Duration::from_secs(3)))
        .map_err(|e| e.to_string())?;
    let mut daemon = Running::start("late-quic", SETTINGS)?;
    allow_python(&daemon, "quic.snitchhiker.test", 443, "udp")?;
    thread::sleep(Duration::from_millis(300));
    let hello = client_hello("quic.snitchhiker.test");
    let (first, second) = hello.split_at(900);
    let dcid = [0x5e, 0x17, 0xc0, 0x01, 0x02, 0x03, 0x04, 0x05];
    let hex = |bytes: &[u8]| {
        bytes.iter().fold(String::new(), |mut text, b| {
            use std::fmt::Write as _;
            let _ = write!(text, "{b:02x}");
            text
        })
    };
    let datagrams = [
        hex(&quic_initial(&dcid, 0, 0, first)),
        hex(&quic_initial(&dcid, 1, 900, second)),
    ];
    let sent = mallory_python(
        "import socket, sys, time\n\
         s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n\
         s.connect((sys.argv[1], 443))\n\
         for d in sys.argv[2:]:\n    s.send(bytes.fromhex(d)); time.sleep(0.05)\n\
         print('sent')",
        &[ADDRESS, &datagrams[0], &datagrams[1]],
    )?;
    let mut received = 0;
    let mut buffer = [0_u8; 2048];
    while received < 2 && server.recv(&mut buffer).is_ok() {
        received += 1;
    }
    thread::sleep(Duration::from_millis(500));
    let events = daemon.cli(&["events", "--limit", "20"])?;
    daemon.stop()?;
    let found = format!("{sent}received {received} datagrams\n{events}");
    check(
        received == 2,
        "the Initial packets of a QUIC connection a host rule allows didn't reach the server",
        &found,
    )?;
    check(
        events
            .lines()
            .any(|l| l.contains("allow") && l.contains("quic.snitchhiker.test:443")),
        "the history doesn't show the QUIC connection with its server name",
        &found,
    )
}

/// A connection no rule decides is asked about once its ClientHello names it: the prompt says where it goes by name,
/// and the answer lets the held ClientHello through.
pub fn tls_connections_are_asked_about_by_their_server_name() -> Result<(), String> {
    use snitchhiker_proto::v1;
    const ADDRESS: &str = "127.0.0.17";
    let received = counting(ADDRESS, 443)?;
    let mut daemon = Running::start(
        "late-prompt",
        "mode = \"enforce\"\nno_match = \"ask\"\nno_client = \"deny\"\non_timeout = \"deny\"\n",
    )?;
    let mut client = crate::prompts::listening()?;
    let connecting = Command::new("runuser")
        .args(["-u", "mallory", "--", "python3", "-c"])
        .arg(
            "import socket, ssl, sys\n\
             c = ssl.create_default_context(); c.check_hostname = False; c.verify_mode = ssl.CERT_NONE\n\
             s = socket.create_connection((sys.argv[1], 443), timeout=10)\n\
             t = c.wrap_socket(s, server_hostname='asked.snitchhiker.test', do_handshake_on_connect=False)\n\
             t.settimeout(6)\n\
             try:\n    t.do_handshake()\nexcept Exception as e:\n    print(type(e).__name__)",
        )
        .arg(ADDRESS)
        .stdout(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    let prompt = crate::prompts::next_prompt(&mut client, 443)?;
    client
        .call(v1::request::Method::AnswerPrompt(v1::AnswerPrompt {
            id: prompt.id,
            action: v1::Action::Allow.into(),
            duration: v1::Duration::Once.into(),
            suggestion: 0,
            conditions: None,
            folder: None,
        }))
        .map_err(|e| format!("answering: {e}"))?;
    let bytes = received.recv_timeout(Duration::from_secs(8)).unwrap_or(0);
    let _ = connecting.wait_with_output();
    daemon.stop()?;
    let found = format!("{prompt:?}\n{bytes} bytes");
    check(
        prompt
            .hosts
            .first()
            .is_some_and(|h| h == "asked.snitchhiker.test"),
        "the prompt doesn't name the connection by its server name",
        &found,
    )?;
    check(
        bytes > 0,
        "the ClientHello held for the prompt didn't reach the server once it was answered",
        &found,
    )
}
