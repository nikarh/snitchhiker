//! Containers (plan §5.10): their traffic is decided with their identity, and host rules don't apply to them. The
//! images are made here from the distribution's static busybox: nothing is pulled from a registry.

use std::os::unix::process::CommandExt as _;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crate::daemon::Running;
use crate::util::{check, eventually, run};
use snitchhiker_proto::v1;

const IMAGE: &str = "snitchhiker-e2e/busybox";

/// Docker running, with the test image.
fn docker() -> Result<(), String> {
    run("systemctl", &["start", "docker"])?;
    if run("docker", &["image", "inspect", IMAGE]).is_ok() {
        return Ok(());
    }
    let busybox = run("sh", &["-c", "command -v busybox"])?;
    let script = format!(
        "set -e; d=$(mktemp -d); mkdir -p $d/bin; cp {busybox} $d/bin/busybox; \
         for a in sh wget nc sleep; do ln -s busybox $d/bin/$a; done; \
         tar -C $d -c . | docker import - {IMAGE} >/dev/null; rm -rf $d",
        busybox = busybox.trim()
    );
    run("sh", &["-c", &script]).map(|_| ())
}

/// Runs `wget` to `url` in a fresh container on the default bridge network; whether it got an answer doesn't matter
/// (nothing listens there): the decision is what the test looks at.
fn wget_in_container(url: &str) {
    wget_in("e2e-anonymous", &[], url);
}

/// The same in a container named `name`, with `labels`.
fn wget_in(name: &str, labels: &[&str], url: &str) {
    let mut args = vec!["run", "--rm", "--name", name];
    for label in labels {
        args.extend(["--label", label]);
    }
    let _ = Command::new("docker")
        .args(args)
        .args([IMAGE, "wget", "-T", "2", "-q", "-O", "/dev/null", url])
        .output();
}

/// The recorded decisions about `destination`, as the command line prints them.
fn decisions(daemon: &Running, destination: &str) -> Result<Vec<String>, String> {
    Ok(daemon
        .cli(&["events", "--limit", "1000"])?
        .lines()
        .filter(|l| l.contains(destination))
        .map(str::to_owned)
        .collect())
}

/// A container on a bridge network: its connection, forwarded rather than sent from a host socket, is seen and
/// attributed to its program (as the container sees it). A host rule for that program doesn't let it out; a rule for
/// containers does.
pub fn a_bridged_containers_traffic_is_decided_by_its_program() -> Result<(), String> {
    docker()?;
    let daemon = Running::start("containers", "mode = \"enforce\"\nno_match = \"deny\"\n")?;
    // Host-only (no context): it must not apply to the container.
    daemon.cli(&[
        "rules",
        "add",
        "allow",
        "--exe",
        "/bin/busybox",
        "--name",
        "busybox on the host",
    ])?;
    wget_in_container("http://203.0.113.70:8080/");
    thread::sleep(Duration::from_millis(500));
    let denied = decisions(&daemon, "203.0.113.70:8080")?;
    daemon.cli(&[
        "rules",
        "add",
        "allow",
        "--exe",
        "/bin/busybox",
        "--any-context",
        "--name",
        "busybox anywhere",
    ])?;
    wget_in_container("http://203.0.113.71:8080/");
    thread::sleep(Duration::from_millis(500));
    let allowed = decisions(&daemon, "203.0.113.71:8080")?;
    let found = format!(
        "with a host rule:\n{}\nwith a rule for any context:\n{}",
        denied.join("\n"),
        allowed.join("\n")
    );
    check(
        denied
            .iter()
            .any(|l| l.contains("deny") && l.contains("/bin/busybox -> 203.0.113.70:8080")),
        "the container's connection wasn't seen with its program, or the host rule let it out",
        &found,
    )?;
    check(
        allowed
            .iter()
            .any(|l| l.contains("allow") && l.contains("/bin/busybox -> 203.0.113.71:8080")),
        "a rule for any context didn't apply to the container",
        &found,
    )
}

/// Rules naming a container, by its name, its image or its Compose service (the labels Compose sets), hold for that
/// container only.
pub fn rules_name_containers_by_name_image_and_compose_service() -> Result<(), String> {
    docker()?;
    let daemon = Running::start(
        "containers-named",
        "mode = \"enforce\"\nno_match = \"deny\"\n",
    )?;
    daemon.cli(&[
        "rules",
        "add",
        "allow",
        "--container",
        "e2e-web",
        "--port",
        "8081",
        "--name",
        "web by name",
    ])?;
    daemon.cli(&[
        "rules", "add", "allow", "--image", IMAGE, "--port", "8082", "--name", "by image",
    ])?;
    daemon.cli(&[
        "rules",
        "add",
        "allow",
        "--compose",
        "shop/api",
        "--port",
        "8083",
        "--name",
        "api by service",
    ])?;
    let compose = [
        "com.docker.compose.project=shop",
        "com.docker.compose.service=api",
    ];
    wget_in("e2e-web", &[], "http://203.0.113.72:8081/");
    wget_in("e2e-other", &[], "http://203.0.113.73:8081/");
    wget_in("e2e-other", &[], "http://203.0.113.74:8082/");
    wget_in("e2e-api", &compose, "http://203.0.113.75:8083/");
    wget_in("e2e-other", &[], "http://203.0.113.76:8083/");
    thread::sleep(Duration::from_millis(500));
    let mut seen = Vec::new();
    for address in [
        "203.0.113.72",
        "203.0.113.73",
        "203.0.113.74",
        "203.0.113.75",
        "203.0.113.76",
    ] {
        let decided = decisions(&daemon, address)?;
        seen.push((
            address,
            decided.iter().any(|l| l.contains(" allow ")),
            decided,
        ));
    }
    let found = format!("{seen:#?}");
    let allowed: Vec<&str> = seen
        .iter()
        .filter(|(_, allowed, _)| *allowed)
        .map(|(a, _, _)| *a)
        .collect();
    check(
        allowed == ["203.0.113.72", "203.0.113.74", "203.0.113.75"],
        "rules on a container's name, image or Compose service didn't hold for exactly that container",
        &found,
    )
}

/// A container's prompt names the container, its suggestions hold for its Compose service, and the rule an answer
/// leaves lets another container of the service through, but not a container of another.
pub fn a_containers_prompt_names_it_and_its_answer_holds_for_its_service() -> Result<(), String> {
    use snitchhiker_client::{ADMIN_SOCKET, Client};
    use snitchhiker_proto::v1;
    docker()?;
    let daemon = Running::start(
        "containers-prompt",
        "mode = \"enforce\"\nno_match = \"ask\"\nno_client = \"deny\"\non_timeout = \"deny\"\n",
    )?;
    let mut client = Client::connect(std::path::Path::new(ADMIN_SOCKET), "e2e", "0")
        .map_err(|e| format!("connecting: {e}"))?;
    client
        .subscribe(v1::Topic::Prompts)
        .map_err(|e| e.to_string())?;
    client
        .set_read_timeout(Some(Duration::from_secs(15)))
        .map_err(|e| e.to_string())?;
    let service = [
        "com.docker.compose.project=shop",
        "com.docker.compose.service=api",
    ];
    let first = thread::spawn(move || wget_in("e2e-api-1", &service, "http://203.0.113.80:8090/"));
    let prompt = loop {
        let notice = client
            .notice()
            .map_err(|e| format!("waiting for a prompt: {e}"))?;
        if let Some(v1::notice::Body::Prompt(prompt)) = notice.body
            && prompt.container.is_some()
        {
            break prompt;
        }
    };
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
    let _ = first.join();
    // Another container of the service: the rule decides, without a prompt.
    wget_in("e2e-api-2", &service, "http://203.0.113.80:8090/");
    // Nobody listening any more: a container of no service is decided by the policy (deny).
    drop(client);
    wget_in("e2e-other", &[], "http://203.0.113.80:8090/");
    thread::sleep(Duration::from_millis(500));
    let decided = decisions(&daemon, "203.0.113.80:8090")?;
    let rules = daemon.cli(&["rules"])?;
    let contexts = daemon.cli(&["contexts"])?;
    let service = daemon.cli(&["contexts", "shop/api"])?;
    check(
        contexts.contains("[docker] shop/api (snitchhiker-e2e/busybox)")
            && service.contains("/bin/busybox"),
        "`snitchhiker contexts` doesn't list the service, or its program",
        &format!("{contexts}\n{service}"),
    )?;
    let found = format!("{prompt:#?}\n{}\n{rules}", decided.join("\n"));
    let container = prompt.container.as_deref();
    check(
        container.is_some_and(|c| {
            c.runtime == "docker"
                && c.name == "e2e-api-1"
                && c.image == IMAGE
                && c.compose == "shop/api"
        }),
        "the prompt doesn't name the container",
        &found,
    )?;
    check(
        prompt.suggestions.first().is_some_and(|s| {
            s.label.starts_with("in shop/api: ")
                && s.conditions
                    .as_ref()
                    .and_then(|c| c.container.as_ref())
                    .is_some_and(|c| c.compose == ["shop/api"])
        }),
        "the first suggestion isn't for the container's service",
        &found,
    )?;
    check(
        rules.contains("Containers/shop/api/"),
        "the answer's rule isn't in the service's folder",
        &rules,
    )?;
    let service: Vec<&String> = decided
        .iter()
        .filter(|l| l.contains("[docker shop/api]"))
        .collect();
    let other: Vec<&String> = decided
        .iter()
        .filter(|l| l.contains("[docker e2e-other]"))
        .collect();
    check(
        service.len() >= 2
            && service.iter().all(|l| l.contains(" allow "))
            && !other.is_empty()
            && other.iter().all(|l| l.contains(" deny ")),
        "the answer's rule didn't let the service's other container through, or let another container through",
        &found,
    )
}

/// Podman, rootful (as root) and rootless (as mallory, with pasta), with the test image.
fn podman() -> Result<(), String> {
    let build = |import: &str| {
        let busybox = run("sh", &["-c", "command -v busybox"])?;
        let script = format!(
            "set -e; d=$(mktemp -d); mkdir -p $d/bin; cp {busybox} $d/bin/busybox; \
             for a in sh wget nc sleep; do ln -s busybox $d/bin/$a; done; chmod -R a+rX $d; \
             tar -C $d -c . | {import} >/dev/null; rm -rf $d",
            busybox = busybox.trim()
        );
        run("sh", &["-c", &script]).map(|_| ())
    };
    if run("podman", &["image", "exists", IMAGE]).is_err() {
        build(&format!("podman import - {IMAGE}"))?;
    }
    run("loginctl", &["enable-linger", "mallory"])?;
    if rootless(&["image", "exists", IMAGE]).is_err() {
        build(&format!(
            "runuser -l mallory -c 'XDG_RUNTIME_DIR=/run/user/1001 podman import - {IMAGE}'"
        ))?;
    }
    Ok(())
}

/// `podman <args>` as mallory.
fn rootless(args: &[&str]) -> Result<String, String> {
    run(
        "runuser",
        &[
            "-l",
            "mallory",
            "-c",
            &format!("XDG_RUNTIME_DIR=/run/user/1001 podman {}", args.join(" ")),
        ],
    )
}

/// Rules on a container and on a program: `--container <name> --port <port>` and the program by any context.
fn podman_rules(daemon: &Running) -> Result<(), String> {
    for (container, port) in [("e2e-rootful", "8091"), ("e2e-rootless", "8092")] {
        daemon.cli(&[
            "rules",
            "add",
            "allow",
            "--container",
            container,
            "--port",
            port,
            "--name",
            container,
        ])?;
    }
    daemon.cli(&[
        "rules",
        "add",
        "allow",
        "--exe",
        "/bin/busybox",
        "--any-context",
        "--port",
        "8093",
        "--name",
        "the program",
    ])?;
    Ok(())
}

const WGET: &str = "wget -T 2 -q -O /dev/null";

/// A rootful Podman container on its bridge is decided by its program and name, as Docker's.
pub fn a_rootful_podman_container_is_decided_by_its_program() -> Result<(), String> {
    podman()?;
    let daemon = Running::start(
        "containers-podman",
        "mode = \"enforce\"\nno_match = \"deny\"\n",
    )?;
    podman_rules(&daemon)?;
    let _ = run(
        "podman",
        &[
            "run",
            "--rm",
            "--name",
            "e2e-rootful",
            IMAGE,
            "sh",
            "-c",
            &format!("{WGET} http://203.0.113.90:8091/"),
        ],
    );
    thread::sleep(Duration::from_millis(500));
    let rootful = decisions(&daemon, "203.0.113.90:8091")?;
    check(
        rootful
            .iter()
            .any(|l| l.contains(" allow ") && l.contains("[podman e2e-rootful] /bin/busybox")),
        "the rootful container wasn't decided by its name and program",
        &rootful.join("\n"),
    )
}

/// Podman's database is locked when a container makes its first connection, so the daemon can't tell the container's
/// name: it looks again once it can, and a rule on the name holds then.
pub fn a_container_podman_couldnt_name_is_named_later() -> Result<(), String> {
    podman()?;
    let _ = run("podman", &["rm", "-f", "-t", "0", "e2e-rootful"]);
    // It connects again and again: podman itself has to wait for the lock too.
    let script = format!("while sleep 1; do {WGET} http://203.0.113.90:8091/; done");
    run(
        "podman",
        &[
            "run",
            "-d",
            "--name",
            "e2e-rootful",
            IMAGE,
            "sh",
            "-c",
            &script,
        ],
    )?;
    let mut lock = Command::new("python3")
        .args([
            "-c",
            "import sqlite3, sys\n\
             db = sqlite3.connect('/var/lib/containers/storage/db.sql', isolation_level=None, timeout=10)\n\
             db.execute('BEGIN EXCLUSIVE')\nprint('locked', flush=True)\nsys.stdin.read()",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    let mut locked = String::new();
    std::io::BufRead::read_line(
        &mut std::io::BufReader::new(lock.stdout.take().ok_or("no stdout")?),
        &mut locked,
    )
    .map_err(|e| e.to_string())?;
    let daemon = Running::start(
        "containers-busy",
        "mode = \"enforce\"\nno_match = \"deny\"\n",
    )?;
    podman_rules(&daemon)?;
    let mut found = Vec::new();
    let mut until = |wait: u64, what: &str| {
        let deadline = Instant::now() + Duration::from_secs(wait);
        loop {
            found = decisions(&daemon, "203.0.113.90:8091").unwrap_or_default();
            let seen = found.iter().any(|l| l.contains(what));
            if seen || Instant::now() > deadline {
                return seen;
            }
            thread::sleep(Duration::from_millis(200));
        }
    };
    let nameless = until(15, " [podman ] ");
    // Ends with its input, and the lock with it.
    drop(lock.stdin.take());
    let _ = lock.wait();
    let named = until(15, "[podman e2e-rootful] ");
    let _ = run("podman", &["rm", "-f", "-t", "0", "e2e-rootful"]);
    check(
        locked.trim() == "locked" && nameless,
        "the container was named, or not seen, with podman's database locked",
        &found.join("\n"),
    )?;
    check(
        named
            && found
                .iter()
                .any(|l| l.contains(" allow ") && l.contains("[podman e2e-rootful] ")),
        "the container has no name after podman's database was free again",
        &found.join("\n"),
    )
}

/// A rootless Podman container's connections are made by its network helper (pasta) on the host. The first is
/// decided as the container's, the program inside unknown (a rule on the container holds); from then on the daemon
/// decides inside the container's namespace, where the program is known (a rule on it holds). Something in there
/// deleting the daemon's table gets it put back, and an alert.
pub fn a_rootless_podman_container_is_decided_inside_its_namespace() -> Result<(), String> {
    podman()?;
    let daemon = Running::start(
        "containers-rootless",
        "mode = \"enforce\"\nno_match = \"deny\"\n",
    )?;
    podman_rules(&daemon)?;
    let _ = rootless(&["rm", "-f", "e2e-rootless"]);
    rootless(&["run", "-d", "--name", "e2e-rootless", IMAGE, "sleep", "120"])?;
    let exec = |address: &str, port: u16| {
        let _ = rootless(&[
            "exec",
            "e2e-rootless",
            "sh",
            "-c",
            &format!("'{WGET} http://{address}:{port}/'"),
        ]);
    };
    exec("203.0.113.91", 8092);
    thread::sleep(Duration::from_secs(1));
    exec("203.0.113.92", 8093);
    let pid = rootless(&["inspect", "-f", "'{{.State.Pid}}'", "e2e-rootless"])?;
    let nft = |args: &[&str]| {
        let mut all = vec!["-t", pid.trim(), "-n", "nft"];
        all.extend(args);
        run("nsenter", &all)
    };
    let deleted = nft(&["delete", "table", "inet", "snitchhiker"]);
    thread::sleep(Duration::from_millis(500));
    let restored = nft(&["list", "table", "inet", "snitchhiker"]);
    let alerts = daemon.cli(&["alerts"])?;
    let _ = rootless(&["rm", "-f", "e2e-rootless"]);
    thread::sleep(Duration::from_millis(500));
    let named = decisions(&daemon, "203.0.113.91:8092")?;
    let program = decisions(&daemon, "203.0.113.92:8093")?;
    let found = format!(
        "a rule on its name:\n{}\na rule on the program:\n{}",
        named.join("\n"),
        program.join("\n")
    );
    check(
        named
            .iter()
            .any(|l| l.contains(" allow ") && l.contains("[podman e2e-rootless]")),
        "the rootless container's connection (made by pasta) wasn't decided as the container's",
        &found,
    )?;
    check(
        program
            .iter()
            .any(|l| l.contains(" allow ") && l.contains("[podman e2e-rootless] /bin/busybox")),
        "inside a rootless container's namespace, a rule on the program didn't hold",
        &found,
    )?;
    check(
        deleted.is_ok()
            && restored.is_ok()
            && alerts
                .contains("Something in a container removed the daemon's nftables table there"),
        "the table deleted inside the container's namespace wasn't put back, or nobody was told",
        &format!("deleted: {deleted:?}\nrestored: {restored:?}\n{alerts}"),
    )
}

/// A named network namespace (`ip netns`): nothing in it passes the host's tables, so the daemon decides inside it,
/// from when it is mounted: its connections carry its name, a rule on the namespace holds, and when it is deleted
/// the daemon lets it go.
pub fn a_named_namespaces_traffic_is_decided_inside_it() -> Result<(), String> {
    let daemon = Running::start("netns", "mode = \"enforce\"\nno_match = \"deny\"\n")?;
    let _ = run("ip", &["netns", "del", "e2e-ns"]);
    run("ip", &["netns", "add", "e2e-ns"])?;
    run(
        "ip",
        &["netns", "exec", "e2e-ns", "ip", "link", "set", "lo", "up"],
    )?;
    daemon.cli(&[
        "rules",
        "add",
        "allow",
        "--netns",
        "e2e-ns",
        "--port",
        "9101",
        "--name",
        "the namespace",
    ])?;
    thread::sleep(Duration::from_secs(1));
    let curl = |port: u16| {
        let _ = run(
            "ip",
            &[
                "netns",
                "exec",
                "e2e-ns",
                "runuser",
                "-u",
                "mallory",
                "--",
                "curl",
                "-s",
                "-m",
                "2",
                &format!("http://127.0.0.1:{port}/"),
            ],
        );
    };
    curl(9100);
    curl(9101);
    let nft = |commands: &str| run("ip", &["netns", "exec", "e2e-ns", "nft", commands]);
    // The daemon's table is of the inet family: another's of that name is none of its business.
    let other = nft("add table ip snitchhiker").and_then(|_| nft("delete table ip snitchhiker"));
    thread::sleep(Duration::from_millis(500));
    let alerts = daemon.cli(&["alerts"])?;
    // An empty table of the same name in place of the daemon's.
    let replaced = nft("delete table inet snitchhiker; add table inet snitchhiker");
    thread::sleep(Duration::from_millis(500));
    let restored = nft("list table inet snitchhiker");
    let told = daemon.cli(&["alerts"])?;
    run("ip", &["netns", "del", "e2e-ns"])?;
    thread::sleep(Duration::from_millis(500));
    let denied = decisions(&daemon, "127.0.0.1:9100")?;
    let allowed = decisions(&daemon, "127.0.0.1:9101")?;
    let log = std::fs::read_to_string("/tmp/snitchhiker-daemon-test/netns/daemon.log")
        .unwrap_or_default();
    let found = format!("{}\n{}\n{log}", denied.join("\n"), allowed.join("\n"));
    check(
        denied
            .iter()
            .any(|l| l.contains(" deny ") && l.contains("[netns e2e-ns] /usr/bin/curl")),
        "a connection in the named namespace wasn't decided inside it, with its name",
        &found,
    )?;
    check(
        allowed
            .iter()
            .any(|l| l.contains(" allow ") && l.contains("[netns e2e-ns] /usr/bin/curl")),
        "a rule on the namespace didn't hold",
        &found,
    )?;
    check(
        log.contains("a network namespace is let go")
            || log.contains("deciding inside a network namespace"),
        "the daemon didn't start deciding inside the namespace",
        &found,
    )?;
    // Its own installing of the table there is announced as a deletion too.
    check(
        other.is_ok() && !alerts.contains("table_removed"),
        "the daemon took its own table, or one of another family, for one that was removed",
        &format!("{other:?}\n{alerts}"),
    )?;
    check(
        replaced.is_ok()
            && restored.as_ref().is_ok_and(|table| table.contains("queue"))
            && told.contains("table_removed"),
        "the table replaced inside the namespace wasn't put back, or nobody was told",
        &format!("replaced: {replaced:?}\nrestored: {restored:?}\n{told}"),
    )
}

/// A name given to the host's own network namespace (`ip netns attach`) is no namespace to decide inside: the host's
/// table stays as it is.
pub fn a_name_for_the_hosts_namespace_leaves_its_table() -> Result<(), String> {
    let daemon = Running::start("netns-host", "mode = \"enforce\"\nno_match = \"deny\"\n")?;
    let table = || run("nft", &["-s", "list", "table", "inet", "snitchhiker"]);
    let before = table()?;
    let _ = run("ip", &["netns", "del", "e2e-host"]);
    run("ip", &["netns", "attach", "e2e-host", "1"])?;
    thread::sleep(Duration::from_secs(1));
    let after = table();
    run("ip", &["netns", "del", "e2e-host"])?;
    drop(daemon);
    let after = after?;
    check(
        before == after,
        "the host's table was replaced",
        &format!("before:\n{before}\nafter:\n{after}"),
    )
}

/// A namespace mounted under two names, one of which goes: the daemon goes on deciding inside it. One deleted and made
/// again under its name at once is another namespace, decided inside too.
pub fn a_namespace_that_loses_one_of_two_names_stays_decided() -> Result<(), String> {
    let mut daemon = Running::start("netns-names", "mode = \"enforce\"\nno_match = \"deny\"\n")?;
    // The queues bound in a namespace: without the daemon's, its table lets everything pass.
    let queues = |name: &str| {
        run(
            "ip",
            &[
                "netns",
                "exec",
                name,
                "cat",
                "/proc/net/netfilter/nfnetlink_queue",
            ],
        )
    };
    let sh = |script: &str| run("sh", &["-ec", script]);
    let _ = sh("ip netns del e2e-a; ip netns del e2e-b");
    sh(
        "ip netns add e2e-a; touch /run/netns/e2e-b; mount --bind /run/netns/e2e-a /run/netns/e2e-b",
    )?;
    thread::sleep(Duration::from_secs(1));
    let mut kept = Vec::new();
    // Whichever name the daemon took.
    for (gone, left) in [("e2e-a", "e2e-b"), ("e2e-b", "e2e-a")] {
        sh(&format!("ip netns del {gone}"))?;
        thread::sleep(Duration::from_secs(1));
        kept.push(queues(left)?);
        sh(&format!(
            "touch /run/netns/{gone}; mount --bind /run/netns/{left} /run/netns/{gone}"
        ))?;
        thread::sleep(Duration::from_millis(500));
    }
    sh("ip netns del e2e-a; ip netns del e2e-b; ip netns add e2e-a")?;
    for _ in 0..10 {
        thread::sleep(Duration::from_millis(200));
        sh("ip netns del e2e-a; ip netns add e2e-a")?;
    }
    thread::sleep(Duration::from_secs(1));
    let again = queues("e2e-a");
    // One thread for each namespace decided inside.
    let threads = sh("cat /proc/$(pidof snitchhikerd)/task/*/comm | grep '^netns-[0-9]'")?;
    sh("ip netns del e2e-a")?;
    daemon.stop()?;
    let again = again?;
    check(
        kept.iter().all(|queues| !queues.is_empty()),
        "the namespace was let go with the first of its names",
        &format!("{kept:?}"),
    )?;
    check(
        !again.is_empty() && threads.lines().count() == 1,
        "a namespace made again under the same name isn't decided inside, or the first wasn't let go",
        &format!("queues: {again}\nthreads:\n{threads}"),
    )
}

/// Whether a queue is bound in the named namespace `name`: its table lets everything pass without one.
fn queue_bound(name: &str) -> bool {
    in_namespace(name, &["cat", "/proc/net/netfilter/nfnetlink_queue"])
        .is_ok_and(|queues| !queues.is_empty())
}

/// Whether the daemon decides inside the named namespace `name`: its table goes in after its queue.
fn decided_inside(name: &str) -> bool {
    queue_bound(name)
        && in_namespace(name, &["nft", "list", "table", "inet", "snitchhiker"]).is_ok()
}

fn in_namespace(name: &str, command: &[&str]) -> Result<String, String> {
    run("ip", &[&["netns", "exec", name], command].concat())
}

/// A new named namespace, once the daemon decides inside it.
fn namespace(name: &str) -> Result<(), String> {
    let _ = run("ip", &["netns", "del", name]);
    run("ip", &["netns", "add", name])?;
    in_namespace(name, &["ip", "link", "set", "lo", "up"])?;
    check(
        eventually(Duration::from_secs(10), || decided_inside(name)),
        "the daemon doesn't decide inside the namespace",
        name,
    )
}

/// Something is mounted while the daemon can't look at which namespaces there are (it has no file descriptor left): it
/// goes on deciding inside those it knows, and finds the ones added meanwhile once it can. A name among them that
/// leads nowhere doesn't keep it from that.
pub fn namespaces_that_cant_be_listed_stay_decided() -> Result<(), String> {
    let mut daemon = Running::start("netns-list", "mode = \"enforce\"\nno_match = \"deny\"\n")?;
    namespace("e2e-known")?;
    let _ = run("ip", &["netns", "del", "e2e-added"]);
    let astray = "/run/netns/e2e-astray";
    let _ = std::fs::remove_file(astray);
    std::os::unix::fs::symlink("e2e-astray", astray).map_err(|e| e.to_string())?;
    let limits = daemon.limit_files("3")?;
    // A mount too, which has the daemon look.
    run("ip", &["netns", "add", "e2e-added"])?;
    let let_go = eventually(Duration::from_secs(2), || !queue_bound("e2e-known"));
    daemon.limit_files(&limits)?;
    let added = eventually(Duration::from_secs(10), || queue_bound("e2e-added"));
    let known = queue_bound("e2e-known");
    let _ = std::fs::remove_file(astray);
    for name in ["e2e-known", "e2e-added"] {
        run("ip", &["netns", "del", name])?;
    }
    daemon.stop()?;
    check(
        !let_go && known,
        "the daemon let go of a namespace it couldn't look for",
        &format!("let go {let_go}, decided after {known}"),
    )?;
    check(
        added,
        "a namespace added meanwhile isn't decided inside",
        "no queue is bound in it",
    )
}

/// Has the daemon lose its queue in a namespace, and leaves it without a file descriptor to set it up again: more
/// announcements about tables in there than its socket has room for. `nft` runs a script in the namespace. Returns the
/// limit of open files the daemon had.
fn lose_queue(
    daemon: &Running,
    nft: impl FnOnce(&str) -> Result<String, String>,
) -> Result<String, String> {
    const TABLES: usize = 4000;
    let mut batch = String::new();
    for table in 0..TABLES {
        use std::fmt::Write as _;
        let _ = writeln!(batch, "add table ip e2e{table}\ndelete table ip e2e{table}");
    }
    let path = "/tmp/snitchhiker-announcements.nft";
    std::fs::write(path, batch).map_err(|e| e.to_string())?;
    let pid = daemon.pid()?.to_string();
    let limits = daemon.limit_files("3")?;
    // Stopped, it reads none of them, however fast they come.
    run("kill", &["-STOP", &pid])?;
    let announced = nft(path);
    run("kill", &["-CONT", &pid])?;
    announced?;
    Ok(limits)
}

/// The queue of one namespace fails, while the daemon has no file descriptor left for a new one. The daemon goes on,
/// with the host's table in place, tells about it, decides inside the namespace again as soon as it can, and tells
/// that too.
pub fn a_lost_queue_is_set_up_again_in_its_namespace() -> Result<(), String> {
    let mut daemon = Running::start("netns-queue", "mode = \"enforce\"\nno_match = \"deny\"\n")?;
    namespace("e2e-queue")?;
    let limits = lose_queue(&daemon, |path| {
        in_namespace("e2e-queue", &["nft", "-f", path])
    })?;
    let lost = eventually(Duration::from_secs(20), || {
        daemon.ended() || !queue_bound("e2e-queue")
    });
    // It is tried again meanwhile, in vain.
    thread::sleep(Duration::from_millis(2500));
    let ended = daemon.ended();
    let table = run("nft", &["list", "table", "inet", "snitchhiker"]);
    if ended {
        run("ip", &["netns", "del", "e2e-queue"])?;
        return Err("the daemon ended with the queue of one namespace".to_owned());
    }
    daemon.limit_files(&limits)?;
    let again = eventually(Duration::from_secs(20), || decided_inside("e2e-queue"));
    let _ = in_namespace(
        "e2e-queue",
        &[
            "runuser",
            "-u",
            "mallory",
            "--",
            "curl",
            "-s",
            "-m",
            "1",
            "http://127.0.0.1:9100/",
        ],
    );
    let mut denied = Vec::new();
    eventually(Duration::from_secs(5), || {
        denied = decisions(&daemon, "127.0.0.1:9100").unwrap_or_default();
        !denied.is_empty()
    });
    // Told once it has worked for ten seconds.
    let mut alerts = String::new();
    eventually(Duration::from_secs(20), || {
        alerts = daemon.cli(&["alerts"]).unwrap_or_default();
        alerts.contains("queue_back")
    });
    run("ip", &["netns", "del", "e2e-queue"])?;
    daemon.stop()?;
    check(lost, "the namespace's queue didn't fail", &alerts)?;
    check(
        table.is_ok(),
        "the host's table went with the queue of one namespace",
        &format!("{table:?}"),
    )?;
    check(
        again
            && denied
                .iter()
                .any(|l| l.contains(" deny ") && l.contains("[netns e2e-queue]")),
        "the daemon doesn't decide inside the namespace again",
        &format!("bound {again}\n{}", denied.join("\n")),
    )?;
    check(
        alerts.matches("queue_lost").count() == 1 && alerts.matches("queue_back").count() == 1,
        "the queue that failed didn't raise one alert, and another once it worked",
        &alerts,
    )
}

/// Namespaces added while the daemon has few file descriptors left: enough to find them, for some of them, but not to
/// decide inside. It does once it can, and tells that it couldn't.
pub fn a_namespace_that_cant_be_set_up_at_first_is_decided() -> Result<(), String> {
    // How many it takes to find one and to set its queue up is the daemon's business: all around it are tried.
    const FREE: std::ops::RangeInclusive<u64> = 2..=10;
    let daemon = Running::start("netns-first", "mode = \"enforce\"\nno_match = \"deny\"\n")?;
    let mut undecided = Vec::new();
    let mut told = 0;
    for free in FREE {
        let name = format!("e2e-few{free}");
        let _ = run("ip", &["netns", "del", &name]);
        let limits = daemon.leave_files(free)?;
        run("ip", &["netns", "add", &name])?;
        let at_once = eventually(Duration::from_millis(1500), || decided_inside(&name));
        daemon.limit_files(&limits)?;
        if !eventually(Duration::from_secs(20), || decided_inside(&name)) {
            undecided.push(free);
        }
        let alerts = daemon.cli(&["alerts"])?;
        told += usize::from(!at_once && alerts.contains(&format!("namespace of {name} fails")));
        run("ip", &["netns", "del", &name])?;
    }
    check(
        undecided.is_empty(),
        "the daemon never decides inside namespaces it couldn't set up at first",
        &format!("with this many file descriptors left: {undecided:?}"),
    )?;
    check(
        told > 0,
        "nobody was told of a namespace that couldn't be set up",
        &daemon.cli(&["alerts"])?,
    )
}

/// The queue in a rootless container's namespace fails, and can't be set up again: its connections are decided on the
/// host meanwhile, as the container's, their program unknown. The alert names the container.
pub fn a_rootless_containers_lost_queue_leaves_it_to_the_host() -> Result<(), String> {
    podman()?;
    let daemon = Running::start(
        "containers-lost",
        "mode = \"enforce\"\nno_match = \"deny\"\n",
    )?;
    podman_rules(&daemon)?;
    // The address chooses the host's queue, and with it the thread, which has to know the container's helper already: it
    // can't look at a process without a file descriptor.
    let exec = |port: u16| {
        let _ = rootless(&[
            "exec",
            "e2e-rootless",
            "sh",
            "-c",
            &format!("'{WGET} http://203.0.113.91:{port}/'"),
        ]);
    };
    // The first connection has the daemon decide inside. Podman may be too busy to say the container's name just then:
    // another one, as its name is what this is about.
    let named = (0..5).any(|_| {
        let _ = rootless(&["rm", "-f", "e2e-rootless"]);
        let _ = rootless(&["run", "-d", "--name", "e2e-rootless", IMAGE, "sleep", "120"]);
        exec(8094);
        eventually(Duration::from_secs(2), || {
            decisions(&daemon, "203.0.113.91:8094")
                .is_ok_and(|found| found.iter().any(|l| l.contains("[podman e2e-rootless] ?")))
        })
    });
    check(named, "the container has no name", "")?;
    let pid = rootless(&["inspect", "-f", "'{{.State.Pid}}'", "e2e-rootless"])?;
    let inside = |command: &[&str]| run("nsenter", &[&["-t", pid.trim(), "-n"], command].concat());
    let bound =
        || inside(&["cat", "/proc/net/netfilter/nfnetlink_queue"]).is_ok_and(|q| !q.is_empty());
    let decided = || bound() && inside(&["nft", "list", "table", "inet", "snitchhiker"]).is_ok();
    let first = eventually(Duration::from_secs(10), decided);
    let limits = lose_queue(&daemon, |path| inside(&["nft", "-f", path]))?;
    let lost = eventually(Duration::from_secs(20), || !bound());
    exec(8092);
    exec(8093);
    let still = !bound();
    daemon.limit_files(&limits)?;
    let again = eventually(Duration::from_secs(20), decided);
    exec(8093);
    let _ = rootless(&["rm", "-f", "e2e-rootless"]);
    thread::sleep(Duration::from_millis(500));
    let alerts = daemon.cli(&["alerts"])?;
    check(
        first && lost && still && again,
        "the container's queue wasn't set up, lost and set up again",
        &format!("set up {first}, lost {lost}, still {still}, again {again}\n{alerts}"),
    )?;
    let by_name = decisions(&daemon, "203.0.113.91:8092")?;
    let by_program = decisions(&daemon, "203.0.113.91:8093")?;
    let has = |found: &[String], action: &str, whose: &str| {
        found
            .iter()
            .any(|l| l.contains(action) && l.contains(whose))
    };
    check(
        has(&by_name, " allow ", "[podman e2e-rootless]")
            && has(&by_program, " deny ", "[podman e2e-rootless]"),
        "the host didn't decide the container's connections while its queue was lost",
        &format!("{}\n{}", by_name.join("\n"), by_program.join("\n")),
    )?;
    check(
        has(&by_program, " allow ", "[podman e2e-rootless] /bin/busybox"),
        "the daemon doesn't decide inside the container's namespace again",
        &by_program.join("\n"),
    )?;
    check(
        alerts.contains("namespace of podman container e2e-rootless")
            && alerts.contains("its connections are decided on the host"),
        "the alert doesn't say whose queue failed and what holds meanwhile",
        &alerts,
    )
}

/// A rootless container ends while its queue can't be set up again, and while the daemon can't look which named
/// namespaces there are either: the daemon leaves the container's namespace all the same, which would live on with it.
pub fn a_container_that_ends_without_its_queue_is_let_go() -> Result<(), String> {
    podman()?;
    let daemon = Running::start(
        "containers-ended",
        "mode = \"enforce\"\nno_match = \"deny\"\n",
    )?;
    podman_rules(&daemon)?;
    let _ = rootless(&["rm", "-f", "e2e-rootless"]);
    rootless(&["run", "-d", "--name", "e2e-rootless", IMAGE, "sleep", "120"])?;
    let connect = format!("'{WGET} http://203.0.113.91:8094/'");
    let _ = rootless(&["exec", "e2e-rootless", "sh", "-c", &connect]);
    let pid = rootless(&["inspect", "-f", "'{{.State.Pid}}'", "e2e-rootless"])?;
    let inside = |command: &[&str]| run("nsenter", &[&["-t", pid.trim(), "-n"], command].concat());
    let bound =
        || inside(&["cat", "/proc/net/netfilter/nfnetlink_queue"]).is_ok_and(|q| !q.is_empty());
    let first = eventually(Duration::from_secs(10), bound);
    let limits = lose_queue(&daemon, |path| inside(&["nft", "-f", path]))?;
    let lost = eventually(Duration::from_secs(20), || !bound());
    let threads = format!(
        "cat /proc/{}/task/*/comm | grep -q '^netns-[0-9]'",
        daemon.pid()?
    );
    let inside_until = run("sh", &["-c", &threads]).is_ok();
    let removed = rootless(&["rm", "-f", "-t", "0", "e2e-rootless"]);
    let let_go = eventually(Duration::from_secs(20), || {
        run("sh", &["-c", &threads]).is_err()
    });
    daemon.limit_files(&limits)?;
    check(
        first && lost && inside_until && removed.is_ok(),
        "the container's queue wasn't set up and lost, or the container didn't end",
        &format!("set up {first}, lost {lost}, tried again {inside_until}, removed {removed:?}"),
    )?;
    check(
        let_go,
        "the daemon stays in the namespace of a container that ended",
        "its thread is still there",
    )
}

/// A prompt about a connection of a namespace that is gone, answered once another namespace is decided inside: the
/// answer lets nothing through there, though each queue numbers its packets from 1.
pub fn an_answer_decides_nothing_in_another_namespace() -> Result<(), String> {
    const RECEIVED: &str = "/tmp/snitchhiker-datagram";
    let daemon = Running::start(
        "netns-answer",
        "mode = \"enforce\"\nno_match = \"ask\"\nno_client = \"deny\"\non_timeout = \"deny\"\n",
    )?;
    let mut client = crate::prompts::listening()?;
    let allow = |client: &mut snitchhiker_client::Client, id| {
        client
            .call(v1::request::Method::AnswerPrompt(v1::AnswerPrompt {
                id,
                action: v1::Action::Allow.into(),
                duration: v1::Duration::Once.into(),
                suggestion: 0,
                conditions: None,
                folder: None,
            }))
            .map_err(|e| format!("answering: {e}"))
    };
    let python = |name: &str, script: &str| {
        Command::new("ip")
            .args(["netns", "exec", name, "runuser", "-u", "mallory", "--"])
            .args(["python3", "-c", script])
            .spawn()
            .map_err(|e| e.to_string())
    };
    // One datagram: the first packet of its namespace's queue.
    let send = |name: &str, port: u16| {
        python(
            name,
            &format!(
                "import socket, time\ns = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n\
                 s.sendto(b'x', ('127.0.0.1', {port}))\ntime.sleep(20)"
            ),
        )
    };
    namespace("e2e-gone")?;
    let mut first = send("e2e-gone", 9201)?;
    let gone = crate::prompts::next_prompt(&mut client, 9201)?;
    run("ip", &["netns", "del", "e2e-gone"])?;
    let threads = format!(
        "cat /proc/{}/task/*/comm | grep -q '^netns-[0-9]'",
        daemon.pid()?
    );
    let let_go = eventually(Duration::from_secs(10), || {
        run("sh", &["-c", &threads]).is_err()
    });
    namespace("e2e-next")?;
    let _ = std::fs::remove_file(RECEIVED);
    let mut receiver = python(
        "e2e-next",
        &format!(
            "import socket\ns = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\ns.bind(('127.0.0.1', 9202))\n\
             s.settimeout(20)\ns.recv(1)\nopen('{RECEIVED}', 'w').close()"
        ),
    )?;
    let listens = eventually(Duration::from_secs(5), || {
        in_namespace("e2e-next", &["ss", "-Huln", "sport = :9202"]).is_ok_and(|s| !s.is_empty())
    });
    let mut second = send("e2e-next", 9202)?;
    let next = crate::prompts::next_prompt(&mut client, 9202)?;
    allow(&mut client, gone.id)?;
    let received = || std::path::Path::new(RECEIVED).exists();
    let leaked = eventually(Duration::from_secs(1), received);
    allow(&mut client, next.id)?;
    let answered = eventually(Duration::from_secs(5), received);
    for child in [&mut first, &mut second, &mut receiver] {
        let _ = child.kill();
        let _ = child.wait();
    }
    let _ = std::fs::remove_file(RECEIVED);
    run("ip", &["netns", "del", "e2e-next"])?;
    drop(daemon);
    check(
        let_go && listens,
        "the namespaces weren't as this scenario needs them",
        &format!("the first let go: {let_go}, listening in the next: {listens}"),
    )?;
    check(
        !leaked,
        "an answer about one namespace let a packet through in another",
        &format!("{gone:?}\n{next:?}"),
    )?;
    check(
        answered,
        "the answer about the packet itself didn't let it through",
        &format!("{next:?}"),
    )
}

/// The packaged service, which has mounts of its own, started before anything was mounted under `/run/netns`: the
/// first `ip netns add` mounts that directory too, and the namespace is decided inside all the same.
pub fn the_packaged_service_sees_the_first_named_namespace() -> Result<(), String> {
    let _ = run("systemctl", &["stop", "snitchhikerd"]);
    while run("umount", &["-l", "/run/netns"]).is_ok() {}
    run("systemctl", &["start", "snitchhikerd"])?;
    let added = run("ip", &["netns", "add", "e2e-first"]);
    thread::sleep(Duration::from_secs(1));
    let tables = run(
        "ip",
        &["netns", "exec", "e2e-first", "nft", "list", "tables"],
    );
    let deleted = run("ip", &["netns", "del", "e2e-first"]);
    let log = run(
        "journalctl",
        &["-u", "snitchhikerd", "--no-pager", "-n", "10"],
    );
    run("systemctl", &["stop", "snitchhikerd"])?;
    added?;
    deleted?;
    check(
        tables.as_ref().is_ok_and(|t| t.contains("snitchhiker")),
        "the daemon doesn't decide inside the namespace",
        &format!("{tables:?}\n{}", log.unwrap_or_default()),
    )
}

/// So many nftables changes in a namespace that their announcements overflow the daemon's socket: it stays in the
/// namespace, takes none of them for its table's removal, and still puts the table back when it is removed.
pub fn a_burst_of_nftables_changes_doesnt_end_deciding_in_a_namespace() -> Result<(), String> {
    use std::fmt::Write as _;
    const RULES: &str = "/tmp/snitchhiker-daemon-test/burst.nft";
    let daemon = Running::start("netns-burst", "mode = \"enforce\"\nno_match = \"deny\"\n")?;
    let _ = run("ip", &["netns", "del", "e2e-burst"]);
    run("ip", &["netns", "add", "e2e-burst"])?;
    thread::sleep(Duration::from_secs(1));
    let nft = |args: &[&str]| {
        let mut all = vec!["netns", "exec", "e2e-burst", "nft"];
        all.extend(args);
        run("ip", &all)
    };
    let removals = |alerts: &str| {
        alerts
            .matches("Something in a container removed the daemon's nftables table there")
            .count()
    };
    let mut rules = "table inet burst {\n chain c {\n".to_owned();
    for port in 1..=20_000 {
        let _ = writeln!(rules, "  tcp dport {port} accept");
    }
    rules.push_str(" }\n}\n");
    std::fs::write(RULES, rules).map_err(|e| e.to_string())?;
    // Paused, the daemon reads nothing: the announcements are sure to overflow.
    let pid = daemon.pid()?.to_string();
    let burst_and = |then: &dyn Fn() -> Result<String, String>| {
        run("kill", &["-STOP", &pid])?;
        let done = nft(&["-f", RULES]).and_then(|_| then());
        run("kill", &["-CONT", &pid])?;
        thread::sleep(Duration::from_secs(1));
        done
    };
    let delete = || nft(&["delete", "table", "inet", "snitchhiker"]);
    let state = || -> Result<(bool, usize), String> {
        let there = nft(&["list", "table", "inet", "snitchhiker"]).is_ok();
        Ok((there, removals(&daemon.cli(&["alerts"])?)))
    };
    burst_and(&|| Ok(String::new()))?;
    let after_burst = state()?;
    // A removal whose own announcement is lost.
    burst_and(&delete)?;
    let after_lost = state()?;
    delete()?;
    thread::sleep(Duration::from_secs(1));
    let after_removal = state()?;
    let _ = run("ip", &["netns", "del", "e2e-burst"]);
    let log = std::fs::read_to_string("/tmp/snitchhiker-daemon-test/netns-burst/daemon.log")
        .unwrap_or_default();
    let found = format!(
        "(table there, alerts) after the burst: {after_burst:?}, after a removal in a burst: {after_lost:?}, after \
         another: {after_removal:?}\n{log}"
    );
    check(
        after_burst == (true, 0),
        "changes to other tables were taken for the removal of the daemon's",
        &found,
    )?;
    check(
        after_lost == (true, 1),
        "a table removed during a burst of changes wasn't put back with one alert",
        &found,
    )?;
    check(
        after_removal == (true, 2),
        "after a burst of changes, a removed table wasn't put back with one alert",
        &found,
    )
}

/// More namespaces than the daemon could hold descriptors for under the usual limit of 1024: the packaged service decides
/// inside every one of them.
pub fn the_packaged_service_decides_inside_hundreds_of_namespaces() -> Result<(), String> {
    const NAMESPACES: usize = 250;
    let _ = run("systemctl", &["stop", "snitchhikerd"]);
    let names: Vec<String> = (0..NAMESPACES).map(|n| format!("e2e-many-{n}")).collect();
    let added = names
        .iter()
        .try_for_each(|name| run("ip", &["netns", "add", name]).map(|_| ()));
    let started = run("systemctl", &["start", "snitchhikerd"]);
    let queues = ["cat", "/proc/net/netfilter/nfnetlink_queue"];
    let mut undecided: Vec<&String> = names.iter().collect();
    let deadline = Instant::now() + Duration::from_secs(20);
    while !undecided.is_empty() && Instant::now() < deadline {
        // Without a queue bound in it, a namespace's table lets everything pass.
        undecided.retain(|name| {
            run("ip", &[&["netns", "exec", name], &queues[..]].concat())
                .map_or(true, |bound| bound.is_empty())
        });
        thread::sleep(Duration::from_millis(20));
    }
    let count = undecided.len();
    for name in &names {
        let _ = run("ip", &["netns", "del", name]);
    }
    let _ = run("systemctl", &["stop", "snitchhikerd"]);
    added?;
    started?;
    check(
        count == 0,
        "the service doesn't decide inside every namespace",
        &format!("{count} of {NAMESPACES} have no queue bound"),
    )
}

/// What stands in for a VM: a process holding a tap on a bridge, sending a TCP SYN through it as a guest would, and
/// started with QEMU's command line (its name and UUID), as libvirt starts QEMU.
const TAP_VM: &str = r#"
import fcntl, os, socket, struct, sys, time
tap, src_mac, dst_mac, src, dst, port = sys.argv[sys.argv.index("--") + 1:]
fd = os.open("/dev/net/tun", os.O_RDWR)
fcntl.ioctl(fd, 0x400454CA, struct.pack("16sH", tap.encode(), 0x0002 | 0x1000))  # TUNSETIFF: IFF_TAP | IFF_NO_PI
print("ready", flush=True)
sys.stdin.readline()
def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return ~total & 0xFFFF
s, d = socket.inet_aton(src), socket.inet_aton(dst)
tcp = struct.pack("!HHIIBBHHH", 40000, int(port), 1, 0, 5 << 4, 0x02, 64240, 0, 0)
tcp = tcp[:16] + struct.pack("!H", checksum(s + d + struct.pack("!BBH", 0, 6, len(tcp)) + tcp)) + tcp[18:]
ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0, s, d)
ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
frame = bytes.fromhex(dst_mac.replace(":", "")) + bytes.fromhex(src_mac.replace(":", "")) + b"\x08\x00" + ip + tcp
# As a guest's TCP does: again until it gives up (the port may still be coming up for the first ones).
for _ in range(10):
    os.write(fd, frame)
    time.sleep(0.3)
"#;

/// A VM on a bridge (as libvirt's default network has it) is decided as the VM, named by its hypervisor's command
/// line: a rule on the VM's name holds, and its traffic has no program.
pub fn a_vm_on_a_bridge_is_decided_by_its_name() -> Result<(), String> {
    use std::io::{BufRead as _, Write as _};
    let daemon = Running::start("vm", "mode = \"enforce\"\nno_match = \"deny\"\n")?;
    let _ = run("ip", &["link", "del", "virbr-e2e"]);
    for args in [
        // Its address fixed: a bridge otherwise takes its ports' lowest, which may change when the tap joins.
        &[
            "link",
            "add",
            "virbr-e2e",
            "address",
            "02:00:00:00:00:01",
            "type",
            "bridge",
        ][..],
        &["addr", "add", "192.168.199.1/24", "dev", "virbr-e2e"],
        &["link", "set", "virbr-e2e", "up"],
    ] {
        run("ip", args)?;
    }
    run("sysctl", &["-qw", "net.ipv4.ip_forward=1"])?;
    daemon.cli(&[
        "rules", "add", "allow", "--vm", "e2e-vm", "--port", "8095", "--name", "the VM",
    ])?;
    let bridge_mac =
        std::fs::read_to_string("/sys/class/net/virbr-e2e/address").map_err(|e| e.to_string())?;
    let send = |port: &str| -> Result<(), String> {
        let mut vm = Command::new("python3")
            .args([
                "-c",
                TAP_VM,
                "-name",
                "guest=e2e-vm,debug-threads=on",
                "-uuid",
                "6c9d4e4a-2f1b-4d33-9a51-0b7c2e1f4a10",
                "--",
                "tap-e2e",
                "02:00:00:00:00:10",
                bridge_mac.trim(),
                "192.168.199.10",
                "203.0.113.95",
                port,
            ])
            // As libvirt starts it: argv[0] is QEMU's.
            .arg0("qemu-system-x86_64")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .map_err(|e| e.to_string())?;
        let mut ready = String::new();
        std::io::BufReader::new(vm.stdout.take().ok_or("no stdout")?)
            .read_line(&mut ready)
            .map_err(|e| e.to_string())?;
        run(
            "ip",
            &["link", "set", "tap-e2e", "master", "virbr-e2e", "up"],
        )?;
        // Until the port forwards and the bridge has carrier: frames sent before are lost.
        for _ in 0..50 {
            let port = run("bridge", &["link", "show", "dev", "tap-e2e"]).unwrap_or_default();
            let bridge =
                std::fs::read_to_string("/sys/class/net/virbr-e2e/carrier").unwrap_or_default();
            if port.contains("state forwarding") && bridge.trim() == "1" {
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
        vm.stdin
            .take()
            .ok_or("no stdin")?
            .write_all(b"go\n")
            .map_err(|e| e.to_string())?;
        vm.wait().map_err(|e| e.to_string())?;
        Ok(())
    };
    send("8095")?;
    send("8096")?;
    let _ = run("ip", &["link", "del", "virbr-e2e"]);
    thread::sleep(Duration::from_millis(300));
    let allowed = decisions(&daemon, "203.0.113.95:8095")?;
    let denied = decisions(&daemon, "203.0.113.95:8096")?;
    let found = format!("{}\n{}", allowed.join("\n"), denied.join("\n"));
    check(
        allowed
            .iter()
            .any(|l| l.contains(" allow ") && l.contains("[qemu e2e-vm] ?")),
        "the VM's connection wasn't decided as the VM's, by its name",
        &found,
    )?;
    check(
        !denied.is_empty()
            && denied
                .iter()
                .all(|l| l.contains(" deny ") && l.contains("[qemu e2e-vm]")),
        "the rule on the VM held for another port",
        &found,
    )
}

/// A rule naming a container by its id goes when Docker removes the container (its id can never come back); a
/// container started with `CAP_NET_ADMIN` is flagged, once, with an alert.
pub fn removed_containers_take_their_id_rules_and_net_admin_is_flagged() -> Result<(), String> {
    docker()?;
    let daemon = Running::start("container-ids", "mode = \"enforce\"\nno_match = \"deny\"\n")?;
    let id = run(
        "docker",
        &["run", "-d", "--name", "e2e-bound", IMAGE, "sleep", "60"],
    )?
    .trim()
    .to_owned();
    let short = id.get(..12).unwrap_or(&id).to_owned();
    daemon.cli(&[
        "rules",
        "add",
        "allow",
        "--container-id",
        &short,
        "--port",
        "8090",
        "--name",
        "this one",
    ])?;
    let before = daemon.cli(&["rules"])?;
    run("docker", &["rm", "-f", "e2e-bound"])?;
    let mut after = String::new();
    for _ in 0..20 {
        thread::sleep(Duration::from_millis(250));
        after = daemon.cli(&["rules"])?;
        if !after.contains("this one") {
            break;
        }
    }
    let _ = Command::new("docker")
        .args([
            "run",
            "--rm",
            "--cap-add",
            "NET_ADMIN",
            "--name",
            "e2e-admin",
            IMAGE,
        ])
        .args([
            "wget",
            "-T",
            "2",
            "-q",
            "-O",
            "/dev/null",
            "http://203.0.113.90:8080/",
        ])
        .output();
    thread::sleep(Duration::from_millis(1500));
    let alerts = daemon.cli(&["alerts"])?;
    let found = format!("before:\n{before}\nafter:\n{after}\nalerts:\n{alerts}");
    check(
        before.contains("this one") && !after.contains("this one"),
        "the removed container's rule stayed",
        &found,
    )?;
    check(
        alerts.contains("e2e-admin (") && alerts.contains("can change its network"),
        "a container with CAP_NET_ADMIN wasn't flagged",
        &found,
    )
}

/// Docker programming its firewall with nftables (`"firewall-backend": "nftables"`, Docker 28 and later) rather than
/// iptables: a bridged container's connection is still queued in the forward chain and decided by its program.
pub fn docker_on_its_nftables_backend_is_decided_too() -> Result<(), String> {
    docker()?;
    let version = run("docker", &["version", "--format", "{{.Server.Version}}"])?;
    let major: u32 = version
        .trim()
        .split('.')
        .next()
        .and_then(|m| m.parse().ok())
        .unwrap_or(0);
    if major < 28 {
        // This distribution's Docker has no nftables backend: nothing to test here.
        return Ok(());
    }
    std::fs::create_dir_all("/etc/docker").map_err(|e| e.to_string())?;
    std::fs::write(
        "/etc/docker/daemon.json",
        "{\"firewall-backend\": \"nftables\"}\n",
    )
    .map_err(|e| e.to_string())?;
    let restore = || {
        let _ = std::fs::remove_file("/etc/docker/daemon.json");
        let _ = run("systemctl", &["restart", "docker"]);
    };
    let result = (|| {
        run("systemctl", &["restart", "docker"])?;
        let backend = run(
            "docker",
            &["info", "--format", "{{.FirewallBackend.Driver}}"],
        )?;
        check(
            backend.trim().starts_with("nftables"),
            "Docker didn't switch to its nftables backend",
            &backend,
        )?;
        let daemon = Running::start(
            "docker-nftables",
            "mode = \"enforce\"\nno_match = \"deny\"\n",
        )?;
        wget_in_container("http://203.0.113.80:8080/");
        thread::sleep(Duration::from_millis(500));
        daemon.cli(&[
            "rules",
            "add",
            "allow",
            "--exe",
            "/bin/busybox",
            "--any-context",
        ])?;
        wget_in_container("http://203.0.113.81:8080/");
        thread::sleep(Duration::from_millis(500));
        let denied = decisions(&daemon, "203.0.113.80:8080")?;
        let allowed = decisions(&daemon, "203.0.113.81:8080")?;
        let found = format!("{}\n{}", denied.join("\n"), allowed.join("\n"));
        check(
            denied
                .iter()
                .any(|l| l.contains("deny") && l.contains("/bin/busybox -> 203.0.113.80:8080")),
            "with Docker on nftables, the container's connection wasn't decided by its program",
            &found,
        )?;
        check(
            allowed
                .iter()
                .any(|l| l.contains("allow") && l.contains("/bin/busybox -> 203.0.113.81:8080")),
            "with Docker on nftables, a rule for the container's program didn't apply",
            &found,
        )
    })();
    restore();
    result
}

/// A real VM, started by libvirt on its default network (`virbr0`): this machine's kernel with a busybox initramfs
/// that connects out every second. Its connections are forwarded from the bridge, and decided by the VM's name. It has
/// ACPI and an APIC, as libvirt's VMs normally do: without them its timer is the emulated PIT, which under nested
/// virtualization ticks slowly or not at all, and the guest's boot crawls or hangs.
pub fn a_libvirt_vm_is_decided_by_its_name() -> Result<(), String> {
    const GUEST: &str = "e2e-guest";
    run("systemctl", &["start", "libvirtd"])?;
    let _ = run("virsh", &["net-start", "default"]);
    let images = "/var/lib/libvirt/images";
    std::fs::create_dir_all(images).map_err(|e| e.to_string())?;
    initramfs(&format!("{images}/e2e-initrd.cpio"))?;
    let release = run("uname", &["-r"])?;
    let kernel = [
        format!("/boot/vmlinuz-{}", release.trim()),
        "/boot/vmlinuz-linux".to_owned(),
        format!("/usr/lib/modules/{}/vmlinuz", release.trim()),
    ]
    .into_iter()
    .find(|p| std::path::Path::new(p).exists())
    .ok_or("no kernel image to boot")?;
    std::fs::copy(&kernel, format!("{images}/e2e-vmlinuz")).map_err(|e| e.to_string())?;
    let domain = format!(
        "<domain type='kvm'><name>{GUEST}</name><memory unit='MiB'>192</memory><vcpu>1</vcpu>\
         <os><type arch='x86_64'>hvm</type><kernel>{images}/e2e-vmlinuz</kernel>\
         <initrd>{images}/e2e-initrd.cpio</initrd><cmdline>console=ttyS0 panic=-1 mitigations=off</cmdline></os>\
         <features><acpi/><apic/></features><cpu mode='host-passthrough'/>\
         <devices><interface type='network'><source network='default'/><model type='virtio'/></interface>\
         <serial type='file'><source path='/tmp/e2e-guest.console'/></serial></devices></domain>"
    );
    std::fs::write("/tmp/e2e-guest.xml", domain).map_err(|e| e.to_string())?;
    let daemon = Running::start("libvirt", "mode = \"enforce\"\nno_match = \"deny\"\n")?;
    daemon.cli(&[
        "rules",
        "add",
        "allow",
        "--vm",
        GUEST,
        "--port",
        "8096",
        "--name",
        "the guest",
    ])?;
    let _ = run("virsh", &["destroy", GUEST]);
    let _ = std::fs::remove_file("/tmp/e2e-guest.console");
    run("virsh", &["create", "/tmp/e2e-guest.xml"])?;
    // A nested guest boots in seconds, or, on a starved shared runner, in minutes: first its own word that its network
    // is up (on its console), then its connections, each loop ending as soon as it is so.
    let up = || {
        std::fs::read_to_string("/tmp/e2e-guest.console")
            .is_ok_and(|c| c.contains("e2e-guest: network up"))
    };
    for _ in 0..480 {
        if up() {
            break;
        }
        thread::sleep(Duration::from_secs(1));
    }
    let booted = up();
    let mut seen = Vec::new();
    for _ in 0..if booted { 60 } else { 0 } {
        thread::sleep(Duration::from_secs(1));
        seen = decisions(&daemon, "203.0.113.9")?;
        if seen.iter().any(|l| l.contains(":8096")) && seen.iter().any(|l| l.contains(":8097")) {
            break;
        }
    }
    let state = run("virsh", &["domstate", GUEST]).unwrap_or_else(|e| e);
    let console = std::fs::read_to_string("/tmp/e2e-guest.console").unwrap_or_default();
    let console: Vec<&str> = console.lines().rev().take(20).collect();
    let _ = run("virsh", &["destroy", GUEST]);
    let found = format!(
        "guest {}, {}\n{}\nits console's last lines:\n{}",
        state.trim(),
        if booted {
            "its network up"
        } else {
            "still booting after 8 minutes (the machine is too slow for a nested guest)"
        },
        seen.join("\n"),
        console.into_iter().rev().collect::<Vec<_>>().join("\n")
    );
    check(
        seen.iter()
            .any(|l| l.contains("allow") && l.contains(GUEST) && l.contains(":8096")),
        "the VM's connection allowed by name wasn't seen as the VM's",
        &found,
    )?;
    check(
        seen.iter()
            .any(|l| l.contains("deny") && l.contains(":8097")),
        "the VM's other connection wasn't blocked",
        &found,
    )
}

/// An initramfs (newc cpio) whose init loads virtio-net, takes 192.168.122.50 on libvirt's default network, and
/// connects to 203.0.113.95:8096 and :8097 every second.
fn initramfs(path: &str) -> Result<(), String> {
    let busybox = run("sh", &["-c", "command -v busybox"])?;
    let script = format!(
        r"set -e
d=$(mktemp -d); mkdir -p $d/bin $d/modules $d/proc $d/sys $d/dev
cp {busybox} $d/bin/busybox
for a in sh insmod ip wget sleep mount; do ln -s busybox $d/bin/$a; done
m=/usr/lib/modules/$(uname -r)/kernel
for k in net/core/failover drivers/net/net_failover drivers/net/virtio_net; do
  f=$(ls $m/$k.ko* | head -1)
  case $f in *.zst) zstd -qdc $f ;; *.xz) xz -dc $f ;; *.gz) gzip -dc $f ;; *) cat $f ;; esac > $d/modules/$(basename $k).ko
done
cat > $d/init <<'INIT'
#!/bin/sh
mount -t proc proc /proc; mount -t sysfs sys /sys
for k in failover net_failover virtio_net; do insmod /modules/$k.ko; done
ip link set eth0 up; ip addr add 192.168.122.50/24 dev eth0; ip route add default via 192.168.122.1
echo 'e2e-guest: network up'; ip addr show eth0; ip route
while true; do
  wget -T 1 -q -O /dev/null http://203.0.113.95:8096/; wget -T 1 -q -O /dev/null http://203.0.113.95:8097/
  sleep 1
done
INIT
chmod +x $d/init
(cd $d && find . | {busybox} cpio -o -H newc 2>/dev/null) > {path}
rm -rf $d",
        busybox = busybox.trim()
    );
    run("sh", &["-c", &script]).map(|_| ())
}
