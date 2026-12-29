---
title: How a connection is decided
description: "The path of a new connection through Snitchhiker: the nftables table, the eBPF attribution programs, learning names from DNS, deciding, prompts, verdicts and the history."
sidebar:
  order: 1
---

```text
 program ─connect()─► kernel
             │           │ fentry: tcp_connect, udp_sendmsg ──► flows map (owner of each flow)
             │           ▼
             │   table inet snitchhiker, output hook
             │           │ first packet of a new flow
             │           ▼
             │       NFQUEUE n ──► snitchhikerd: owner + process + names ──► rules ──► verdict
             │                                                             └─► prompt ──► client
             │
 DNS answer ─► input hook ─► DNS queue ──► names of addresses, per process
```

## The table

The daemon writes one nftables table, `inet snitchhiker`, over netlink, and never reads, changes or lists any other: another firewall's large sets cost it nothing, and it leaves other tools' rules alone. The table is installed in one transaction (create, delete, create), so packets see either the old table or the new one, never neither.

Its `output` chain, at the mangle priority of the local-out hook, sends to the queues:

- TCP packets with SYN set and FIN, RST and ACK clear: new connections, and their retransmissions.
- Other packets of new or related flows: the first packet of a UDP flow, ICMP, and the like.

Everything else, the rest of every connection, never leaves the kernel. The daemon's own traffic isn't queued: what it marks, and, when it runs as its systemd service, whatever the sockets of its own cgroup send (sockets a library opened, which it can't mark). Run any other way, its packets are queued and passed by the process the kernel names for them. The node's [remote service](/internals/remote/#the-remote-service)'s packets are queued and passed the same way, by its process, while the daemon serves it. Its own traffic isn't in the history. Flows are spread over `queues` queues, each with its own thread; with `fail = "open"` (the default) the queue rules have the bypass flag, so packets pass while nobody reads the queue.

## Attribution

A queued packet carries no reliable process: by the time it reaches a queue, the sending thread may have exited, and the socket may be shared or passed between processes. Snitchhiker records the owner when the flow begins instead, with eBPF programs (`fentry`) on `tcp_connect`, `udp_sendmsg` and `udpv6_sendmsg`. They run in the context of the process opening the connection, before its first packet is built, and store the flow's owner in a map keyed by the flow (network namespace, protocol, addresses and ports):

- the process id and thread id,
- the process's start time, so a reused pid is never taken for the original,
- how many programs it has executed, so what it runs later is never taken for the program that connected,
- the real user and group,
- the socket's cookie, which counts its bytes.

The daemon looks up a queued packet's flow in that map, then reads the process's facts from `/proc` (its executable, command line, ancestors and namespaces), checked against the recorded start time and count, and cached by them. A process that executes another program before those facts are read is an unknown program: only rules that name none apply to it, or a prompt asks. The executable is the one the kernel resolved (`/proc/<pid>/exe`), not anything the process says about itself: a renamed process, or one that changed its `argv[0]`, is still its executable.

A flow the programs didn't see (another protocol, or one opened before the daemon started) has no owner. It is decided with what is certain, the user that owns the socket, and recorded with an unknown program. Rules that name a program don't match it. Nothing is attributed by timing or likelihood.

**Context.** A process whose process or user namespace isn't the host's is in a container; one with the host's but another network namespace is in a network namespace. A mount namespace of its own doesn't make a process a container: systemd gives one to the services it sandboxes, and making one takes privileges outside a user namespace. Rules apply to the host only unless they say otherwise ([Rules](/guides/rules/#context)).

## Names

Rules name hosts, but connections are made to addresses. Snitchhiker learns names from DNS answers as processes receive them: UDP from port 53 goes through a separate queue (`learn_dns`), where the daemon reads the answer and accepts the packet at once.

An answer counts only when it is believable:

- It answers a query the attribution programs saw a process send to that resolver from that port. An unsolicited packet from port 53 teaches nothing.
- Only the name asked and its CNAME chain are learned: a resolver can't attach other names to addresses.

**libc.** A program resolving through libc's `getaddrinfo()` may send no DNS packet: an answer from systemd-resolved's library interface (nss-resolve) or its cache, from nscd, or from `/etc/hosts`. Uprobes on `getaddrinfo()` read the name asked and the addresses returned inside the process, before the call returns to it, so the name is known before the program can connect. What a process says it resolved is read from its own memory, so it names that process's connections only: a process can't name addresses for others. Programs linked to another C library (a container's, a static binary) aren't seen this way.

**systemd-resolved.** The daemon also follows resolved's monitor (`io.systemd.Resolve.Monitor`, root only), which reports every answer resolved gives; those names count as recently resolved for the address, since the monitor doesn't say who asked. Its report can come just after the program connects: a connection decided without a name is recorded with one that comes within 250 ms. When resolved isn't running, the daemon waits for its socket to be made, without polling it.

**The connection's first data.** Programs resolving over HTTPS or TLS themselves (browsers' DNS over HTTPS) or with resolvers of their own send nothing any of these see. A new connection to HTTPS or HTTP (TCP 443 or 80) or QUIC (UDP 443) that has no name, and that no rule decides by its address, waits for its first data (`late_names`):

- **TCP.** The SYN is let through with a connection mark, and the connection's packets are queued while it is set. The first data (a TLS ClientHello, or an HTTP request, perhaps in two segments) names it: the ClientHello's server name, or the request's `Host`. The connection is decided then, with that name, as its SYN would have been; letting it through clears the mark, and one not let through is closed. The server sees the TCP handshake before the decision, never data. A connection that sends nothing within 10 seconds is decided without a name, and closed unless that lets it through.
- **QUIC.** A client's Initial packets are encrypted with keys anyone can derive from them (RFC 9001): the daemon decrypts them, and holds them (up to half a second) until their CRYPTO frames give the ClientHello's server name.

With Encrypted Client Hello (browsers using DNS over HTTPS, to sites that offer it) the name read is the outer one, the provider's (`cloudflare-ech.com`): the real one is readable by no one on the way. A name read this way names that process's connections to the address from then on.

The query also says which process asked. A connection is matched first against the names its own process resolved for the address, then against any name recently resolved for it (for programs that resolve through a local resolver such as systemd-resolved, whose own queries are the ones seen). A process's own names are kept for at least 6 hours, since programs keep using addresses they resolved (connection pools, their own caches); names for any process for at least 10 minutes, whatever their TTL; up to four per address.

## Deciding

The rules are compiled into an immutable set and replaced as a whole when they change: deciding takes no lock and allocates nothing. Each rule is filed under its most selective key: the host names it is limited to (`*.example.com` under `example.com`), else its exact programs, else its ports; a connection checks only the rules under its own names and the domains above them, its program and its port, and the few rules with none of these. With 10 000 rules a decision takes about a microsecond. The highest tier with a matching rule decides, blocking beats allowing within it, and the most specific match is recorded ([Precedence](/guides/rules/#precedence)).

With no matching rule, `no_match` decides, or the connection is held for a [prompt](/guides/prompts/). A held packet stays in the queue: the deciding thread goes on with the next one, and the answer, or the timeout, gives the held packets their verdict later. At most 1024 prompts are open at once, each holding at most 64 packets; past that, connections are decided as if their prompt had timed out (`on_timeout`), so a flood of new destinations can't exhaust memory or the queue.

## Verdicts

- **allow**: the packet is accepted, and the rest of the connection never reaches the queue.
- **deny**: the packet is dropped. TCP retransmits the SYN, which is queued and decided again, until the program gives up.
- **reject**: the packet is dropped, and the socket is closed through the kernel's socket diagnostics (`SOCK_DESTROY`), so the program's `connect()` fails at once with `ECONNABORTED`.

In monitor mode every packet is accepted and the decision only recorded.

## The history

Every decision goes to a bounded queue that a writer thread empties into SQLite in batches; a full queue drops entries (counted as `dropped events` in `status`) rather than holding packets. Each entry has the program, user, destination, rule and how it was decided. Bytes sent and received are counted per socket by more eBPF programs and added to the entry as the connection goes on. Entries older than `retention_days` are deleted.

**Rollups.** As events are recorded, the writer also adds them to hourly rollups: one row per hour, program, host, port, protocol, user, container and action, and one per value of each of these alone by hour, by day and by week, with connection and byte counts. A batch's events are summed first, so a burst of the same connection is one write. The [Explorer](/reference/cli/#explore) groups these, never the events, reading whole weeks and days where a range has them and hours at its ends. **Running totals** of the last 24 hours, 7 days and 30 days for each program, host, port, user and container are kept as well, indexed by connections and by bytes: the busiest of those windows are an index walk, whatever the history holds. Rollups are pruned a whole week at a time, kept up to a week longer than the events.

Every query the daemon makes is checked by SQLite's query planner, in the tests, to use an index: the history can grow without the daemon slowing down.

## Performance

The budgets below are measured over a synthetic history: CI checks them on a million connections (`mise run perf`) and fails when one is missed, and `mise run perf:full` on ten million:

| What | Budget |
| --- | --- |
| Deciding a connection with 10 000 rules (receive, attribute, match, verdict) | p99 under 50 µs |
| Recording the history | 50 000 events a second |
| A query of the history or the Explorer | under 20 ms, on ten million events too |
| The daemon's memory, with 10 000 rules and a million stored events | under 50 MB (`daemon/memory-stays-within-budget`) |

The service's unit caps its memory at 384 MB (`MemoryMax`), throttling it from 256 MB: far above what it uses, so a leak is throttled and restarted rather than starving the machine.
