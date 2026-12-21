# Architecture

## Why careless

The name is the design stance. The tunnel does not look inside the traffic it
carries. It parses no protocol, reads no headers, rewrites nothing, and never
routes on payload. A public TCP port is wired to one local address and the bytes
come out in the same order, and a UDP datagram arrives as one datagram of the
same size.

That indifference is why it works for anything: game protocols, SSH, DNS, a
database wire protocol, something you invented this afternoon. It is also what it
gives up. A raw `tcp:` or `udp:` mapping does no virtual host multiplexing,
because choosing a backend by hostname would mean reading the hostname out of
the stream. No path routing, no header rewriting, no compression, no terminating
TLS on behalf of the thing being tunnelled. One declared port, one local target.
The opt-in domain routing described below is the single, bounded exception.

Three qualifications, so the claim does not overreach:

- It is careless about payload, not about transport. You declare `tcp:` or `udp:`
  and the two are handled on completely different paths, streams for one and
  datagrams for the other.
- The standby trigger mode needs you to know one thing about your protocol.
  `--trigger-on data` waits for the client to send the first byte, which would
  wait forever if the server is the side that speaks first, and `connect` exists
  for exactly that case. The tunnel still parses nothing, but you have to know
  which way your handshake goes.
- Opt-in domain routing (`--http-bind` / `--tls-bind` on the server, paired with
  `domain:`, `http:`, or `tls:` specs on the client) performs a strictly bounded
  read-only peek (at most 8 KiB with a 5 s deadline) of the HTTP/1.x `Host`
  header or TLS `ClientHello` SNI extension solely to pick the target owner and
  local port. Once matched, the exact unmodified peeked bytes are replayed first
  and the stream is spliced end-to-end with zero TLS termination and zero header
  rewriting. The choice is made once per connection from the first request
  head or ClientHello; later requests on a keep-alive connection follow the same
  owner. The peek is strict so the relay and the backend cannot disagree about
  the destination: see
  [domain routing is per connection](security.md#domain-routing-is-per-connection).

## Three roles, one binary

The same binary runs in three modes. Which one you get depends on the
subcommand, and all three need the same token.

![Topology](diagrams/topology.svg)

**The server** (`careless-tunnel serve`) runs on a host with a public address.
It listens for QUIC on one UDP port and binds the public TCP and UDP ports that
clients ask for. It never initiates anything towards the LAN.

**The owner** (the default mode, no subcommand) runs next to the application you
want to reach. It dials out to the server, so the home network needs no inbound
port forwarding and no static address. It forwards traffic to exactly one local
IP, given as `ip:<address>` and defaulting to `127.0.0.1` when that spec is
omitted.

**The monitor** (`careless-tunnel monitor`) is optional. It runs on a machine
that stays powered on in the owner's LAN, keeps the public ports reserved while
the owner is asleep, and sends Wake-on-LAN when traffic shows up.

An owner and a monitor may claim the same protocol and port. The public mapping
is released only when both are gone. Only one owner and one monitor may hold a
given protocol and port at a time.

## The source files

![Module map](diagrams/module-map.svg)

`main.rs` sets up tracing, parses arguments and dispatches to one of six
entry points. It holds no logic beyond that, including the `generate-token`
implementation, which is short enough to live there.

`cli.rs` turns arguments into one of `OwnerConfig`, `MonitorConfig`,
`ServerConfig`, an `InviteCommand` or the helper's `SyncConfig`. Everything that can be rejected without touching the network is
rejected here: unknown spec kinds, duplicate ports, port 0, a token shorter than
32 bytes, a token supplied twice, a non-loopback inhibitor address. `parse_specs`
handles the positional `tcp:`, `udp:`, `ip:` and `token:` forms — `ip:` is
optional for the owner and rejected for the monitor — and
`normalize_server` adds the default port 9000 while keeping IPv6 brackets
correct. The `serve` subcommand takes its token as a bare positional argument
instead, so `normalize_serve_token` accepts either a raw value or the same
`token:` prefix the other roles use.

`auto_https.rs` holds what the two halves of automatic HTTPS share: the
requests and status file formats, the approved-domain rule and defensive file
reading. `auto_https/registry.rs` is the server half (which hostnames owners
claimed, and their state as reported to clients) and `auto_https/sync.rs` is
the root helper behind `careless-tunnel auto-https-sync`, which turns that into
certificates and Nginx sites. The split exists because the server runs
unprivileged; see [security.md](security.md#automatic-https-and-its-root-helper).

`domain.rs` implements RFC 1123 hostname validation/normalization (`normalize_host`)
and bounded, zero-dependency, read-only peek parsers (`extract_http_host` and
`extract_tls_sni`) used by the optional `--http-bind` and `--tls-bind` listeners.
Both are pure functions of the bytes seen so far, so they apply identical rules
at every TCP split point: the HTTP parser validates the request line, target
form, header fields and message framing; the TLS parser reassembles a
ClientHello across records and validates its whole extensions block.

`error.rs` is one error enum for the whole crate, plus `From` conversions for the
quinn error types that show up most.

`transport.rs` builds the QUIC endpoints. The server generates a self signed
certificate in memory at startup, both sides pin TLS 1.3 with X25519 only, and
the ALPN protocol is `careless-tunnel/1`. `SkipServerVerification` disables
certificate checking on purpose, because authentication is the token proof
instead, and `exporter` pulls the 32 byte keying material that those proofs are
bound to.

`crypto.rs` holds the HMAC-SHA256 proofs used during the handshake, the HKDF key
schedule, and `SessionCrypto`, which seals and opens the per record
ChaCha20-Poly1305 layer that sits inside the QUIC connection. `ReplayCache` is the
bounded set of accepted record counters that tolerates reordering while
rejecting duplicates.

`protocol.rs` is the wire format and nothing else: the message types, their
encoders and decoders, and the `Cursor` helper that bounds every length and count
before allocating. It has no I/O beyond the two length prefixed frame helpers.

`session.rs` runs the handshake for both sides and hands back the pieces a role
needs: a `ControlWriter`, a `ControlReader`, the derived `SessionCrypto` and the
acknowledged mappings. `receive_server_hello`, `reject_server_hello` and
`accept_server_hello` are three separate steps on purpose, because the server has
to decide whether to allocate ports in between them.

`socket.rs` binds the public listeners. TCP listeners set `SO_REUSEADDR`, public
UDP sockets stay exclusive, and `bind_status` maps an OS error onto the status
code the client will see.

`tunnel.rs` is the biggest file and holds two things: the server side state
machine, and the owner side forwarding. The server half owns the mapping
registry, claims and rollback. The owner half accepts QUIC streams, connects to
the local target and pumps bytes. They share a file because both halves have to
agree on the same owner and monitor transitions.

`invite.rs` and `invite/` implement `careless-tunnel invite`. `invite.rs` holds the
validators, the bounded `InviteStore` of pending invites (SHA-256 digests,
constant-time lookup, burned on first fetch) and the single-pass script renderer;
`invite/server.rs` serves the loopback admin API on `--status-bind` and the
install-script endpoint on `--invite-bind`; `invite/client.rs` is the CLI side,
with a minimal HTTP/1.1 client for the admin API. The scripts themselves are the
templates `invite/unix.sh` and `invite/windows.ps1`. See [invites.md](invites.md).

`monitor.rs` is the standby loop and the Wake-on-LAN sender, including
`magic_packet`, which is small enough to unit test directly.

`power.rs` tracks idle time with `Activity` and `ActivityGuard`, serves the
loopback inhibitor API, and runs the manager loop that talks to the server before
it powers the machine off. It also resolves the fixed per platform poweroff
command and validates it at startup rather than at the moment of use.

## Server side types

All of these live in `tunnel.rs`.

`ServerState` is the process wide registry. Its `registry` is one
`std::sync::Mutex<Registry>` holding both the `ports` map
(`PortSpec -> Arc<MappingSlot>`) and the `domains` map
(`(DomainRouteKind, host) -> Arc<DomainSlot>`). Every claim, attach, rollback and
release takes that one lock, so mixed port and domain transitions are atomic with
respect to each other. No critical section awaits anything. The state also holds
the global handshake semaphore and the rate limiter for handshake warnings.

`Route` is the part both slot kinds share: the role states, a `watch` channel
that is bumped whenever an owner becomes available, a `CancellationToken` that
retires the route, and the active and standby TCP semaphores. Each role is a
`RoleState`: `Vacant`, `Reserved(session)` or `Active(session, handle)`. The only
transitions are `Vacant -> Reserved` (claim), `Reserved -> Active` (attach), and
back to `Vacant` (rollback or release), and each one checks the session id, so a
competing or stale session cannot overwrite another one. Reads on the data path
take the route's `RwLock` just long enough to clone a handle.

`MappingSlot` is one public protocol and port: a `Route`, the UDP socket for UDP
mappings, and the UDP association and standby buffer state. A TCP listener is not
stored in the slot at all; it is owned by its accept task, so retiring the route
closes the port as soon as that task sees the cancellation, however many flows
still hold the slot.

`DomainSlot` is the same `Route` for one `(DomainRouteKind, host)` entry, whose
active owner is a `DomainOwner` (owner handle plus `local_port`).

`Claim` is a session's reservation. It records the session id, the role, and
every slot it touched. Dropping a `Claim` releases it, which is how every error
path, timeout and cancellation rolls back without having to remember to.

`OwnerHandle` and `MonitorHandle` are cheap clones of what the forwarding paths
need from a live session. `OwnerHandle` carries the `pending_poweroff` flag, so a
mapping can stop handing out new connections to an owner that is about to shut
down. `MonitorHandle` carries the wake policy and the shared `WakeState` that
makes concurrent access collapse into a single wake attempt.

`UdpState` holds both directions of the peer to association mapping, plus the
standby buffer used while the owner is away.

## How allocation stays all or nothing

![Mapping lifecycle](diagrams/mapping-lifecycle.svg)

A request names up to 128 protocol and port pairs and up to 64 domain routes, and
either gets all of them or none. `ServerState::claim` runs in three phases under
the registry lock:

1. Check every requested route for a conflict in this role, with no side
   effects.
2. Bind every public socket that does not exist yet. If a bind fails, the
   sockets bound so far are dropped, which closes them, and nothing has been
   published.
3. Publish the new slots, start their listener tasks, and move the role on every
   route from `Vacant` to `Reserved(session)`.

A half finished allocation is therefore never visible to another session.

Attaching the real handle happens later, after the acknowledgement has been
written and `Ready` has arrived. `attach_owner` and `attach_monitor` take the
registry lock again, confirm that every route is still published and still
`Reserved` by this session, and only then move all of them to `Active`. An
owner attach then bumps each route's `watch` channel and drains buffered UDP.

Rollback and release are one operation. Every route the session still holds goes
back to `Vacant`, and every route it touched that is now completely idle (no
owner and no monitor in any state) is removed from the registry, if the registry
still points at that very slot, and retired. That sweep covers routes the session
found already in place, not just the ones it created, so a route left behind by a
monitor that disconnected mid-handshake is cleaned up too. Retiring a route
cancels its token, which stops its listener and ends any connection held in
standby for it.

Held standby connections subscribe to the route's `watch` channel before they
look for an owner, so an owner that attaches between the check and the wait is
never missed. The UDP standby buffer uses the same idea under its own lock: a
datagram is re-checked against the owner while the buffer lock is held, and an
owner attach publishes the owner before it drains the buffer under that lock,
so no datagram can be stranded.

## Tasks and cancellation

Every long lived piece of work is its own task.

- One task per QUIC connection that obtained one of the 64 handshake permits in
  `run_quic_acceptor`; attempts beyond that are refused without a task.
- One task per public listener, spawned by `spawn_mapping`, ending when the
  slot's `CancellationToken` fires.
- One task per public TCP connection, and inside it two pump tasks joined with
  `try_join!`, so either direction closing tears down both.
- One task per UDP association on the owner side, ending after 60 seconds of
  silence.
- One datagram receiver task per session on each side.
- On the owner, one task for the inhibitor API and one for the power manager.

Shutdown is signal driven. `shutdown_signal` waits on SIGTERM and ctrl-c on Unix,
and ctrl-c elsewhere. The owner and monitor close their QUIC connection and wait
up to a second for it to drain, so the server sees a clean close and releases the
mapping instead of waiting for a timeout.

## Reconnecting

The owner and the monitor share the same policy, in `run_owner` and
`monitor::run`. The first connection attempt is treated differently from the
rest: if it fails, the process exits with code 1, because a bad token, a bad
address or an unavailable port is a configuration problem and retrying will not
fix it. Once a session has been established, later failures retry forever with
exponential backoff from 1 second up to 30 seconds, multiplied by a random
factor between 0.8 and 1.2 so that several clients do not line up.

QUIC keepalive runs every 15 seconds against a 45 second idle timeout, which
keeps NAT state alive on the owner side without extra logic.
