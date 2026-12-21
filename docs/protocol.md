# Protocol

Sealed records and UDP datagrams are protocol version 2. The handshake's Init
frame is version 2, 3 or 4. All integers are big endian. All of it
rides inside a QUIC connection whose ALPN protocol is `careless-tunnel/1`, so a
peer speaking anything else is rejected before a single frame is read.

There is no negotiation. A client states one Init version and the server either
speaks it or drops the connection:

| Init version | Sent by | Difference |
| --- | --- | --- |
| 2 | v0.3.0 and older clients | the acknowledgement ends after the domain mappings |
| 3 | v0.3.1 and v0.3.2 clients | the acknowledgement also carries a [server info](#server-info) block, and an owner Init may be empty to ask for that block alone |
| 4 | newer clients | the server info block also carries the [automatic HTTPS](#automatic-https-details-init-version-4) details |

A newer server accepts all three, so older clients keep working against it. A
newer client needs a newer server: an older one rejects an Init version it does
not know before authentication and closes the connection. **Update the server first.** Any other
version byte is an error, not a downgrade. The version byte is covered by the
client proof and by the transcript hash, so it cannot be rewritten in transit.

## Two envelopes

Control and TCP traffic use QUIC streams. Every stream frame is length prefixed.

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 4 | payload length, at most 65,536 |
| 4 | n | payload |

The handshake frames use that envelope directly, in the clear, because they are
what establishes the keys. Everything after the handshake is a sealed record
inside the same envelope.

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 4 | sealed length, at most 1 MiB |
| 4 | 8 | record counter |
| 12 | n | ChaCha20-Poly1305 ciphertext |
| 12 + n | 16 | Poly1305 tag |

UDP traffic does not use streams at all. It rides on QUIC datagrams so that
datagram boundaries survive, with its own header described further down.

## Handshake frames

### Init, client to server

The first frame on the first bidirectional stream.

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 4 | magic `CTUN` |
| 4 | 1 | Init version, 2, 3 or 4 |
| 5 | 1 | role: 1 owner, 2 monitor |
| 6 | 12 | client nonce |
| 18 | 2 | port count, 0 to 128 |
| 20 | 3 per port | protocol byte (1 tcp, 2 udp) then the port |
| next | 2 | domain count, 0 to 64 (port count + domain count >= 1, except for an info request) |
| next | per domain | kind (1 http, 2 tls), host length (1..=253), normalized ASCII host, local port (u16 != 0) |
| next | 1 | monitor policy present: 0 or 1 |
| +1 | 4 | wake timeout in milliseconds, only when present |
| +5 | 1 | trigger mode: 1 data, 2 connect, only when present |
| end | 32 | HMAC-SHA256 client proof |

The decoder rejects a monitor role without a policy, an owner role with one,
empty requests (neither ports nor domains), duplicate ports or `(kind, host)`
domain routes, non-normalized hostnames, and port 0. Trailing bytes are an
error, so a frame has exactly one valid encoding.

An **info request** is the one allowed empty request: Init version 3 or 4,
owner role, no ports and no domains. The server answers with a signed acknowledgement
that has no mappings and a server info block, claims nothing, and expects no
`Ready`; the client closes the connection once it has read the answer. The
dashboard sends one when it has nothing to share yet, so its form can explain
what the server offers, and repeats it while one of its hostnames is still
being [set up](#automatic-https-details-init-version-4), to follow the
progress.

### Handshake response, server to client

One frame, discriminated by its first byte. Tag 1 is an acknowledgement.

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 1 | tag, 1 |
| 1 | 12 | server nonce |
| 13 | 2 | mapping count, at most 128 |
| 15 | 5 per mapping | mapping id, protocol byte, port |
| next | 2 | domain mapping count, at most 64 |
| next | per domain | mapping id (u16), kind (1 http, 2 tls), host length, host, local port |
| next | n | server info, only in answer to Init version 3 or 4 |
| end | 32 | HMAC-SHA256 ack proof |

A mapping id is the 1-based position of that entry in the request, counted
separately for ports and domains. After the proof verifies, the client also
checks that both lists repeat its request exactly: same length, same order, same
specs, and ids `1..=n`. An acknowledgement that omits, adds, mutates, reorders,
or duplicates an entry is rejected even though it is signed.

#### Server info

Appended to the acknowledgement of an Init version 3 or 4, inside the signed
bytes. Version 3 gets exactly this layout:

| Size | Field |
| --- | --- |
| 1 | flags: bit 0 HTTP domain routing enabled (`--http-bind`), bit 1 TLS domain routing enabled (`--tls-bind`); other bits must be 0 |
| 2 | advertised domain count, at most 64 |
| per domain | host length (1..=253), normalized ASCII host (`serve --domain`) |
| 2 | proxied port count, at most 16 |
| per proxy | host length, host, TCP port (u16 != 0) (`serve --https-proxy`) |

A proxied port says that an HTTPS reverse proxy in front of the server publishes
that TCP port as `https://<host>`. The whole block is advisory: it describes the
server so a dashboard can warn early, and the server enforces none of it. The
decoder rejects duplicate domains, duplicate proxied ports, non-normalized
hostnames and unknown flag bits.

#### Automatic HTTPS details, Init version 4

In answer to Init version 4 the block continues:

| Size | Field |
| --- | --- |
| 2 | approved domain count, at most 16 |
| per domain | host length, normalized ASCII host (`serve --auto-https-domain`) |
| 1 | public address count, at most 4 |
| per address | family (1 byte: 4 or 6), then 4 or 16 address bytes (`serve --auto-https-address`) |
| 2 | hostname state count, at most 32 |
| per hostname | host length, host, state (1 byte), detail length (u16, at most 120), detail (UTF-8) |

An approved domain says that the server sets up HTTPS by itself for any `http:`
hostname equal to or below it that an owner claims. No approved domain means
the server does not do that. The public addresses are what the DNS record of
such a hostname has to point at; the list may be empty, and a dashboard then
goes by the address it reached the server at. The hostname states say how far
the setup is for every hostname the server tracks, not only the asking
client's:

| State | Meaning | Detail |
| --- | --- | --- |
| 0 pending | claimed, certificate and site not there yet | empty |
| 1 ready | `https://<host>` is served | empty |
| 2 dns | the name does not resolve to this server | the addresses it resolves to, comma separated; empty when it does not resolve |
| 3 conflict | another site on the server uses the name | empty; a short reason when the server cannot tell which names are free (another site answers for a pattern of names) |
| 4 failed | setting it up failed; the server retries | a short reason |

The decoder rejects duplicate approved domains, duplicate addresses, an
unknown address family, duplicate hostnames, hostnames that are not normalized,
an unknown state and a detail over 120 bytes. A
version 3 client is never sent these lists: its block ends after the proxied
ports, byte for byte as before.

Tag 2 is an error, and the session ends after it.

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 1 | tag, 2 |
| 1 | 12 | server nonce |
| 13 | 1 | status code |
| 14 | 1 | port present: 0 or 1 |
| +1 | 3 | protocol byte and port, only when present |
| next | 2 | message length, at most 256 |
| +2 | n | message, UTF-8 |
| end | 32 | HMAC-SHA256 error proof |

An error frame is signed as well, so a client can trust the reason it was given.
The server truncates the message to 256 bytes on a UTF-8 character boundary
before signing it, and puts variable text such as a hostname at the end, so a
253 byte hostname can shorten the reason but never make the error unencodable.
The server waits for the client to acknowledge the stream before closing it,
which is what makes the message reliably visible instead of racing the close.

### Status codes

| Code | Name | Sent when |
| --- | --- | --- |
| `0x01` | AddrInUse | the public port is taken by another process, or the port/domain already has an owner |
| `0x02` | PermissionDenied | binding was refused, typically a port below 1024 without the capability |
| `0x03` | BindFailed | any other bind failure |
| `0x12` | InvalidRequest | a requested HTTP or TLS domain route is disabled on the server (`--http-bind` / `--tls-bind` not enabled) |
| `0x13` | MonitorConflict | that port or domain already has a standby monitor |

The enum also defines `0x00` Success, `0x10` Authentication, `0x11`
VersionMismatch and `0x14` StandbyUnavailable. The decoder accepts all of them,
but the current server does not construct them. An authentication failure in
particular is never sent as a status: the connection just closes.

### Handshake timing and admission

The server gives the whole handshake one 10 second deadline: the QUIC
handshake, reading and verifying Init, claiming the routes, writing the signed
response, and reading `Ready`. Routes are reserved after Init verifies and are
released the moment any later step fails or the deadline passes, so a peer that
stalls after the acknowledgement cannot keep a port or hostname reserved.

At most 64 connections may be inside that window at once. The limit is checked
before the server spawns anything for a new connection; attempts beyond it are
refused immediately with a QUIC `CONNECTION_REFUSED` close. Handshake failures
and refusals are logged at most once per second, with a count of the lines that
were suppressed.

## Control messages

Control messages travel as sealed records with kind 1 on the same stream the
handshake used. Tag first, then the body.

| Tag | Message | Direction | Body |
| --- | --- | --- | --- |
| 1 | Ready | client to server | none |
| 2 | WakeRequest | server to monitor | attempt id |
| 3 | WakeDispatched | monitor to server | attempt id |
| 4 | WakeFailed | monitor to server | attempt id, message |
| 5 | PreparePowerOff | owner to server | request id |
| 6 | PowerOffApproved | server to owner | request id |
| 7 | PowerOffDeferred | server to owner | request id, message |
| 8 | PowerOffFailed | owner to server | request id, message |

Ids are 8 bytes. Messages are a 2 byte length followed by UTF-8, capped at 256
bytes. `Ready` is the first sealed record either side sends, which means the
server confirms the client derived the same keys before it starts forwarding.

## Record kinds

The kind byte is part of the additional authenticated data, so a record sealed
for one purpose cannot be replayed as another.

| Kind | Name | Rides on | Scope bound into the AAD |
| --- | --- | --- | --- |
| 1 | KIND_CONTROL | the handshake stream | 0 |
| 2 | KIND_TCP_OPEN | one stream per flow | flow id |
| 3 | KIND_TCP_OPEN_RESULT | the same stream | flow id |
| 4 | KIND_TCP_DATA | the same stream | flow id |
| 5 | KIND_UDP_FRAGMENT | a QUIC datagram | the whole 26 byte header |

The authenticated data for a record is the version byte, the kind byte, a 2 byte
binding length, the binding itself, and the 8 byte counter. The nonce is a 4 byte
per direction prefix from the key schedule followed by the same counter.

## Opening a TCP flow

![TCP data path](diagrams/tcp-data-path.svg)

The server opens a fresh bidirectional stream per public connection, so a slow
or stalled flow cannot hold up the others.

1. Eight bytes of flow id, in the clear, before anything sealed. It identifies
   the flow and is bound into every later record on that stream. Opening the
   stream is itself bounded by the 5 second connect timeout, so an owner that
   has stopped reading cannot leave the public connection hanging.
2. A `TCP_OPEN` record, beginning with a 1-byte route type:
   - `0` (raw TCP port): 2-byte port, then the client address (family byte 4 or 6, octets, port).
   - `1` (HTTP domain route) or `2` (TLS domain route): 2-byte `local_port`, 2-byte host length + normalized host bytes, then the client address.
3. A `TCP_OPEN_RESULT` record. A single `0x00` means the owner connected. A
   leading `0x01` is followed by a UTF-8 reason, and the public connection is
   dropped.
4. `TCP_DATA` records in both directions, 16 KiB per record. For domain routes,
   the server replays the exact unmodified peeked bytes first before splicing
   the remainder of the TCP stream. An empty record means end of stream for that
   direction.

The owner checks the requested port or `(kind, host, local_port)` domain tuple
against the list it registered during the handshake and refuses anything else,
so a compromised or confused server cannot use an established session to reach
an arbitrary local port.

## UDP datagrams

![UDP data path](diagrams/udp-data-path.svg)

Each public peer address gets a 32 bit association id, and the owner keeps one
local socket per association so replies come back from the right port. A
datagram larger than the QUIC datagram size is split, and the pieces carry
enough header to be put back together.

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 2 | magic `CU` |
| 2 | 1 | version, 2 |
| 3 | 1 | direction: 0 server to owner, 1 owner to server |
| 4 | 2 | public port |
| 6 | 4 | association id |
| 10 | 8 | packet id |
| 18 | 2 | fragment index |
| 20 | 2 | fragment count |
| 22 | 4 | total payload length |
| 26 | 8 | record counter |
| 34 | n | ciphertext |
| 34 + n | 16 | Poly1305 tag |

The header is plaintext because the receiver needs it to route and reassemble,
but all 26 bytes are authenticated as the binding for that record. Changing the
port, the association or the fragment counts invalidates the tag.

Reassembly is keyed on port, association and packet id. Three rules keep it
honest:

- A fragment whose metadata disagrees with the pieces already collected is an
  error rather than a silent overwrite, and the partial assembly is discarded.
- A fragment whose payload would push the collected total past the declared
  total is rejected the same way. A sender cannot declare a small datagram and
  then deliver a large one.
- A duplicate fragment index is ignored rather than trusted.

Memory is reserved when the first fragment of a datagram arrives, covering the
declared total plus the slot table, and released when the assembly completes or
times out. Reserving up front rather than counting bytes as they arrive means the
8 MiB ceiling cannot be walked past by a sender that promises a lot and delivers
slowly.

## Limits

Every one of these is enforced in code, not documentation.

| Limit | Value | Where |
| --- | --- | --- |
| Ports per session | 0 to 128 | `protocol.rs` |
| Domain routes per session | 0 to 64 (max 253 bytes per host; ports + domains >= 1) | `domain.rs`, `protocol.rs` |
| Domain Host/SNI peek | 8 KiB, 5 s deadline | `domain.rs`, `tunnel.rs` |
| TLS ClientHello | reassembled across records, must fit the 8 KiB peek | `domain.rs` |
| Concurrent connections per domain listener | 2048 | `DOMAIN_LISTENER_CONNECTIONS` |
| Of those, still in the Host/SNI peek | 512 | `DOMAIN_CLASSIFYING_CONNECTIONS` |
| Stream frame | 64 KiB | `MAX_CONTROL_FRAME` |
| Automatic HTTPS: approved domains, public addresses, tracked hostnames, state detail | 16, 4, 32, 120 bytes | `MAX_AUTO_HTTPS_DOMAINS`, `MAX_AUTO_HTTPS_ADDRESSES`, `MAX_AUTO_HTTPS_HOSTS`, `MAX_HOST_DETAIL` |
| Sealed record | 1 MiB; TCP data 16 KiB, TCP open/result 1 KiB (plus 24 bytes) | `MAX_ENCRYPTED_RECORD`, `MAX_TCP_DATA_RECORD`, `MAX_TCP_OPEN_RECORD` |
| Error and control message text | 256 bytes | `MAX_ERROR_MESSAGE` |
| Whole handshake, QUIC through `Ready` | 10 s total | `HANDSHAKE_TIMEOUT` |
| Concurrent unauthenticated handshakes | 64, excess refused | `MAX_CONCURRENT_HANDSHAKES` |
| Active TCP connections per mapping | 1024 | `ACTIVE_TCP_PER_ROUTE` |
| Held standby TCP connections per mapping | 64 | `STANDBY_TCP_PER_ROUTE` |
| TCP record size | 16 KiB | `TCP_CHUNK` |
| Target connect timeout | 5 s | `TCP_CONNECT_TIMEOUT` |
| Wait for the first byte in data mode | 10 s | `TCP_TRIGGER_TIMEOUT` |
| UDP payload | 65,507 bytes | `UDP_MAX_PAYLOAD` |
| Fragments per datagram | 256 | `tunnel.rs` |
| Concurrent reassemblies | 4096 | `UDP_REASSEMBLY_ASSEMBLY_LIMIT` |
| Reassembly timeout | 2 s | `UDP_REASSEMBLY_TIMEOUT` |
| Reassembly memory, reserved up front | 8 MiB | `UDP_REASSEMBLY_LIMIT` |
| UDP associations per mapping | 4096 | `tunnel.rs` |
| Association idle timeout | 120 s | `UDP_ASSOCIATION_TIMEOUT` |
| Standby UDP buffer per mapping | 256 datagrams or 1 MiB | `STANDBY_UDP_DATAGRAMS`, `STANDBY_UDP_BYTES` |
| Remembered record counters | 16,384 | `REPLAY_CACHE_SIZE` |
| Concurrent QUIC streams | 1024 | `MAX_CONCURRENT_BIDI_STREAMS` |
| QUIC keepalive and idle timeout | 15 s and 45 s | `transport.rs` |
| Inhibitor leases | 128, each 1 s to 24 h | `power.rs` |

When a limit is hit the traffic is dropped and logged at debug level, and the
session stays up. Nothing here panics or aborts the process.
