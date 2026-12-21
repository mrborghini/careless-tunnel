# Security model

## What the token is

One shared secret, at least 32 bytes, the same value on the server, the owner and
every monitor. `careless-tunnel generate-token` prints 256 bits of randomness as
43 URL safe base64 characters. Anything shorter than 32 bytes is refused at
startup, before the network is touched.

The token is used directly as an HMAC-SHA256 key. It is never sent, never logged
and never written into an error message.

One token grants every mapping on that server process. There are no per port or
per role credentials, so if you need two parties that should not trust each
other, run two server processes with two tokens.

## No certificate authority, on purpose

The server generates a self signed certificate in memory at startup and throws
it away when the process exits. Clients install `SkipServerVerification`, so the
certificate is never validated against anything.

That sounds like it gives up authentication, and on its own it would. What
replaces it is a proof that both sides know the token and that both are talking
over the same TLS session.

![Handshake and authentication](diagrams/handshake-auth.svg)

## Binding the token to the TLS session

After the QUIC handshake, both sides call `export_keying_material` with the label
`EXPORTER-careless-tunnel-v1` and get the same 32 bytes. That value is unique to
this TLS session and cannot be predicted or replayed into another one.

Every proof is `HMAC-SHA256(token, domain || exporter || body)` with a distinct
domain string per direction and purpose:

| Proof | Domain | Body |
| --- | --- | --- |
| Client Init | `careless-tunnel/v1/client-proof` | the canonical Init bytes without the proof |
| Server ack | `careless-tunnel/v1/server-ack` | the Init hash, then the canonical ack bytes |
| Server error | `careless-tunnel/v1/server-error` | the Init hash, then the canonical error bytes |

Two properties follow from that, and they are the whole point of the design.

**A captured frame cannot be replayed.** An Init frame recorded from a real
session carries a proof over that session's exporter. Replayed into a new
connection, the exporter is different, so the proof fails.

**A machine in the middle cannot pass itself off as either end.** Suppose
someone intercepts the QUIC handshake and terminates TLS themselves, presenting
their own certificate to the client and opening a second TLS session to the real
server. They now hold two different exporters. The client's proof is bound to the
first one, and the server checks it against the second. The check fails, and the
server closes without answering. The same holds in reverse for the server's ack
proof, so both ends are authenticated, not just one.

Proof comparison uses `verify_slice` from the `hmac` crate, which is constant
time, so a wrong token leaks no timing signal about how wrong it was.

## Authentication happens before allocation

This ordering is the property worth protecting, so it is worth being precise
about where it lives. `establish_session` in `tunnel.rs` makes exactly two
calls in this order:

1. `receive_server_hello`, which verifies the client proof and returns an error
   if it does not match.
2. `state.claim`, which is the first thing in the entire server that binds a
   public socket.

The `?` on the first call returns before the second is reached. A peer without
the token can complete a QUIC handshake, because TLS asks for no client
certificate, and can send bytes at the Init frame. It cannot cause a port to be
bound, a slot to be created, or a reply to be sent.

Keep those two calls in that order and adjacent. Everything else in this document
is a detail by comparison.

## Handshake admission and deadlines

Completing a QUIC handshake costs the server memory and CPU before the token is
checked, so unauthenticated work is bounded globally rather than per peer:

- At most 64 connections may be handshaking at once. The permit is taken in the
  accept loop before any task is spawned for the connection, and attempts beyond
  the limit are refused immediately with a QUIC `CONNECTION_REFUSED` close.
- One 10 second deadline covers the whole handshake: QUIC, Init, verification,
  the signed acknowledgement write, and the client's `Ready`. A peer that
  authenticates and then stalls cannot hold a reservation open, because the
  claim is released as soon as any step fails or the deadline passes.
- Handshake failures and refusals are logged at most once per second with a
  count of suppressed lines, so a flood of bad attempts cannot flood the logs.

## Route ownership

Every port and domain route has one owner role and one monitor role, and each
role is explicitly `Vacant`, `Reserved(session)` or `Active(session, handle)`.
A single registry mutex serializes every claim, attach, rollback and release,
and every transition names the session it applies to. A second token holder
racing an in-flight handshake therefore gets a signed conflict error; it can
never overwrite the first session's reservation or active handle, and a stale
session can never release a route that has since been claimed by someone else.

## Domain routing is per connection

The optional `--http-bind` and `--tls-bind` listeners choose an owner from the
first request head (HTTP) or the first ClientHello (TLS) on a connection and
then splice the rest of the connection unmodified. Nothing after the first
request is inspected.

The HTTP peek accepts only a request head that a downstream server cannot read
differently from the relay:

- the method is an RFC 9110 token other than `CONNECT`;
- the target is origin-form, asterisk-form (with `OPTIONS` only), or
  absolute-form with an `http`/`https` authority that matches `Host` exactly
  after normalization, including the effective port; authority-form and
  userinfo are rejected;
- there is exactly one valid `Host` header;
- field names are tokens, field values contain no control bytes other than
  horizontal tab, and obs-fold, bare CR and bare LF are rejected;
- `Content-Length` values are plain decimal and never conflict, and
  `Transfer-Encoding` is never combined with `Content-Length`, never used with
  HTTP/1.0, and always ends with `chunked`.

The TLS peek reassembles a ClientHello that spans several TLS records, as
long as it fits the 8 KiB peek. It validates the entire extensions block, rejects
duplicate extensions of any type and truncated tails, and requires exactly one
SNI `host_name`. Bytes after the ClientHello are forwarded untouched.

Because routing is per connection, an HTTP/1.1 client may send later requests on
the same keep-alive connection with a different `Host`, and they reach the
owner that matched the first request. That is harmless when each hostname maps
to a dedicated backend. If one backend serves several virtual hosts for parties
that must not reach each other, that backend must check `Host` on every
request, or you should put an HTTP-aware reverse proxy that routes per request
in front of it.

## What a failure tells an attacker

Nothing useful.

An authentication failure returns an error up the stack, the connection closes,
and the server logs a warning locally. No signed error frame is sent, so an
unauthenticated peer cannot tell a malformed frame from a valid frame with the
wrong token.

Signed error frames exist only for failures that happen after the proof has
verified, such as a port already having an owner. At that point the peer holds
the token, so telling it why it failed costs nothing.

## Key schedule

Once the handshake is verified, both sides derive application keys with
HKDF-SHA256:

- **Salt** is `HMAC(token, "careless-tunnel/v1/hkdf-salt" || client nonce ||
  server nonce || transcript hash)`.
- **Input keying material** is the TLS exporter.
- **Info** is `careless-tunnel/v1/application-keys`.
- **Output** is 72 bytes: two 32 byte ChaCha20-Poly1305 keys and two 4 byte nonce
  prefixes.

The transcript hash is `SHA256(SHA256(Init frame) || handshake response)`, so both
nonces and both frames as they actually appeared on the wire are folded into the
keys. The two sides take opposite halves of the output, which gives each
direction its own key and its own nonce space.

## The application record layer

Control, TCP and UDP payloads are sealed a second time inside the QUIC
connection with ChaCha20-Poly1305. Each record carries an 8 byte counter that
forms the low half of the nonce, and the counter is unique per direction for the
life of the session.

The additional authenticated data covers the protocol version, the record kind,
and a binding that identifies where the record belongs: the flow id for TCP, zero
for control, and the entire 26 byte header for a UDP fragment. A record cannot be
moved between flows, kinds or protocol versions without breaking the tag.

Senders reserve counters with a checked compare-and-swap that never wraps. A
session that ever reaches the last counter value refuses to seal anything
again, permanently, rather than reusing a nonce.

Receivers remember the last 16,384 counters they accepted, held in a set with
first in first out eviction. A counter that is not in the set is accepted and
recorded. A counter still in the set is rejected as a replay.

Eviction is by age of acceptance rather than by counter value, so reordering is
tolerated freely: an out of order record is accepted whenever it arrives, as long
as that exact counter has not been seen in the last 16,384 records. The guarantee
is therefore bounded by the size of the set rather than absolute, which is the
trade the cache makes in exchange for not caring how far out of order a record
is.

## Handling the token in practice

Prefer the environment. `CARELESS_TUNNEL_TOKEN` is what the systemd units in
[reference.md](reference.md#run-as-systemd-services) use, through an
`EnvironmentFile` that is `0600 root:root` (systemd reads it as root before
dropping privileges).

`install.sh` never prints the token: not on a fresh install, not after
`--rotate-token`, and not in `--dry-run` output or in the generated units. It
stores the token in `/etc/careless-tunnel/tunnel.env` and prints an owner
command that reads the token from a file with `--token-file`. Every token
source is validated as one line of printable, non-whitespace ASCII from a fixed
alphabet before it is written, so a token cannot inject extra systemd
environment assignments or break out of quoting.

`careless-tunnel invite` hands the same token to new devices through one-time
invite codes. The device runs a static, secret-free installer that redeems the
code with one `POST` (code in a header, never in a URL); the code is single use,
short lived and stored only as a digest, and the installed device keeps the
token in a private file that a launcher reads into the environment. The CLI
authenticates to the loopback admin API with an HMAC key derived from the token
and never sends the token itself; see [invites.md](invites.md) for the threat
model. A device installed through an invite is an ordinary owner with the
shared token, so the revocation story below applies to it as well.

The inline `token:<value>` form exists for interactive use and is genuinely less
safe: it lands in shell history and is visible in `ps` output to any local user
for as long as the process runs. Supplying it both inline and in the environment
is rejected rather than silently resolved.

There is no revocation and no rolling. Changing the token means editing it on all
three roles and restarting them, and sessions using the old value fail their next
handshake rather than being told why. `install.sh --rotate-token` restarts the
server unit so the old token stops working immediately; reinstall each owner and
monitor with the new token afterwards.

## The owner's local dashboard

The owner's dashboard (`client_ui.rs`) can change which local ports are
exposed, so it is treated as sensitive even though it is never given the token.
It refuses non-loopback binds, rejects any `Host` that is not a loopback name
with its own port (DNS rebinding), and requires a per-process CSRF token plus
exactly one same-origin `Origin` (same scheme, host and port as `Host`) for every
state change. Mappings may never target the dashboard's own socket or the
`--inhibit-api` socket. Loopback still means
any local user or program can drive it. Run shared machines with `--no-ui`. See
[client-ui.md](client-ui.md#security).

## Automatic HTTPS and its root helper

A server installed with `--auto-https` lets token holders bring their own
hostnames: the server sets up a certificate and an Nginx site for an `http:`
hostname under an approved domain without the admin doing anything. That adds
the only component of careless-tunnel that runs as root after installation,
`careless-tunnel auto-https-sync`, so its boundaries are spelled out here.

- **Who can trigger it.** Only an authenticated owner or monitor: a hostname
  enters the requests file after a successful, token-authenticated claim.
- **The relay is not trusted by the helper.** The relay is the network-facing
  process and writes the requests file, so the helper treats that file as
  hostile input. It refuses a symbolic link or an oversized file, validates
  every hostname again with the same RFC 1123 rules as the wire format, keeps
  at most 32 names, and never passes anything to a shell. Certbot, Nginx and
  systemctl are started with fixed argument lists in which a hostname can only
  ever be one whole, already validated argument.
- **Approved domains are enforced by the helper**, from its own unit file, not
  from what the relay says. A compromised relay can therefore ask for
  certificates only for names under domains the admin approved.
- **No takeover of other sites.** The helper lists the `server_name`s of every
  other Nginx site and refuses a hostname that one of them uses, including
  wildcard names. Names it cannot compare, a regular expression (`~...`) or a
  variable (`$hostname`), are not evaluated: while another site has one, no
  new hostname is set up at all, because an exact name of the helper's would
  take requests away from that site. Hostnames that are served already stay.
  The helper only ever writes its own file.
- **The relay cannot redirect a root write.** The status file and the helper's
  own state live in a directory only root can write. The relay reads the status
  file; it never chooses where root writes.
- **Certificate requests are rationed.** A name must resolve to this server's
  addresses before Certbot is run. A name whose request failed waits fifteen
  minutes, and twice as long after every further failure in a row, up to six
  hours. One pass requests at most five certificates, and at most 40
  certificates are obtained in any seven days, whatever the requests file asks
  for. A request that ended without a certificate does not count towards the
  40, so one name that keeps failing cannot use up what the others need. A
  request is written down before it starts: a run that is stopped in the
  middle does not repeat it, and a certificate that turns up for it later is
  known to be the helper's own. That keeps a misbehaving token holder, a
  compromised relay, or a typo, away from Let's Encrypt's rate limits.
- **The helper does not lose track of a certificate.** It holds at most 80
  certificates of its own at a time, those of given-up names that wait out
  their week included; with 80, new names wait until one has been deleted.
  That is as many as it keeps a record of whatever names come and go. A
  certificate Certbot could not delete is tried again on every run.
- **Giving a name up does not cost its certificate at once.** A hostname that
  is pushed out of the list or not claimed for 30 days loses its site, but a
  certificate the helper requested is kept for another week and used again if
  the name comes back. Filling the list with other names and letting the real
  ones return therefore requests nothing. A failed request is remembered
  across that as well.
- **A wrong clock costs nothing.** Hostnames are given up by the age of their
  last claim, certificates are deleted a week after that, and requests count
  for a week. When the clock and the time of the helper's last pass are more
  than an hour apart, in either direction (the server was off, or its clock
  was set), the helper does not judge anything by the clock for seven hours,
  in which the relay notes every name in use again: no name is given up for
  its age, no certificate is deleted, every request on record keeps counting,
  a name that was given up returns only for a new claim, and the times it has
  saved are left as they are. A pass that runs while the clock is wrong
  therefore cannot free the week's requests or shorten a certificate's week.
  What such a pass writes down itself counts from the moment the clock has
  moved forward again. The helper's unit is ordered after `time-sync.target`.
- **Nginx serves what the status says.** Before the helper touches its site
  file it leaves a note in its own directory, and removes it once Nginx has
  loaded the file. A run that is stopped in between (the installer does that
  to a run that takes too long) leaves the note, and the next run reloads
  Nginx before it reports any name as ready.
- **One hostname cannot block the others.** Each name gets its challenge
  server on its own; a name Nginx refuses (one too long for its hash tables,
  say) waits like a failed request while the rest are set up. The same goes
  for a name that has its certificate: when Nginx refuses the site file, the
  helper tries the new names one at a time on top of what Nginx serves and
  leaves out the ones it refuses. When Nginx cannot even read the file the
  helper finds, every name is tried that way, so the ones Nginx takes are
  served again by the end of the same run.
- **The relay cannot keep root busy.** A run pauses for a few seconds before
  it ends, whether it worked or not, so rewriting the requests file starts at
  most one pass every few seconds, and a run starts no certificate request
  after fifteen minutes.
- **The hostname list can be filled.** The server tracks at most 32 hostnames.
  A full list drops the name claimed longest ago for a new one, but never one
  claimed within the last twelve hours, which covers every name a connected
  owner holds. A token holder who keeps 32 names claimed therefore keeps
  others from adding new ones for as long as they stay connected. Names that
  do not point at the server cost no certificate request.
- **The state files are opened without trusting the path.** On Unix the open
  itself refuses a symbolic link and does not wait on a FIFO, and the size and
  type checks are made on the opened file, so swapping the file at the right
  moment gains nothing.
- **A name that is also passed through as TLS** (a `domain:` mapping on a
  server with `--tls-bind`) gets no certificate from the server: its owner
  brings their own.
- **A name is recorded once its claim is authenticated**, before the handshake
  finishes, and also for clients older than v0.4.0, which claim `http:` names
  the same way.
- **What a token holder gains.** The ability to publish any hostname under an
  approved domain that points at the server, with a browser-trusted
  certificate. The first owner to claim a hostname holds it, exactly as with
  every other route. Approve only domains whose owners you would give the
  token to anyway.
- **TLS ends at Nginx.** The relay sees the plain HTTP request and forwards it
  through the tunnel, which is encrypted again between relay and owner.

The dashboard's knowledge of all this (approved domains, per-hostname state)
comes from the signed acknowledgement like the rest of the server info.

## Current limits

- There is no version negotiation. A server accepts Init versions 2, 3 and 4;
  a client does not work against a server older than the version it sends.
- What a server advertises about itself (`serve --domain`, `--https-proxy`,
  `--auto-https-domain`, which domain listeners are on) is signed with the
  acknowledgement, so a client can trust that it came from the token holder's
  server. It is advice for the dashboard, not access control: the server
  enforces none of it, and any token holder may still claim any hostname or
  port. The one exception is certificate setup: the root helper sets up HTTPS
  only for names under an approved domain.
- Automatic HTTPS needs Nginx and Certbot; Caddy is not supported for it yet.
  Hostname states are reported to every token holder, not only to the owner of
  a name.
- Domain routing is per connection, not per request. See
  [Domain routing is per connection](#domain-routing-is-per-connection).
- One monitor process applies one MAC address, one Wake-on-LAN destination and
  one wake policy to every port it declares. Different machines or policies need
  separate monitor services with port lists that do not overlap.
- The server needs direct UDP reachability for QUIC. There is no TCP fallback.
- Automatic poweroff runs a real command on a real machine. Test the Wake-on-LAN
  path and the poweroff path on the intended hardware before leaving it
  unattended.
