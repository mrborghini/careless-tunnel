# Client dashboard

Owner mode serves a small web dashboard on this computer so people who never
touch a terminal can see whether their tunnel is up, check that their game or
app is running, and add, edit, or remove what they share.

```bash
export CARELESS_TUNNEL_TOKEN='replace-with-generated-token'
careless-tunnel \
  domain:dnd.example.com:30000 tcp:25565 \
  --server tunnel.example.com:9000 \
  --config ~/.config/careless-tunnel/mappings.json
```

On startup the owner prints the address to open:

```
================================================================
  careless-tunnel client dashboard:
    http://127.0.0.1:24532
================================================================
```

When no dashboard runs, it says so instead of printing an address nobody can
open:

```
================================================================
  careless-tunnel client dashboard: NOT running
    reason: --no-ui was given
    The tunnel still runs with the mappings it was started with.
================================================================
```

## Options

| Flag | Default | Meaning |
| --- | --- | --- |
| `--ui-bind <ip:port>` | `127.0.0.1:24532` | Where the dashboard listens. Must be a loopback address; anything else is refused at startup. |
| `--no-ui` | off | Do not start the dashboard. The owner then behaves exactly as before. Cannot be combined with `--ui-bind`. |
| `--config <path>` | none | JSON file that loads saved mappings at startup and stores every dashboard edit. |

These flags (and `--inhibit-api`) only configure owner mode. Putting them in
front of a subcommand (`careless-tunnel --no-ui serve`) is an error instead of
being silently ignored.

With `--config`, the command line may omit mappings entirely: the owner starts
from the file, or starts paused and waits for the first mapping to be added in
the dashboard. If the dashboard port is already taken, the owner logs a warning,
prints the "NOT running" banner with the reason, and keeps tunneling without
it.

### `dashboard.url`

With `--config <path>`, the owner writes `dashboard.url` in the same directory
as soon as it knows whether the dashboard runs, so installers and scripts never
have to assume the default address:

- the dashboard's URL and a newline (for example `http://127.0.0.1:24532\n`)
  right after the dashboard is listening, or
- exactly `headless\n` with `--no-ui` or when the dashboard could not start.

The file is replaced atomically (temporary file and rename; mode `0600` on
Unix), removed when the owner shuts down cleanly, and a stale copy from an
earlier run is removed at startup. Writing it is best effort: a failure is
logged and never stops the tunnel.

## What the dashboard shows

- The connection state: `connected`, `connecting`, `reconnecting`, `error`
  (with a plain-language explanation and the underlying message), or `paused`
  when there is nothing to share.
- One card per mapping with a friendly name (recognized from well-known ports,
  such as Foundry VTT on 30000, Minecraft Java on TCP 25565, or Minecraft Bedrock on
  UDP 19132, or set by the user), the address friends connect to with a Copy
  button, and a live check of whether the local app is listening. The check is
  a TCP connect to `target_ip:local_port` with a 250 ms timeout. Results are
  cached for one second and shared by all open tabs, and at most 64 checks run
  at once, so frequent polling does not turn into a stream of local connects.
  UDP services cannot be checked this way.
- An "Add service" form with one-click presets, a live preview of the address
  friends will use, and inline validation.
- What the server offers, once it has said so (servers newer than v0.3.0). The
  dashboard asks even when nothing is shared yet, and then:
  - offers the hostnames from `serve --domain` and refuses any other name;
  - greys out website sharing by domain name when the server has no
    `--http-bind` / `--tls-bind`, and turns web presets such as Foundry VTT into
    a TCP port instead;
  - shows `https://<host>` as the address of a TCP port that the server
    publishes through its HTTPS reverse proxy (`serve --https-proxy`).
  - on a server that sets up HTTPS by itself (`serve --auto-https-domain`,
    servers from v0.4.0), offers "Website on your own domain (automatic
    HTTPS)"; see [Your own hostname with automatic HTTPS](#your-own-hostname-with-automatic-https).
  Against an older server none of this is known and the form accepts anything,
  as before.
- A warning under the port field for ports below 1024, which most servers
  refuse.
- A red note on the card of the service the server refused. One refused
  mapping takes the whole tunnel offline, so the header also says that the
  other services stay offline until that one is changed or removed.

The optional name of a service is only ever stored on this computer. It is not
sent to the server, and friends never see it.

The page refreshes every 3 seconds and pauses while the form is open or the tab
is hidden.

## Your own hostname with automatic HTTPS

When the server lists approved domains, sharing a website needs no admin: the
owner creates a DNS record for a name under one of those domains, adds the name
in the dashboard, and the server gets the certificate and serves
`https://<name>` by itself. The mapping is an ordinary `http:<name>:<port>`.

- **Form.** "Website on your own domain (automatic HTTPS)" is the default kind
  and what web presets such as Foundry VTT select. The hint lists the approved
  domains and the record to create: type `A` (or `AAAA`), the server's address,
  proxy switched off ("DNS only" in Cloudflare). The address is the one the
  server advertises (`serve --auto-https-address`, an IPv4 one for preference)
  and otherwise the address this client reached the server at. It is
  `server_ip` in `GET /api/status`.
- **Refusal.** An `http:` name outside the approved domains is refused with the
  list of domains, in the form and by the API (`400`). The server admin has to
  approve another domain first.
- **Card.** The address reads `https://<name>` from the start. Until the server
  reports the name ready it is shown without Copy and Open, with what is going
  on underneath. That is `setup` in the mapping, `null` for every mapping
  automatic HTTPS does not apply to:

  | `setup.state` | What the card says |
  | --- | --- |
  | `pending` | The secure address is being set up, usually about a minute; after five minutes, that it is taking longer than usual. Also shown while the tunnel is not connected, because nothing is set up before that. |
  | `ready` | Nothing; the address works. |
  | `dns` | What the name points at instead of the server, and what the record has to be. Only IP addresses are repeated from the server's answer. |
  | `conflict` | The name is already used by another website on the server; pick another. When the server gave a reason, the trouble is not this name (it cannot tell which names are free) and the card says to ask the server admin. |
  | `failed` | Not set up yet; the server keeps trying by itself and waits longer after each failed attempt (fifteen minutes at first, six hours at most). The server's reason is quoted when it gave one, plain ASCII only. When the server has obtained as many certificates as it may in one week, the text says that the wait can be days. Also shown when the server's list of hostnames is full and it did not take this one on. |

- **Following the setup.** While one of its own names is not ready, a connected
  owner asks the server again over a short connection next to its session:
  every 5 seconds for the first 3 minutes after connecting, then every 30
  seconds, and not at all once every name is ready. A question that fails is
  skipped. This only happens with a dashboard; `--no-ui` owners do not ask.

The states come from the server's root helper; see
[`careless-tunnel auto-https-sync`](reference.md#careless-tunnel-auto-https-sync).

## Hot reload

Every edit is validated with the same parser as the command line (duplicates,
overlapping domain routes, port 0, invalid hostnames, and the 128-port /
64-domain-route limits), saved to `--config` if given, and then pushed to the
owner loop over a `tokio::sync::watch` channel (`OwnerLink` in
`client_ui.rs`). The owner closes its session, lets the server release the old
claims, and renegotiates the new list right away, normally well under a second.
If the owner is still connecting (for example while the server is unreachable),
the pending attempt is abandoned and a new one starts with the new list.
Removing the last mapping pauses the owner instead of keeping an empty session.

Only a change to the list itself renegotiates. Renaming a mapping is saved and
shown at once but leaves the tunnel connected, so players and visitors are not
dropped for a label.

Each edit runs to completion on its own once it starts, even if the browser
tab closes mid-request: validation, saving, the dashboard state, and the owner
never end up disagreeing.

Without `--config`, edits still apply to the running owner but are forgotten on
restart; the dashboard says which of the two applies.

Mappings given on the command line are flagged in the dashboard. On restart the
saved file wins for every route it already has: if the command line says
`domain:dnd.example.com:30000` and the dashboard moved it to local port 30001,
the owner restarts with 30001 and does not add the command-line version back.
Command-line mappings that no saved mapping covers are added. So removing a
command-line mapping in the dashboard lasts until the next restart, because the
startup command adds it back.

## The config file

```json
{
  "version": 1,
  "mappings": [
    { "spec": "domain:dnd.example.com:30000", "label": "Friday game" },
    { "spec": "tcp:25565" }
  ]
}
```

Unknown fields are rejected, so the file can never carry a token. Saves write a
temporary file in the same directory and rename it over the original, so a
crash never leaves a half-written file. On Unix the file is created with mode
`0600` (and a missing parent directory with `0700`).

## HTTP API

The page uses a small JSON API on the same address. It exists for the page, not
as a stable integration point.

| Method and path | Purpose |
| --- | --- |
| `GET /api/status` | State, mappings with live probe results, a `problem` when the server refused or cannot serve one and the automatic HTTPS `setup`, `server_info` (what the server offers, with `auto_https.domains`), `server_ip`, the current `revision`, and the CSRF token |
| `POST /api/mappings` | Add `{ "spec": "tcp:25565", "label": "optional" }` |
| `PUT /api/mappings/{spec-or-index}` | Edit one mapping: `{ "revision": n, "spec": "tcp:25566", "label": "optional" }`. A stale `revision` returns `409`, an unknown mapping `404` |
| `PUT /api/mappings` | Replace the whole list `{ "revision": n, "mappings": [...] }`; a stale `revision` returns `409` |
| `DELETE /api/mappings/{spec-or-index}` | Remove by canonical spec (for example `tcp:25565`) or by position |
| `POST /api/reconnect` | Renegotiate the session now |

The editor uses `PUT /api/mappings/{id}` with the revision it opened with, so a
change made in another tab in the meantime is reported (`409`) instead of being
overwritten. After a `409` the page reloads the list and the next save applies
to the current revision. `DELETE` and `POST /api/reconnect` take no body; one
that is sent anyway is refused with `413`.

## Security

The dashboard can change what this computer exposes to the internet, so it is
locked down even though it only listens on loopback.

- **Loopback only.** `--ui-bind` must be a loopback address.
- **DNS rebinding.** Every request must carry exactly one `Host` of
  `127.0.0.1`, `localhost`, `[::1]` (or the bound loopback IP) with the
  dashboard's exact port. The port may only be left out when the dashboard
  listens on port 80. Anything else gets `403`, so a malicious website that
  rebinds its own name to `127.0.0.1` cannot read or drive the dashboard.
- **Same origin for every change.** `POST`, `PUT`, and `DELETE` must carry
  exactly one `Origin` header: `http://`, one of the names above, the exact
  dashboard port, and the same name as the `Host` header (a page opened as
  `http://localhost:24532` cannot change a dashboard addressed as
  `127.0.0.1:24532`). Browsers send `Origin` on every non-GET `fetch`, including
  same-origin ones, so a request without it did not come from the dashboard page
  and is refused. Read-only requests may omit `Origin`, but one that is sent
  must match too.
- **CSRF.** Changes also need the per-process 256-bit `X-CT-CSRF` token from
  `/api/status` (compared in constant time). API requests whose single
  `Sec-Fetch-Site` header is anything but `same-origin` or `none` are refused.
- **No forwarding to the owner's own services.** A mapping whose local target
  is the dashboard's port, or the shutdown-inhibitor API's port when
  `--poweroff-after` is set, is refused on the command line, when loading
  `--config` (the error names the file), and on every add or edit. These
  checks cover loopback targets on that port, whichever loopback name they
  use (IPv4-mapped `::ffff:127.0.0.1` too), and `0.0.0.0`/`::`. The owner checks
  again before connecting every forwarded TCP connection. Without this, anyone
  on the internet could reach the dashboard through the tunnel, read its CSRF
  token, and change what this computer shares.
- **Headers.** Every response carries a strict `Content-Security-Policy`
  (no inline script or style, no framing), `X-Content-Type-Options: nosniff`,
  `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and same-origin
  resource and opener policies. API responses are `Cache-Control: no-store`.
- **No HTML injection.** `app.js` builds the page with DOM APIs and
  `textContent` only. All assets are embedded in the binary; nothing is loaded
  from a CDN.
- **Bounded input and connections.** Request bodies are capped at 16 KiB. The
  server handles at most 32 connections at once (more wait in the backlog) and
  closes every connection after 30 seconds, so a slow or idle local client cannot
  tie it up. The page retries a status request once if it races such a close.
- **No token.** The dashboard is never given the tunnel token, so it cannot
  appear in a page, an API response, or the config file.

Loopback is not the same as "only me": any program or user on this computer can
reach the dashboard and read its CSRF token from `/api/status`. On a computer
shared with people you do not trust, run the owner with `--no-ui`.
