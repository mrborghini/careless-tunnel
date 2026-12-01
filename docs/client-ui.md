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

## Options

| Flag | Default | Meaning |
| --- | --- | --- |
| `--ui-bind <ip:port>` | `127.0.0.1:24532` | Where the dashboard listens. Must be a loopback address; anything else is refused at startup. |
| `--no-ui` | off | Do not start the dashboard. The owner then behaves exactly as before. |
| `--config <path>` | none | JSON file that loads saved mappings at startup and stores every dashboard edit. |

With `--config`, the command line may omit mappings entirely: the owner starts
from the file, or starts paused and waits for the first mapping to be added in
the dashboard. If the dashboard port is already taken, the owner logs a warning
and keeps tunneling without it.

## What the dashboard shows

- The connection state: `connected`, `connecting`, `reconnecting`, `error`
  (with a plain-language explanation and the underlying message), or `paused`
  when there is nothing to share.
- One card per mapping with a friendly name (recognized from well-known ports,
  such as Foundry VTT on 30000, Minecraft Java on TCP 25565, or Minecraft Bedrock on
  UDP 19132, or set by the user), the address friends connect to with a Copy
  button, and a live check of whether the local app is listening. The check is
  a TCP connect to `target_ip:local_port` with a 250 ms timeout on every status
  request; UDP services cannot be checked this way.
- An "Add service" form with one-click presets, a live preview of the address
  friends will use, and inline validation.

The page refreshes every 3 seconds and pauses while the form is open or the tab
is hidden.

## Hot reload

Every edit is validated with the same parser as the command line (duplicates,
overlapping domain routes, port 0, invalid hostnames, and the 128-port /
64-domain-route limits), saved to `--config` if given, and then pushed to the
owner loop over a `tokio::sync::watch` channel (`OwnerLink` in
`client_ui.rs`). The owner closes its session, lets the server release the old
claims, and renegotiates the new list right away, normally well under a second.
Removing the last mapping pauses the owner instead of keeping an empty session.

Without `--config`, edits still apply to the running owner but are forgotten on
restart; the dashboard says which of the two applies.

Mappings given on the command line are flagged in the dashboard. Removing one
there lasts until the next restart, because the startup command adds it back.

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
| `GET /api/status` | State, mappings with live probe results, and the CSRF token |
| `POST /api/mappings` | Add `{ "spec": "tcp:25565", "label": "optional" }` |
| `PUT /api/mappings` | Replace the list `{ "revision": n, "mappings": [...] }`; a stale `revision` returns `409` |
| `DELETE /api/mappings/{spec-or-index}` | Remove by canonical spec (for example `tcp:25565`) or by position |
| `POST /api/reconnect` | Renegotiate the session now |

## Security

The dashboard can change what this computer exposes to the internet, so it is
locked down even though it only listens on loopback.

- **Loopback only.** `--ui-bind` must be a loopback address.
- **DNS rebinding.** Every request must carry a `Host` of `127.0.0.1`,
  `localhost`, `[::1]` (or the bound loopback IP) with the dashboard's port.
  Anything else gets `403`, so a malicious website that rebinds its own name to
  `127.0.0.1` cannot read or drive the dashboard.
- **CSRF.** `POST`, `PUT`, and `DELETE` need the per-process 256-bit
  `X-CT-CSRF` token from `/api/status` (compared in constant time) and, when
  the browser sends one, an `Origin` that is the dashboard itself. API requests
  that a browser marks `Sec-Fetch-Site: cross-site` are refused.
- **Headers.** Every response carries a strict `Content-Security-Policy`
  (no inline script or style, no framing), `X-Content-Type-Options: nosniff`,
  `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and same-origin
  resource and opener policies. API responses are `Cache-Control: no-store`.
- **No HTML injection.** `app.js` builds the page with DOM APIs and
  `textContent` only. All assets are embedded in the binary; nothing is loaded
  from a CDN.
- **Bounded input.** Request bodies are capped at 16 KiB.
- **No token.** The dashboard is never given the tunnel token, so it cannot
  appear in a page, an API response, or the config file.

Loopback is not the same as "only me": any program or user on this computer can
reach the dashboard and read its CSRF token from `/api/status`. On a computer
shared with people you do not trust, run the owner with `--no-ui`.
