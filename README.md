# careless-tunnel

`careless-tunnel` is a small Rust CLI that exposes TCP ports, UDP ports, and
domain-bound HTTP/TLS services through a public QUIC server. It has one explicit
token, no configuration file, atomic pre-flight allocation, application-layer
authenticated encryption, and an optional Wake-on-LAN standby path for machines
that should remain powered off when idle.

The name is the design stance: raw `tcp:` and `udp:` mappings never inspect or
rewrite payloads, and optional `domain:` / `http:` / `tls:` mappings perform
only a bounded read-only peek (at most 8 KiB, 5 s deadline) of the HTTP `Host`
header or TLS `ClientHello` SNI before replaying the exact unmodified bytes to
the owner—zero TLS termination and zero header rewriting. See
[why careless](docs/architecture.md#why-careless) for details.

The protocol is currently version 2 and the project should be treated as an
early release.

## Quick Start: Copy-Paste Server + Owner Setup

Point a DNS `A`/`AAAA` record (for example `dnd.example.com`) at your public
Linux server, then run **one command** on the server and paste the printed
command onto the owner machine (for example, a friend's PC or home server
hosting Foundry VTT on port `30000` and Minecraft on port `25565`).

### 1. Public server (one command)

```bash
curl -fsSL https://github.com/mrborghini/careless-tunnel/releases/latest/download/install.sh \
  | sudo bash -s -- --role server --domain dnd.example.com --ufw
```

What this does automatically:

- Resolves `latest` to one exact release tag, downloads that release's
  `SHA256SUMS`, requires exactly one entry for the archive matching this CPU
  (`x86_64` or `aarch64`), verifies its SHA-256, inspects every archive member,
  and extracts only the `careless-tunnel` binary.
- Creates a restricted `careless-tunnel` system user and generates a 256-bit
  token in `/etc/careless-tunnel/tunnel.env` (`0600 root:root`; systemd reads
  it before dropping privileges). The
  token is **never printed**.
- Installs a hardened `careless-tunnel-server.service` with
  `--http-bind 0.0.0.0:80`, `--tls-bind 0.0.0.0:443`, and
  `CAP_NET_BIND_SERVICE`, then runs `daemon-reload`, `enable`, `restart`, and
  checks that it is active. Re-running the installer (upgrade, changed flags,
  `--rotate-token`) always restarts the running service.
- With `--ufw`, opens only the ports the server actually listens on publicly:
  the QUIC `--bind` port over UDP and the `--http-bind` / `--tls-bind` ports over
  TCP (`9000/udp`, `80/tcp`, `443/tcp` here). Loopback listeners are skipped, and
  `80/tcp` + `443/tcp` are added for `--https-proxy`. Raw `tcp:`/`udp:` ports
  that owners claim must still be opened by hand; rules are not removed on
  uninstall.
- Prints a copy-paste owner command pinned to the same release tag, plus the
  one command that shows the token on the server:

  ```bash
  sudo grep '^CARELESS_TUNNEL_TOKEN=' /etc/careless-tunnel/tunnel.env | cut -d= -f2-
  ```

`--domain` only feeds the setup and the printed example; it is **not** a
server-side allowlist. Any token holder may claim any hostname or port.

*(Optional: pass `--https-proxy dnd.example.com:30000` instead if you want Caddy,
or Nginx with Certbot, on the server to terminate Let's Encrypt HTTPS and
forward to a raw tunnel port. The installer adds the `conf.d` import to the
Caddyfile if it is missing and validates the result, or requires Certbot for
Nginx and opens the firewall before requesting a certificate. It fails loudly,
and restores the previous proxy configuration, rather than leaving an HTTP-only
proxy behind. With `--https-proxy` the server also enables
[one-command client onboarding](#adding-client-devices-in-one-command-careless-tunnel-invite):
`--status-bind 127.0.0.1:9001`, `--invite-bind 127.0.0.1:9002` and
`--invite-public-url https://dnd.example.com`, with `/_ct/` routed to the
invite endpoint ahead of the default upstream (buffering, caching and access
logging off for that path). Pass `--no-invites` to opt
out, or `--status-bind` / `--invite-bind` / `--invite-public-url` to choose
your own addresses.)*

#### Verified, pinned install

The one-liner above runs `install.sh` before anything has checked it. If you
need release provenance, download a specific release's installer, check it
against that release's `SHA256SUMS` (and, optionally, its GitHub build
attestation), and only then run it:

```bash
tag=vX.Y.Z
base="https://github.com/mrborghini/careless-tunnel/releases/download/$tag"
curl -fsSLO "$base/install.sh" && curl -fsSLO "$base/SHA256SUMS"
grep ' ./install.sh$' SHA256SUMS | sha256sum -c -
gh attestation verify install.sh --repo mrborghini/careless-tunnel   # optional
sudo bash install.sh --version "$tag" --role server --domain dnd.example.com --ufw
```

### 2. Owner machine (paste onto the host running Foundry VTT + Minecraft)

Copy the token from the server over a secure channel into a root-only file on
the owner, then run the command the server printed. It looks like this:

```bash
sudo install -m 0600 /dev/null /root/tunnel.token
sudo nano /root/tunnel.token    # paste the token (or CARELESS_TUNNEL_TOKEN=<token>)

curl -fsSL https://github.com/mrborghini/careless-tunnel/releases/download/vX.Y.Z/install.sh \
  | sudo bash -s -- \
    --role owner \
    --token-file /root/tunnel.token \
    --server dnd.example.com:9000 \
    --expose "domain:dnd.example.com:30000 tcp:25565" \
    --version vX.Y.Z
```

The token file holds one line: the raw token or `CARELESS_TUNNEL_TOKEN=<token>`
(`#` comments are allowed). Every token, whether from `--token-file`, the
`CARELESS_TUNNEL_TOKEN` environment variable, generation, or the interactive
prompt, must be 32 to 4096 bytes of `A-Z a-z 0-9 . _ ~ + / = : @ , -`; anything
else is rejected before it is written. After `--rotate-token` on the server,
reinstall each owner and monitor with the new token.

Multiple owners can share one public server by claiming distinct hostnames (for
example `domain:dnd.example.com:30000` on one machine and
`domain:app.example.com:8080` on another).

To uninstall later, re-run `install.sh` with `--role server|owner|monitor` and
`--uninstall` (keeps `/etc/careless-tunnel/tunnel.env`) or `--purge` (also
removes the config and the service user). The shared binary, config directory
and service user are kept while any other careless-tunnel role is still
installed on that machine. Uninstalling the server also removes the
installer-owned Caddy/Nginx proxy config and reloads the proxy (Let's Encrypt
certificates are kept). Pass `--dry-run` to preview every step without
modifying disk. `install.sh` targets Linux with systemd; `--bind`,
`--http-bind` and `--tls-bind` take `<ipv4>:<port>` or `[<ipv6>]:<port>`.

## Adding Client Devices in One Command (`careless-tunnel invite`)

Instead of copying the token and an install command by hand, the server can
mint a **one-time, expiring invite** for each new device. On the server
(installed with `--https-proxy dnd.example.com:30000`, see above, so the proxy
forwards `https://dnd.example.com` to tunnel port `30000`):

```bash
sudo careless-tunnel invite --expose "tcp:30000 tcp:25565"
```

It prints commands like these; send **one** of them to whoever sets up the
device:

```text
Linux / macOS:
  curl -fsSL --proto '=https' --proto-redir '=https' https://dnd.example.com/_ct/bootstrap.sh | sudo bash -s -- https://dnd.example.com <one-time-code>
Windows (PowerShell):
  & ([scriptblock]::Create((irm -MaximumRedirection 0 'https://dnd.example.com/_ct/bootstrap.ps1'))) 'https://dnd.example.com' '<one-time-code>'
```

The URLs carry no secret: they fetch the same static installer for every
invite, so chat link previews cannot use up or leak an invite. The installer
first checks the platform and privileges, then redeems the one-time code (sent
in a request header, never in a URL) for the tunnel token and settings. Treat
the whole command as a secret until the device has run it.

What the device gets:

| Platform | Installs | Token storage | Service |
| --- | --- | --- | --- |
| Linux (root) | `/usr/local/bin/careless-tunnel` | `/etc/careless-tunnel/tunnel.env` (`0600 root:root`) | hardened `careless-tunnel-owner.service` (systemd), restarted on every run |
| macOS with `sudo` | `/Library/Application Support/careless-tunnel/bin/careless-tunnel` (root-only directory) | `/Library/Application Support/careless-tunnel/tunnel.env` (`0600`) | `com.careless-tunnel.owner` LaunchDaemon (starts at boot, runs as root) |
| macOS without `sudo` (same command without `sudo`) | `~/.local/bin/careless-tunnel` | `~/.config/careless-tunnel/tunnel.env` (`0600`) | `com.careless-tunnel.owner` LaunchAgent (runs while you are logged in) |
| Windows | `%LOCALAPPDATA%\careless-tunnel` (`%ProgramFiles%` as Administrator) | `tunnel.token`, ACL limited to the user, SYSTEM and Administrators | `CarelessTunnelOwner` scheduled task (at logon; at startup as SYSTEM for Administrators) |

Every installer refuses releases older than v0.3.0, resolves one exact release
tag, downloads over HTTPS only, verifies the archive against that release's
`SHA256SUMS` (`sha256sum`, `shasum -a 256` or `Get-FileHash`), inspects every
archive member before extracting only the binary, and never puts the token on a
command line, in a unit, plist or task argument: a small launcher
(`run-owner.sh` / `run-owner.ps1`) reads the token file into
`CARELESS_TUNNEL_TOKEN` and starts the owner. On Windows a re-install stages and
verifies everything first and restores the previous installation if the switch
fails. The final banner shows the dashboard URL only once the owner has
reported that its dashboard is up.

Each code works **once** (the first redemption atomically uses it up), expires
after `--ttl` (default `15m`, `1m` to `24h`), and every miss returns the same
`404`. Manage pending invites with:

```bash
sudo careless-tunnel invite list                # ids, specs and expiry; never codes
sudo careless-tunnel invite revoke <id>         # cancel an unused invite
```

Useful options: `--target-ip <ip>` (forward to another machine on the device's
LAN), `--server <host[:port]>` (defaults to the public URL's host and the
server's QUIC port), `--version vX.Y.Z` (default `latest`), `--repo
<owner/name>`, `--public-url <url>` and `--admin-url <url>` (default
`CARELESS_TUNNEL_ADMIN_URL`, then `http://127.0.0.1:9001`). `invite` reads the
server token from `--token-file`, `CARELESS_TUNNEL_TOKEN`, or
`/etc/careless-tunnel/tunnel.env` (hence `sudo`), signs its admin requests with
a key derived from it (the token itself is never sent) and prints nothing the
server did not sign. Plaintext `http://` invites to non-loopback hosts are
refused unless you pass `--allow-insecure-http`.

On a server with native domain routing (`--http-bind` / `--tls-bind`, no
`--https-proxy`), devices can claim hostnames directly:

```bash
sudo careless-tunnel invite --public-url https://dnd.example.com \
  --expose "domain:dnd.example.com:30000 tcp:25565"
```

(The invite endpoint still needs an HTTPS front end; see below.) With
`--https-proxy`, native `domain:` routes are disabled and the server rejects an
owner that asks for one, so expose the proxy's upstream `tcp:` port instead.

**Offline**, without the HTTP endpoint, render the script directly and move it
to the device yourself. It embeds the token, so treat it like the token and
write it into a private directory with `--out` (which creates a new file that
only you can read and never overwrites one):

```bash
sudo careless-tunnel invite --out /root/owner.sh --server dnd.example.com --expose "tcp:25565"
sudo careless-tunnel invite --out /root/owner.ps1 --os windows --server dnd.example.com --expose "tcp:25565"
```

The CLI prints the exact run command with the path quoted, for example
`sudo bash -- '/path/owner.sh'` (Linux/macOS, or plain `bash -- ...` for a
macOS LaunchAgent) or `powershell -NoProfile -ExecutionPolicy Bypass -File
'C:\path\owner.ps1'`; delete the file afterwards. On Windows, script block
logging (if enabled by policy) records the text of scripts that run, so prefer
the online invite there.

Without `install.sh`, enable the endpoints by hand:

```bash
careless-tunnel serve --bind 0.0.0.0:9000 \
  --status-bind 127.0.0.1:9001 \
  --invite-bind 127.0.0.1:9002 \
  --invite-public-url https://dnd.example.com
```

and route `https://dnd.example.com/_ct/` to `http://127.0.0.1:9002` in your
HTTPS reverse proxy with buffering, caching and access logging disabled for
that path (the redemption response carries the tunnel token). `--status-bind`
and `--invite-bind` must be loopback (`--allow-insecure-http-invite` overrides
the latter on purpose). The admin API answers only loopback `Host` names, refuses
browser requests and needs the tunnel token (`Authorization: Bearer <token>`
works for scripts); `--invite-bind` serves nothing but the two static
installers and `POST /_ct/redeem`. An invite hands out the shared tunnel token,
so anyone who completes one can claim any port or hostname on the server,
exactly like a manually installed owner. See [docs/invites.md](docs/invites.md)
for the design and threat model.

## Documentation

This README covers installing and running it. For how the code works, see
[docs/](docs/README.md): [architecture](docs/architecture.md),
[protocol](docs/protocol.md), [security model](docs/security.md),
[client invites](docs/invites.md),
[Wake-on-LAN and idle poweroff](docs/wake-and-power.md) and the
[client dashboard](docs/client-ui.md), with diagrams in
[docs/diagrams](docs/diagrams).

## How it fits together

Three roles can participate:

- The **server** runs on a public host, binds requested public TCP/UDP ports,
  and optionally listens on `--http-bind` (`:80`) and `--tls-bind` (`:443`) for
  native domain routing.
- The **owner** maintains a QUIC session from the private network and forwards
  traffic to one local IP, `127.0.0.1` unless `ip:<address>` says otherwise.
- An optional **monitor** remains online while the owner is powered off. It
  keeps the public port and domain mappings reserved and sends Wake-on-LAN when
  traffic arrives.

An owner and monitor may claim the same set of ports and domains. A public
mapping is released only after both have disconnected. Only one owner and one
monitor may claim a given `(protocol, port)` or `(kind, host)` at a time.

## Domain-bound routing

Start the public server with `--http-bind` and/or `--tls-bind`:

```bash
export CARELESS_TUNNEL_TOKEN='replace-with-generated-token'
careless-tunnel serve \
  --bind 0.0.0.0:9000 \
  --http-bind 0.0.0.0:80 \
  --tls-bind 0.0.0.0:443
```

Then claim domains from an owner (alone or mixed with raw `tcp:` / `udp:` specs):

- `domain:<host>:<local_port>` — routes both HTTP (`Host` header) and TLS (`ClientHello` SNI) for `<host>` to `<target_ip>:<local_port>`.
- `http:<host>:<local_port>` — routes only HTTP (`Host` header) for `<host>` to `<target_ip>:<local_port>`.
- `tls:<host>:<local_port>` — routes only TLS (`ClientHello` SNI) for `<host>` to `<target_ip>:<local_port>`.

The peek is deliberately strict so the relay and your backend can never
disagree about where a request is going. HTTP requests must have exactly one
valid `Host`; `CONNECT` and authority-form targets are rejected; an
absolute-form target must name the same authority as `Host`; control bytes in
any header, conflicting `Content-Length` values, and `Transfer-Encoding`
combined with `Content-Length` are rejected with `400 Bad Request`. TLS
ClientHellos may span several TLS records and TCP segments; duplicate or
truncated extensions are rejected.

> **Routing is per connection, not per request.** The owner is chosen from the
> first request head (or ClientHello) on each TCP connection, and the rest of
> that connection is spliced unmodified. A keep-alive client can send later
> requests with a different `Host` on the same connection, and they reach the
> same owner. If one backend serves several virtual hosts for parties that must
> not reach each other, have that backend check `Host` on every request, or put
> an HTTP-aware reverse proxy that routes per request in front of it. See
> [docs/security.md](docs/security.md#domain-routing-is-per-connection).

Example exposing Foundry VTT by domain alongside a raw Minecraft TCP port:

```bash
export CARELESS_TUNNEL_TOKEN='replace-with-generated-token'
careless-tunnel \
  domain:dnd.example.com:30000 tcp:25565 \
  --server tunnel.example.com:9000
```

## Build from source

Rust 1.85 or newer is required.

```bash
cargo build --release
install -m 0755 target/release/careless-tunnel /usr/local/bin/careless-tunnel
```

Generate a 256-bit token once and install the same value on all three roles:

```bash
careless-tunnel generate-token
```

Prefer the `CARELESS_TUNNEL_TOKEN` environment variable for services. An inline
`token:<value>` is supported for interactive use, but may be visible in process
listings and shell history. The `serve` command also accepts a raw positional
token for backward compatibility. Tokens shorter than 32 bytes are rejected.

### Manual build on Debian or Ubuntu

If you prefer building from source instead of using `install.sh`:

```bash
sudo apt-get update
sudo apt-get install -y build-essential curl git
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
  | sh -s -- -y --profile minimal
. "$HOME/.cargo/env"

git clone https://github.com/mrborghini/careless-tunnel.git
cd careless-tunnel
cargo build --release --locked
sudo install -m 0755 target/release/careless-tunnel \
  /usr/local/bin/careless-tunnel
careless-tunnel --version
```

Create a restricted service account and token file on each machine. Enter the
same generated token on every role:

```bash
id careless-tunnel >/dev/null 2>&1 || \
  sudo useradd --system --no-create-home \
    --shell /usr/sbin/nologin careless-tunnel
sudo install -d -m 0750 -o root -g careless-tunnel /etc/careless-tunnel

read -rsp 'Tunnel token: ' CARELESS_TOKEN; echo
printf 'CARELESS_TUNNEL_TOKEN=%s\n' "$CARELESS_TOKEN" \
  | sudo tee /etc/careless-tunnel/tunnel.env >/dev/null
unset CARELESS_TOKEN
# systemd reads EnvironmentFile= as root, before dropping privileges.
sudo chown root:root /etc/careless-tunnel/tunnel.env
sudo chmod 0600 /etc/careless-tunnel/tunnel.env
```

## Basic tunnel

On the public host:

```bash
export CARELESS_TUNNEL_TOKEN='replace-with-generated-token'
careless-tunnel serve --bind 0.0.0.0:9000
```

Allow UDP port 9000 and every requested public TCP/UDP port through the public
host's firewall. Then run the owner beside the local service:

```bash
export CARELESS_TUNNEL_TOKEN='replace-with-generated-token'
careless-tunnel \
  tcp:25565 udp:2045 ip:192.168.0.1 \
  --server tunnel.example.com:9000
```

`ip:<address>` is the one local address the owner forwards to. It is optional and
defaults to `127.0.0.1`, so omit it when the application runs on the owner itself.
The owner logs the address it resolved when the tunnel comes up.

The owner reconnects with jittered exponential backoff after an established
session drops. With `--no-ui`, initial authentication, configuration, or
allocation errors are returned immediately with exit code 1. With the dashboard
enabled (the default), they are shown in the dashboard and retried instead, so
they can be fixed there without restarting.

### Client dashboard

The owner also serves a local dashboard, by default at
`http://127.0.0.1:24532`, where non-technical users can see the connection
state, check that each game or app is running, and add, edit, or remove
mappings without a terminal. Changes are renegotiated with the server right
away. Pass `--config <file>` to keep them across restarts, `--ui-bind` to use
another loopback address, or `--no-ui` to turn it off. The dashboard only binds
to loopback and never sees the token. See [docs/client-ui.md](docs/client-ui.md).

Allocation is atomic across a request (covering both ports and domains). If any
requested bind or domain claim fails, the server releases everything from that
handshake and sends a signed error to the client. TCP listeners use
`SO_REUSEADDR`; public UDP sockets remain exclusive.

## Run as systemd services

`install.sh` generates these units automatically. If you want to manage them by
hand, replace the hostnames, addresses, ports, and MAC address before
installing each unit.

### Public relay

Install this unit only on the internet-facing host:

```bash
sudo tee /etc/systemd/system/careless-tunnel-server.service >/dev/null <<'EOF'
[Unit]
Description=careless-tunnel public relay
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
User=careless-tunnel
Group=careless-tunnel
EnvironmentFile=/etc/careless-tunnel/tunnel.env
ExecStart=/usr/local/bin/careless-tunnel serve --bind 0.0.0.0:9000 --http-bind 0.0.0.0:80 --tls-bind 0.0.0.0:443
Restart=on-failure
RestartSec=3s
LimitNOFILE=65536
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable --now careless-tunnel-server
sudo systemctl status careless-tunnel-server
```

Allow QUIC, domain ports, and every requested raw public mapping in both the
host firewall and the provider firewall. For Foundry VTT + Minecraft using UFW:

```bash
sudo ufw allow 9000/udp
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
sudo ufw allow 25565/tcp
```

Do not run `ufw enable` remotely until SSH is explicitly allowed.

### Owner (the machine running the application)

This example forwards `domain:dnd.example.com:30000` and `tcp:25565`, enables
the loopback-only inhibitor API, and powers the owner off after 30 idle minutes.
It runs as root because the requested automatic poweroff executes
`systemctl poweroff` directly.

```bash
sudo tee /etc/systemd/system/careless-tunnel-owner.service >/dev/null <<'EOF'
[Unit]
Description=careless-tunnel owner
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
User=root
EnvironmentFile=/etc/careless-tunnel/tunnel.env
ExecStart=/usr/local/bin/careless-tunnel domain:dnd.example.com:30000 tcp:25565 --server tunnel.example.com:9000 --poweroff-after 30m --inhibit-api 127.0.0.1:9909
Restart=on-failure
RestartSec=3s
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable --now careless-tunnel-owner
sudo systemctl status careless-tunnel-owner
```

The forwarding target defaults to `127.0.0.1`, which is why the unit above names
no address. Add `ip:<address>` to the `ExecStart` line when the application runs
on another machine in the LAN, and add more declarations such as `udp:2045` as
needed. Without automatic poweroff, remove `--poweroff-after` and
`--inhibit-api`, then run the unit as `User=careless-tunnel` and
`Group=careless-tunnel` instead of root.

### Standby Wake-on-LAN monitor

Install this unit on a different machine that stays online in the owner's LAN:

```bash
sudo tee /etc/systemd/system/careless-tunnel-monitor.service >/dev/null <<'EOF'
[Unit]
Description=careless-tunnel Wake-on-LAN monitor
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
User=careless-tunnel
Group=careless-tunnel
EnvironmentFile=/etc/careless-tunnel/tunnel.env
ExecStart=/usr/local/bin/careless-tunnel monitor domain:dnd.example.com:30000 tcp:25565 --server tunnel.example.com:9000 --mac 00:11:22:33:44:55 --wol-destination 192.168.1.255:9 --wol-bind 192.168.1.20 --wake-timeout 120s --trigger-on data
Restart=on-failure
RestartSec=3s
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable --now careless-tunnel-monitor
sudo systemctl status careless-tunnel-monitor
```

Follow logs for any role with `journalctl`, for example:

```bash
sudo journalctl -u careless-tunnel-monitor -f
```

To deploy an update from source, rebuild and install the binary, then restart
the applicable unit:

```bash
cd careless-tunnel
git pull --ff-only
. "$HOME/.cargo/env"
cargo build --release --locked
sudo install -m 0755 target/release/careless-tunnel \
  /usr/local/bin/careless-tunnel
sudo systemctl restart careless-tunnel-server
```

## Wake-on-LAN standby

Run the monitor on a different, low-power machine in the owner's LAN:

```bash
export CARELESS_TUNNEL_TOKEN='replace-with-generated-token'
careless-tunnel monitor \
  domain:dnd.example.com:30000 tcp:25565 udp:2045 \
  --server tunnel.example.com:9000 \
  --mac 00:11:22:33:44:55 \
  --wol-destination 192.168.1.255:9 \
  --wol-bind 192.168.1.20 \
  --wake-timeout 120s \
  --trigger-on data
```

`--wol-destination` and `--wol-bind` make routing explicit on multihomed
monitors. The monitor sends three standard magic packets 250 ms apart. One
monitor session can cover several TCP, UDP, and domain mappings, and concurrent
access coalesces into one wake attempt for the configured wake timeout.

When the owner is offline:

- TCP `data` mode waits for the first payload byte before waking. `connect` mode
  wakes as soon as the public TCP handshake completes.
- Domain-routed HTTP and TLS connections peek the hostname, hold the connection
  for up to `--wake-timeout`, wake the owner, and replay the exact peeked bytes
  once the owner reconnects.
- The original TCP connection remains open for up to `--wake-timeout` and is
  forwarded if the owner reconnects. A mapping accepts at most 64 held standby
  connections, and they are closed at once if the mapping is released (for
  example because the monitor disconnects).
- UDP traffic wakes immediately. Up to 256 datagrams or 1 MiB per mapping are
  retained and forwarded after the owner reconnects; older data expires at the
  wake timeout.

Real hardware Wake-on-LAN depends on NIC, firmware, operating-system, subnet,
and router settings. The included capture fixture can validate packet format
without waking a machine:

```bash
cargo run --example wol_capture -- \
  --bind 127.0.0.1:19004 \
  --mac 00:11:22:33:44:55
```

Point a monitor at `--wol-destination 127.0.0.1:19004` for that test only.

### Wake-on-LAN addresses and ports

The tunnel mappings and Wake-on-LAN destination are separate settings:

- `domain:dnd.example.com:30000 tcp:25565 udp:2045` selects the public mappings
  that this monitor watches. Access to any listed mapping can request the same
  wake action.
- `--wol-destination 192.168.1.255:9` is the IPv4 destination **and UDP port**
  for the magic packet. Both are configurable; UDP ports 9 and 7 are common.
- `--wol-bind 192.168.1.20` selects the monitor's local IPv4 interface. It has
  no port because the sender uses an ephemeral source port.
- `--mac 00:11:22:33:44:55` identifies the machine to wake. A standard magic
  packet contains the MAC address, not the sleeping machine's IP address.
- The owner's `ip:192.168.1.42` is the forwarding destination after it wakes.
  Give that address a static assignment or DHCP reservation.

One monitor process applies one MAC, Wake-on-LAN destination, and wake policy to
all mappings declared in that command. To wake different machines or use
different policies per mapping, run separate monitor services with disjoint
mapping lists.

## Idle poweroff

Automatic full shutdown is opt-in on the owner. The default recommended value
is 30 minutes:

```bash
careless-tunnel \
  tcp:25565 udp:2045 ip:192.168.0.1 \
  --server tunnel.example.com:9000 \
  --poweroff-after 30m \
  --inhibit-api 127.0.0.1:9909
```

TCP connections count as active for their complete lifetime. TCP payloads and
UDP datagrams reset the idle timer. Before shutdown, the owner asks the public
server whether every owned mapping has an online standby monitor. It remains
online if any mapping lacks coverage or if activity/inhibition appears during
the final check.

The shutdown operation does not invoke a shell. It runs one fixed,
platform-specific command:

- Linux: `/usr/bin/systemctl poweroff` (or `/bin/systemctl`)
- macOS: `/sbin/shutdown -h now`
- Windows: `%SystemRoot%\System32\shutdown.exe /s /t 0 ...`

Configure the service account with only the permission needed for that fixed
operation. No shutdown command is executed unless `--poweroff-after` is set and
the complete idle/monitor/inhibitor sequence succeeds.

### Shutdown-inhibitor API

The API is HTTP on a loopback address only and is enabled together with
`--poweroff-after`. It intentionally has no authentication because it is local;
mutation requests carrying a browser `Origin` header are rejected.

Inspect state:

```bash
curl --fail http://127.0.0.1:9909/v1/power
```

Create a renewable lease:

```bash
lease_id=$(
  curl --fail --silent \
    -H 'Content-Type: application/json' \
    -d '{"ttl_seconds":600,"reason":"backup in progress"}' \
    http://127.0.0.1:9909/v1/power/inhibitors | jq -r .id
)
```

Renew it:

```bash
curl --fail -X PUT \
  -H 'Content-Type: application/json' \
  -d '{"ttl_seconds":600,"reason":"backup still running"}' \
  "http://127.0.0.1:9909/v1/power/inhibitors/$lease_id"
```

Release it:

```bash
curl --fail -X DELETE \
  "http://127.0.0.1:9909/v1/power/inhibitors/$lease_id"
```

Leases may last from 1 second through 24 hours. At most 128 leases may exist.
When the final lease is deleted or expires, the full configured idle interval
starts again; shutdown is not immediate.

## Security model

- QUIC uses TLS 1.3 with ephemeral X25519 key agreement. The server certificate
  is generated in memory at startup.
- Certificate PKI validation is intentionally replaced by possession of the
  shared high-entropy token. HMAC-SHA256 proofs cover the TLS exporter and full
  handshake transcript, binding authentication to this exact QUIC session.
- HKDF-SHA256 combines the token, TLS exporter, both 96-bit nonces, and
  transcript hash into directional application keys.
- Control, TCP, and UDP payloads receive a second encryption layer using
  ChaCha20-Poly1305. Counters are globally unique per direction. A bounded cache
  accepts first delivery in any cross-stream order and rejects duplicate use of
  the 16,384 most recently accepted counters.
- At most 64 QUIC handshakes may be in progress at once; extra attempts are
  refused immediately. One 10 s deadline covers the whole handshake, and route
  reservations are released the moment a handshake fails or times out.
- Each route's owner and monitor are explicit `Vacant` / `Reserved` / `Active`
  states changed under one registry lock and checked against the session id, so
  two token holders can never both own the same port or hostname.
- Binary decoders bound every count and length before allocation. Domain
  peeking is strictly capped at 8 KiB / 5 s with strict HTTP/1.x framing checks,
  full ClientHello validation, and RFC 1123 hostname validation. UDP reassembly,
  associations, standby buffers, TCP flows, and inhibitor leases all have
  explicit limits.
- The token is never logged. Authentication failures do not return a useful
  oracle to unauthenticated peers.
- Invite links carry a 256-bit single-use secret; the server stores only its
  SHA-256, compares in constant time, burns it on the first `GET`, keeps at most
  64 pending invites, and answers every miss with the same `404`. The admin API
  is loopback-only and bearer-authenticated; the invite listener has no admin
  routes. See [docs/invites.md](docs/invites.md).

The single token grants access to every mapping on that server process. Use a
different server instance and token when tenants should not trust one another.

## Protocol behavior

The authenticated handshake reserves up to 128 protocol/port pairs and up to 64
domain routes (at least one total) before any data path becomes active. A signed
acknowledgement assigns each mapping an ID, and the client rejects an
acknowledgement that does not repeat its request exactly; a signed error
contains a stable status, optional protocol/port, and a message truncated to
256 bytes.

TCP connections use independent QUIC bidirectional streams, so one lost stream
does not block unrelated traffic. UDP preserves datagram boundaries using QUIC
datagrams and fragments to the negotiated path MTU when necessary. A 15-second
QUIC keepalive maintains NAT state, and the idle transport timeout is 45
seconds.

## Test fixtures

The repository includes isolated echo and probe tools for exercising a tunnel by
hand. They are examples rather than part of the test suite:

```bash
cargo run --example echo -- --bind 127.0.0.1:19001
cargo run --example probe -- tcp 127.0.0.1:19001 hello
cargo run --example probe -- udp 127.0.0.1:19001 hello
```

Run all local quality gates with:

```bash
cargo fmt --all -- --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --all-targets
cargo build --release --locked
bash -n install.sh && bash -n tests/install_sh.sh
bash tests/install_sh.sh
shellcheck install.sh tests/install_sh.sh src/invite/unix.sh
```

`tests/invite.rs` runs the generated Unix script end to end against a `file://`
release mirror with mocked `uname`, `id`, `systemctl` and `launchctl` (Linux,
macOS user and macOS root modes), and parses the generated PowerShell with the
real parser wherever `pwsh`/`powershell` is installed. `cargo test -- --ignored`
adds a test that waits for a real invite to expire.

Set `RUST_LOG=careless_tunnel=debug` for per-flow diagnostic logs. Payloads and
tokens are not included in logs.

## Automated releases

Every push and pull request runs the `CI` workflow. After CI succeeds for a
push to `main`, the `Release` workflow automatically:

1. Increments the patch version in `Cargo.toml` and `Cargo.lock`, unless
   `Cargo.toml` already carries a hand-bumped version that has no tag yet and is
   newer than every release tag; that version is then released as-is (with an
   empty `chore(release)` commit), so bumping to `0.3.0` by hand releases
   `v0.3.0`.
2. Builds Linux (x86-64, ARM64), macOS (x86-64, Apple silicon, ad-hoc signed)
   and Windows (x86-64) binaries, then packages them on one Linux runner:
   `.tar.gz` for Linux and macOS, `.zip` for Windows
   (`careless-tunnel-vX.Y.Z-<target>.{tar.gz,zip}`). Every archive contains the
   binary, `LICENSE` (GPL-3.0-or-later), `THIRD_PARTY_NOTICES.txt` (the licenses
   of every bundled dependency) and `README.md`. Tarballs are reproducible
   (sorted members, fixed owner and mtime, `gzip -n`), and each binary is smoke
   tested with `--version` before packaging where the runner can execute it.
3. Commits the new version, creates an annotated `vX.Y.Z` tag, and pushes both
   atomically.
4. Creates a **draft** GitHub Release, uploads all five archives, `install.sh`, and
   `SHA256SUMS`, attests their build provenance, downloads them again to verify
   every name and hash, and only then publishes the release.

Publishing is resumable. If a step after the tag push fails, use **Re-run
failed jobs**, or dispatch the workflow manually from `main`: it detects the
existing tag whose release is missing or still a draft and finishes that release
instead of consuming a new version.

Put `[release minor]` or `[release major]` in the commit message to select a
larger automatic bump. Put `[skip release]` in the message when a successful
`main` build should not publish anything. The workflow can also be started
manually from GitHub's Actions page with an explicit patch, minor, or major
bump; a manual release also requires a successful `CI` run for the exact commit
being released.

Only the final publish job receives `contents: write` (plus the
`attestations: write` and `id-token: write` permissions that provenance
attestation needs); validation and build jobs remain read-only. Every action in
the release workflow is pinned to a reviewed commit SHA. If repository or organization policy blocks write-enabled
`GITHUB_TOKEN` jobs, allow the workflow to write repository contents under
**Settings > Actions > General > Workflow permissions**.

## Current limits

- Protocol version 2 does not provide backward-compatible version negotiation.
- A monitor uses one MAC/source/destination/wake policy for every declared
  mapping.
- UDP reassembly reserves at most 8 MiB and tracks at most 4,096 incomplete
  packets per owner session.
- Wake-on-LAN hardware behavior and a real automatic poweroff should be tested
  on the intended owner machine before unattended use.
- The public server needs direct UDP reachability for QUIC; it does not fall
  back to TCP transport.
- Domain routing selects the owner once per TCP connection (see
  [Domain-bound routing](#domain-bound-routing)).
- Invites distribute the single shared token; revoking a device that already
  installed means rotating the token (`install.sh --rotate-token`) and
  re-inviting the remaining devices. Pending invites live in memory and are
  lost when the server restarts.

## License

Copyright (C) 2026 careless-tunnel contributors.

careless-tunnel is free software: you can redistribute it and/or modify it
under the terms of the GNU General Public License as published by the Free
Software Foundation, either version 3 of the License, or (at your option) any
later version (`GPL-3.0-or-later`).

It is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY;
without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR
PURPOSE. See the [GNU General Public License](LICENSE) for more details. Every
release archive ships the `LICENSE` file next to the binary.
