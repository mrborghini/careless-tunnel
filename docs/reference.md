# careless-tunnel reference

This page is the full operator reference: everything the installer does, every
command and flag, manual setup, systemd units, domain routing, Wake-on-LAN and
idle poweroff. The step-by-step Quick Start lives in the
[root README](../README.md). How the code works is covered by the other
[docs](README.md).

- [What careless-tunnel is](#what-careless-tunnel-is)
- [How it fits together](#how-it-fits-together)
- [Installing with install.sh](#installing-with-installsh)
- [Client invites (`careless-tunnel invite`)](#client-invites-careless-tunnel-invite)
- [Removing careless-tunnel from a computer](#removing-careless-tunnel-from-a-computer)
- [Command-line reference](#command-line-reference)
- [Domain-bound routing](#domain-bound-routing)
- [Build from source](#build-from-source)
- [Basic tunnel](#basic-tunnel)
- [Run as systemd services](#run-as-systemd-services)
- [Wake-on-LAN standby](#wake-on-lan-standby)
- [Idle poweroff](#idle-poweroff)
- [Security model](#security-model)
- [Protocol behavior](#protocol-behavior)
- [Troubleshooting](#troubleshooting)
- [Current limits](#current-limits)

## What careless-tunnel is

`careless-tunnel` is a small Rust CLI that exposes TCP ports, UDP ports, and
domain-bound HTTP/TLS services through a public QUIC server. It has one explicit
token, no required configuration file (an owner can optionally keep its mappings
in a JSON file with `--config <PATH>`), atomic pre-flight allocation,
application-layer authenticated encryption, and an optional Wake-on-LAN standby
path for machines that should remain powered off when idle.

The name is the design stance: raw `tcp:` and `udp:` mappings never inspect or
rewrite payloads, and optional `domain:` / `http:` / `tls:` mappings perform
only a bounded read-only peek (at most 8 KiB, 5 s deadline) of the HTTP `Host`
header or TLS `ClientHello` SNI before replaying the exact unmodified bytes to
the owner—zero TLS termination and zero header rewriting. See
[why careless](architecture.md#why-careless) for details.

The protocol is currently version 2 (Init version 3) and the project should be
treated as an early release.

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

## Installing with install.sh

`install.sh` installs the **server** and **owner** roles on Linux with systemd
(it can also uninstall a hand-made **monitor** unit). Owners on macOS and
Windows are installed through [client invites](#client-invites-careless-tunnel-invite).

### Public server (one command)

Point a DNS `A`/`AAAA` record (for example `dnd.example.com`) at your public
Linux server, then run:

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
  uninstall. The installer only adds `ufw allow` rules; it never runs
  `ufw enable`.
- Prints a copy-paste owner command pinned to the same release tag, plus the
  one command that shows the token on the server:

  ```bash
  sudo grep '^CARELESS_TUNNEL_TOKEN=' /etc/careless-tunnel/tunnel.env | cut -d= -f2-
  ```

`--domain` feeds the setup, the printed example and, in releases after v0.3.0,
the names the owner dashboard offers; it is **not** a server-side allowlist.
Any token holder may claim any hostname or port.

### HTTPS proxy (`--https-proxy`)

Pass `--https-proxy dnd.example.com:30000` instead if you want Caddy, or Nginx
with Certbot, on the server to terminate Let's Encrypt HTTPS and forward to a
raw tunnel port (`https://dnd.example.com` → `127.0.0.1:30000` on the server,
which an owner claims with `tcp:30000`). Caddy or Nginx + Certbot must already
be installed; the installer refuses to continue otherwise. The flag is
repeatable (one per site), and every re-run rewrites the managed proxy
configuration from the flags given, so list every site each time.

The installer adds the `conf.d` import to the Caddyfile if it is missing and
validates the result, or requires Certbot for Nginx and opens the firewall
before requesting a certificate. It fails loudly, and restores the previous
proxy configuration, rather than leaving an HTTP-only proxy behind. With
`--https-proxy` the server also enables
[one-command client onboarding](#client-invites-careless-tunnel-invite):
`--status-bind 127.0.0.1:9001`, `--invite-bind 127.0.0.1:9002` and
`--invite-public-url https://dnd.example.com`, with `/_ct/` routed to the
invite endpoint ahead of the default upstream (buffering, caching and access
logging off for that path). Pass `--no-invites` to opt
out, or `--status-bind` / `--invite-bind` / `--invite-public-url` to choose
your own addresses.

With `--https-proxy`, native `domain:` routes are disabled (the proxy needs
ports 80 and 443) and the server rejects an owner that asks for one, so owners
expose the proxy's upstream `tcp:` port instead.

### Hostnames that owners add themselves (`--auto-https`)

With `--https-proxy` every new web address is an admin job: another flag,
another installer run. `--auto-https` hands that part to the people you gave
the token to, for the domains you approve:

```bash
curl -fsSL https://github.com/mrborghini/careless-tunnel/releases/latest/download/install.sh \
  | sudo bash -s -- --role server --auto-https friend.example --proxy-body-limit 256m
```

After that an owner who controls `friend.example` needs no help from you:

1. They create a DNS record for a name under the domain, for example
   `dnd.friend.example`: type `A`, pointing at this server's public address,
   with any DNS proxy switched off ("DNS only" in Cloudflare).
2. They add the name in their dashboard ("Website on your own domain") with the
   local port of their app. That is an ordinary `http:dnd.friend.example:30000`
   mapping.
3. Within about a minute the server has a Let's Encrypt certificate and serves
   `https://dnd.friend.example`. The dashboard shows the progress, or what is
   wrong: the name does not point here yet, another site on the server already
   uses it, or the certificate request failed and is retried.

What the installer sets up for this (Nginx and Certbot must be installed; Caddy
is not supported for automatic HTTPS yet):

- The server routes `http:` hostnames on a loopback listener
  (`--http-bind 127.0.0.1:9080`) and writes the hostnames owners claim to
  `/var/lib/careless-tunnel-server/auto-https-requests.json`.
- A root helper, [`careless-tunnel auto-https-sync`](#careless-tunnel-auto-https-sync),
  runs whenever that file changes and every five minutes
  (`careless-tunnel-auto-https.path`, `.timer`, `.service`). It requests the
  certificates and writes one site per hostname to
  `/etc/nginx/conf.d/careless-tunnel-hosts.conf`, each forwarding to the
  loopback listener.
- Its verdict per hostname goes to
  `/var/lib/careless-tunnel-auto-https/status.json`, which the server reports
  to dashboards.

Rules worth knowing:

- **Only approved domains.** A name is set up only if it equals an approved
  domain or lies below one. Everything else an owner claims is ignored by the
  helper, so your own names stay yours. Approving a domain is a one-time admin
  step per domain, not per hostname.
- **The name must point here.** Before asking for a certificate the helper
  checks that the name resolves to this server's public addresses and nothing
  else (`--public-address`, at most four; detected from the default route when
  omitted, and required when that route uses a private address). A record that
  still goes through a DNS proxy is reported as pointing elsewhere. Dashboards
  show the same addresses as where the record has to point.
- **Existing certificates are used.** A name whose certificate is already in
  `/etc/letsencrypt/live/<name>` gets its site at once, without a new request.
  The helper only ever deletes certificates it requested itself.
- **No takeovers.** A name that any other Nginx site on the server already
  uses is refused. If another site has a regular expression or a variable as
  its `server_name`, the helper cannot tell which names it answers for and
  sets up no new hostname until that is gone (dashboards say so; the journal
  names the reason). Hostnames that are served already are not affected.
- **Limits.** At most 32 hostnames are tracked. When the list is full, a new
  name takes the place of the one claimed longest ago, unless that one was
  claimed within the last twelve hours (names of connected owners always
  were); then the new name waits and its dashboard says so. A failed
  certificate request is retried after fifteen minutes at the earliest, and
  after twice as long for every further failure in a row, up to six hours.
  One pass requests at most five certificates, at most 40 certificates
  are obtained in any seven days (failed requests do not count), and the
  helper holds at most 80 certificates of its own at a time. A name nobody
  has claimed for 30 days loses its site. Its certificate, if the helper
  requested it, is deleted a week later; a name that comes back before that
  gets its site again without a new request. A connected owner counts as
  claiming its names.
- `--proxy-body-limit` sets Nginx's `client_max_body_size` for every site the
  installer and the helper manage (Nginx's default is 1 MB, too small for
  uploads in apps such as Foundry VTT).
- `--auto-https` and `--https-proxy` can be combined. A hostname listed under
  `--https-proxy` cannot also be added by an owner while it is listed: it shows
  as used by another site.
- **Moving a name from `--https-proxy` to an owner.** Re-run the installer
  without that `--https-proxy` entry, and have the owner replace the `tcp:`
  port by the hostname in their dashboard. When the last `--https-proxy` entry
  goes, the installer leaves `/etc/nginx/conf.d/careless-tunnel.conf` in place
  and says so; remove that file and reload Nginx, or its names stay taken. The
  certificate is kept and used again.
- **Switching it off.** A re-run without `--auto-https` stops and removes the
  three units and the helper's Nginx file. Certificates and both state
  directories stay; `--uninstall --purge` removes the directories.
- **A broken site file repairs itself.** If Nginx cannot read its configuration
  because of the helper's file (a certificate it names was deleted by hand,
  say), the next run takes the file away and builds it again from what is
  there. When the trouble is in another file, the helper changes nothing until
  Nginx's configuration is valid again.
- Certbot installed as a snap is supported: the helper's unit then runs
  without `ProtectHome=` and `PrivateTmp=`, which the snap cannot work under.

### Verified, pinned install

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

### Manual owner install (Linux)

Without invites (for example on a server without a domain), copy the token from
the server over a secure channel into a root-only file on the owner, then run
the command the server printed. It looks like this:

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

`--expose` seeds `/var/lib/careless-tunnel/mappings.json` on the first install.
The owner loads it with `--config` and saves every change made in its local
dashboard (`http://127.0.0.1:24532`) there, so re-running the installer keeps
those edits. The final banner shows the dashboard URL once the owner reports
that its dashboard is up.

The token file holds one line: the raw token or `CARELESS_TUNNEL_TOKEN=<token>`
(`#` comments are allowed). Every token, whether from `--token-file`, the
`CARELESS_TUNNEL_TOKEN` environment variable, generation, or the interactive
prompt, must be 32 to 4096 bytes of `A-Z a-z 0-9 . _ ~ + / = : @ , -`; anything
else is rejected before it is written. After `--rotate-token` on the server,
reinstall each owner and monitor with the new token.

Multiple owners can share one public server by claiming distinct hostnames (for
example `domain:dnd.example.com:30000` on one machine and
`domain:app.example.com:8080` on another).

### Uninstalling and dry runs

To uninstall later, re-run `install.sh` with `--role server|owner|monitor` and
`--uninstall` (keeps `/etc/careless-tunnel/tunnel.env`) or `--purge` (also
removes the config and the service user). The shared binary, config directory
and service user are kept while any other careless-tunnel role is still
installed on that machine. Uninstalling the server also removes the
installer-owned Caddy/Nginx proxy config and reloads the proxy (Let's Encrypt
certificates are kept). For example:

```bash
curl -fsSL https://github.com/mrborghini/careless-tunnel/releases/latest/download/install.sh \
  | sudo bash -s -- --role server --purge
```

Pass `--dry-run` to preview every step without modifying disk. `install.sh`
targets Linux with systemd; `--bind`, `--http-bind` and `--tls-bind` take
`<ipv4>:<port>` or `[<ipv6>]:<port>`.

### install.sh options

Common options:

| Option | Meaning |
| --- | --- |
| `--role <server\|owner\|monitor>` | Role to install or uninstall (default: `server`). The monitor role is supported for `--uninstall`/`--purge` only. |
| `--version <latest\|vX.Y.Z>` | Release version to install (default: `latest`, resolved to one exact tag). |
| `--repo <owner/name>` | GitHub repository (default: `mrborghini/careless-tunnel`). |
| `--token-file <path>` | Read the tunnel token from a file (raw token or `CARELESS_TUNNEL_TOKEN=<token>`). |
| `--dry-run` | Print planned actions without writing anything. |
| `--uninstall` | Stop/disable the role's service and remove its unit; shared files are kept while another careless-tunnel role remains installed. |
| `--purge` | Same as `--uninstall`, plus remove `/etc/careless-tunnel` and the system user once no other role remains. |
| `-h`, `--help` | Show the help message. |

Server options (`--role server`):

| Option | Meaning |
| --- | --- |
| `--bind <ip:port>` | QUIC server bind address (default: `0.0.0.0:9000`). |
| `--domain <host>` | Hostname that points at this server (repeatable; implies `--enable-domains`). Releases after v0.3.0 pass it to `serve --domain`, so owner dashboards offer it. This is **not** a server-side allowlist: any token holder may claim any hostname. |
| `--enable-domains` | Enable native HTTP (`:80`) and TLS SNI (`:443`) domain routing. |
| `--http-bind <ip:port>` | HTTP Host routing bind address (default: `0.0.0.0:80` when enabled; `127.0.0.1:9080` with `--auto-https`, where it must be a loopback address). |
| `--tls-bind <ip:port>` | TLS SNI routing bind address (default: `0.0.0.0:443` when enabled). |
| `--https-proxy <host:port>` | Configure Caddy, or Nginx + Certbot, as HTTPS proxy → `127.0.0.1:<port>` (repeatable). Releases after v0.3.0 also pass it to `serve --https-proxy`, so the dashboard of whoever shares `tcp:<port>` shows `https://<host>`. Several hostnames may use the same port: the proxy serves all of them and the dashboard shows the first one listed. |
| `--auto-https <domain>` | Approve a domain (repeatable): owners may add any hostname equal to or below it from their dashboard and the server sets up HTTPS for it by itself. Needs Nginx + Certbot and v0.4.0 or newer. See [Hostnames that owners add themselves](#hostnames-that-owners-add-themselves---auto-https). |
| `--public-address <ip>` | This server's public address (repeatable, at most 4; only with `--auto-https`), which a hostname must resolve to before a certificate is requested and which dashboards show for the DNS record. Default: the source address of the default route; required when that is a private address. |
| `--proxy-body-limit <size>` | Nginx `client_max_body_size` for every `--https-proxy` and `--auto-https` site, for example `256m` (digits with an optional `k`, `m` or `g`). No effect with Caddy, which has no limit. |
| `--allow-low-ports` | Grant `CAP_NET_BIND_SERVICE` so owners may claim ports below 1024. |
| `--ufw` | Allow the configured non-loopback listener ports via UFW. |
| `--rotate-token` | Generate a new tunnel token and restart the server. |
| `--status-bind <ip:port>` | Loopback admin API used by `careless-tunnel invite` (default with `--https-proxy` or an invite flag: `127.0.0.1:9001`). |
| `--invite-bind <ip:port>` | Loopback endpoint serving only `/_ct/bootstrap.sh`, `/_ct/bootstrap.ps1` and `POST /_ct/redeem`, reached through the HTTPS proxy (default with `--https-proxy` or `--invite-public-url`: `127.0.0.1:9002`). |
| `--invite-public-url <url>` | `https://<host>[:port]` printed in invite commands (default with `--https-proxy`: `https://<first proxy host>`). |
| `--no-invites` | Do not enable `careless-tunnel invite` endpoints. |

Owner options (`--role owner`, releases v0.3.0 and newer):

| Option | Meaning |
| --- | --- |
| `--server <host[:port]>` | Public tunnel server address (required). |
| `--expose "<specs>"` | Space-separated specs, for example `"domain:dnd.example.com:30000 tcp:25565"` (required). Seeds `/var/lib/careless-tunnel/mappings.json` on the first install; afterwards the file keeps the mappings edited in the dashboard at `http://127.0.0.1:24532`. |
| `--target-ip <ip>` | Optional local forwarding IP (defaults to `127.0.0.1`). |

Environment variables:

| Variable | Meaning |
| --- | --- |
| `CARELESS_TUNNEL_TOKEN` | Shared tunnel token (prefer `--token-file`; never printed). |
| `CARELESS_DASHBOARD_WAIT_SECS` | Seconds an owner install waits for the dashboard to report its address (default `15`). |
| `GITHUB_TOKEN` | Optional token, sent only to `https://github.com/` and `https://api.github.com/` through a `0600` curl config file. |

## Client invites (`careless-tunnel invite`)

Instead of copying the token and an install command by hand, the server can
mint a **one-time, expiring invite** for each new device. On the server
(installed with `--https-proxy dnd.example.com:30000`, see above, so the proxy
forwards `https://dnd.example.com` to tunnel port `30000`):

```bash
sudo careless-tunnel invite --expose "tcp:30000 tcp:25565"
```

`--expose` is required: it lists what the device shares to start with (the
device's dashboard can change it later). The server installer prints a
ready-to-copy version of this command, pinned to its own release.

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

### What the device gets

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

### Expiry, listing and revoking

Each code works **once** (the first redemption atomically uses it up), expires
after `--ttl` (default `15m`, `1m` to `24h`), and every miss returns the same
`404`. Manage pending invites with:

```bash
sudo careless-tunnel invite list                # ids, specs and expiry; never codes
sudo careless-tunnel invite revoke <id>         # cancel an unused invite
```

### Removing a device's access

An invite hands out the shared tunnel token, so a device that has already
installed cannot be revoked on its own. Rotate the token instead: re-run the
server installer with the same flags you installed it with plus
`--rotate-token`, for example:

```bash
curl -fsSL https://github.com/mrborghini/careless-tunnel/releases/latest/download/install.sh \
  | sudo bash -s -- --role server --https-proxy dnd.example.com:30000 --ufw --rotate-token
```

Every device then loses access. Send a fresh invite to each device that should
keep it; re-running an invite keeps that device's saved dashboard mappings.

### Invite options

Useful options: `--target-ip <ip>` (forward to another machine on the device's
LAN), `--server <host[:port]>` (defaults to the public URL's host and the
server's QUIC port), `--version vX.Y.Z` (default `latest`), `--repo
<owner/name>`, `--public-url <url>` and `--admin-url <url>` (default
`CARELESS_TUNNEL_ADMIN_URL`, then `http://127.0.0.1:9001`). `invite` reads the
server token from `--token-file`, `CARELESS_TUNNEL_TOKEN`, or
`/etc/careless-tunnel/tunnel.env` (hence `sudo`), signs its admin requests with
a key derived from it (the token itself is never sent) and prints nothing the
server did not sign. Plaintext `http://` invites to non-loopback hosts are
refused unless you pass `--allow-insecure-http`. The full list is in the
[command-line reference](#careless-tunnel-invite).

### Invites with native domain routing

On a server with native domain routing (`--http-bind` / `--tls-bind`, no
`--https-proxy`), devices can claim hostnames directly:

```bash
sudo careless-tunnel invite --public-url https://dnd.example.com \
  --expose "domain:dnd.example.com:30000 tcp:25565"
```

(The invite endpoint still needs an HTTPS front end; see
[below](#enabling-the-invite-endpoints-without-installsh).) With
`--https-proxy`, native `domain:` routes are disabled and the server rejects an
owner that asks for one, so expose the proxy's upstream `tcp:` port instead.

### Offline invites

**Offline**, without the HTTP endpoint (this also works on a server without a
domain), render the script directly and move it to the device yourself. It
embeds the token, so treat it like the token and write it into a private
directory with `--out` (which creates a new file that only you can read and
never overwrites one):

```bash
sudo careless-tunnel invite --out /root/owner.sh --server dnd.example.com --expose "tcp:25565"
sudo careless-tunnel invite --out /root/owner.ps1 --os windows --server dnd.example.com --expose "tcp:25565"
```

`--server` is required offline and may be an IP address (for example
`--server 203.0.113.10`). An offline script never expires (`--ttl` is ignored),
so delete it after use.

The CLI prints the exact run command with the path quoted, for example
`sudo bash -- '/path/owner.sh'` (Linux/macOS, or plain `bash -- ...` for a
macOS LaunchAgent) or `powershell -NoProfile -ExecutionPolicy Bypass -File
'C:\path\owner.ps1'`; delete the file afterwards. On Windows, script block
logging (if enabled by policy) records the text of scripts that run, so prefer
the online invite there.

### Enabling the invite endpoints without install.sh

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
exactly like a manually installed owner. See [invites.md](invites.md)
for the design and threat model.

## Removing careless-tunnel from a computer

Every device installer prints the exact command as its `Uninstall:` line at the
end of the install. For reference, these are the commands it prints:

- **Linux** (invite or `install.sh --role owner`):

  ```bash
  sudo systemctl disable --now careless-tunnel-owner && sudo rm -f /etc/systemd/system/careless-tunnel-owner.service && sudo rm -rf /var/lib/careless-tunnel /etc/careless-tunnel /usr/local/bin/careless-tunnel
  ```

  Leave out `/etc/careless-tunnel /usr/local/bin/careless-tunnel` if a server
  or monitor on the same machine still uses them. `install.sh --role owner
  --purge` does the same and keeps shared files automatically.

- **macOS with `sudo`** (LaunchDaemon):

  ```bash
  sudo launchctl bootout system/com.careless-tunnel.owner; sudo rm -rf '/Library/Application Support/careless-tunnel' '/Library/LaunchDaemons/com.careless-tunnel.owner.plist'
  ```

- **macOS without `sudo`** (LaunchAgent; the installer prints the `gui/<uid>`
  or `user/<uid>` domain it actually used):

  ```bash
  launchctl bootout gui/$(id -u)/com.careless-tunnel.owner; rm -rf ~/.config/careless-tunnel ~/Library/LaunchAgents/com.careless-tunnel.owner.plist ~/.local/bin/careless-tunnel
  ```

- **Windows** (PowerShell; use `"$env:ProgramFiles\careless-tunnel"` if it was
  installed as Administrator):

  ```powershell
  Unregister-ScheduledTask -TaskName CarelessTunnelOwner -Confirm:$false; Remove-Item -Recurse -Force "$env:LOCALAPPDATA\careless-tunnel"
  ```

## Command-line reference

### Specs

Owners and monitors declare what they claim with positional specs (owners can
also load them from `--config`):

| Spec | Meaning |
| --- | --- |
| `tcp:<port>` | Public TCP port `<port>` on the server, forwarded to `<target_ip>:<port>`. |
| `udp:<port>` | Public UDP port `<port>` on the server, forwarded to `<target_ip>:<port>`. |
| `domain:<host>:<local_port>` | Routes both HTTP (`Host` header) and TLS (`ClientHello` SNI) for `<host>` to `<target_ip>:<local_port>`. |
| `http:<host>:<local_port>` | Routes only HTTP (`Host` header) for `<host>`. |
| `tls:<host>:<local_port>` | Routes only TLS (`ClientHello` SNI) for `<host>`. |
| `ip:<address>` | Owner only: the one local address the owner forwards to (default `127.0.0.1`). |
| `token:<value>` | Inline token for interactive use; may be visible in process listings and shell history. Prefer `CARELESS_TUNNEL_TOKEN`. |

One session claims up to 128 protocol/port pairs and up to 64 domain routes.

### Owner mode: `careless-tunnel [OPTIONS] [SPEC]...`

| Option | Default | Meaning |
| --- | --- | --- |
| `--server <HOST[:PORT]>` | required | Public tunnel server (`host` or `host:port`; port `9000` if omitted). |
| `--poweroff-after <DURATION>` | off | Power off this owner after a period without tunnel activity (for example `30m`). See [Idle poweroff](#idle-poweroff). |
| `--inhibit-api <IP:PORT>` | `127.0.0.1:9909` | Loopback address for the local shutdown-inhibitor API. |
| `--ui-bind <IP:PORT>` | `127.0.0.1:24532` | Loopback address for the local client dashboard. |
| `--no-ui` | off | Do not start the local client dashboard. Cannot be combined with `--ui-bind`. |
| `--config <PATH>` | none | JSON file that loads and saves the mappings edited in the dashboard. With it, the command line may omit specs. |
| `-V`, `--version` | | Print the version. |

`--poweroff-after`, `--inhibit-api`, `--ui-bind`, `--no-ui` and `--config` only
apply to owner mode; putting them in front of a subcommand is an error. See
[client-ui.md](client-ui.md) for the dashboard.

### `careless-tunnel serve`

| Option | Default | Meaning |
| --- | --- | --- |
| `[TOKEN]` | | `token:<value>`; `CARELESS_TUNNEL_TOKEN` is preferred for services. A raw positional token is accepted for backward compatibility. |
| `--bind <ADDR>` | `0.0.0.0:9000` | QUIC listen address (UDP). |
| `--http-bind <ADDR>` | off | Public TCP address for HTTP `Host`-header domain routing (for example `0.0.0.0:80`). |
| `--tls-bind <ADDR>` | off | Public TCP address for TLS SNI domain routing (for example `0.0.0.0:443`). |
| `--domain <HOST>` | none | Hostname that points at this server (repeatable, at most 64). Shown in owner dashboards as a name that can be shared; a dashboard refuses other names when at least one is given. Needs `--http-bind` or `--tls-bind`. Informational only, not an allowlist. |
| `--https-proxy <HOST:PORT>` | none | Says that a reverse proxy in front of this server publishes TCP `PORT` as `https://HOST` (repeatable, at most 16, one per port). Owner dashboards show that address for `tcp:PORT`. Informational only: the server proxies nothing itself. |
| `--auto-https-domain <DOMAIN>` | none | Domain under which the server sets up HTTPS by itself for every `http:` hostname an owner claims (repeatable, at most 16). Advertised to owner dashboards. Needs a loopback `--http-bind` and the two files below. |
| `--auto-https-address <IP>` | none | Public address of this server (repeatable, at most 4), shown in owner dashboards as the address a hostname's DNS record has to point at. Give the same addresses as `auto-https-sync --address`. Without it a dashboard shows the address it reached the server at. |
| `--auto-https-requests <FILE>` | none | Absolute path of the file the server writes the claimed hostnames to, for `auto-https-sync`. |
| `--auto-https-status <FILE>` | none | Absolute path of the file `auto-https-sync` writes each hostname's state to. The server only reads it. |
| `--status-bind <ADDR>` | off | Loopback address for the status and invite admin API (`/status`, `/admin/invites`), for example `127.0.0.1:9001`. Authenticated with the tunnel token. |
| `--invite-bind <ADDR>` | off | Serves only the invite endpoints (`GET /_ct/bootstrap.sh`, `/_ct/bootstrap.ps1`, `POST /_ct/redeem`). Must be loopback unless `--allow-insecure-http-invite`. Requires `--status-bind`. |
| `--invite-public-url <URL>` | none | Default public base URL for invite links, for example `https://dnd.example.com`. Requires `--invite-bind`. |
| `--allow-insecure-http-invite` | off | Allow a plaintext `http://` `--invite-public-url` on a non-loopback host and a non-loopback `--invite-bind`. |

### `careless-tunnel auto-https-sync`

The root half of [automatic HTTPS](#hostnames-that-owners-add-themselves---auto-https).
The installer's systemd units run it; there is normally no reason to run it by
hand. One run reads the requests file, checks every hostname (approved domain,
not used by another Nginx site, resolves to this server), requests missing
certificates with `certbot certonly --nginx`, rewrites its Nginx file, reloads
Nginx when something changed and writes the status file. It runs commands with
fixed argument lists and never through a shell. A change Nginx refuses is taken
back, so the other sites of the server keep working. When the requests file
changed while it ran, it goes through it once more before it ends (three times
at most). A run starts no certificate request after fifteen minutes and gives
one request five minutes; the installer's unit stops a run after thirty. A run
that was stopped before Nginx loaded a change is made up for by the next one,
which reloads Nginx.
`nginx`, `certbot` and `systemctl` are found through `PATH`.

Its messages are in the journal: `journalctl -u careless-tunnel-auto-https`.

| Option | Default | Meaning |
| --- | --- | --- |
| `--requests <FILE>` | required | The server's `--auto-https-requests` file. Treated as untrusted input: a symbolic link, anything but a regular file, or more than 64 KiB is refused, and every hostname is validated again. |
| `--status <FILE>` | required | The server's `--auto-https-status` file. Its directory must be writable by root only; the helper also keeps its own state there. |
| `--domain <DOMAIN>` | required | Approved domain (repeatable). The helper's own list: it does not take the server's word for it. |
| `--address <IP>` | required | Public address of this server (repeatable). A hostname must resolve to these and nothing else. |
| `--upstream <IP:PORT>` | required | The server's loopback `--http-bind`, which every site forwards to. |
| `--nginx-conf <FILE>` | `/etc/nginx/conf.d/careless-tunnel-hosts.conf` | The Nginx file this command owns and rewrites. |
| `--body-limit <SIZE>` | none | `client_max_body_size` for every site, for example `256m`. |

### `careless-tunnel monitor`

`careless-tunnel monitor [OPTIONS] --server <HOST[:PORT]> --mac <MAC> [SPEC]...`

| Option | Default | Meaning |
| --- | --- | --- |
| `--server <HOST[:PORT]>` | required | Public tunnel server. |
| `--mac <MAC>` | required | MAC address of the machine to wake (`00:11:22:33:44:55` or `00-11-22-33-44-55`). |
| `--wol-destination <IPV4:PORT>` | `255.255.255.255:9` | IPv4 destination and UDP port for the magic packet. |
| `--wol-bind <IP>` | none | The monitor's local IPv4 interface for sending. |
| `--wake-timeout <DURATION>` | `120s` | How long held connections and buffered datagrams wait for the owner. |
| `--trigger-on <data\|connect>` | `data` | TCP wake trigger: first payload byte, or completed TCP handshake. |

See [Wake-on-LAN standby](#wake-on-lan-standby).

### `careless-tunnel invite`

`careless-tunnel invite [OPTIONS]`, `careless-tunnel invite list`,
`careless-tunnel invite revoke <ID>`.

| Option | Default | Meaning |
| --- | --- | --- |
| `--expose <SPECS>` | required | Specs the device will expose: repeatable and/or space-separated, for example `--expose "domain:dnd.example.com:30000 tcp:25565"`. |
| `--server <HOST[:PORT]>` | public URL's host, server's QUIC port | Public tunnel server. Required offline (port `9000` if omitted). |
| `--target-ip <IP>` | `127.0.0.1` | Local IP the device forwards to. |
| `--ttl <DURATION>` | `15m` | How long the link stays valid, `1m` to `24h` (online invites only). |
| `--public-url <URL>` | server's `--invite-public-url` | Public base URL for the link. |
| `--allow-insecure-http` | off | Allow a plaintext `http://` `--public-url` on a non-loopback host. |
| `--repo <OWNER/NAME>` | `mrborghini/careless-tunnel` | GitHub repository the device downloads release binaries from. |
| `--version <latest\|vX.Y.Z>` | `latest` | Release to install (`latest` is resolved to one exact tag). |
| `--stdout` | off | Offline: print the install script to stdout instead of minting a link. |
| `--out <PATH>` | none | Offline: write the install script to a new file (mode `0600`). |
| `--os <unix\|windows>` | `unix` | Script flavour for `--stdout`/`--out`: Bash for Linux (systemd) and macOS (launchd), or PowerShell for Windows (Scheduled Task). |
| `--admin-url <URL>` | `CARELESS_TUNNEL_ADMIN_URL`, then `http://127.0.0.1:9001` | Loopback URL of the server's admin API (its `--status-bind`). Also accepted by `list` and `revoke`. |
| `--token-file <PATH>` | `CARELESS_TUNNEL_TOKEN`, then `/etc/careless-tunnel/tunnel.env` | File with the server's tunnel token. Also accepted by `list` and `revoke`. |

### `careless-tunnel generate-token`

Prints a new high-entropy (256-bit) tunnel token. Takes no options.

### Environment variables

| Variable | Used by | Meaning |
| --- | --- | --- |
| `CARELESS_TUNNEL_TOKEN` | all roles, `invite` | The shared tunnel token (32 bytes or longer). |
| `CARELESS_TUNNEL_ADMIN_URL` | `invite` | Default `--admin-url`. |
| `RUST_LOG` | all roles | Log filter, for example `careless_tunnel=debug`. |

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
> [security.md](security.md#domain-routing-is-per-connection).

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
to loopback and never sees the token. See [client-ui.md](client-ui.md).

Allocation is atomic across a request (covering both ports and domains). If any
requested bind or domain claim fails, the server releases everything from that
handshake and sends a signed error to the client. TCP listeners use
`SO_REUSEADDR`; public UDP sockets remain exclusive.

## Run as systemd services

`install.sh` generates the server and owner units automatically. If you want to
manage them by hand, replace the hostnames, addresses, ports, and MAC address
before installing each unit.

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

Install this unit on a different machine that stays online in the owner's LAN
(`install.sh` does not install the monitor role; it can remove it with
`--role monitor --uninstall` or `--purge`):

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

More detail: [wake-and-power.md](wake-and-power.md).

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

A summary; the full model is in [security.md](security.md).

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
- Invite URLs carry no secret: `GET /_ct/bootstrap.sh` and
  `GET /_ct/bootstrap.ps1` serve the same static installer for every invite. The
  256-bit single-use code travels only in the `X-Careless-Invite` header of one
  `POST /_ct/redeem`, which burns it. The server stores only the code's SHA-256,
  compares digests in constant time, keeps at most 64 pending invites, and
  answers every miss with the same `404`. The admin API is loopback-only and
  requires either a `CT-HMAC` signature (used by the CLI; responses are signed
  too) or `Bearer <tunnel token>`; the invite listener has no admin routes. See
  [invites.md](invites.md).

The single token grants access to every mapping on that server process. Use a
different server instance and token when tenants should not trust one another.

## Protocol behavior

A summary; frame layouts and limits are in [protocol.md](protocol.md).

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

## Troubleshooting

- Server status and logs: `sudo systemctl status careless-tunnel-server` and
  `sudo journalctl -u careless-tunnel-server -f`.
- Linux owner status and logs: `sudo systemctl status careless-tunnel-owner` and
  `sudo journalctl -u careless-tunnel-owner -f`. Device installers print the
  matching status and log commands for macOS and Windows.
- Set `RUST_LOG=careless_tunnel=debug` for per-flow diagnostic logs. Payloads
  and tokens are not included in logs.

## Current limits

- There is no version negotiation. A newer server still accepts v0.3.0 clients
  (Init version 2), but a newer client needs a newer server: update the server
  first. See [protocol versions](protocol.md).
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
