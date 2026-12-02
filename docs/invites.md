# Client invites

`careless-tunnel invite` onboards an owner device in one command. The server
mints a one-time, expiring invite code; the device runs a static installer that
redeems the code for the tunnel token, downloads a verified release, stores the
token in a private file and starts the owner as a service. Install steps live
in the [root README](../README.md) and the
[reference](reference.md#client-invites-careless-tunnel-invite); this page
covers how it works and what it protects.

All of it lives in `invite.rs` (validation, the store, rendering, the printed
commands), `invite/server.rs` (the two HTTP listeners), `invite/auth.rs` (admin
request signing), `invite/client.rs` (the CLI side) and the two script
templates `invite/unix.sh` and `invite/windows.ps1`.

## Two listeners, two jobs

`serve` gains four optional flags:

| Flag | Serves | Exposure |
| --- | --- | --- |
| `--status-bind 127.0.0.1:9001` | `GET /status`, `POST /admin/invites`, `GET /admin/invites`, `DELETE /admin/invites/{id}` | must be loopback; startup fails otherwise |
| `--invite-bind 127.0.0.1:9002` | only `GET /_ct/bootstrap.sh`, `GET /_ct/bootstrap.ps1` and `POST /_ct/redeem` | must be loopback behind an HTTPS reverse proxy; requires `--status-bind` |
| `--invite-public-url https://host` | nothing; the default base URL for invite commands | plaintext `http://` on a non-loopback host needs `--allow-insecure-http-invite` |
| `--allow-insecure-http-invite` | nothing | also required for a non-loopback `--invite-bind` (plaintext on purpose) |

The admin routes are never mounted on the invite listener, so publishing the
invite endpoint exposes nothing else. Both listeners admit at most 64
connections at a time, close every connection after 30 seconds, limit request
bodies (16 KiB admin, 1 KiB invite), and stop with the server's cancellation
token (after a 2 second drain). On Windows every listener is bound with
`SO_EXCLUSIVEADDRUSE` (and never `SO_REUSEADDR`), so no other local process can
bind the same address and intercept its traffic.

### Admin authentication

The admin API answers only requests whose single `Host` header is a loopback
name or address with the listener's own port (so a DNS-rebinding page cannot
reach it) and that carry no `Origin` header (so a browser cannot drive it); this
applies to `/status` too. Every `/admin/*` request needs exactly one
`Authorization` header:

- `CT-HMAC ts=…,nonce=…,mac=…`, which is what `careless-tunnel invite` sends.
  The key is `HMAC-SHA256(tunnel token, "careless-tunnel admin api v1")`; the
  MAC covers the method, path, timestamp, nonce and body digest; timestamps
  older or newer than 2 minutes and reused nonces are refused. The server signs
  its response (`X-CT-Response-Auth`, binding the nonce, status and body), and
  the CLI shows nothing from a response without a valid signature. The tunnel
  token itself never crosses the socket, so a program squatting on the admin
  port (when the server is down, or bound first by another local user) learns
  nothing and cannot feed the CLI a forged install command.
- `Bearer <tunnel token>`, for scripts and `curl`. The server compares SHA-256
  digests in constant time.

Every response carries `Cache-Control: no-store`, `X-Content-Type-Options:
nosniff` and `Referrer-Policy: no-referrer`. Error messages never echo the
submitted values.

## Life of an invite

1. `sudo careless-tunnel invite --expose "..."` validates every argument
   locally, reads the token (from `--token-file`, `CARELESS_TUNNEL_TOKEN`, or
   `/etc/careless-tunnel/tunnel.env`) and sends a signed `POST` to the admin API
   over loopback with a tiny built-in HTTP/1.1 client.
2. The server validates the request again, derives the tunnel address from the
   public URL's host and its own QUIC port when `--server` is absent, and checks
   that the token and settings can be rendered.
3. It draws 32 bytes from the CSPRNG, encodes them as a 43 character base64url
   code, and stores only the code's SHA-256 next to the validated spec, a 128
   bit hex id and the expiry. At most 64 invites may be pending; expired
   entries are purged on every read and write. The signed response is the only
   place the code ever appears.
4. The CLI verifies the response signature, validates every field again (id,
   code, server, expose list, public URL, lifetime) and builds the commands
   itself:

   ```bash
   curl -fsSL --proto '=https' --proto-redir '=https' https://dnd.example.com/_ct/bootstrap.sh | sudo bash -s -- https://dnd.example.com <code>
   ```

   ```powershell
   & ([scriptblock]::Create((irm -MaximumRedirection 0 'https://dnd.example.com/_ct/bootstrap.ps1'))) 'https://dnd.example.com' '<code>'
   ```

   (A loopback `http://` URL uses `curl -fsSL --max-redirs 0`; a plaintext
   non-loopback URL adds `--allow-insecure-http` / `-AllowInsecureHttp`.)
5. The device downloads the bootstrap. It is the same static, secret-free file
   for every invite, so link previews, prefetchers, proxies and `HEAD` requests
   can fetch it as often as they like without using anything up.
6. The bootstrap checks the platform and privileges first (a wrong account or OS
   never uses up the code), then sends exactly one `POST /_ct/redeem` with the
   code in the `X-Careless-Invite` header (never in a URL), redirects disabled
   and HTTPS required. The handler hashes the code, takes the store lock,
   purges expired entries, compares the digest against every pending entry
   without stopping early, removes the match and releases the lock, so two
   concurrent redemptions can never both win. The answer is compact JSON:
   `{"tunnel_token", "server", "expose", "target_ip", "repo", "version"}` with
   `Cache-Control: no-store`.
7. Anything else gets the same `404` with the same body and headers: unknown,
   malformed, used, expired or revoked codes, a missing or repeated header, a
   request carrying `Origin`, other paths, other methods.

`invite list` shows ids, specs and remaining lifetime, never a code or a
digest. `invite revoke <id>` deletes a pending invite. Pending invites are kept
in memory only and disappear when the server restarts.

## Offline mode

`--stdout` and `--out <path>` render a self-contained script on the machine
running the CLI with no HTTP involved; the token and settings are embedded in
it. `--os unix|windows` picks the flavour (default `unix`), `--server` (or
`--public-url`) is required, and `--ttl` does not apply because a file cannot
expire. `--out` creates the file exclusively and restricts it before anything
is written: mode `0600` on Unix, and on Windows a protected ACL for the current
user, SYSTEM and Administrators only. It refuses to overwrite anything and
prints the run command with the path quoted for the shell. Prefer `--out` with a
path in a private directory over `--stdout > file`, which creates the file with
your umask. On Windows, script block logging (when enabled by policy) records
the text of every script that runs, so an offline `.ps1` can leave the token in
the event log; the invite flow avoids that because its bootstrap contains no
secret.

## What the scripts do

Both scripts are templates with seven single-quoted placeholders: source
(`redeem` for the bootstrap, `embedded` offline), server, expose list, target
IP, repository, version and token. The bootstrap is rendered with all values
empty and receives them from the redemption instead. Rendering substitutes in a
single pass, so substituted text is never rescanned, normalises CRLF line
endings to LF (so a Windows checkout still serves a valid bash script), and
refuses any value outside `A-Z a-z 0-9 . _ ~ + / = : @ , - [ ]` and space.
Before that, each value has passed its own validator:

| Value | Rule |
| --- | --- |
| server | `host[:port]`, `ipv4[:port]` or `[ipv6][:port]`; canonical `host:port` |
| expose | every item through the owner's own spec parser; `ip:` and `token:` refused; canonical lower case |
| target IP | `IpAddr` |
| repository | `owner/name` from `A-Z a-z 0-9 . _ -`, never `.` or `..` |
| version | `latest` or `vMAJOR.MINOR.PATCH[-suffix]`, the same rule as `install.sh`; releases older than v0.3.0 are refused because the owner needs `--config` |
| token | 32 to 4096 bytes of `A-Z a-z 0-9 . _ ~ + / = : @ , -`, the same rule as `install.sh` |

None of those alphabets contain a quote, backslash, `$`, backtick or control
character, so a value cannot leave its quotes in either shell. The scripts check
every value again before using it, whether it was embedded or redeemed, which
also catches a script that was edited in transit.

**Linux and macOS** (`/_ct/bootstrap.sh`, `text/x-shellscript`) is one bash
script that runs only from a `main` call on its last line, so a truncated
download does nothing. It detects `Linux` or `Darwin` and `x86_64` or
`aarch64`/`arm64` (preferring the native build under Rosetta), redeems the code
(curl reads the header from a `0600` config file in a private temp directory, so
the code never reaches an argv), resolves `latest` to exactly one tag through
the release's `SHA256SUMS` and checks that the tag's manifest is
byte-identical, verifies the archive with `sha256sum` or `shasum -a 256`, lists
at most 16 members (more are refused) and refuses absolute paths, `..`, duplicates, links, devices
and unexpected members, then streams only the binary out of the archive with a
size cap. Downloads use HTTPS for every hop and are size-capped too. With
`umask 077` it writes `CARELESS_TUNNEL_TOKEN=<token>` to a `0600` file through
a temp file that gets its final owner before the rename.

- On Linux it requires root, installs the same hardened
  `careless-tunnel-owner.service` that `install.sh` writes (`User=careless-tunnel`,
  `EnvironmentFile=`, `NoNewPrivileges`, `ProtectSystem=strict`), and runs
  `daemon-reload`, `enable --now`, `restart` and `is-active`. `tunnel.env` is
  `0600 root:root`. The seeded `mappings.json` is owned by the service user
  before it appears (systemd older than v247 does not re-own existing
  `StateDirectory=` contents). It refuses to replace a different token on a
  host that also runs a careless-tunnel server or monitor, and its uninstall
  hint then keeps the shared binary and `/etc/careless-tunnel`.
- On macOS it installs a LaunchDaemon as root or a LaunchAgent otherwise. As
  root the binary goes into `/Library/Application Support/careless-tunnel/bin`
  and every directory from `/` down to it must be root-owned, not group or
  world writable and no symlink (a Homebrew-owned `/usr/local/bin` would let
  another user swap a binary that runs as root). The plist runs a `0700`
  `run-owner.sh` that reads the token line with `read` (never `.`/`source`, so
  nothing in it is evaluated), exports `CARELESS_TUNNEL_TOKEN` and `exec`s the
  owner. It loads the job with `launchctl bootout` / `bootstrap` (trying
  `gui/<uid>` then `user/<uid>`) and falls back to `launchctl load -w` on older
  systems.

**Windows** (`/_ct/bootstrap.ps1`, `text/plain`) is one script block for
Windows PowerShell 5.1 and PowerShell 7 that takes `-BaseUrl`, `-Code` and
`-AllowInsecureHttp` as parameters, so the code is never part of any script
text that script block logging could record. It never calls `exit`, which would
close the console it runs in, and none of its variables leak into the calling
session. It enables TLS 1.2 and uses one `HttpClient` with automatic redirects
off: redemption may not redirect at all, and release downloads follow at most
10 redirects by hand, each of which must be HTTPS, with sizes capped. It parses
the redemption with a regular expression rather than `ConvertFrom-Json`, so
module logging never sees the token as a parameter. It resolves the tag the same
way, verifies the zip with `Get-FileHash -Algorithm SHA256`, refuses rooted,
`..`, backslash, duplicate, link, reparse-point and unexpected entries (and
needs .NET 4.7.2+ to read entry types), checks the extracted size and the `MZ`
header, and installs into `%LOCALAPPDATA%\careless-tunnel` (or
`%ProgramFiles%\careless-tunnel` as Administrator). Every new file is staged
next to its final path first; `tunnel.token` is created empty, reduced with
`icacls /inheritance:r` to the current user, SYSTEM and Administrators (checked
again with `Get-Acl`), and only then filled. Only then is the old owner
stopped, its files moved aside and the new ones moved in; the scheduled task is
replaced in place with `Register-ScheduledTask -Force`. If anything fails after
that point, the previous files and the previous task (exported as XML) are
restored. `run-owner.ps1` reads the token into `$env:CARELESS_TUNNEL_TOKEN` and
restarts the owner whenever it exits; the `CarelessTunnelOwner` scheduled task
runs that wrapper at logon (or at startup as SYSTEM) with unlimited run time and
restart on failure, and its arguments contain only the wrapper's path.

**The dashboard banner.** The owner writes `dashboard.url` next to
`mappings.json` once its dashboard listens (or `headless` when it runs
without one). Every installer deletes a stale report before starting the owner,
waits up to `CARELESS_DASHBOARD_WAIT_SECS` (default 15) for a loopback
`http://` URL or `headless`, and prints only what was reported: the URL, a
"dashboard did not start" banner with the log command, or a note that the
dashboard has not confirmed it is up yet.

## Threat model

What this protects:

- **Guessing or probing codes.** Codes carry 256 bits. Lookups compare SHA-256
  digests in constant time across every pending invite, and every failure looks
  the same, so there is no oracle for partial matches, used codes or revoked
  ones.
- **Replay.** A code works once. The second redemption is a `404`, so a code
  that leaked after use is worthless.
- **Link previews and URL logs.** The URLs carry no secret: previews and
  prefetchers only ever see the static bootstrap, and proxies or browser
  history never record the code.
- **Lingering invites.** Codes expire after 1 minute to 24 hours (15 minutes by
  default) and can be revoked early.
- **Script injection.** Every value is allowlisted at creation, at rendering or
  redemption, and in the script itself, and only ever placed in single quotes
  or handled as data.
- **Token exposure on the device.** The token never appears in argv, a unit, a
  plist or a task definition, and its file is readable only by the service's
  account and administrators.
- **Tampered downloads.** Archives are verified against the release
  `SHA256SUMS` and inspected before anything is extracted.
- **Admin API abuse.** It listens on loopback only, checks `Host`, refuses
  browser requests and needs proof of the tunnel token; the CLI never sends the
  token itself and ignores unsigned answers.

What it does not protect:

- **Whoever redeems the code gets the shared token.** A completed invite is
  equivalent to a manually installed owner: that device can claim any port or
  hostname on the server. Removing a device that already installed means
  rotating the token and re-inviting the others.
- **The command travels through whatever channel you send it over.** Anyone
  who reads it before the intended device runs it can redeem the code instead.
  Keep the TTL short, share it privately, and check `invite list`: an invite
  that disappeared without the device installing was used by someone else.
- **Plaintext HTTP.** With `--allow-insecure-http(-invite)` the code and the
  redeemed token cross the network unencrypted. The defaults refuse it for
  anything but loopback.
- **The reverse proxy.** It terminates TLS and sees the redemption. `install.sh`
  routes `/_ct/` to `--invite-bind` with Nginx buffering, caching and access
  logging disabled; Caddy keeps no access log unless you configure one. Check
  any other proxy.
- **`curl | bash` itself.** The device trusts the server's HTTPS certificate and
  the release on GitHub. The scripts verify the release archive, not the
  bootstrap they arrived in.
