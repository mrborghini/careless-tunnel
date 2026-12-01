# Client invites

`careless-tunnel invite` onboards an owner device in one command. The server
mints a one-time, expiring URL; fetching it returns an install script for
Linux, macOS or Windows that downloads a verified release, stores the tunnel
token in a private file and starts the owner as a service. Install steps live
in the [root README](../README.md#adding-client-devices-in-one-command-careless-tunnel-invite);
this page covers how it works and what it protects.

All of it lives in `invite.rs` (validation, the store, rendering), `invite/server.rs`
(the two HTTP listeners), `invite/client.rs` (the CLI side) and the two script
templates `invite/unix.sh` and `invite/windows.ps1`.

## Two listeners, two jobs

`serve` gains three optional flags:

| Flag | Serves | Exposure |
| --- | --- | --- |
| `--status-bind 127.0.0.1:9001` | `GET /status`, `POST /admin/invites`, `GET /admin/invites`, `DELETE /admin/invites/{id}` | must be loopback; startup fails otherwise |
| `--invite-bind 127.0.0.1:9002` | only `GET /_ct/install/{token}` and `GET /_ct/install/{token}.ps1` | meant to sit behind an HTTPS reverse proxy; requires `--status-bind` |
| `--invite-public-url https://host` | nothing; the default base URL for links | plaintext `http://` on a non-loopback host needs `--allow-insecure-http-invite` |

The admin routes are never mounted on the invite listener, so exposing the
invite endpoint to the internet exposes nothing else. Both listeners admit at
most 64 connections at a time, close every connection after 30 seconds, limit
admin request bodies to 16 KiB, and stop with the server's cancellation token
(after a 2 second drain).

Every admin request needs `Authorization: Bearer <tunnel token>`. The server
compares the SHA-256 of the presented value with the SHA-256 of its token in
constant time. Requests carrying an `Origin` header are refused, so a web page
cannot drive the API from a browser, and every response carries
`Cache-Control: no-store`, `X-Content-Type-Options: nosniff` and
`Referrer-Policy: no-referrer`.

## Life of an invite

1. `sudo careless-tunnel invite --expose "..."` validates every argument
   locally, reads the token (from `--token-file`, `CARELESS_TUNNEL_TOKEN`, or
   `/etc/careless-tunnel/tunnel.env`) and `POST`s the request to the admin API
   over loopback with a tiny built-in HTTP/1.1 client.
2. The server validates the request again, derives the tunnel address from the
   public URL's host and its own QUIC port when `--server` is absent, and
   renders both scripts once as a dry run, so an invite that is later burned can
   never fail to render.
3. It draws 32 bytes from the CSPRNG, encodes them as a 43 character base64url
   token, and stores only the token's SHA-256 next to the validated spec, a 128
   bit hex id and the expiry. At most 64 invites may be pending; expired
   entries are purged on every read and write. The response is the only place
   the token ever appears.
4. The CLI prints the `curl ... | sudo bash` and `irm ... | iex` commands, the
   id and the expiry.
5. The device fetches the link. The handler hashes the presented token, takes
   the store lock, purges expired entries, compares the digest against every
   pending entry without stopping early, removes the match, and releases the
   lock before rendering. Two concurrent fetches can therefore never both win,
   and fetching either flavour burns the invite for both.
6. Anything else gets the same `404` with the same body and headers: unknown,
   malformed, used, expired or revoked tokens, other paths, other methods.
   `HEAD` requests and known link-preview crawlers (Slack, Discord, Telegram,
   WhatsApp and similar) also get that `404` without consuming anything, so
   pasting a link into a chat does not burn it.

`invite list` shows ids, specs and remaining lifetime, never a token or a
digest. `invite revoke <id>` deletes a pending invite. Pending invites are kept
in memory only and disappear when the server restarts.

## Offline mode

`--stdout` and `--out <path>` render the script on the machine running the CLI
with no HTTP involved. `--os unix|windows` picks the flavour (default `unix`),
`--server` (or `--public-url`) is required, and `--ttl` does not apply because
a file cannot expire. `--out` creates the file exclusively with mode `0600` and
refuses to overwrite anything.

## What the scripts do

Both scripts are templates with six single-quoted placeholders: server, expose
list, target IP, repository, version and token. Rendering substitutes them in a
single pass, so substituted text is never rescanned, and refuses any value
outside `A-Z a-z 0-9 . _ ~ + / = : @ , - [ ]` and space. Before that, each value
has passed its own validator:

| Value | Rule |
| --- | --- |
| server | `host[:port]`, `ipv4[:port]` or `[ipv6][:port]`; canonical `host:port` |
| expose | every item through the owner's own spec parser; `ip:` and `token:` refused; canonical lower case |
| target IP | `IpAddr` |
| repository | `owner/name` from `A-Z a-z 0-9 . _ -`, never `.` or `..` |
| version | `latest` or `vMAJOR.MINOR.PATCH[-suffix]`, the same rule as `install.sh` |
| token | 32 to 4096 bytes of `A-Z a-z 0-9 . _ ~ + / = : @ , -`, the same rule as `install.sh` |

None of those alphabets contain a quote, backslash, `$`, backtick or control
character, so a value cannot leave its quotes in either shell. The scripts check
every value again before using it, which also catches a script that was edited
in transit.

**Linux and macOS** (`/_ct/install/<token>`, `text/x-shellscript`) is one bash
script that runs only from a `main` call on its last line, so a truncated
download does nothing. It detects `Linux` or `Darwin` and `x86_64` or
`aarch64`/`arm64` (preferring the native build under Rosetta), resolves
`latest` to exactly one tag through the release's `SHA256SUMS` and checks that
the tag's manifest is byte-identical, verifies the archive with `sha256sum` or
`shasum -a 256`, lists every member and refuses absolute paths, `..`,
duplicates, links and unexpected members, then streams only the binary out of
the archive. With `umask 077` it writes `CARELESS_TUNNEL_TOKEN=<token>` to a
`0600` file through a temp file and a rename.

- On Linux it requires root, installs the same hardened
  `careless-tunnel-owner.service` that `install.sh` writes (`User=careless-tunnel`,
  `EnvironmentFile=`, `NoNewPrivileges`, `ProtectSystem=strict`), and runs
  `daemon-reload`, `enable --now`, `restart` and `is-active`. It refuses to
  replace a different token on a host that also runs a careless-tunnel server.
- On macOS it installs a LaunchDaemon as root or a LaunchAgent otherwise. The
  plist runs a `0700` `run-owner.sh` that reads the token line with `read`
  (never `.`/`source`, so nothing in it is evaluated), exports
  `CARELESS_TUNNEL_TOKEN` and `exec`s the owner. It loads the job with
  `launchctl bootout` / `bootstrap` (trying `gui/<uid>` then `user/<uid>`) and
  falls back to `launchctl load -w` on older systems.

**Windows** (`/_ct/install/<token>.ps1`, `text/plain`) is one script block for
Windows PowerShell 5.1 and PowerShell 7. It never calls `exit`, which would
close the console it was `iex`'d into, and none of its variables leak into the
calling session. It enables TLS 1.2, resolves the tag the same way, verifies the
zip with `Get-FileHash -Algorithm SHA256`, refuses rooted, `..`, backslash,
duplicate, symbolic link and unexpected entries, checks the extracted size and
the `MZ` header, and installs into `%LOCALAPPDATA%\careless-tunnel` (or
`%ProgramFiles%\careless-tunnel` as Administrator). `tunnel.token` is created
empty, reduced with `icacls /inheritance:r` to the current user, SYSTEM and
Administrators (checked again with `Get-Acl`), and only then filled.
`run-owner.ps1` reads it into `$env:CARELESS_TUNNEL_TOKEN` and restarts the owner
whenever it exits; the `CarelessTunnelOwner` scheduled task runs that wrapper at
logon (or at startup as SYSTEM) with unlimited run time and restart on failure,
and its arguments contain only the wrapper's path.

## Threat model

What this protects:

- **Guessing or probing links.** Tokens carry 256 bits. Lookups compare SHA-256
  digests in constant time across every pending invite, and every failure looks
  the same, so there is no oracle for partial matches, used links or revoked
  ones.
- **Replay.** A link works once. The second fetch, for either flavour, is a
  `404`, so a link that leaked after use is worthless.
- **Lingering links.** Links expire after 1 minute to 24 hours (15 minutes by
  default) and can be revoked early.
- **Script injection.** Every interpolated value is allowlisted three times
  (creation, rendering, the script itself) and only ever placed in single
  quotes.
- **Token exposure on the device.** The token never appears in argv, a unit, a
  plist or a task definition, and its file is readable only by the service's
  account and administrators.
- **Tampered downloads.** Archives are verified against the release
  `SHA256SUMS` and inspected before anything is extracted.
- **Admin API abuse.** It listens on loopback only, needs the tunnel token, and
  refuses browser requests.

What it does not protect:

- **Whoever runs the link gets the shared token.** A completed invite is
  equivalent to a manually installed owner: that device can claim any port or
  hostname on the server. Removing a device that already installed means
  rotating the token and re-inviting the others.
- **The link travels through whatever channel you send it over.** Anyone who
  reads it before the intended device fetches it can use it instead. Keep the
  TTL short, share it privately, and check `invite list`: a link that
  disappeared without the device installing was used by someone else.
- **Plaintext HTTP.** With `--allow-insecure-http(-invite)` the link and the
  script, including the token, cross the network unencrypted. The defaults
  refuse it for anything but loopback.
- **The reverse proxy.** It sees the link and the script. `install.sh`
  disables Nginx buffering, caching and access logging for `/_ct/install/`;
  Caddy keeps no access log unless you configure one. Check any other proxy.
- **`curl | bash` itself.** The device trusts the server's HTTPS certificate and
  the release on GitHub. The scripts verify the release archive, not the
  script they arrived in.
