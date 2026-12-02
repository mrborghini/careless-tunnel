# Wake-on-LAN and idle poweroff

These two features work together. The monitor is what makes powering the owner
off safe, because it keeps the public ports reserved and can bring the machine
back when someone actually wants it.

Both are optional. Without a monitor you get a plain tunnel, and without
`--poweroff-after` the owner never shuts itself down.

## Sharing a mapping

An owner and a monitor may claim the same protocol and port at the same time. The
public socket is created by whichever arrives first and is closed only when both
are gone. Only one owner and one monitor may hold a given mapping, so a second
owner for the same port is refused with `AddrInUse` and a second monitor with
`MonitorConflict`.

That is what lets the owner disappear without the public port dying. From the
outside the port stays open the whole time.

## Waking on TCP

![Wake-on-LAN standby](diagrams/wake-on-lan.svg)

When a public TCP connection arrives and there is no live owner, the server takes
a standby permit, capped at 64 held connections per mapping, and then decides
whether this connection should wake anything.

`--trigger-on data` is the default and the one to use for most things. The server
peeks at the socket without consuming anything and waits up to 10 seconds for the
first payload byte. Port scanners, health checks and connections that open and
immediately close never produce a byte, so they never wake the machine.

`--trigger-on connect` fires as soon as the TCP handshake completes. Use it for
protocols where the server speaks first, since in that case waiting for a client
byte would deadlock.

After the trigger, the server sends `WakeRequest` to the monitor and holds the
original connection open for up to `--wake-timeout`. If the owner reconnects in
time, the held connection is forwarded as though nothing happened, and the client
sees a slow connect rather than a failure. If the timeout expires first, the
connection is dropped and the permit is released.

There is one extra case worth knowing. If the owner is marked as pending
poweroff, a new connection waits 15 seconds first, which gives an owner that is
still shutting down time to finish before the wake path starts.

## Waking on UDP

UDP has no handshake to peek at, so the first datagram triggers a wake
immediately. There is no data mode equivalent.

While the owner is away, datagrams are buffered per mapping up to 256 datagrams
or 1 MiB, whichever comes first, and the oldest are dropped to make room. When
the owner attaches, `flush_buffered_udp` replays them in order and skips anything
older than the wake timeout, so a client does not receive a burst of stale
packets minutes later.

## One wake at a time

Ten connections arriving at once should produce one wake attempt, not ten.
`MonitorHandle::trigger` treats the wake timeout as a cooldown: if an attempt
happened more recently than that, it returns the previous attempt id without
sending anything.

If the monitor reports `WakeFailed` for the most recent attempt, the cooldown is
cleared, so a failure does not lock out retries for the whole timeout.

## The magic packet

`magic_packet` builds the standard 102 byte frame: six `0xff` bytes followed by
the target MAC repeated sixteen times. The monitor sends it three times, 250 ms
apart, from a UDP socket with broadcast enabled.

Three settings control where it goes, and they are separate from the tunnel
ports:

- `--mac` identifies the machine to wake. A magic packet carries the MAC, not an
  IP, which is why the sleeping machine needs no address.
- `--wol-destination` is the IPv4 address and UDP port to send to, usually the
  subnet broadcast address on port 9 or 7.
- `--wol-bind` picks the local IPv4 interface to send from. It has no port
  because the source port is ephemeral. It matters on multihomed hosts, where the
  default route would otherwise send the packet out of the wrong interface.

Whether the machine actually wakes depends on the NIC, the firmware, the
operating system and whether the switch still has the address in its table. The
`wol_capture` example receives and validates packets without waking anything,
which is the cheap way to confirm the packet is well formed before debugging
hardware.

## Idle poweroff

![Idle poweroff](diagrams/idle-poweroff.svg)

Opt in with `--poweroff-after`, which also enables the inhibitor API. The
recommended value is 30 minutes.

Activity is tracked by `Activity`. A TCP connection counts as active for its
entire lifetime through an `ActivityGuard`, so a long idle SSH session keeps the
machine up. TCP payload bytes and UDP datagrams in either direction reset the
idle timer.

The manager loop ticks once a second and checks four things before it does
anything: whether a deferral is still in effect, whether any TCP flow is open,
whether the idle timer has actually reached the threshold, and whether any
inhibitor lease exists. Any one of them means keep running.

When all four pass, the owner asks permission. It sends `PreparePowerOff` and
waits up to 5 seconds for an answer.

The server answers by checking one thing: does every mapping this owner holds
also have an online monitor? If any mapping is uncovered, powering off would take
the port down with it, so the server replies `PowerOffDeferred` and the owner
waits 60 seconds before asking again. If all mappings are covered, the server
marks the owner as pending, stops handing it new connections, and replies
`PowerOffApproved`.

The owner then runs the same eligibility check again, because the round trip took
time and something may have arrived. It is the same test as before, all three
parts of it: no open TCP flow, the idle timer still past the threshold, no
inhibitor lease. If any part now fails, the owner sends `PowerOffFailed` and
carries on. If not, it runs the poweroff command.

The pending mark on the server expires after 30 seconds. If the owner is still
there after that, it goes back to serving traffic normally, so a failed poweroff
cannot strand a mapping.

## The poweroff command

No shell is involved and no argument comes from configuration. The command is
fixed per platform and resolved at startup, not at the moment of use, so a
missing `systemctl` is a startup error rather than a surprise 30 minutes later.

| Platform | Command |
| --- | --- |
| Linux | `/usr/bin/systemctl poweroff`, or `/bin/systemctl` |
| macOS | `/sbin/shutdown -h now` |
| Windows | `%SystemRoot%\System32\shutdown.exe /s /t 0 ...` |

On Unix the binary must exist and be owned by root, checked before the API even
starts listening. Grant the service account exactly the permission needed for
that one operation and nothing more.

## Inhibitor API

HTTP on a loopback address only, enabled together with `--poweroff-after`. A non
loopback bind address is refused. There is no authentication, because reaching it
already means local access, but requests carrying a browser `Origin` header are
rejected on mutations so a web page cannot drive it through a user's browser.

Because the API trusts local callers, tunneled traffic must never reach it. With
`--poweroff-after`, a mapping whose local target is the `--inhibit-api` port on
a loopback or unspecified address is refused at startup, when loading
`--config`, and on every dashboard edit. The owner also refuses such a forwarded
TCP connection at connect time. `--inhibit-api` and `--ui-bind` cannot share an
address.

The API belongs to the current owner session. It starts before the session
forwards any traffic. When the session ends (disconnect, shutdown, or a
dashboard edit that renegotiates the mappings), the owner stops it and waits
until its socket is closed. In-flight requests get up to 2 seconds. So the next
session can bind the same address right away. Leases are kept per session, so a
renegotiation clears them; clients should renew leases well before they expire,
as the examples below do.

Read the current state:

```bash
curl --fail http://127.0.0.1:9909/v1/power
```

Take a lease, renew it, release it:

```bash
lease_id=$(
  curl --fail --silent \
    -H 'Content-Type: application/json' \
    -d '{"ttl_seconds":600,"reason":"backup in progress"}' \
    http://127.0.0.1:9909/v1/power/inhibitors | jq -r .id
)

curl --fail -X PUT \
  -H 'Content-Type: application/json' \
  -d '{"ttl_seconds":600,"reason":"backup still running"}' \
  "http://127.0.0.1:9909/v1/power/inhibitors/$lease_id"

curl --fail -X DELETE "http://127.0.0.1:9909/v1/power/inhibitors/$lease_id"
```

| Endpoint | Method | Behaviour |
| --- | --- | --- |
| `/v1/power` | GET | current state, idle seconds, active flows, leases |
| `/v1/power/inhibitors` | POST | create a lease, returns id and expiry |
| `/v1/power/inhibitors/{id}` | PUT | renew, replacing the reason and the TTL |
| `/v1/power/inhibitors/{id}` | DELETE | release |

Leases run from 1 second to 24 hours and at most 128 exist at once. Reasons are
capped at 128 bytes. Unknown JSON fields are rejected rather than ignored, so a
typo in a field name fails loudly.

Leases expire on their own, so a client that dies does not block poweroff
forever. When the last lease goes away, whether released or expired, the idle
timer restarts from zero. Releasing a lease after a long quiet period does not
trigger an immediate shutdown.
