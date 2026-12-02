# careless-tunnel internals

These pages explain how the code is put together. The step-by-step Quick Start
lives in the [root README](../README.md). Every install option, command-line
flag, systemd unit and firewall rule is in [reference.md](reference.md), and
testing and releases are in [development.md](development.md).

## Where to start

Read them in this order the first time. Each page assumes the ones above it.

| Page | What it covers |
| --- | --- |
| [reference.md](reference.md) | Operator reference: install.sh, invites, every CLI flag, manual setup, systemd units, domain routing, Wake-on-LAN, idle poweroff |
| [development.md](development.md) | Test fixtures, local quality gates and the automated release workflow |
| [architecture.md](architecture.md) | The three roles, what every source file is for, the task and locking model |
| [protocol.md](protocol.md) | Frame layouts on the wire, message catalogue, every hard limit in one table |
| [security.md](security.md) | What the token protects, how the handshake binds to the TLS session, the key schedule |
| [invites.md](invites.md) | One-command client onboarding: the signed admin API, static bootstraps and one-time invite codes, the generated scripts, the threat model |
| [wake-and-power.md](wake-and-power.md) | Standby, Wake-on-LAN, idle poweroff and the inhibitor API |
| [client-ui.md](client-ui.md) | The owner's local web dashboard, hot reload, the config file and its hardening |

If you only want the shape of the thing, the topology and module map diagrams in
[architecture.md](architecture.md) cover it in about a minute.

## Diagrams

All eight diagrams live in [diagrams/](diagrams). They are hand written SVG with
no build step, so editing one means editing the file.

| File | Shows |
| --- | --- |
| [topology.svg](diagrams/topology.svg) | How the three roles sit relative to the internet and the LAN |
| [module-map.svg](diagrams/module-map.svg) | The eleven source files grouped by layer |
| [mapping-lifecycle.svg](diagrams/mapping-lifecycle.svg) | The states a public port mapping moves through |
| [handshake-auth.svg](diagrams/handshake-auth.svg) | The authenticated handshake, including the reject path |
| [tcp-data-path.svg](diagrams/tcp-data-path.svg) | One public TCP connection, end to end |
| [udp-data-path.svg](diagrams/udp-data-path.svg) | Associations, fragmentation and reassembly |
| [wake-on-lan.svg](diagrams/wake-on-lan.svg) | A connection arriving while the owner is powered off |
| [idle-poweroff.svg](diagrams/idle-poweroff.svg) | Every gate between an idle timer and an actual poweroff |

## Conventions in these pages

Code references use the `file.rs` name, with a line number only where the exact
position matters. Line numbers drift, symbol names do not, so most references
name a function or a type instead.
