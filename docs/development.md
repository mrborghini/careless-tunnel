# Development

Building, testing and releasing careless-tunnel. For building a binary to run,
see [Build from source](reference.md#build-from-source).

## Test fixtures

The repository includes isolated echo and probe tools for exercising a tunnel by
hand. They are examples rather than part of the test suite:

```bash
cargo run --example echo -- --bind 127.0.0.1:19001
cargo run --example probe -- tcp 127.0.0.1:19001 hello
cargo run --example probe -- udp 127.0.0.1:19001 hello
```

A Wake-on-LAN capture fixture validates magic packets without waking a machine;
see [Wake-on-LAN standby](reference.md#wake-on-lan-standby).

## Quality gates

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
