use assert_cmd::Command;
use predicates::prelude::*;

fn command() -> Command {
    let mut command = Command::new(assert_cmd::cargo::cargo_bin!("careless-tunnel"));
    command.env_remove("CARELESS_TUNNEL_TOKEN");
    command
}

#[test]
fn generated_token_is_url_safe_and_256_bits() {
    command()
        .arg("generate-token")
        .assert()
        .success()
        .stdout(predicate::str::is_match("^[A-Za-z0-9_-]{43}\\n$").unwrap());
}

#[test]
fn owner_requires_a_strong_token() {
    command()
        .args([
            "tcp:25565",
            "ip:127.0.0.1",
            "token:short",
            "--server",
            "127.0.0.1",
        ])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains(
            "token must contain at least 32 bytes",
        ));
}

/// Reaching the token error proves spec validation accepted an owner invocation
/// without `ip:`; it previously failed with "owner mode requires ip:<address>".
#[test]
fn owner_may_omit_the_target_ip() {
    command()
        .args(["tcp:25565", "token:short", "--server", "127.0.0.1"])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains(
            "token must contain at least 32 bytes",
        ));
}

#[test]
fn duplicate_mapping_is_rejected_before_network_access() {
    command()
        .args([
            "tcp:25565",
            "tcp:25565",
            "ip:127.0.0.1",
            "token:0123456789abcdef0123456789abcdef",
            "--server",
            "127.0.0.1",
        ])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("duplicate tunnel specification"));
}

#[test]
fn domain_only_and_mixed_specs_are_accepted_by_cli() {
    command()
        .args([
            "domain:dnd.example.com:30000",
            "token:short",
            "--server",
            "127.0.0.1",
        ])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains(
            "token must contain at least 32 bytes",
        ));

    command()
        .args([
            "http:app.example.com:8080",
            "tls:secure.example.com:8443",
            "tcp:25565",
            "token:short",
            "--server",
            "127.0.0.1",
        ])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains(
            "token must contain at least 32 bytes",
        ));
}

#[test]
fn duplicate_domain_spec_is_rejected_before_network_access() {
    command()
        .args([
            "domain:dnd.example.com:30000",
            "http:DND.EXAMPLE.COM.:30001",
            "token:0123456789abcdef0123456789abcdef",
            "--server",
            "127.0.0.1",
        ])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("duplicate tunnel specification"));
}

#[test]
fn invalid_domain_specs_are_rejected_before_network_access() {
    command()
        .args([
            "domain:dnd.example.com:0",
            "token:0123456789abcdef0123456789abcdef",
            "--server",
            "127.0.0.1",
        ])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("port 0 is not supported"));

    command()
        .args([
            "tls:127.0.0.1:443",
            "token:0123456789abcdef0123456789abcdef",
            "--server",
            "127.0.0.1",
        ])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("cannot be an IP address"));
}

#[test]
fn server_accepts_http_and_tls_bind_and_rejects_identical_addresses() {
    command()
        .args([
            "serve",
            "--http-bind",
            "127.0.0.1:8080",
            "--tls-bind",
            "127.0.0.1:8443",
            "token:short",
        ])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains(
            "token must contain at least 32 bytes",
        ));

    command()
        .args([
            "serve",
            "--http-bind",
            "127.0.0.1:8080",
            "--tls-bind",
            "127.0.0.1:8080",
            "token:0123456789abcdef0123456789abcdef",
        ])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("distinct socket addresses"));
}
