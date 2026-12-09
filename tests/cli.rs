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

/// `--domain` and `--https-proxy` are validated before the token, so a short
/// token proves that everything before it was accepted.
#[test]
fn server_validates_advertised_domains_and_proxies() {
    let serve = |extra: &[&str]| {
        let mut command = command();
        command.arg("serve").args(extra).arg("token:short");
        command.assert().failure().code(1)
    };
    serve(&[
        "--tls-bind",
        "127.0.0.1:8443",
        "--domain",
        "DND.example.com.",
        "--domain",
        "dnd.example.com",
        "--https-proxy",
        "dnd.example.com:30000",
    ])
    .stderr(predicate::str::contains(
        "token must contain at least 32 bytes",
    ));
    // A proxy needs no domain listener: the server does not route it itself.
    serve(&["--https-proxy", "dnd.example.com:30000"]).stderr(predicate::str::contains(
        "token must contain at least 32 bytes",
    ));

    serve(&["--domain", "dnd.example.com"]).stderr(predicate::str::contains(
        "--domain requires --http-bind or --tls-bind",
    ));
    serve(&["--tls-bind", "127.0.0.1:8443", "--domain", "localhost"])
        .stderr(predicate::str::contains("--domain:"));
    for bad in [
        "dnd.example.com",
        "dnd.example.com:0",
        "dnd.example.com:port",
        "10.0.0.1:30000",
    ] {
        serve(&["--https-proxy", bad]).stderr(predicate::str::contains("--https-proxy"));
    }
    serve(&[
        "--https-proxy",
        "a.example.com:30000",
        "--https-proxy",
        "b.example.com:30000",
    ])
    .stderr(predicate::str::contains("more than once"));
}

/// Dashboard and power flags only configure owner mode; on a subcommand
/// they used to be ignored silently.
#[test]
fn owner_only_flags_are_rejected_on_subcommands() {
    let cases: [(&[&str], &str); 6] = [
        (&["--no-ui", "serve"], "--no-ui"),
        (&["--ui-bind", "127.0.0.1:24600", "serve"], "--ui-bind"),
        (&["--config", "mappings.json", "invite"], "--config"),
        (
            &["--inhibit-api", "127.0.0.1:9910", "serve"],
            "--inhibit-api",
        ),
        (&["--no-ui", "generate-token"], "--no-ui"),
        (&["--config", "mappings.json", "generate-token"], "--config"),
    ];
    for (args, flag) in cases {
        let subcommand = args.last().unwrap();
        command()
            .args(args)
            .assert()
            .failure()
            .code(1)
            .stderr(predicate::str::contains(format!(
                "{flag} only applies to owner mode and cannot be used with `{subcommand}`"
            )));
    }
    command()
        .args([
            "--no-ui",
            "monitor",
            "--server",
            "127.0.0.1",
            "--mac",
            "00:11:22:33:44:55",
            "tcp:25565",
        ])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains(
            "--no-ui only applies to owner mode and cannot be used with `monitor`",
        ));
    command()
        .args(["--server", "127.0.0.1", "generate-token"])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains(
            "owner options cannot be used with `generate-token`",
        ));
    // After the subcommand name, clap itself refuses the unknown flag.
    command()
        .args(["serve", "--no-ui"])
        .assert()
        .failure()
        .code(2);
}

#[test]
fn no_ui_conflicts_with_ui_bind() {
    command()
        .args([
            "tcp:25565",
            "token:0123456789abcdef0123456789abcdef",
            "--server",
            "127.0.0.1",
            "--no-ui",
            "--ui-bind",
            "127.0.0.1:24600",
        ])
        .assert()
        .failure()
        .code(2)
        .stderr(predicate::str::contains("cannot be used with"));
}

/// Mappings may not forward public traffic to the owner's own dashboard or
/// shutdown-inhibitor API; both are refused before anything is bound.
#[test]
fn mappings_to_reserved_management_ports_are_rejected() {
    let token = "token:0123456789abcdef0123456789abcdef";
    command()
        .args(["tcp:24532", token, "--server", "127.0.0.1"])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains(
            "`tcp:24532` would forward public traffic to 127.0.0.1:24532, which is this computer's client dashboard",
        ));
    command()
        .args([
            "domain:app.example.com:24600",
            token,
            "--server",
            "127.0.0.1",
            "--ui-bind",
            "127.0.0.1:24600",
        ])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("client dashboard"));
    command()
        .args([
            "tcp:9909",
            token,
            "--server",
            "127.0.0.1",
            "--no-ui",
            "--poweroff-after",
            "30m",
        ])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("shutdown-inhibitor API"));
    command()
        .args([
            "tcp:25565",
            token,
            "--server",
            "127.0.0.1",
            "--poweroff-after",
            "30m",
            "--ui-bind",
            "127.0.0.1:9909",
        ])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains(
            "--ui-bind and --inhibit-api cannot both use 127.0.0.1:9909",
        ));
}
