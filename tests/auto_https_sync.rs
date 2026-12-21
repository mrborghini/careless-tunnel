//! End-to-end tests for `careless-tunnel auto-https-sync`: the real binary
//! runs against stand-ins for `nginx`, `certbot` and `systemctl`, which are
//! found first on `PATH`, write down how they were called and behave as the
//! test tells them to.
#![cfg(unix)]

use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::atomic::{AtomicUsize, Ordering},
};

use assert_cmd::Command;
use careless_tunnel::auto_https::{RETENTION, unix_now};
use serde_json::{Value, json};

/// The server's public address in these tests.
const HERE: &str = "203.0.113.7";
const ELSEWHERE: &str = "198.51.100.9";

/// Logs its arguments. `-T` prints the other sites' configuration followed by
/// the helper's own file, as Nginx would (under the path
/// `$FAKE_SITE_LISTED_AS`, if set). `-t` keeps a copy of the file it was asked
/// to check and refuses a file that serves `$FAKE_NGINX_REJECTS` over HTTPS or
/// has a server named `$FAKE_NGINX_REJECTS_NAME` at all.
const NGINX: &str = r#"#!/bin/sh
printf 'nginx %s\n' "$*" >> "$FAKE_LOG"
# With $FAKE_NGINX_NEEDS_CERTIFICATES, as the real one: a site whose
# certificate is missing makes the whole configuration unreadable.
if [ -n "$FAKE_NGINX_NEEDS_CERTIFICATES" ] && [ -f "$FAKE_SITE" ]; then
  for certificate in $(grep -o '/[^ ;]*/fullchain.pem' "$FAKE_SITE"); do
    if [ ! -s "$certificate" ]; then
      echo "nginx: [emerg] cannot load certificate \"$certificate\"" >&2
      exit 1
    fi
  done
fi
case "$1" in
  -T)
    if [ -n "$FAKE_NGINX_DUMP_FAILS" ]; then
      echo "nginx: [emerg] unknown directive \"sever\" in /etc/nginx/nginx.conf:3" >&2
      exit 1
    fi
    echo "nginx: configuration file /etc/nginx/nginx.conf test is successful" >&2
    cat "$FAKE_DIR/other-sites.conf"
    if [ -f "$FAKE_SITE" ]; then
      printf '# configuration file %s:\n' "${FAKE_SITE_LISTED_AS:-$FAKE_SITE}"
      cat "$FAKE_SITE"
      echo
    fi
    ;;
  -t)
    checked="$FAKE_DIR/checked-$(grep -c '^nginx -t' "$FAKE_LOG").conf"
    if [ -f "$FAKE_SITE" ]; then cp "$FAKE_SITE" "$checked"; else : > "$checked"; fi
    if [ -n "$FAKE_NGINX_REJECTS" ] && [ -f "$FAKE_SITE" ] \
      && grep -q "/live/$FAKE_NGINX_REJECTS/fullchain.pem" "$FAKE_SITE"; then
      echo "nginx: [emerg] cannot load certificate" >&2
      exit 1
    fi
    if [ -n "$FAKE_NGINX_REJECTS_NAME" ] && [ -f "$FAKE_SITE" ] \
      && grep -q "server_name $FAKE_NGINX_REJECTS_NAME;" "$FAKE_SITE"; then
      echo "nginx: [emerg] could not build server_names_hash, you should increase server_names_hash_bucket_size: 64" >&2
      exit 1
    fi
    echo "nginx: configuration file /etc/nginx/nginx.conf test is successful" >&2
    ;;
esac
"#;

/// Logs its arguments. `certonly` creates the certificate unless the name is
/// listed in `$FAKE_CERTBOT_FAILS`; `delete` removes it. With
/// `$FAKE_KEEP_STATE`, `certonly` keeps a copy there of what the helper had
/// written down when the request began.
const CERTBOT: &str = r#"#!/bin/sh
printf 'certbot %s\n' "$*" >> "$FAKE_LOG"
action="$1"
name=""
while [ $# -gt 0 ]; do
  if [ "$1" = "--cert-name" ]; then name="$2"; fi
  shift
done
case "$action" in
  certonly)
    # A hostname that is claimed while a certificate is being requested.
    if [ -n "$FAKE_NEXT_REQUESTS" ] && [ -f "$FAKE_NEXT_REQUESTS" ]; then
      mv "$FAKE_NEXT_REQUESTS" "$FAKE_REQUESTS"
    fi
    if [ -n "$FAKE_KEEP_STATE" ]; then
      cp "$FAKE_DIR/helper/sync-state.json" "$FAKE_KEEP_STATE"
    fi
    case " $FAKE_CERTBOT_FAILS " in
      *" $name "*)
        echo "Saving debug log to /var/log/letsencrypt/letsencrypt.log"
        echo "Certbot failed to authenticate some domains (authenticator: nginx)." >&2
        printf 'Detail: \033[31mInvalid response\033[0m from http://%s/\n' "$name" >&2
        exit 1
        ;;
    esac
    mkdir -p "$FAKE_LETSENCRYPT/live/$name"
    echo certificate > "$FAKE_LETSENCRYPT/live/$name/fullchain.pem"
    echo key > "$FAKE_LETSENCRYPT/live/$name/privkey.pem"
    echo "Successfully received certificate."
    ;;
  delete)
    rm -rf "$FAKE_LETSENCRYPT/live/$name"
    ;;
esac
"#;

/// Logs its arguments and fails when `$FAKE_RELOAD_FAILS` is set.
const SYSTEMCTL: &str = r#"#!/bin/sh
printf 'systemctl %s\n' "$*" >> "$FAKE_LOG"
if [ -n "$FAKE_RELOAD_FAILS" ]; then
  echo "Job for nginx.service failed." >&2
  exit 1
fi
"#;

/// What the other sites of the server look like to `nginx -T`.
const OTHER_SITES: &str = r#"# configuration file /etc/nginx/nginx.conf:
events {}
http {
    include /etc/nginx/conf.d/*.conf;
    server {
        listen 80 default_server;
        server_name _;
        return 444;
    }
}

# configuration file /etc/nginx/conf.d/blog.conf:
server {
    listen 443 ssl;
    server_name blog.example.org taken.friend.example;
    ssl_certificate /etc/letsencrypt/live/blog.example.org/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/blog.example.org/privkey.pem;
}
server {
    listen 80;
    server_name *.wild.friend.example .dot.friend.example;
}

"#;

static SERVERS: AtomicUsize = AtomicUsize::new(0);

/// A pretend server: a directory with the stand-in programs, the files the
/// helper reads and writes, and the settings it is started with.
struct Server {
    root: PathBuf,
    /// `--resolve` values: what each hostname resolves to.
    resolve: Vec<String>,
}

/// What one pass did.
struct Pass {
    success: bool,
    /// The programs it started, one line each, in order.
    programs: Vec<String>,
    stderr: String,
}

impl Server {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "careless-tunnel-sync-{name}-{}-{}",
            std::process::id(),
            SERVERS.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&root);
        for directory in ["bin", "relay", "helper", "nginx", "letsencrypt"] {
            fs::create_dir_all(root.join(directory)).unwrap();
        }
        for (program, script) in [
            ("nginx", NGINX),
            ("certbot", CERTBOT),
            ("systemctl", SYSTEMCTL),
        ] {
            let path = root.join("bin").join(program);
            fs::write(&path, script).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let server = Self {
            root,
            resolve: Vec::new(),
        };
        server.other_sites(OTHER_SITES);
        server
    }

    fn path(&self, relative: &str) -> PathBuf {
        self.root.join(relative)
    }

    fn requests(&self) -> PathBuf {
        self.path("relay/auto-https-requests.json")
    }

    fn site_path(&self) -> PathBuf {
        self.path("nginx/careless-tunnel-hosts.conf")
    }

    fn state_path(&self) -> PathBuf {
        self.path("helper/sync-state.json")
    }

    fn other_sites(&self, configuration: &str) {
        fs::write(self.path("other-sites.conf"), configuration).unwrap();
    }

    /// Makes `host` resolve to `addresses` (comma separated; empty for a name
    /// that does not resolve).
    fn resolves(&mut self, host: &str, addresses: &str) {
        self.resolve
            .retain(|entry| !entry.starts_with(&format!("{host}=")));
        self.resolve.push(format!("{host}={addresses}"));
    }

    /// Writes a requests file in which every name was claimed just now, and
    /// makes each of them resolve to this server unless told otherwise.
    fn claim(&mut self, hosts: &[&str]) {
        let now = unix_now();
        let entries: Vec<Value> = hosts
            .iter()
            .map(|host| json!({"host": host, "last_claimed": now}))
            .collect();
        self.write_requests(&json!({"version": 1, "hosts": entries}));
        for host in hosts {
            if !self
                .resolve
                .iter()
                .any(|entry| entry.starts_with(&format!("{host}=")))
            {
                self.resolves(host, HERE);
            }
        }
    }

    fn write_requests(&self, requests: &Value) {
        fs::write(self.requests(), requests.to_string()).unwrap();
    }

    /// A certificate that was on the server before the helper ever ran.
    fn give_certificate(&self, host: &str) {
        let live = self.path("letsencrypt/live").join(host);
        fs::create_dir_all(&live).unwrap();
        fs::write(live.join("fullchain.pem"), "certificate\n").unwrap();
        fs::write(live.join("privkey.pem"), "key\n").unwrap();
    }

    fn has_certificate(&self, host: &str) -> bool {
        self.path("letsencrypt/live")
            .join(host)
            .join("fullchain.pem")
            .exists()
    }

    /// Runs one pass with extra arguments and settings for the stand-ins.
    fn pass_with(&self, arguments: &[&str], environment: &[(&str, &str)]) -> Pass {
        let log = self.path("programs.log");
        let _ = fs::remove_file(&log);
        let search_path = format!(
            "{}:{}",
            self.path("bin").display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let mut command = Command::new(assert_cmd::cargo::cargo_bin!("careless-tunnel"));
        command
            .env("PATH", search_path)
            .env("FAKE_LOG", &log)
            .env("FAKE_DIR", &self.root)
            .env("FAKE_SITE", self.site_path())
            .env("FAKE_REQUESTS", self.requests())
            .env("FAKE_LETSENCRYPT", self.path("letsencrypt"))
            .env_remove("RUST_LOG")
            .arg("auto-https-sync")
            .arg("--requests")
            .arg(self.requests())
            .arg("--status")
            .arg(self.path("helper/status.json"))
            .arg("--nginx-conf")
            .arg(self.site_path())
            .arg("--letsencrypt-dir")
            .arg(self.path("letsencrypt"))
            .args(["--domain", "friend.example", "--address", HERE])
            .args(["--upstream", "127.0.0.1:9080"])
            .args(["--min-interval", "0"])
            .args(arguments);
        for entry in &self.resolve {
            command.args(["--resolve", entry]);
        }
        for (name, value) in environment {
            command.env(name, value);
        }
        let output = command.output().unwrap();
        Pass {
            success: output.status.success(),
            programs: fs::read_to_string(&log)
                .unwrap_or_default()
                .lines()
                .map(str::to_owned)
                .collect(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        }
    }

    /// Runs one pass that must succeed and returns the programs it started.
    fn pass(&self) -> Vec<String> {
        let pass = self.pass_with(&[], &[]);
        assert!(pass.success, "the pass failed: {}", pass.stderr);
        pass.programs
    }

    /// The state and detail of every hostname in the status file.
    fn status(&self) -> Value {
        let status: Value =
            serde_json::from_slice(&fs::read(self.path("helper/status.json")).unwrap()).unwrap();
        assert_eq!(status["version"], 1);
        status["hosts"].clone()
    }

    fn state(&self) -> Value {
        serde_json::from_slice(&fs::read(self.state_path()).unwrap()).unwrap()
    }

    /// Rewrites one number the helper remembers about a hostname, to make
    /// time pass.
    fn remember(&self, host: &str, field: &str, value: u64) {
        let mut state = self.state();
        state["hosts"][host][field] = json!(value);
        fs::write(self.state_path(), state.to_string()).unwrap();
    }

    /// Rewrites something the helper remembers about itself.
    fn remember_overall(&self, field: &str, value: Value) {
        let mut state = self.state();
        state[field] = value;
        fs::write(self.state_path(), state.to_string()).unwrap();
    }

    /// The hostnames the helper remembers, wanted or given up.
    fn remembered(&self) -> Vec<String> {
        self.state()["hosts"]
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect()
    }

    fn site(&self) -> Option<String> {
        fs::read_to_string(self.site_path()).ok()
    }

    /// The file `nginx -t` was asked to check the `nth` time in the last pass.
    fn checked(&self, nth: usize) -> String {
        fs::read_to_string(self.path(&format!("checked-{nth}.conf"))).unwrap()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn certonly(host: &str) -> String {
    format!(
        "certbot certonly --nginx --non-interactive --agree-tos \
         --register-unsafely-without-email --cert-name {host} -d {host}"
    )
}

fn ready() -> Value {
    json!({"state": "ready", "detail": ""})
}

fn failed(detail: &str) -> Value {
    json!({"state": "failed", "detail": detail})
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn delete(host: &str) -> String {
    format!("certbot delete --non-interactive --cert-name {host}")
}

const TEST: &str = "nginx -t";
const RELOAD: &str = "systemctl reload nginx";
const DUMP: &str = "nginx -T";
/// How long the certificate of a hostname that was given up is kept.
const GRACE: u64 = 7 * 24 * 60 * 60;

#[test]
fn a_claimed_name_gets_a_certificate_and_a_site() {
    let mut server = Server::new("ready");
    server.claim(&["dnd.friend.example"]);
    let pass = server.pass_with(&["--body-limit", "256m"], &[]);
    assert!(pass.success, "{}", pass.stderr);
    assert_eq!(
        pass.programs,
        [
            DUMP,
            TEST,
            RELOAD,
            &certonly("dnd.friend.example"),
            TEST,
            RELOAD
        ]
    );

    // While the certificate was requested the name only answered 404 on
    // port 80: nothing was forwarded in plaintext.
    let bootstrap = server.checked(1);
    assert!(bootstrap.contains("server_name dnd.friend.example;"));
    assert!(bootstrap.contains("return 404;"));
    assert!(!bootstrap.contains("proxy_pass") && !bootstrap.contains("443"));

    let site = server.site().unwrap();
    assert_eq!(site, server.checked(2));
    assert!(site.starts_with("# Managed by careless-tunnel auto-https-sync, do not edit"));
    assert_eq!(site.matches("server_name dnd.friend.example;").count(), 2);
    assert!(site.contains("return 301 https://dnd.friend.example$request_uri;"));
    assert!(site.contains("listen 443 ssl;"));
    assert!(site.contains(
        "        proxy_pass http://127.0.0.1:9080;\n        client_max_body_size 256m;\n"
    ));
    let live = server.path("letsencrypt/live/dnd.friend.example");
    assert!(site.contains(&format!(
        "ssl_certificate {}/fullchain.pem;",
        live.display()
    )));
    assert!(site.contains(&format!(
        "ssl_certificate_key {}/privkey.pem;",
        live.display()
    )));
    // An IPv4-only server does not listen on IPv6.
    assert!(!site.contains("[::]"));
    assert_eq!(mode(&server.site_path()), 0o644);
    assert_eq!(mode(&server.path("helper/status.json")), 0o644);
    // Nothing but the site is left in Nginx's directory.
    assert_eq!(fs::read_dir(server.path("nginx")).unwrap().count(), 1);

    assert_eq!(server.status(), json!({"dnd.friend.example": ready()}));
    assert_eq!(
        server.state()["hosts"]["dnd.friend.example"]["issued_here"],
        true
    );
    // What Certbot said about the new certificate is in the journal.
    assert!(
        pass.stderr
            .contains("certbot certonly: Successfully received certificate."),
        "{}",
        pass.stderr
    );
}

#[test]
fn a_pass_with_nothing_to_do_changes_nothing() {
    let mut server = Server::new("quiet");
    server.claim(&["dnd.friend.example"]);
    server.pass();
    let site = server.site().unwrap();
    let written = |server: &Server| {
        [
            server.site_path(),
            server.path("helper/status.json"),
            server.state_path(),
        ]
        .map(|path| fs::metadata(path).unwrap().modified().unwrap())
    };
    let before = written(&server);

    // Only the look at the other sites' names: no certificate request, no
    // reload, and no file is written again.
    assert_eq!(server.pass(), [DUMP]);
    assert_eq!(server.site().unwrap(), site);
    assert_eq!(written(&server), before);

    // A requests file that is emptied or gone does not take the site away:
    // the helper remembers when the name was last claimed.
    server.write_requests(&json!({"version": 1, "hosts": []}));
    assert_eq!(server.pass(), [DUMP]);
    fs::remove_file(server.requests()).unwrap();
    assert_eq!(server.pass(), [DUMP]);
    fs::write(server.requests(), "not json").unwrap();
    assert_eq!(server.pass(), [DUMP]);
    assert_eq!(server.site().unwrap(), site);
    assert_eq!(server.status(), json!({"dnd.friend.example": ready()}));

    // A changed setting is a change: the site is written and loaded again,
    // without a new certificate.
    let pass = server.pass_with(&["--body-limit", "64m"], &[]);
    assert!(pass.success, "{}", pass.stderr);
    assert_eq!(pass.programs, [DUMP, TEST, RELOAD]);
    assert!(server.site().unwrap().contains("client_max_body_size 64m;"));
}

#[test]
fn a_server_with_an_ipv6_address_listens_on_it() {
    let mut server = Server::new("ipv6");
    server.claim(&["dnd.friend.example"]);
    server.resolves("dnd.friend.example", &format!("{HERE},2001:db8::7"));
    let pass = server.pass_with(&["--address", "2001:db8::7"], &[]);
    assert!(pass.success, "{}", pass.stderr);
    assert_eq!(server.status(), json!({"dnd.friend.example": ready()}));
    // Let's Encrypt prefers IPv6, so the challenge server needs it too.
    assert!(
        server
            .checked(1)
            .contains("    listen 80;\n    listen [::]:80;\n")
    );
    let site = server.site().unwrap();
    assert!(site.contains("    listen 80;\n    listen [::]:80;\n"));
    assert!(site.contains("    listen 443 ssl;\n    listen [::]:443 ssl;\n"));
}

#[test]
fn a_name_that_resolves_elsewhere_gets_no_certificate() {
    let mut server = Server::new("dns");
    server.claim(&[
        "away.friend.example",
        "both.friend.example",
        "nowhere.friend.example",
    ]);
    server.resolves("away.friend.example", ELSEWHERE);
    // One address elsewhere is enough: the validation may go there.
    server.resolves("both.friend.example", &format!("{HERE},{ELSEWHERE}"));
    server.resolves("nowhere.friend.example", "");
    assert_eq!(server.pass(), [DUMP]);
    assert_eq!(
        server.status(),
        json!({
            "away.friend.example": {"state": "dns", "detail": ELSEWHERE},
            "both.friend.example": {"state": "dns", "detail": format!("{ELSEWHERE}, {HERE}")},
            "nowhere.friend.example": {"state": "dns", "detail": ""},
        })
    );
    assert_eq!(server.site(), None);

    // Once the record points here, the next pass sets the name up.
    server.resolves("away.friend.example", HERE);
    let programs = server.pass();
    assert_eq!(
        programs,
        [
            DUMP,
            TEST,
            RELOAD,
            &certonly("away.friend.example"),
            TEST,
            RELOAD
        ]
    );
    assert_eq!(server.status()["away.friend.example"], ready());
    assert_eq!(server.status()["both.friend.example"]["state"], "dns");
}

#[test]
fn a_name_another_site_uses_is_left_alone() {
    let mut server = Server::new("conflict");
    server.claim(&[
        // A plain server_name of another site.
        "taken.friend.example",
        // *.wild.friend.example
        "a.wild.friend.example",
        // .dot.friend.example: the name itself and everything below.
        "dot.friend.example",
        "a.b.dot.friend.example",
        "free.friend.example",
    ]);
    // Even with a certificate at hand the name stays the other site's.
    server.give_certificate("taken.friend.example");
    let programs = server.pass();
    assert_eq!(
        programs,
        [
            DUMP,
            TEST,
            RELOAD,
            &certonly("free.friend.example"),
            TEST,
            RELOAD
        ]
    );
    let conflict = json!({"state": "conflict", "detail": ""});
    assert_eq!(
        server.status(),
        json!({
            "taken.friend.example": conflict,
            "a.wild.friend.example": conflict,
            "dot.friend.example": conflict,
            "a.b.dot.friend.example": conflict,
            "free.friend.example": ready(),
        })
    );
    let site = server.site().unwrap();
    assert!(site.contains("server_name free.friend.example;"));
    for host in ["taken", "wild", "dot"] {
        assert!(!site.contains(&format!("{host}.friend.example")), "{host}");
    }

    // The helper's own file is not "another site": its names stay ready.
    assert_eq!(server.pass(), [DUMP]);
    assert_eq!(server.status()["free.friend.example"], ready());

    // A name that another site takes over later loses its site here.
    server.other_sites(&format!(
        "{OTHER_SITES}# configuration file /etc/nginx/conf.d/new.conf:\n\
         server {{ server_name free.friend.example; }}\n"
    ));
    assert_eq!(server.pass(), [DUMP, TEST, RELOAD]);
    assert_eq!(server.status()["free.friend.example"], conflict);
    assert_eq!(server.site(), None);
}

#[test]
fn a_failed_certificate_request_is_not_repeated_at_once() {
    let mut server = Server::new("backoff");
    server.claim(&["bad.friend.example", "good.friend.example"]);
    let fails = [("FAKE_CERTBOT_FAILS", "bad.friend.example")];
    let pass = server.pass_with(&[], &fails);
    assert!(
        pass.success,
        "one name failing is not a failed pass: {}",
        pass.stderr
    );
    assert_eq!(
        pass.programs,
        [
            DUMP,
            TEST,
            RELOAD,
            &certonly("bad.friend.example"),
            // Each name gets its challenge server when it is its turn.
            TEST,
            RELOAD,
            &certonly("good.friend.example"),
            TEST,
            RELOAD
        ]
    );
    let failure = failed("certificate request failed");
    assert_eq!(
        server.status(),
        json!({"bad.friend.example": failure, "good.friend.example": ready()})
    );
    // The name without a certificate is not left half set up.
    let site = server.site().unwrap();
    assert!(site.contains("server_name good.friend.example;"));
    assert!(!site.contains("bad.friend.example"));
    // What Certbot said is in the journal, without its control characters.
    assert!(
        pass.stderr
            .contains("certbot certonly: Certbot failed to authenticate some domains"),
        "{}",
        pass.stderr
    );
    assert!(pass.stderr.contains("Invalid response"), "{}", pass.stderr);
    assert!(!pass.stderr.contains('\u{1b}'), "{:?}", pass.stderr);

    // Certbot would succeed now, but the name still waits.
    assert_eq!(server.pass(), [DUMP]);
    assert_eq!(server.status()["bad.friend.example"], failure);
    assert!(!server.has_certificate("bad.friend.example"));

    // A quarter of an hour later it is tried again.
    server.remember("bad.friend.example", "last_failure", unix_now() - 901);
    assert_eq!(
        server.pass(),
        [
            DUMP,
            TEST,
            RELOAD,
            &certonly("bad.friend.example"),
            TEST,
            RELOAD
        ]
    );
    assert_eq!(server.status()["bad.friend.example"], ready());
}

#[test]
fn one_pass_requests_at_most_five_certificates() {
    let mut server = Server::new("budget");
    let hosts: Vec<String> = (1..=7).map(|n| format!("h{n}.friend.example")).collect();
    let names: Vec<&str> = hosts.iter().map(String::as_str).collect();
    server.claim(&names);
    let requested = |programs: &[String]| -> Vec<String> {
        programs
            .iter()
            .filter(|line| line.starts_with("certbot certonly"))
            .cloned()
            .collect()
    };
    let first: Vec<String> = hosts[..5].iter().map(|host| certonly(host)).collect();
    assert_eq!(requested(&server.pass()), first);
    let status = server.status();
    assert_eq!(status["h5.friend.example"], ready());
    let pending = json!({"state": "pending", "detail": ""});
    assert_eq!(status["h6.friend.example"], pending);
    assert_eq!(status["h7.friend.example"], pending);

    let second: Vec<String> = hosts[5..].iter().map(|host| certonly(host)).collect();
    assert_eq!(requested(&server.pass()), second);
    assert!(
        server
            .status()
            .as_object()
            .unwrap()
            .values()
            .all(|status| *status == ready())
    );
}

#[test]
fn a_site_nginx_refuses_is_taken_back() {
    let mut server = Server::new("rollback");
    server.claim(&["one.friend.example"]);
    server.pass();
    let before = server.site().unwrap();

    server.claim(&["one.friend.example", "two.friend.example"]);
    let rejects = [("FAKE_NGINX_REJECTS", "two.friend.example")];
    let pass = server.pass_with(&[], &rejects);
    assert!(pass.success, "{}", pass.stderr);
    assert_eq!(
        pass.programs,
        [
            DUMP,
            // The challenge server for the new name is fine.
            TEST,
            RELOAD,
            &certonly("two.friend.example"),
            // The finished site is refused ...
            TEST,
            // ... so the old file is put back and loaded again.
            TEST,
            RELOAD
        ]
    );
    assert!(
        server
            .checked(2)
            .contains("server_name two.friend.example;")
    );
    assert_eq!(server.checked(3), before);
    assert_eq!(server.site().unwrap(), before);
    // The name that was served before still is.
    assert_eq!(
        server.status(),
        json!({
            "one.friend.example": ready(),
            "two.friend.example": failed("nginx rejected the site configuration"),
        })
    );
    assert!(
        pass.stderr.contains("nginx -t: nginx: [emerg]"),
        "{}",
        pass.stderr
    );
    assert_eq!(fs::read_dir(server.path("nginx")).unwrap().count(), 1);

    // The certificate is there, so the next pass only has to add the site.
    assert_eq!(server.pass(), [DUMP, TEST, RELOAD]);
    assert_eq!(server.status()["two.friend.example"], ready());
    assert_eq!(
        server.state()["hosts"]["two.friend.example"]["issued_here"],
        true
    );
}

#[test]
fn a_refused_first_site_leaves_no_file_behind() {
    let mut server = Server::new("rollback-new");
    server.claim(&["solo.friend.example"]);
    server.give_certificate("solo.friend.example");

    let pass = server.pass_with(&[], &[("FAKE_NGINX_REJECTS", "solo.friend.example")]);
    assert!(pass.success, "{}", pass.stderr);
    assert_eq!(pass.programs, [DUMP, TEST]);
    assert_eq!(server.site(), None);
    assert_eq!(fs::read_dir(server.path("nginx")).unwrap().count(), 0);
    assert_eq!(
        server.status(),
        json!({"solo.friend.example": failed("nginx rejected the site configuration")})
    );

    // Nginx accepts the file but cannot be reloaded: the same, with its own
    // reason, so that the next pass does not take the file for loaded.
    let pass = server.pass_with(&[], &[("FAKE_RELOAD_FAILS", "1")]);
    assert!(pass.success, "{}", pass.stderr);
    assert_eq!(pass.programs, [DUMP, TEST, RELOAD]);
    assert_eq!(server.site(), None);
    assert_eq!(
        server.status(),
        json!({"solo.friend.example": failed("reloading nginx failed")})
    );

    assert_eq!(server.pass(), [DUMP, TEST, RELOAD]);
    assert_eq!(server.status(), json!({"solo.friend.example": ready()}));
}

#[test]
fn names_that_are_not_approved_or_not_hostnames_are_ignored_completely() {
    let mut server = Server::new("untrusted");
    let now = unix_now();
    let unwanted = [
        // Not under the approved domain.
        "dnd.other.example",
        "friend.example.evil.test",
        "notfriend.example",
        "blog.example.org",
        // Not hostnames.
        "$(touch pwned).friend.example",
        "; reboot;.friend.example",
        "-d.friend.example",
        "--config=x.friend.example",
        "../../etc/passwd.friend.example",
        "a b.friend.example",
        "*.friend.example",
        "Upper.friend.example",
        "dnd.friend.example.",
        "dnd.friend.example\n",
        "",
    ];
    let entries = |hosts: &[&str]| -> Vec<Value> {
        hosts
            .iter()
            .map(|host| json!({"host": host, "last_claimed": now}))
            .collect()
    };
    server.write_requests(&json!({"version": 1, "hosts": entries(&unwanted)}));
    // Nothing to do at all: not a single program is started.
    assert_eq!(server.pass(), [] as [&str; 0]);
    assert_eq!(server.status(), json!({}));
    assert_eq!(server.state()["hosts"], json!({}));
    assert_eq!(server.site(), None);
    assert!(!Path::new("pwned").exists());

    // Next to a good name, only the good name is handled.
    let mut all = unwanted.to_vec();
    all.push("dnd.friend.example");
    server.write_requests(&json!({"version": 1, "hosts": entries(&all)}));
    server.resolves("dnd.friend.example", HERE);
    let programs = server.pass();
    assert_eq!(
        programs,
        [
            DUMP,
            TEST,
            RELOAD,
            &certonly("dnd.friend.example"),
            TEST,
            RELOAD
        ]
    );
    assert_eq!(server.status(), json!({"dnd.friend.example": ready()}));
    assert_eq!(
        server.state()["hosts"].as_object().unwrap().len(),
        1,
        "{}",
        server.state()
    );
    let site = server.site().unwrap();
    assert_eq!(site.matches("server_name").count(), 2);
    assert_eq!(
        fs::read_dir(server.path("letsencrypt/live"))
            .unwrap()
            .count(),
        1
    );
}

#[test]
fn a_name_nobody_claims_any_more_loses_its_site() {
    let mut server = Server::new("expiry");
    // One certificate was on the server before; the helper obtains the others.
    server.give_certificate("older.friend.example");
    let all = [
        "issued.friend.example",
        "kept.friend.example",
        "older.friend.example",
        "shared.friend.example",
    ];
    server.claim(&all);
    server.pass();
    assert!(all.iter().all(|host| server.status()[host] == ready()));

    // Thirty days pass in which only one name is claimed again. Meanwhile
    // another site started to use one of the helper's certificates.
    let long_ago = unix_now() - RETENTION.as_secs() - 60;
    let unclaimed = [
        "issued.friend.example",
        "older.friend.example",
        "shared.friend.example",
    ];
    for host in unclaimed {
        server.remember(host, "last_claimed", long_ago);
    }
    server.write_requests(&json!({"version": 1, "hosts": [
        {"host": "kept.friend.example", "last_claimed": unix_now()},
        {"host": "issued.friend.example", "last_claimed": long_ago},
    ]}));
    server.other_sites(&format!(
        "{OTHER_SITES}# configuration file /etc/nginx/conf.d/shared.conf:\n\
         server {{\n    server_name shared.example.org;\n    ssl_certificate {}/fullchain.pem;\n}}\n",
        server.path("letsencrypt/live/shared.friend.example").display()
    ));

    // The sites go at once. The certificates stay for now.
    assert_eq!(server.pass(), [DUMP, TEST, RELOAD]);
    let site = server.site().unwrap();
    assert!(site.contains("server_name kept.friend.example;"));
    assert_eq!(site.matches("server_name").count(), 2);
    assert!(all.iter().all(|host| server.has_certificate(host)));
    assert_eq!(server.status(), json!({"kept.friend.example": ready()}));
    // Only the names whose certificate the helper obtained are remembered.
    assert_eq!(
        server.remembered(),
        [
            "issued.friend.example",
            "kept.friend.example",
            "shared.friend.example"
        ]
    );
    assert_eq!(server.pass(), [DUMP]);

    // A name that is claimed again in time gets its site back without a new
    // certificate: giving names up and claiming them again requests nothing.
    server.claim(&["kept.friend.example", "issued.friend.example"]);
    assert_eq!(server.pass(), [DUMP, TEST, RELOAD]);
    assert_eq!(server.status()["issued.friend.example"], ready());
    assert!(
        server.state()["hosts"]["issued.friend.example"]["retired_at"].is_null(),
        "{}",
        server.state()
    );
    server.remember("issued.friend.example", "last_claimed", long_ago);
    server.claim(&["kept.friend.example"]);
    assert_eq!(server.pass(), [DUMP, TEST, RELOAD]);

    // A week after a name was given up its certificate is deleted, but only
    // if the helper obtained it and no other site uses it.
    let week_ago = unix_now() - GRACE;
    server.remember("issued.friend.example", "retired_at", week_ago + 60);
    server.remember("shared.friend.example", "retired_at", week_ago);
    assert_eq!(server.pass(), [DUMP]);
    server.remember("issued.friend.example", "retired_at", week_ago);
    assert_eq!(server.pass(), [DUMP, &delete("issued.friend.example")]);
    assert!(!server.has_certificate("issued.friend.example"));
    assert!(server.has_certificate("older.friend.example"));
    assert!(server.has_certificate("shared.friend.example"));
    // The names are forgotten: nothing is tried again.
    assert_eq!(server.remembered(), ["kept.friend.example"]);
    assert_eq!(server.pass(), [DUMP]);

    // When the last name goes, the file goes, and then no program is started
    // at all until its certificate is due.
    server.remember("kept.friend.example", "last_claimed", long_ago);
    fs::remove_file(server.requests()).unwrap();
    assert_eq!(server.pass(), [DUMP, TEST, RELOAD]);
    assert_eq!(server.site(), None);
    assert_eq!(server.status(), json!({}));
    assert_eq!(server.pass(), [] as [&str; 0]);
    server.remember("kept.friend.example", "retired_at", week_ago);
    assert_eq!(server.pass(), [DUMP, &delete("kept.friend.example")]);
    assert_eq!(server.remembered(), [] as [&str; 0]);
    assert_eq!(server.pass(), [] as [&str; 0]);
}

#[test]
fn a_certificate_stays_while_its_site_cannot_be_removed() {
    let mut server = Server::new("expiry-refused");
    server.claim(&["gone.friend.example", "stay.friend.example"]);
    server.pass();
    let before = server.site().unwrap();
    let long_ago = unix_now() - RETENTION.as_secs() - 60;
    server.remember("gone.friend.example", "last_claimed", long_ago);
    server.claim(&["stay.friend.example"]);

    // Nginx refuses the file without the old name, so the old file with the
    // name stays, and with it the certificate that file needs, however long
    // ago the name was given up.
    let rejects = [("FAKE_NGINX_REJECTS", "stay.friend.example")];
    let pass = server.pass_with(&[], &rejects);
    assert!(pass.success, "{}", pass.stderr);
    assert_eq!(pass.programs, [DUMP, TEST]);
    assert_eq!(server.site().unwrap(), before);
    server.remember("gone.friend.example", "retired_at", unix_now() - GRACE);
    let pass = server.pass_with(&[], &rejects);
    assert!(pass.success, "{}", pass.stderr);
    assert_eq!(pass.programs, [DUMP, TEST]);
    assert_eq!(server.site().unwrap(), before);
    assert!(server.has_certificate("gone.friend.example"));
    assert_eq!(server.status(), json!({"stay.friend.example": ready()}));

    // The next pass that gets the site out also deletes the certificate.
    assert_eq!(
        server.pass(),
        [DUMP, TEST, RELOAD, &delete("gone.friend.example")]
    );
    assert!(!server.site().unwrap().contains("gone.friend.example"));
    assert!(!server.has_certificate("gone.friend.example"));
}

/// The first pass after the server was off for a while, or after its clock
/// jumped, must not take every name for long forgotten.
#[test]
fn after_a_long_pause_no_name_is_given_up_for_its_age() {
    let mut server = Server::new("pause");
    server.claim(&["dnd.friend.example"]);
    server.pass();
    let site = server.site().unwrap();
    let now = unix_now();
    server.remember(
        "dnd.friend.example",
        "last_claimed",
        now - RETENTION.as_secs() - 60,
    );
    server.remember_overall("last_run", json!(now - 2 * 60 * 60));
    fs::remove_file(server.requests()).unwrap();

    let pass = server.pass_with(&[], &[]);
    assert!(pass.success, "{}", pass.stderr);
    assert_eq!(pass.programs, [DUMP]);
    assert!(
        pass.stderr.is_empty() || !pass.stderr.contains("error"),
        "{}",
        pass.stderr
    );
    assert_eq!(server.site().unwrap(), site);
    assert_eq!(server.status(), json!({"dnd.friend.example": ready()}));
    // The hold lasts long enough for the server to note the names in use
    // again, and is kept across passes.
    let hold_until = server.state()["hold_until"].as_u64().unwrap();
    assert!(hold_until > now + 6 * 60 * 60, "{}", server.state());
    assert_eq!(server.pass(), [DUMP]);
    assert_eq!(server.state()["hold_until"], hold_until);

    // A name that was claimed in the meantime is as wanted as ever; one that
    // was not goes once the hold is over.
    server.remember_overall("hold_until", json!(now - 1));
    assert_eq!(server.pass(), [DUMP, TEST, RELOAD]);
    assert_eq!(server.site(), None);
    assert!(server.has_certificate("dnd.friend.example"));
}

/// Nginx gives a regular expression name the request when no exact name
/// matches, so a site of the helper's would take requests away from it.
/// Which hostnames such a name matches cannot be told here.
#[test]
fn next_to_a_site_with_an_unreadable_name_no_new_name_is_set_up() {
    let mut server = Server::new("opaque");
    server.claim(&["old.friend.example"]);
    server.pass();
    let site = server.site().unwrap();

    for name in [r"~^shop[0-9]+\.friend\.example$", "$hostname"] {
        server.other_sites(&format!(
            "{OTHER_SITES}# configuration file /etc/nginx/conf.d/shop.conf:\n\
             server {{\n    listen 80;\n    server_name {name};\n}}\n"
        ));
        server.claim(&["old.friend.example", "new.friend.example"]);
        let pass = server.pass_with(&[], &[]);
        assert!(pass.success, "{name}: {}", pass.stderr);
        // Not even a look at DNS: nothing is requested and nothing changes.
        assert_eq!(pass.programs, [DUMP], "{name}");
        // The name that was served before still is.
        assert_eq!(
            server.status(),
            json!({
                "new.friend.example": {
                    "state": "conflict",
                    "detail": "another site answers for a pattern of names",
                },
                "old.friend.example": ready(),
            }),
            "{name}"
        );
        assert_eq!(server.site().unwrap(), site, "{name}");
    }

    // Without that site the new name is set up like any other.
    server.other_sites(OTHER_SITES);
    assert_eq!(
        server.pass(),
        [
            DUMP,
            TEST,
            RELOAD,
            &certonly("new.friend.example"),
            TEST,
            RELOAD
        ]
    );
    assert_eq!(server.status()["new.friend.example"], ready());
}

/// Nginx can refuse a name that is a perfectly good hostname (one that is too
/// long for its tables, say). That name waits; the others are set up.
#[test]
fn a_name_nginx_refuses_does_not_stand_in_the_way_of_the_others() {
    let mut server = Server::new("refused-name");
    server.claim(&["aaa.friend.example", "good.friend.example"]);
    let rejects = [("FAKE_NGINX_REJECTS_NAME", "aaa.friend.example")];
    let pass = server.pass_with(&[], &rejects);
    assert!(pass.success, "{}", pass.stderr);
    assert_eq!(
        pass.programs,
        [
            DUMP,
            // The challenge server for the first name is refused ...
            TEST,
            // ... which does not keep the second from getting its own.
            TEST,
            RELOAD,
            &certonly("good.friend.example"),
            TEST,
            RELOAD
        ]
    );
    let refused = failed("nginx rejected the site configuration");
    assert_eq!(
        server.status(),
        json!({"aaa.friend.example": refused, "good.friend.example": ready()})
    );
    assert!(!server.site().unwrap().contains("aaa.friend.example"));
    // Let's Encrypt was asked once.
    assert_eq!(server.state()["requests"].as_array().unwrap().len(), 1);

    // The refused name is not tried on every pass either.
    let pass = server.pass_with(&[], &rejects);
    assert!(pass.success, "{}", pass.stderr);
    assert_eq!(pass.programs, [DUMP]);
    assert_eq!(server.status()["aaa.friend.example"], refused);

    server.remember("aaa.friend.example", "last_failure", unix_now() - 901);
    assert_eq!(
        server.pass(),
        [
            DUMP,
            TEST,
            RELOAD,
            &certonly("aaa.friend.example"),
            TEST,
            RELOAD
        ]
    );
    assert_eq!(server.status()["aaa.friend.example"], ready());
}

/// Whatever the requests file asks for, the helper requests a limited number
/// of certificates in a week.
#[test]
fn certificate_requests_have_a_budget_for_the_week() {
    let mut server = Server::new("week");
    let now = unix_now();
    let week = 7 * 24 * 60 * 60;
    let recent: Vec<u64> = (0..40).map(|index| now - 1000 - index).collect();
    let seed = |requests: &[u64]| {
        fs::write(
            server.state_path(),
            json!({"version": 1, "hosts": {}, "requests": requests, "last_run": now}).to_string(),
        )
        .unwrap();
    };
    seed(&recent);
    server.claim(&["dnd.friend.example"]);
    server.give_certificate("old.friend.example");
    server.claim(&["dnd.friend.example", "old.friend.example"]);

    assert_eq!(server.pass(), [DUMP, TEST, RELOAD]);
    assert_eq!(
        server.status(),
        json!({
            "dnd.friend.example": failed("too many certificate requests this week"),
            // A name that needs no request is not held up.
            "old.friend.example": ready(),
        })
    );
    assert!(!server.has_certificate("dnd.friend.example"));

    // Once one of those requests is more than a week old there is room for
    // one more, and it is counted.
    let mut aged = recent.clone();
    aged[0] = now - week - 1;
    let mut state = server.state();
    state["requests"] = json!(aged);
    fs::write(server.state_path(), state.to_string()).unwrap();
    assert_eq!(
        server.pass(),
        [
            DUMP,
            TEST,
            RELOAD,
            &certonly("dnd.friend.example"),
            TEST,
            RELOAD
        ]
    );
    assert_eq!(server.status()["dnd.friend.example"], ready());
    assert_eq!(server.state()["requests"].as_array().unwrap().len(), 40);
}

/// A run can be stopped while Certbot works. What it asked Let's Encrypt for
/// must be on record by then, or the next run would ask again at once.
#[test]
fn a_request_is_on_record_before_it_starts() {
    let mut server = Server::new("on-record");
    server.claim(&["dnd.friend.example"]);
    let kept = server.path("state-during-request.json");
    let pass = server.pass_with(&[], &[("FAKE_KEEP_STATE", kept.to_str().unwrap())]);
    assert!(pass.success, "{}", pass.stderr);

    let during: Value = serde_json::from_slice(&fs::read(&kept).unwrap()).unwrap();
    let record = &during["hosts"]["dnd.friend.example"];
    assert!(record["last_failure"].is_u64(), "{during}");
    assert_eq!(record["issued_here"], false, "{during}");
    assert_eq!(during["requests"].as_array().unwrap().len(), 1, "{during}");

    // A run that starts from that record waits like after any failed request.
    let finished = fs::read(server.state_path()).unwrap();
    fs::remove_dir_all(server.path("letsencrypt/live")).unwrap();
    fs::remove_file(server.site_path()).unwrap();
    fs::copy(&kept, server.state_path()).unwrap();
    assert_eq!(server.pass(), [DUMP]);
    assert_eq!(
        server.status(),
        json!({"dnd.friend.example": failed("certificate request failed")})
    );

    // After the request succeeded nothing of the kind is left.
    let after: Value = serde_json::from_slice(&finished).unwrap();
    assert!(
        after["hosts"]["dnd.friend.example"]["last_failure"].is_null(),
        "{after}"
    );
    assert_eq!(after["hosts"]["dnd.friend.example"]["issued_here"], true);
}

/// Nginx names a file by the path it was included with, which need not be the
/// spelling the helper was given.
#[test]
fn the_helpers_own_file_is_known_under_another_spelling_of_its_path() {
    let mut server = Server::new("spelling");
    server.claim(&["dnd.friend.example"]);
    server.pass();
    std::os::unix::fs::symlink(server.path("nginx"), server.path("linked")).unwrap();
    let listed = server.path("linked/careless-tunnel-hosts.conf");

    let pass = server.pass_with(&[], &[("FAKE_SITE_LISTED_AS", listed.to_str().unwrap())]);
    assert!(pass.success, "{}", pass.stderr);
    assert_eq!(pass.programs, [DUMP]);
    assert_eq!(server.status(), json!({"dnd.friend.example": ready()}));
    assert!(server.site().is_some());
}

#[test]
fn a_requests_file_that_is_not_a_plain_file_is_refused() {
    let mut server = Server::new("symlink");
    server.claim(&["dnd.friend.example"]);
    // The server could point the link at any file root can read.
    let target = server.path("relay/elsewhere.json");
    fs::rename(server.requests(), &target).unwrap();
    std::os::unix::fs::symlink(&target, server.requests()).unwrap();

    let pass = server.pass_with(&[], &[]);
    assert!(!pass.success);
    assert!(
        pass.stderr.contains("not a regular file"),
        "{}",
        pass.stderr
    );
    assert_eq!(pass.programs, [] as [&str; 0]);
    assert_eq!(server.site(), None);
    assert!(!server.path("helper/status.json").exists());
    assert!(!server.state_path().exists());

    // So is one that is too large to be a requests file.
    fs::remove_file(server.requests()).unwrap();
    fs::write(server.requests(), vec![b' '; 64 * 1024 + 1]).unwrap();
    let pass = server.pass_with(&[], &[]);
    assert!(!pass.success);
    assert!(pass.stderr.contains("too large"), "{}", pass.stderr);
    assert_eq!(pass.programs, [] as [&str; 0]);
    assert!(!server.path("helper/status.json").exists());
}

#[test]
fn no_certificate_is_requested_when_the_attempt_cannot_be_remembered() {
    let mut server = Server::new("no-state");
    server.claim(&["dnd.friend.example"]);
    // Without its state the helper would forget a failed request and repeat
    // it on every pass.
    fs::remove_dir_all(server.path("helper")).unwrap();
    let pass = server.pass_with(&[], &[]);
    assert!(!pass.success);
    assert!(
        pass.stderr.contains("no certificate was requested"),
        "{}",
        pass.stderr
    );
    assert_eq!(pass.programs, [DUMP]);
    assert_eq!(server.site(), None);
    assert!(!server.has_certificate("dnd.friend.example"));
}

/// systemd does not start the helper again for a change that arrives while it
/// runs, so the helper looks at the requests file once more before it ends.
#[test]
fn a_name_claimed_during_a_pass_is_set_up_by_the_same_run() {
    let mut server = Server::new("claimed-meanwhile");
    server.claim(&["first.friend.example", "second.friend.example"]);
    let next = server.path("next-requests.json");
    fs::rename(server.requests(), &next).unwrap();
    server.claim(&["first.friend.example"]);

    let pass = server.pass_with(&[], &[("FAKE_NEXT_REQUESTS", next.to_str().unwrap())]);
    assert!(pass.success, "{}", pass.stderr);
    assert_eq!(
        pass.programs,
        [
            DUMP,
            TEST,
            RELOAD,
            &certonly("first.friend.example"),
            TEST,
            RELOAD,
            DUMP,
            TEST,
            RELOAD,
            &certonly("second.friend.example"),
            TEST,
            RELOAD
        ]
    );
    assert_eq!(
        server.status(),
        json!({"first.friend.example": ready(), "second.friend.example": ready()})
    );
    // Nothing changed during that last pass, so the run ended there.
    assert_eq!(server.pass(), [DUMP]);
}

/// Someone deleted a certificate the helper's file names. Nginx then refuses
/// its whole configuration, which blocks every reload of the server, so the
/// helper takes its file away and builds it again.
#[test]
fn a_site_file_that_breaks_nginx_is_built_again() {
    let mut server = Server::new("broken-site");
    server.claim(&["dnd.friend.example", "gone.friend.example"]);
    server.pass();
    assert_eq!(
        server.status(),
        json!({"dnd.friend.example": ready(), "gone.friend.example": ready()})
    );
    fs::remove_dir_all(server.path("letsencrypt/live/gone.friend.example")).unwrap();

    let strict = [("FAKE_NGINX_NEEDS_CERTIFICATES", "1")];
    let pass = server.pass_with(&[], &strict);
    assert!(pass.success, "{}", pass.stderr);
    assert!(
        pass.stderr.contains("cannot load certificate"),
        "{}",
        pass.stderr
    );
    assert_eq!(
        pass.programs,
        [
            DUMP,
            DUMP,
            TEST,
            RELOAD,
            &certonly("gone.friend.example"),
            TEST,
            RELOAD
        ]
    );
    // The first file Nginx was given again serves the intact name and has
    // only a plain port 80 server for the other.
    let bootstrap = server.checked(1);
    assert!(bootstrap.contains("/live/dnd.friend.example/fullchain.pem"));
    assert!(!bootstrap.contains("/live/gone.friend.example/"));
    assert!(bootstrap.contains("server_name gone.friend.example;"));
    assert_eq!(
        server.status(),
        json!({"dnd.friend.example": ready(), "gone.friend.example": ready()})
    );
    assert!(server.has_certificate("gone.friend.example"));
    let site = server.site().unwrap();
    assert!(site.contains("/live/gone.friend.example/fullchain.pem"));

    // Settled: the next pass only looks.
    assert_eq!(server.pass_with(&[], &strict).programs, [DUMP]);
}

#[test]
fn nothing_changes_while_nginx_cannot_list_its_sites() {
    let mut server = Server::new("dump");
    server.claim(&["dnd.friend.example"]);
    server.pass();
    let site = server.site().unwrap();
    server.claim(&["dnd.friend.example", "new.friend.example"]);

    // Without the other sites' names a conflict cannot be ruled out. The
    // helper looks once more without its own file, which is not the cause
    // here, and puts it back.
    let pass = server.pass_with(&[], &[("FAKE_NGINX_DUMP_FAILS", "1")]);
    assert!(!pass.success);
    assert!(pass.stderr.contains("nginx -T"), "{}", pass.stderr);
    assert!(pass.stderr.contains("[emerg]"), "{}", pass.stderr);
    assert_eq!(pass.programs, [DUMP, DUMP]);
    assert_eq!(server.site().unwrap(), site);
    assert_eq!(server.status(), json!({"dnd.friend.example": ready()}));
    assert!(!server.has_certificate("new.friend.example"));

    // A missing program is the same kind of failure.
    fs::remove_file(server.path("bin/nginx")).unwrap();
    let pass = server.pass_with(&[], &[("PATH", server.path("bin").to_str().unwrap())]);
    assert!(!pass.success);
    assert!(
        pass.stderr.contains("could not be started"),
        "{}",
        pass.stderr
    );
    assert_eq!(server.site().unwrap(), site);
}
