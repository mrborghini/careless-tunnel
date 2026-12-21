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
/// has a server named `$FAKE_NGINX_REJECTS_NAME` at all. The
/// `$FAKE_KILL_HELPER_AT_TEST`th `-t` of a pass kills the helper on the spot,
/// as a stopped run would end; with `$FAKE_NGINX_LOCKS_STATE` the first `-t`
/// makes the helper's directory read-only.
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
    count="$(grep -c '^nginx -t' "$FAKE_LOG")"
    checked="$FAKE_DIR/checked-$count.conf"
    if [ -f "$FAKE_SITE" ]; then cp "$FAKE_SITE" "$checked"; else : > "$checked"; fi
    if [ "$count" = "$FAKE_KILL_HELPER_AT_TEST" ]; then
      kill -KILL "$PPID"
      exit 0
    fi
    if [ -n "$FAKE_NGINX_LOCKS_STATE" ] && [ "$count" = 1 ]; then
      chmod 555 "$FAKE_DIR/helper"
    fi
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
/// written down when the request began. With `$FAKE_CERTBOT_EDITS_SITE` it
/// leaves a line of its own in the site file, and with
/// `$FAKE_KILL_HELPER_AFTER_CERTBOT` the helper is killed once the
/// certificate is there.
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
    if [ -n "$FAKE_CERTBOT_EDITS_SITE" ]; then
      echo '# certbot was here and did not clean up' >> "$FAKE_SITE"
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
    if [ -n "$FAKE_KILL_HELPER_AFTER_CERTBOT" ]; then
      kill -KILL "$PPID"
      exit 0
    fi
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

    /// The helper's note that Nginx has not loaded its file yet.
    fn reload_owed(&self) -> bool {
        self.path("helper/reload-owed").exists()
    }

    fn requests_on_record(&self) -> usize {
        self.state()["requests"].as_array().map_or(0, Vec::len)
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
            .args(arguments);
        if !arguments.contains(&"--min-interval") {
            command.args(["--min-interval", "0"]);
        }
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
    assert_eq!(record["requested"], true, "{during}");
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
            // The intact name is served again first ...
            TEST,
            RELOAD,
            // ... then the other gets its certificate like a new name.
            TEST,
            RELOAD,
            &certonly("gone.friend.example"),
            TEST,
            RELOAD
        ]
    );
    let intact = server.checked(1);
    assert!(intact.contains("/live/dnd.friend.example/fullchain.pem"));
    assert!(!intact.contains("gone.friend.example"));
    // While its certificate was requested the other only had a plain port 80
    // server.
    let bootstrap = server.checked(2);
    assert!(bootstrap.contains("/live/dnd.friend.example/fullchain.pem"));
    assert!(!bootstrap.contains("/live/gone.friend.example/"));
    assert!(bootstrap.contains("server_name gone.friend.example;"));
    assert!(!server.reload_owed());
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
    assert!(!server.reload_owed());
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

/// The week's budget is for certificates. A name whose request keeps failing
/// must not use up what the other names need.
#[test]
fn a_request_that_fails_does_not_use_up_the_weeks_budget() {
    let mut server = Server::new("budget-failures");
    let now = unix_now();
    let recent: Vec<u64> = (0..39).map(|index| now - 1000 - index).collect();
    fs::write(
        server.state_path(),
        json!({"version": 1, "hosts": {}, "requests": recent, "last_run": now}).to_string(),
    )
    .unwrap();
    server.claim(&["bad.friend.example", "good.friend.example"]);
    let fails = [("FAKE_CERTBOT_FAILS", "bad.friend.example")];

    // One request is left and the name that fails comes first.
    let pass = server.pass_with(&[], &fails);
    assert!(pass.success, "{}", pass.stderr);
    assert_eq!(
        pass.programs,
        [
            DUMP,
            TEST,
            RELOAD,
            &certonly("bad.friend.example"),
            TEST,
            RELOAD
        ]
    );
    assert_eq!(
        server.status(),
        json!({
            "bad.friend.example": failed("certificate request failed"),
            "good.friend.example": failed("too many certificate requests this week"),
        })
    );
    // It ended without a certificate, so it is not counted ...
    assert_eq!(server.requests_on_record(), 39);

    // ... and the other name gets the request that is left.
    let pass = server.pass_with(&[], &fails);
    assert!(pass.success, "{}", pass.stderr);
    assert_eq!(
        pass.programs,
        [
            DUMP,
            TEST,
            RELOAD,
            &certonly("good.friend.example"),
            TEST,
            RELOAD
        ]
    );
    assert_eq!(server.status()["good.friend.example"], ready());
    assert_eq!(server.requests_on_record(), 40);
}

#[test]
fn a_name_that_keeps_failing_is_tried_less_and_less_often() {
    let mut server = Server::new("growing-backoff");
    server.claim(&["bad.friend.example"]);
    let fails = [("FAKE_CERTBOT_FAILS", "bad.friend.example")];
    let attempt = [
        DUMP.to_owned(),
        TEST.to_owned(),
        RELOAD.to_owned(),
        certonly("bad.friend.example"),
        TEST.to_owned(),
        RELOAD.to_owned(),
    ];
    let failures =
        |server: &Server| server.state()["hosts"]["bad.friend.example"]["failures"].clone();
    let ago = |server: &Server, seconds: u64| {
        server.remember("bad.friend.example", "last_failure", unix_now() - seconds);
    };

    assert_eq!(server.pass_with(&[], &fails).programs, attempt);
    assert_eq!(failures(&server), 1);
    // After the first failure it waits a quarter of an hour ...
    ago(&server, 899);
    assert_eq!(server.pass_with(&[], &fails).programs, [DUMP]);
    ago(&server, 901);
    assert_eq!(server.pass_with(&[], &fails).programs, attempt);
    assert_eq!(failures(&server), 2);
    // ... after the second, half an hour ...
    ago(&server, 1799);
    assert_eq!(server.pass_with(&[], &fails).programs, [DUMP]);
    ago(&server, 1801);
    assert_eq!(server.pass_with(&[], &fails).programs, attempt);
    assert_eq!(failures(&server), 3);
    // ... and after the third, an hour.
    ago(&server, 3599);
    assert_eq!(server.pass_with(&[], &fails).programs, [DUMP]);
    assert_eq!(
        server.status(),
        json!({"bad.friend.example": failed("certificate request failed")})
    );

    // A success ends the count.
    ago(&server, 3601);
    assert_eq!(server.pass(), attempt);
    assert_eq!(server.status(), json!({"bad.friend.example": ready()}));
    assert!(failures(&server).is_null(), "{}", server.state());
}

/// One name given up an hour ago with a certificate of the helper's, one name
/// that stays, and a week's budget of requests used within the last hours.
fn used_up_with_a_name_in_grace(name: &str) -> (Server, Vec<u64>) {
    let mut server = Server::new(name);
    server.claim(&["gone.friend.example", "kept.friend.example"]);
    server.pass();
    let now = unix_now();
    server.remember(
        "gone.friend.example",
        "last_claimed",
        now - RETENTION.as_secs() - 60,
    );
    server.claim(&["kept.friend.example"]);
    assert_eq!(server.pass(), [DUMP, TEST, RELOAD]);
    server.remember("gone.friend.example", "retired_at", now - 3600);
    let requests: Vec<u64> = (0..40).map(|index| now - 7240 + index).collect();
    server.remember_overall("requests", json!(requests));
    (server, requests)
}

/// Adds `seconds` to every time the helper remembers (subtracts them when
/// `back`): what a jump of the clock the other way looks like to the helper.
fn shift_remembered_times(server: &Server, seconds: u64, back: bool) {
    // A time that is not set (absent, or 0) stays that way.
    let shift = |value: Option<&mut Value>| {
        if let Some(value) = value {
            if let Some(at) = value.as_u64().filter(|at| *at != 0) {
                *value = json!(if back { at - seconds } else { at + seconds });
            }
        }
    };
    let mut state = server.state();
    for field in ["last_run", "hold_until"] {
        shift(state.get_mut(field));
    }
    if let Some(requests) = state.get_mut("requests").and_then(Value::as_array_mut) {
        for at in requests {
            shift(Some(at));
        }
    }
    for record in state["hosts"].as_object_mut().unwrap().values_mut() {
        for field in ["last_claimed", "last_failure", "retired_at"] {
            shift(record.get_mut(field));
        }
    }
    fs::write(server.state_path(), state.to_string()).unwrap();
}

/// A pass that runs while the clock is wrong must not write that clock into
/// what the helper remembers: once the clock is right again, the week's
/// budget would look unused and a certificate's week of grace over.
#[test]
fn a_pass_with_a_wrong_clock_leaves_what_the_helper_remembers_alone() {
    let (mut server, _) = used_up_with_a_name_in_grace("wrong-clock");
    let eight_days = 8 * 24 * 60 * 60;
    let over_budget = failed("too many certificate requests this week");
    server.claim(&["kept.friend.example", "new.friend.example"]);

    // The clock is eight days behind: everything on record is in the future.
    shift_remembered_times(&server, eight_days, false);
    let before = server.state();
    assert_eq!(server.pass(), [DUMP]);
    assert_eq!(server.status()["new.friend.example"], over_budget);
    assert!(server.has_certificate("gone.friend.example"));
    let after = server.state();
    assert_eq!(after["requests"], before["requests"]);
    assert_eq!(
        after["hosts"]["gone.friend.example"],
        before["hosts"]["gone.friend.example"]
    );
    assert!(after["hold_until"].as_u64().unwrap() > unix_now());

    // The clock is set right: eight days ahead of that pass. Every request
    // still counts and the certificate still has most of its week.
    shift_remembered_times(&server, eight_days, true);
    assert_eq!(server.pass(), [DUMP]);
    assert_eq!(server.status()["new.friend.example"], over_budget);
    assert!(server.has_certificate("gone.friend.example"));
    // And so it stays once the clock is trusted again.
    server.remember_overall("hold_until", json!(0));
    server.remember_overall("last_run", json!(unix_now()));
    assert_eq!(server.pass(), [DUMP]);
    assert_eq!(server.status()["new.friend.example"], over_budget);
    assert!(server.has_certificate("gone.friend.example"));
    assert_eq!(server.requests_on_record(), 40);
}

/// The same when the clock ran ahead for one pass: nothing is deleted and
/// nothing is dropped while it cannot be trusted.
#[test]
fn a_clock_that_jumps_ahead_deletes_nothing_and_frees_no_budget() {
    let (mut server, requests) = used_up_with_a_name_in_grace("clock-ahead");
    server.claim(&["kept.friend.example", "new.friend.example"]);
    // Eight days later, as far as the clock says: the certificate's week
    // looks over and the requests look older than a week.
    shift_remembered_times(&server, 8 * 24 * 60 * 60, true);

    assert_eq!(server.pass(), [DUMP]);
    assert!(server.has_certificate("gone.friend.example"));
    assert_eq!(
        server.status()["new.friend.example"],
        failed("too many certificate requests this week")
    );
    assert_eq!(server.requests_on_record(), requests.len());
    assert_eq!(server.status()["kept.friend.example"], ready());
}

/// Not giving names up for their age must not take back a name that was
/// given up before: its site would return, and its certificate would never
/// be deleted on a server that pauses now and then.
#[test]
fn a_hold_does_not_bring_back_a_name_that_was_given_up() {
    let (server, _) = used_up_with_a_name_in_grace("hold-given-up");
    let now = unix_now();
    let site = server.site().unwrap();
    assert!(!site.contains("gone.friend.example"));
    server.remember("gone.friend.example", "retired_at", now - 6 * 24 * 60 * 60);
    server.remember_overall("last_run", json!(now - 2 * 60 * 60));

    assert_eq!(server.pass(), [DUMP]);
    assert_eq!(server.site().unwrap(), site);
    assert_eq!(server.status(), json!({"kept.friend.example": ready()}));
    assert_eq!(
        server.state()["hosts"]["gone.friend.example"]["retired_at"],
        now - 6 * 24 * 60 * 60
    );

    // During the hold a certificate is not deleted even when its week is
    // over; afterwards it is.
    server.remember("gone.friend.example", "retired_at", now - GRACE);
    assert_eq!(server.pass(), [DUMP]);
    assert!(server.has_certificate("gone.friend.example"));
    server.remember_overall("hold_until", json!(0));
    assert_eq!(server.pass(), [DUMP, &delete("gone.friend.example")]);
    assert!(!server.has_certificate("gone.friend.example"));
}

/// A run can be stopped between writing the file and reloading Nginx. The
/// next one finds the file as it wants it, but Nginx never loaded it.
#[test]
fn a_reload_that_was_cut_short_is_made_up_for() {
    let mut server = Server::new("reload-owed");
    server.claim(&["one.friend.example"]);
    server.pass();
    server.give_certificate("two.friend.example");
    server.claim(&["one.friend.example", "two.friend.example"]);

    let pass = server.pass_with(&[], &[("FAKE_KILL_HELPER_AT_TEST", "1")]);
    assert!(!pass.success);
    assert_eq!(pass.programs, [DUMP, TEST]);
    assert!(
        server
            .site()
            .unwrap()
            .contains("server_name two.friend.example;")
    );
    assert!(server.reload_owed());
    assert_eq!(server.status(), json!({"one.friend.example": ready()}));

    // The file needs no change, Nginx does. Until it could be reloaded, no
    // name counts as ready.
    let pass = server.pass_with(&[], &[("FAKE_RELOAD_FAILS", "1")]);
    assert!(pass.success, "{}", pass.stderr);
    assert_eq!(pass.programs, [DUMP, TEST, RELOAD]);
    assert!(server.reload_owed());
    assert_eq!(
        server.status(),
        json!({
            "one.friend.example": failed("reloading nginx failed"),
            "two.friend.example": failed("reloading nginx failed"),
        })
    );
    assert_eq!(server.pass(), [DUMP, TEST, RELOAD]);
    assert!(!server.reload_owed());
    assert_eq!(server.status()["two.friend.example"], ready());
    assert_eq!(server.pass(), [DUMP]);

    // The same when the file was to go: without hostnames a pass would not
    // start any program, but Nginx still serves the site.
    let long_ago = unix_now() - RETENTION.as_secs() - 60;
    for host in ["one.friend.example", "two.friend.example"] {
        server.remember(host, "last_claimed", long_ago);
    }
    fs::remove_file(server.requests()).unwrap();
    let pass = server.pass_with(&[], &[("FAKE_KILL_HELPER_AT_TEST", "1")]);
    assert!(!pass.success);
    assert_eq!(server.site(), None);
    assert!(server.reload_owed());
    assert_eq!(server.pass(), [DUMP, TEST, RELOAD]);
    assert!(!server.reload_owed());
    assert_eq!(server.status(), json!({}));
}

/// A run can also be stopped right after Certbot wrote the certificate. The
/// helper asked for it, so it is the helper's to delete one day.
#[test]
fn a_certificate_from_a_request_that_was_cut_short_is_the_helpers_own() {
    let mut server = Server::new("cut-short");
    server.claim(&["dnd.friend.example"]);
    let pass = server.pass_with(&[], &[("FAKE_KILL_HELPER_AFTER_CERTBOT", "1")]);
    assert!(!pass.success);
    assert!(server.has_certificate("dnd.friend.example"));
    let record = server.state()["hosts"]["dnd.friend.example"].clone();
    assert_eq!(record["requested"], true, "{record}");
    assert_eq!(record["issued_here"], false, "{record}");

    // No second request: the certificate is there and counts as obtained.
    assert_eq!(server.pass(), [DUMP, TEST, RELOAD]);
    assert_eq!(server.status(), json!({"dnd.friend.example": ready()}));
    let record = server.state()["hosts"]["dnd.friend.example"].clone();
    assert_eq!(record["issued_here"], true, "{record}");
    assert!(record["requested"].is_null(), "{record}");
    assert!(record["last_failure"].is_null(), "{record}");
    assert_eq!(server.requests_on_record(), 1);

    // Given up, it is deleted after its week like any other of the helper's.
    server.remember(
        "dnd.friend.example",
        "last_claimed",
        unix_now() - RETENTION.as_secs() - 60,
    );
    fs::remove_file(server.requests()).unwrap();
    assert_eq!(server.pass(), [DUMP, TEST, RELOAD]);
    server.remember("dnd.friend.example", "retired_at", unix_now() - GRACE);
    assert_eq!(server.pass(), [DUMP, &delete("dnd.friend.example")]);
    assert!(!server.has_certificate("dnd.friend.example"));
}

/// Certbot edits the site file while it validates. Whatever it leaves there
/// is replaced, also after a request that failed.
#[test]
fn what_certbot_leaves_in_the_file_does_not_stay() {
    let mut server = Server::new("certbot-edit");
    server.claim(&["bad.friend.example", "good.friend.example"]);
    let pass = server.pass_with(
        &[],
        &[
            ("FAKE_CERTBOT_FAILS", "bad.friend.example"),
            ("FAKE_CERTBOT_EDITS_SITE", "1"),
        ],
    );
    assert!(pass.success, "{}", pass.stderr);
    let site = server.site().unwrap();
    assert!(!site.contains("certbot was here"), "{site}");
    assert!(site.contains("server_name good.friend.example;"));
    assert!(!site.contains("bad.friend.example"));
    assert_eq!(site, server.checked(3));
    assert!(!server.reload_owed());

    // A failed request alone: the file goes again, with Certbot's line.
    let mut server = Server::new("certbot-edit-alone");
    server.claim(&["bad.friend.example"]);
    let pass = server.pass_with(
        &[],
        &[
            ("FAKE_CERTBOT_FAILS", "bad.friend.example"),
            ("FAKE_CERTBOT_EDITS_SITE", "1"),
        ],
    );
    assert!(pass.success, "{}", pass.stderr);
    assert_eq!(server.site(), None);
}

/// Every write of the requests file starts the helper. The pause at the end
/// of a run is what bounds how often that is, so a run that fails must not
/// skip it.
#[test]
fn a_run_pauses_before_it_ends_even_when_it_fails() {
    let mut server = Server::new("pause-at-the-end");
    server.claim(&["dnd.friend.example"]);
    let timed = |server: &Server| {
        let started = std::time::Instant::now();
        let pass = server.pass_with(&["--min-interval", "1"], &[]);
        (pass, started.elapsed())
    };
    let (pass, took) = timed(&server);
    assert!(pass.success, "{}", pass.stderr);
    assert!(took >= std::time::Duration::from_secs(1), "{took:?}");

    let target = server.path("relay/elsewhere.json");
    fs::rename(server.requests(), &target).unwrap();
    std::os::unix::fs::symlink(&target, server.requests()).unwrap();
    let (pass, took) = timed(&server);
    assert!(!pass.success);
    assert_eq!(pass.programs, [] as [&str; 0]);
    assert!(took >= std::time::Duration::from_secs(1), "{took:?}");
}

/// The record of a request is written right before Certbot starts. If that
/// write fails, the request is not made and the challenge server goes again.
#[test]
fn a_request_that_cannot_be_recorded_is_not_made() {
    let mut server = Server::new("locked-state");
    server.claim(&["dnd.friend.example"]);
    let helper = server.path("helper");
    let pass = server.pass_with(&[], &[("FAKE_NGINX_LOCKS_STATE", "1")]);
    let locked = fs::write(helper.join("probe"), "").is_err();
    fs::set_permissions(&helper, fs::Permissions::from_mode(0o755)).unwrap();
    if !locked {
        // Whoever runs these tests may write anywhere (root): a read-only
        // directory stops nothing, so there is nothing to see here.
        return;
    }
    assert!(!pass.success);
    assert!(
        pass.stderr.contains("no further certificate was requested"),
        "{}",
        pass.stderr
    );
    // The challenge server was loaded and taken out again; Certbot never ran.
    assert_eq!(pass.programs, [DUMP, TEST, RELOAD, TEST, RELOAD]);
    assert_eq!(server.site(), None);
    assert!(!server.has_certificate("dnd.friend.example"));
    assert_eq!(server.requests_on_record(), 0);

    // With its directory back the next run sets the name up.
    let programs = server.pass();
    assert_eq!(programs.last().unwrap(), RELOAD);
    assert!(programs.contains(&certonly("dnd.friend.example")));
    assert_eq!(server.status(), json!({"dnd.friend.example": ready()}));
    assert!(!server.reload_owed());
}

/// A name that is served already keeps being looked after next to a site
/// whose names cannot be read, also when it needs a new certificate.
#[test]
fn a_served_name_gets_a_new_certificate_next_to_a_site_with_an_unreadable_name() {
    let mut server = Server::new("opaque-renewal");
    server.claim(&["dnd.friend.example"]);
    server.pass();
    server.other_sites(&format!(
        "{OTHER_SITES}# configuration file /etc/nginx/conf.d/shop.conf:\n\
         server {{\n    listen 80;\n    server_name ~^shop[0-9]+\\.friend\\.example$;\n}}\n"
    ));
    fs::remove_dir_all(server.path("letsencrypt/live/dnd.friend.example")).unwrap();

    let pass = server.pass_with(&[], &[("FAKE_NGINX_NEEDS_CERTIFICATES", "1")]);
    assert!(pass.success, "{}", pass.stderr);
    assert_eq!(
        pass.programs,
        [
            DUMP,
            DUMP,
            TEST,
            RELOAD,
            &certonly("dnd.friend.example"),
            TEST,
            RELOAD
        ]
    );
    assert_eq!(server.status(), json!({"dnd.friend.example": ready()}));
    assert!(!server.reload_owed());
}

/// A challenge server that a stopped run left in the file is not a served
/// name: next to a site whose names cannot be read it gets no certificate.
#[test]
fn a_leftover_challenge_server_does_not_count_as_served() {
    let mut server = Server::new("leftover-challenge");
    server.claim(&["dnd.friend.example"]);
    let pass = server.pass_with(&[], &[("FAKE_KILL_HELPER_AT_TEST", "1")]);
    assert!(!pass.success);
    let left = server.site().unwrap();
    assert!(left.contains("server_name dnd.friend.example;"));
    assert!(left.contains("return 404;"));

    server.other_sites(&format!(
        "{OTHER_SITES}# configuration file /etc/nginx/conf.d/shop.conf:\n\
         server {{\n    listen 80;\n    server_name $hostname;\n}}\n"
    ));
    // The leftover goes, and Nginx is told.
    assert_eq!(server.pass(), [DUMP, TEST, RELOAD]);
    assert_eq!(server.site(), None);
    assert!(!server.reload_owed());
    assert_eq!(
        server.status(),
        json!({"dnd.friend.example": {
            "state": "conflict",
            "detail": "another site answers for a pattern of names",
        }})
    );
    assert!(!server.has_certificate("dnd.friend.example"));
}

/// A run that is out of time starts no certificate request and deletes no
/// certificate; both wait for the next run.
#[test]
fn a_run_that_is_out_of_time_starts_nothing_that_takes_long() {
    let (mut server, _) = used_up_with_a_name_in_grace("out-of-time");
    server.remember_overall("requests", json!([]));
    server.remember("gone.friend.example", "retired_at", unix_now() - GRACE);
    server.claim(&["kept.friend.example", "new.friend.example"]);

    let pass = server.pass_with(&["--run-budget", "0"], &[]);
    assert!(pass.success, "{}", pass.stderr);
    assert_eq!(pass.programs, [DUMP]);
    assert_eq!(
        server.status()["new.friend.example"],
        json!({"state": "pending", "detail": ""})
    );
    assert!(server.has_certificate("gone.friend.example"));

    let programs = server.pass();
    assert!(programs.contains(&certonly("new.friend.example")));
    assert!(programs.contains(&delete("gone.friend.example")));
    assert_eq!(server.status()["new.friend.example"], ready());
}

/// A name with a certificate whose site Nginx refuses is left out; it does
/// not keep the names next to it from being served or set up, and they do
/// not take the blame.
#[test]
fn a_refused_site_with_a_certificate_does_not_hold_up_the_others() {
    let mut server = Server::new("refused-with-certificate");
    server.claim(&["one.friend.example"]);
    server.pass();
    server.give_certificate("two.friend.example");
    server.give_certificate("with.friend.example");
    server.claim(&[
        "one.friend.example",
        "three.friend.example",
        "two.friend.example",
        "with.friend.example",
    ]);
    let rejects = [("FAKE_NGINX_REJECTS", "two.friend.example")];
    let pass = server.pass_with(&[], &rejects);
    assert!(pass.success, "{}", pass.stderr);
    assert_eq!(
        pass.programs,
        [
            DUMP,
            // All names with a certificate at once: refused.
            TEST,
            // The new ones on top of what was served, one at a time: `two`
            // is refused, `with` is fine.
            TEST,
            TEST,
            // What Nginx accepts is loaded ...
            TEST,
            RELOAD,
            // ... and the name without a certificate gets one.
            TEST,
            RELOAD,
            &certonly("three.friend.example"),
            TEST,
            RELOAD
        ]
    );
    let refused = failed("nginx rejected the site configuration");
    assert_eq!(
        server.status(),
        json!({
            "one.friend.example": ready(),
            "three.friend.example": ready(),
            "two.friend.example": refused,
            "with.friend.example": ready(),
        })
    );
    let site = server.site().unwrap();
    assert!(!site.contains("two.friend.example"));
    assert!(!server.reload_owed());
    // The refused name has nothing to back off from: it is tried again as
    // soon as Nginx takes it.
    assert_eq!(server.pass(), [DUMP, TEST, RELOAD]);
    assert_eq!(server.status()["two.friend.example"], ready());
}

/// Makes every time the helper remembers `seconds` older, as if that long had
/// passed with the helper running all along (so no hold begins).
fn time_passes(server: &Server, seconds: u64) {
    if !server.state_path().exists() {
        return;
    }
    let mut state = server.state();
    let older = |value: &mut Value| {
        if let Some(at) = value.as_u64() {
            *value = json!(at - seconds);
        }
    };
    if let Some(requests) = state.get_mut("requests").and_then(Value::as_array_mut) {
        requests.iter_mut().for_each(older);
    }
    for record in state["hosts"].as_object_mut().unwrap().values_mut() {
        for field in ["last_claimed", "last_failure", "retired_at"] {
            if let Some(value) = record.get_mut(field) {
                older(value);
            }
        }
    }
    state["last_run"] = json!(unix_now());
    fs::write(server.state_path(), state.to_string()).unwrap();
}

fn certificates(server: &Server) -> usize {
    fs::read_dir(server.path("letsencrypt/live")).map_or(0, Iterator::count)
}

/// Claims `hosts` a moment after everything before and runs a pass.
fn claim_later(server: &mut Server, hosts: &[String]) -> Vec<String> {
    // Two seconds apart, so that the newest claims are told from the last.
    time_passes(server, 2);
    server.claim(&hosts.iter().map(String::as_str).collect::<Vec<_>>());
    server.pass()
}

fn certbot_ran(programs: &[String]) -> usize {
    programs
        .iter()
        .filter(|program| program.starts_with("certbot"))
        .count()
}

/// A given-up name that is claimed again starts its week anew when it is
/// given up again, so the week's budget alone does not bound how many
/// certificates wait to be deleted. The helper holds no more than it can
/// remember: one it forgot would never be deleted.
#[test]
fn the_helper_holds_no_more_certificates_than_it_can_remember() {
    let mut server = Server::new("own-certificates");
    let day = 24 * 60 * 60;
    let mut names: Vec<String> = Vec::new();
    for week in 0..2 {
        // The week's budget: 40 new certificates, five a pass.
        for batch in 0..8 {
            let new: Vec<String> = (0..5)
                .map(|index| format!("w{week}b{batch}n{index}.friend.example"))
                .collect();
            assert_eq!(certbot_ran(&claim_later(&mut server, &new)), 5);
            names.extend(new);
        }
        // Five days later every name is claimed once more, 32 at a time (no
        // request, no deletion), and two days after that the week's budget
        // is free again.
        time_passes(&server, 5 * day);
        for chunk in names.clone().chunks(32) {
            assert_eq!(certbot_ran(&claim_later(&mut server, chunk)), 0);
        }
        time_passes(&server, 2 * day + 60);
    }
    assert_eq!(certificates(&server), 80);

    // A third week of new names has the budget, but there is no room: none
    // of the 80 has been given up for a week.
    let late = ["late.friend.example".to_owned()];
    assert_eq!(certbot_ran(&claim_later(&mut server, &late)), 0);
    assert_eq!(
        server.status()["late.friend.example"],
        failed("too many certificate requests this week")
    );
    assert_eq!(server.requests_on_record(), 0);
    let state = server.state();
    let own = state["hosts"]
        .as_object()
        .unwrap()
        .values()
        .filter(|record| record["issued_here"] == true)
        .count();
    assert_eq!(own, 80, "{state}");

    // Once the first of them have waited their week, they are deleted, and
    // the run after that has room for the new name.
    time_passes(&server, 8 * day);
    let programs = claim_later(&mut server, &late);
    assert!(
        programs
            .iter()
            .any(|program| program.starts_with("certbot delete"))
    );
    assert!(!programs.contains(&certonly("late.friend.example")));
    assert!(certificates(&server) < 80);
    let programs = server.pass();
    assert!(
        programs.contains(&certonly("late.friend.example")),
        "{programs:?}"
    );
    assert_eq!(server.status()["late.friend.example"], ready());

    // Nobody claims anything again: in the end no certificate is left.
    fs::remove_file(server.requests()).unwrap();
    time_passes(&server, 31 * day);
    server.pass();
    time_passes(&server, 8 * day);
    server.pass();
    assert_eq!(server.remembered(), [] as [&str; 0]);
    assert_eq!(server.pass(), [] as [&str; 0]);
    assert_eq!(certificates(&server), 0);
}

/// The stand-in Nginx, but `-T` refuses what `-t` refuses, as the real one.
fn strict_nginx(server: &Server) {
    let refuse = r#"  -T)
    if [ -n "$FAKE_NGINX_REJECTS" ] && [ -f "$FAKE_SITE" ] \
      && grep -q "/live/$FAKE_NGINX_REJECTS/fullchain.pem" "$FAKE_SITE"; then
      echo "nginx: [emerg] cannot load certificate" >&2
      exit 1
    fi
"#;
    fs::write(
        server.path("bin/nginx"),
        NGINX.replacen("  -T)\n", refuse, 1),
    )
    .unwrap();
}

/// A served name's certificate stops being one Nginx accepts while its files
/// are still there. The file the pass found says nothing about which names
/// Nginx takes, so each is tried, and the others stay served.
#[test]
fn a_served_name_nginx_no_longer_takes_does_not_take_the_others_down() {
    let mut server = Server::new("served-refused");
    strict_nginx(&server);
    server.claim(&["bad.friend.example", "good.friend.example"]);
    server.pass();
    assert_eq!(server.status()["good.friend.example"], ready());

    let rejects = [("FAKE_NGINX_REJECTS", "bad.friend.example")];
    let pass = server.pass_with(&[], &rejects);
    assert!(pass.success, "{}", pass.stderr);
    assert_eq!(
        pass.programs,
        [
            // Nginx cannot read its configuration; without the file it can.
            DUMP, DUMP, // Both names at once are refused, `bad` alone is, `good` is not.
            TEST, TEST, TEST, // `good` is loaded again in the same pass.
            TEST, RELOAD
        ]
    );
    let site = server.site().unwrap();
    assert!(site.contains("server_name good.friend.example;"));
    assert!(!site.contains("bad.friend.example"));
    assert!(!server.reload_owed());
    assert_eq!(
        server.status(),
        json!({
            "bad.friend.example": failed("nginx rejected the site configuration"),
            "good.friend.example": ready(),
        })
    );
}

/// A run is stopped while a file Nginx refuses is in place for `nginx -t`.
/// The next run finds that file; the names Nginx takes are served again by
/// the end of it.
#[test]
fn a_run_stopped_on_a_refused_file_does_not_take_the_others_down() {
    let mut server = Server::new("stopped-refused");
    strict_nginx(&server);
    server.claim(&["one.friend.example"]);
    server.pass();
    server.give_certificate("two.friend.example");
    server.claim(&["one.friend.example", "two.friend.example"]);
    let rejects = ("FAKE_NGINX_REJECTS", "two.friend.example");

    let pass = server.pass_with(&[], &[rejects, ("FAKE_KILL_HELPER_AT_TEST", "1")]);
    assert!(!pass.success);
    assert!(server.reload_owed());

    let pass = server.pass_with(&[], &[rejects]);
    assert!(pass.success, "{}", pass.stderr);
    assert_eq!(pass.programs, [DUMP, DUMP, TEST, TEST, TEST, RELOAD]);
    let site = server.site().unwrap();
    assert!(site.contains("server_name one.friend.example;"));
    assert!(!site.contains("two.friend.example"));
    assert!(!server.reload_owed());
    assert_eq!(
        server.status(),
        json!({
            "one.friend.example": ready(),
            "two.friend.example": failed("nginx rejected the site configuration"),
        })
    );
}

/// What a pass writes down while the clock is behind must not look old once
/// the clock is right: a certificate's week would be over at once and the
/// request would not count.
#[test]
fn what_is_noted_while_the_clock_is_behind_counts_from_when_it_is_right() {
    let mut server = Server::new("clock-behind");
    let day = 24 * 60 * 60;
    // 32 names with certificates of the helper's, last claimed nine days ago.
    for batch in 0..7 {
        let new: Vec<String> = (0..if batch == 6 { 2 } else { 5 })
            .map(|index| format!("b{batch}n{index}.friend.example"))
            .collect();
        claim_later(&mut server, &new);
    }
    time_passes(&server, 9 * day);
    assert_eq!(server.pass(), [DUMP]);
    assert_eq!(server.requests_on_record(), 0);

    // The clock is eight days behind for one pass, in which a new name is
    // claimed: it gets its certificate and pushes the oldest name out.
    shift_remembered_times(&server, 8 * day, false);
    server.claim(&["new.friend.example"]);
    assert!(server.pass().contains(&certonly("new.friend.example")));
    let state = server.state();
    assert!(
        state["hold_until"].as_u64().unwrap() > unix_now(),
        "{state}"
    );
    let given_up: Vec<&String> = state["hosts"]
        .as_object()
        .unwrap()
        .iter()
        .filter(|(_, record)| !record["retired_at"].is_null())
        .map(|(host, _)| host)
        .collect();
    assert_eq!(given_up.len(), 1);
    assert_eq!(server.requests_on_record(), 1);

    // The clock is set right: a hold again, in which nothing happens.
    shift_remembered_times(&server, 8 * day, true);
    assert_eq!(server.pass(), [DUMP]);
    assert!(server.has_certificate(given_up[0]));
    // The hold is over. The name was given up seven hours ago, not eight
    // days: its certificate stays, and the request still counts.
    server.remember_overall("hold_until", json!(0));
    server.remember_overall("last_run", json!(unix_now()));
    assert_eq!(server.pass(), [DUMP]);
    assert!(server.has_certificate(given_up[0]));
    assert_eq!(server.requests_on_record(), 1);
    // A week later it goes like any other.
    server.remember(given_up[0], "retired_at", unix_now() - GRACE);
    assert_eq!(server.pass(), [DUMP.to_owned(), delete(given_up[0])]);
}

/// Certbot can be busy (renewing, say) when a certificate is to be deleted.
/// The helper does not forget the certificate for that.
#[test]
fn a_certificate_that_could_not_be_deleted_is_tried_again() {
    let mut server = Server::new("delete-fails");
    server.claim(&["gone.friend.example"]);
    server.pass();
    let long_ago = unix_now() - RETENTION.as_secs() - 60;
    server.remember("gone.friend.example", "last_claimed", long_ago);
    fs::remove_file(server.requests()).unwrap();
    assert_eq!(server.pass(), [DUMP, TEST, RELOAD]);
    server.remember("gone.friend.example", "retired_at", unix_now() - GRACE);

    let busy = "  delete)\n    if [ -n \"$FAKE_DELETE_FAILS\" ]; then exit 1; fi\n";
    fs::write(
        server.path("bin/certbot"),
        CERTBOT.replacen("  delete)\n", busy, 1),
    )
    .unwrap();
    let attempt = [DUMP.to_owned(), delete("gone.friend.example")];
    let pass = server.pass_with(&[], &[("FAKE_DELETE_FAILS", "1")]);
    assert!(pass.success, "{}", pass.stderr);
    assert_eq!(pass.programs, attempt);
    assert_eq!(server.remembered(), ["gone.friend.example"]);
    assert!(server.has_certificate("gone.friend.example"));

    assert_eq!(server.pass(), attempt);
    assert!(!server.has_certificate("gone.friend.example"));
    assert_eq!(server.remembered(), [] as [&str; 0]);
    assert_eq!(server.pass(), [] as [&str; 0]);
}
