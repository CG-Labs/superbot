//! Machines as Incus system containers against a real Incus host (ADR 0069), not the
//! stand-in: botd's router and machine port in this process, the Incus provider built
//! from the same settings botd reads, and real containers that run cloud-init, fetch
//! the real `superbot-machine` from botd, enroll over mutual TLS, and answer heartbeats.
//!
//! Off by default. `deploy/incus-e2e-host.sh` makes a throwaway host ready and writes
//! the settings; CI's `incus-e2e` job runs it as:
//!
//! ```text
//! cargo build --bin superbot-machine
//! set -a; . <out-dir>/incus-e2e.env; set +a
//! cargo test machines_incus_e2e_tests -- --ignored --nocapture
//! ```
//!
//! With SUPERBOT_INCUS_E2E_S3_ENDPOINT and _BUCKET (and MACHINE_BACKUP_S3_ACCESS_KEY_ID
//! and _SECRET_ACCESS_KEY), a container is also backed up to that store, encrypted, and
//! restored from it (ADR 0071); CI runs versitygw on loopback for it. With those and
//! SUPERBOT_INCUS_E2E_PROJECT_B (a second project the host script makes), losing a
//! whole host is drilled too (ADR 0076): two hosts on the one Incus, one of them lost.

use crate::machines::State;
use crate::machines::enroll::{self, Enrollment};
use crate::machines::incus::{Credentials, Incus, Settings};
use crate::machines::provider::MachineProvider;
use crate::secrets::env::EnvStore;
use crate::tests::{audit_list, call};
use crate::users_http_tests::{parse, user_with};
use crate::*;
use reqwest::Method;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;

const PREFIX: &str = "sbe2e";
const STARTER: (u32, u32, u32) = (1, 1, 4);
const MAX: (u32, u32, u32) = (2, 2, 6);
/// A first create also downloads the image.
const ENROLL_WITHIN: Duration = Duration::from_secs(900);
/// A listener in user B's container, beside its agent.
const B_PORT: u16 = 8080;

struct Env {
    port: u16,
    app: AppState,
    admin: String,
    incus: Incus,
    gateway: IpAddr,
    machine_port: u16,
    /// A port on the control plane's host that isn't the machine port.
    decoy_port: u16,
    decoy_hits: Arc<AtomicUsize>,
    /// Another port on that host, in INCUS_EGRESS_ALLOW, as an internal mirror would be.
    mirror_port: u16,
    started: Instant,
    /// Off-host backups are on, encrypted to this.
    backup_identity: Option<age::x25519::Identity>,
}

impl Env {
    fn say(&self, what: &str) {
        eprintln!("[{:>4}s] {what}", self.started.elapsed().as_secs());
    }
}

/// INCUS_* from the environment (the host script's settings), everything else fixed
/// here, so nothing else on the host changes what this runs.
fn settings<'a>(fixed: &'a HashMap<&'static str, String>) -> impl Fn(&str) -> String + Clone + 'a {
    move |k: &str| match fixed.get(k) {
        Some(v) => v.clone(),
        None if k.starts_with("INCUS_") => std::env::var(k).unwrap_or_default(),
        None => String::new(),
    }
}

fn bin_dir() -> std::path::PathBuf {
    if let Some(d) = std::env::var_os("SUPERBOT_INCUS_E2E_BIN_DIR") {
        return d.into();
    }
    // The test binary sits somewhere under target/<profile>, which holds the others.
    let exe = std::env::current_exe().unwrap();
    exe.ancestors()
        .find(|d| d.join(enroll::AGENT_BIN).is_file())
        .unwrap_or(exe.parent().unwrap())
        .to_path_buf()
}

async fn incus_from_env() -> Incus {
    let fixed = HashMap::new();
    let var = settings(&fixed);
    Incus::new(Settings::from_env(&var).unwrap(), Credentials::from_store(&EnvStore::process()).unwrap()).unwrap()
}

/// The bridge's gateway: botd sits there, as on an Incus host running botd itself.
async fn gateway(incus: &Incus) -> IpAddr {
    let network = std::env::var("INCUS_NETWORK").unwrap_or_else(|_| "incusbr0".into());
    let n = incus.raw(Method::GET, &format!("/1.0/networks/{network}"), None, 10).await.unwrap();
    let cidr = n["config"]["ipv4.address"].as_str().expect("the bridge has an IPv4 address");
    cidr.split('/').next().unwrap().parse().unwrap()
}

/// Containers an earlier, failed run left behind.
async fn clean_instances(incus: &Incus) {
    let list = incus.raw(Method::GET, "/1.0/instances", None, 10).await.unwrap();
    for url in list.as_array().into_iter().flatten().filter_map(Value::as_str) {
        let n = url.trim_start_matches("/1.0/instances/").split('?').next().unwrap();
        if n.starts_with(PREFIX) {
            incus.delete(n).await.unwrap();
        }
    }
}

/// What an earlier, failed run left behind.
async fn clean(incus: &Incus) {
    clean_instances(incus).await;
    let acls = incus.raw(Method::GET, "/1.0/network-acls", None, 10).await.unwrap();
    for url in acls.as_array().into_iter().flatten().filter_map(Value::as_str) {
        let n = url.trim_start_matches("/1.0/network-acls/").split('?').next().unwrap();
        if n.starts_with(PREFIX) {
            incus.delete_firewall(n).await.unwrap();
        }
    }
}

async fn serve() -> Env {
    serve_with(Vec::new()).await
}

/// `serve`, with more settings (or others in place of the host script's).
async fn serve_with(extra: Vec<(&'static str, String)>) -> Env {
    let started = Instant::now();
    let incus = incus_from_env().await;
    clean(&incus).await;
    let gateway = gateway(&incus).await;
    let machine_listener = TcpListener::bind((gateway, 0)).await.unwrap();
    let machine_port = machine_listener.local_addr().unwrap().port();
    let decoy = TcpListener::bind((gateway, 0)).await.unwrap();
    let decoy_port = decoy.local_addr().unwrap().port();
    let decoy_hits = Arc::new(AtomicUsize::new(0));
    let hits = decoy_hits.clone();
    tokio::spawn(async move {
        while decoy.accept().await.is_ok() {
            hits.fetch_add(1, Ordering::SeqCst);
        }
    });
    let mirror = TcpListener::bind((gateway, 0)).await.unwrap();
    let mirror_port = mirror.local_addr().unwrap().port();
    tokio::spawn(async move { while mirror.accept().await.is_ok() {} });

    let tiers = format!(
        "starter=c{}-m{}-d{},max=c{}-m{}-d{}",
        STARTER.0, STARTER.1, STARTER.2, MAX.0, MAX.1, MAX.2
    );
    let fixed: HashMap<&'static str, String> = HashMap::from([
        ("MACHINE_PROVIDER", "incus".to_string()),
        ("MACHINE_CONTROL_URL", format!("https://{gateway}:{machine_port}")),
        ("MACHINE_LISTEN", format!("{gateway}:{machine_port}")),
        ("MACHINE_FIREWALL", "on".into()),
        ("MACHINE_FIREWALL_SOURCES", format!("{gateway}/32")),
        ("INCUS_EGRESS_ALLOW", format!("{gateway}:{mirror_port}")),
        ("MACHINE_TIERS", tiers),
        ("MACHINE_LABEL_PREFIX", PREFIX.into()),
    ]);
    let mut fixed = fixed;
    fixed.extend(extra);
    let s3 = std::env::var("SUPERBOT_INCUS_E2E_S3_ENDPOINT").unwrap_or_default();
    let backup_identity = (!s3.is_empty()).then(crate::machines::backup::new_identity);
    if let Some(id) = &backup_identity {
        fixed.insert("MACHINE_BACKUP_S3_ENDPOINT", s3);
        fixed.insert("MACHINE_BACKUP_S3_BUCKET", std::env::var("SUPERBOT_INCUS_E2E_S3_BUCKET").unwrap_or("superbot-e2e".into()));
        fixed.insert("MACHINE_BACKUP_S3_PREFIX", format!("{PREFIX}/"));
        fixed.insert("MACHINE_BACKUP_AGE_RECIPIENTS", id.to_public().to_string());
    }
    let var = settings(&fixed);
    let mut cp = crate::machines::ControlPlane::from_env(&EnvStore::process(), var.clone()).unwrap();
    let e = Enrollment::from_env(&var, &EnvStore::process(), &crate::secrets::sealed::cipher(), &bin_dir()).unwrap().unwrap();
    assert!(
        e.agent_sha256().is_some(),
        "superbot-machine must be built next to the tests ({}): cargo build --bin superbot-machine",
        bin_dir().display()
    );
    let e = cp.enroll_with(e).unwrap();
    if let Some(off) = &cp.offsite {
        off.s3.create_bucket().await.unwrap();
    }
    let cp = Arc::new(cp);
    let c = cp.clone();
    let (port, app, owner, _) = crate::tests::serve_app_with(move |a| a.machines = c).await;
    crate::machines::hosts::load(&app, &cp).unwrap();
    tokio::spawn(enroll::serve(machine_listener, app.clone(), e, None));
    let (_, admin) = user_with(port, &owner, "ops@example.com", "admin").await;
    Env { port, app, admin, incus, gateway, machine_port, decoy_port, decoy_hits, mirror_port, started, backup_identity }
}

async fn json_call(env: &Env, method: &str, path: &str, body: &str) -> (u16, Value) {
    let (code, body) = call(env.port, method, path, &env.admin, body).await;
    (code, parse(&body))
}

async fn events(env: &Env, action: &str) -> Vec<Value> {
    let (code, body) = call(env.port, "GET", &format!("/api/audit?action={action}&limit=200"), &env.admin, "").await;
    assert_eq!(code, 200, "{body}");
    audit_list(&body)
}

async fn reconcile(env: &Env) -> Value {
    let (code, r) = json_call(env, "POST", "/api/machines/reconcile", "").await;
    assert_eq!(code, 200, "{r}");
    r
}

/// Reconciles every few seconds until `done` holds for every machine in `ids`.
async fn until(env: &Env, what: &str, ids: &[&str], within: Duration, done: impl Fn(&crate::db::Machine) -> bool) {
    let t = Instant::now();
    loop {
        let r = reconcile(env).await;
        let rows: Vec<_> = ids.iter().map(|id| env.app.db.machine(id).unwrap()).collect();
        if rows.iter().all(&done) {
            env.say(&format!("{what} ({}s)", t.elapsed().as_secs()));
            return;
        }
        if t.elapsed() > within {
            let seen: Vec<_> = rows
                .iter()
                .map(|m| {
                    format!(
                        "{}: {:?} {:?} enrollment={} agent_seen={:?} error={:?} agent_error={:?}",
                        m.label, m.state, m.provider_status, m.enrollment, m.agent_seen_at, m.last_error, m.agent_error
                    )
                })
                .collect();
            panic!("{what}: not within {}s; last pass {r}; {seen:#?}", within.as_secs());
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

async fn instance(env: &Env, name: &str) -> Value {
    env.incus.raw(Method::GET, &format!("/1.0/instances/{name}?recursion=1"), None, 10).await.unwrap()
}

async fn sh(env: &Env, name: &str, script: &str) -> (i64, String) {
    let (code, out, err) = env.incus.exec(name, &["sh", "-c", script]).await.unwrap();
    (code, format!("{out}{err}"))
}

/// Whether `from` opens a TCP connection to `host`:`port` within 5 seconds.
async fn reaches(env: &Env, from: &str, host: &str, port: u16) -> bool {
    let script = format!("timeout 5 bash -c 'exec 3<>/dev/tcp/{host}/{port}' 2>/dev/null");
    sh(env, from, &script).await.0 == 0
}

fn address(i: &Value, family: &str) -> String {
    i["state"]["network"]["eth0"]["addresses"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|a| a["family"] == family && a["scope"] == "global")
        .and_then(|a| a["address"].as_str())
        .unwrap_or_else(|| panic!("no global {family} address: {}", i["state"]["network"]["eth0"]))
        .to_string()
}

async fn sized(env: &Env, name: &str, (cpus, memory_gib, _): (u32, u32, u32)) {
    let (_, nproc) = sh(env, name, "nproc").await;
    assert_eq!(nproc.trim(), cpus.to_string(), "{name}: CPUs");
    let (_, mem) = sh(env, name, "cat /sys/fs/cgroup/memory.max").await;
    assert_eq!(mem.trim(), (u64::from(memory_gib) << 30).to_string(), "{name}: memory");
    let (_, pids) = sh(env, name, "cat /sys/fs/cgroup/pids.max").await;
    assert_eq!(pids.trim(), (memory_gib * 1024).max(2048).to_string(), "{name}: processes");
}

#[tokio::test]
#[ignore = "needs a real Incus host: SUPERBOT_INCUS_E2E=1 and INCUS_* (deploy/incus-e2e-host.sh), as CI's incus-e2e job runs it"]
async fn real_incus_containers_enroll_stay_apart_and_follow_the_lifecycle() {
    if std::env::var("SUPERBOT_INCUS_E2E").as_deref() != Ok("1") {
        eprintln!("skipped: needs SUPERBOT_INCUS_E2E=1 and a real Incus host");
        return;
    }
    let env = serve().await;
    env.say(&format!("botd's machine port on {}:{}", env.gateway, env.machine_port));

    // The host is set up as the operator guide says.
    let (code, s) = json_call(&env, "GET", "/api/machines/substrate?check=true", "").await;
    assert_eq!(code, 200, "{s}");
    let checks = s["checks"].as_array().unwrap().clone();
    if std::env::var("SUPERBOT_INCUS_E2E_EXPECT").as_deref() == Ok("too-old") {
        // The 6.0 LTS, including Ubuntu 24.04's own 6.0.0: see ADR 0069.
        assert_eq!(checks[0]["ok"], false, "{checks:?}");
        assert!(checks[0]["detail"].as_str().unwrap().contains("too old: botd needs 7.0.1"), "{checks:?}");
        env.say(&format!("preflight refuses this Incus: {}", checks[0]["detail"]));
        return;
    }
    let pool = env.incus.raw(Method::GET, "/1.0/storage-pools/default", None, 10).await.unwrap();
    for c in &checks {
        let dir = c["check"] == "storage pool" && pool["driver"] == "dir";
        assert_eq!(c["ok"], !dir, "{c}");
    }
    env.say(&format!("preflight: {}", serde_json::to_string(&checks).unwrap()));

    // The host says what it has and uses, for /metrics (ADR 0106).
    let u = env.incus.host_use().await.unwrap();
    assert!(u.cpus.is_some_and(|n| n > 0) && u.memory.is_some_and(|(used, total)| used > 0 && used <= total), "{u:?}");
    assert!(u.disks.first().is_some_and(|d| d.name == "pool" && d.total > 0 && d.used <= d.total), "{u:?}");
    env.say(&format!("host use: {u:?}"));

    // Two users' containers, made by the provider and sized by the tier.
    let mut users = Vec::new();
    for email in ["ada@example.com", "bea@example.com"] {
        let (uid, _) = user_with(env.port, &env.admin, email, "member").await;
        let (code, m) = json_call(&env, "POST", &format!("/api/users/{uid}/machine"), "").await;
        assert_eq!(code, 202, "{m}");
        assert_eq!((m["provider"].as_str(), m["tier"].as_str()), (Some("incus"), Some("starter")), "{m}");
        users.push((uid, env.app.db.machine(m["id"].as_str().unwrap()).unwrap()));
    }
    env.say("requested two containers");
    let ids: Vec<&str> = users.iter().map(|(_, m)| m.id.as_str()).collect();
    let (a, b) = (users[0].1.label.clone(), users[1].1.label.clone());

    // cloud-init installs the agent from botd and enrolls; botd's heartbeat reaches it.
    until(&env, "both enrolled and heartbeating", &ids, ENROLL_WITHIN, |m| {
        m.state == State::Running && m.enrollment == "enrolled" && m.agent_seen_at.is_some()
    })
    .await;
    for n in [&a, &b] {
        let (code, out) = sh(&env, n, "cloud-init status --wait").await;
        assert!(code == 0 && out.contains("done"), "{n}: cloud-init: {out}");
        let (code, out) = sh(&env, n, "systemctl is-active superbot-machine").await;
        assert_eq!((code, out.trim()), (0, "active"), "{n}");
    }
    for (_, m) in &users {
        let row = env.app.db.machine(&m.id).unwrap();
        assert_eq!(row.agent_version.as_deref(), Some(crate::machines::agent::VERSION));
        assert!(row.ipv4.as_deref().is_some_and(|ip| ip.parse::<IpAddr>().is_ok()), "{:?}", row.ipv4);
    }

    // Enrolled, the token is spent: botd clears it from the config (ADR 0067), in
    // place, and only then turns on snapshots. Nothing inside keeps it either.
    until(&env, "enrollment data cleared and snapshots on", &ids, Duration::from_secs(60), |m| m.backups).await;
    for n in [&a, &b] {
        let i = instance(&env, n).await;
        let c = &i["config"];
        assert!(c.get("cloud-init.user-data").is_none(), "{n}: {c}");
        assert_eq!(c["snapshots.schedule"], "@daily", "{n}");
        assert_eq!(i["status"], "Running", "{n}: cleared without a restart");
        let (code, out) = sh(
            &env,
            n,
            "test ! -e /var/lib/cloud/seed/nocloud-net/user-data && test ! -e /var/lib/cloud/instance/user-data.txt && ! grep -rls sbe_ /var/lib/cloud /etc/superbot /var/log",
        )
        .await;
        assert_eq!(code, 0, "{n}: the token is still in {out}");
    }
    let cleared = events(&env, "machine.user_data_cleared").await;
    assert_eq!(cleared.len(), 2, "{cleared:?}");
    assert!(cleared.iter().all(|e| e["details"]["reason"] == "enrolled"), "{cleared:?}");

    // Each container is what the tier asks for, enforced inside it.
    for n in [&a, &b] {
        sized(&env, n, STARTER).await;
        let c = &instance(&env, n).await["config"];
        for (k, v) in [("security.privileged", "false"), ("security.nesting", "false"), ("security.idmap.isolated", "true"), ("security.guestapi", "false")] {
            assert_eq!(c[k], v, "{n}: {k}");
        }
        let (_, map) = sh(&env, n, "cat /proc/self/uid_map").await;
        assert!(!map.split_whitespace().eq(["0", "0", "4294967295"]), "{n}: root in the container is root on the host: {map}");
        let (code, _) = sh(&env, n, "test -e /dev/incus").await;
        assert_ne!(code, 0, "{n}: no guest API");
    }
    let (_, ma) = sh(&env, &a, "cat /proc/self/uid_map").await;
    let (_, mb) = sh(&env, &b, "cat /proc/self/uid_map").await;
    assert_ne!(ma, mb, "each container has its own id range");

    // Isolation (M3: user A's computer and Bots cannot reach user B's). B listens
    // beside its agent; each probe has a control that shows the probe itself works.
    let (ia, ib) = (instance(&env, &a).await, instance(&env, &b).await);
    let (b4, b6, a4) = (address(&ib, "inet"), address(&ib, "inet6"), address(&ia, "inet"));
    let (code, out) = sh(&env, &b, &format!("systemd-run --unit sbe2e-listener /usr/bin/python3 -m http.server {B_PORT} --bind ::")).await;
    assert_eq!(code, 0, "{out}");
    let t = Instant::now();
    while !reaches(&env, &b, &b4, B_PORT).await {
        assert!(t.elapsed() < Duration::from_secs(30), "B's listener never came up");
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    assert!(reaches(&env, &b, &b6, B_PORT).await, "control: B reaches itself over IPv6");
    let agent_port = crate::machines::enroll::DEFAULT_AGENT_PORT;
    let gw = env.gateway.to_string();
    for (host, port, why) in [
        (b4.as_str(), agent_port, "B's agent"),
        (b4.as_str(), B_PORT, "B's other port"),
        (b6.as_str(), B_PORT, "B over IPv6"),
        (gw.as_str(), env.decoy_port, "a control-plane port other than the machine port"),
        (gw.as_str(), 8443, "the Incus API"),
        (gw.as_str(), 22, "the host's SSH"),
    ] {
        assert!(!reaches(&env, &a, host, port).await, "A reached {why} at {host}:{port}");
    }
    assert_eq!(env.decoy_hits.load(Ordering::SeqCst), 0);
    assert!(reaches(&env, &a, &gw, env.mirror_port).await, "A reaches the mirror port INCUS_EGRESS_ALLOW opens");
    let (code, out) = sh(&env, &a, &format!("ping -c 1 -W 2 {gw}")).await;
    assert_eq!(code, 0, "control: A pings the gateway: {out}");
    let (code, _) = sh(&env, &a, &format!("ping -c 1 -W 2 {b4}")).await;
    assert_ne!(code, 0, "A pinged B");
    assert!(reaches(&env, &a, &gw, env.machine_port).await, "A reaches botd's machine port");
    let internet = reaches(&env, &a, "1.1.1.1", 443).await;
    let (dns, _) = sh(&env, &a, "timeout 10 getent hosts github.com").await;
    env.say(&format!("A to the internet: tcp {internet}, dns {}", dns == 0));
    assert!(internet && dns == 0, "outbound to the internet stays open");
    // From the host itself, only the agent's port, from the firewall's sources.
    let reach_from_host = |host: String, port: u16| async move {
        tokio::time::timeout(Duration::from_secs(5), tokio::net::TcpStream::connect((host.as_str(), port)))
            .await
            .is_ok_and(|r| r.is_ok())
    };
    assert!(reach_from_host(b4.clone(), agent_port).await, "botd reaches B's agent");
    assert!(!reach_from_host(b4.clone(), B_PORT).await, "the host reached B's other port");
    assert!(!reaches(&env, &b, &a4, agent_port).await, "B reached A's agent");
    env.say("isolation holds");

    // Hardened at first boot (ADR 0126). Inside the container, only root and the OS's
    // daemons reach private addresses: a user made now can't reach botd's machine port
    // that root just reached, nor the metadata address, but still reaches the internet
    // and resolves names.
    for n in [&a, &b] {
        let (code, out) = sh(&env, n, "cat /etc/superbot/hardening /run/superbot-hardening/egress").await;
        assert_eq!(code, 0, "{n}: {out}");
        for want in ["kernel=", "updates=on", "on"] {
            assert!(out.lines().any(|l| l.starts_with(want)), "{n}: {want} in {out}");
        }
        assert!(!out.contains("failed"), "{n}: {out}");
        let (code, out) = sh(&env, n, "systemctl is-enabled superbot-egress.service && nft list table inet superbot_egress").await;
        assert!(code == 0 && out.contains("counter"), "{n}: {out}");
        let (code, out) = sh(&env, n, "test ! -x /usr/sbin/sshd || /usr/sbin/sshd -T | grep -x 'passwordauthentication no'").await;
        assert_eq!(code, 0, "{n}: sshd: {out}");
        let (code, out) = sh(&env, n, "apt-config dump | grep -F 'APT::Periodic::Unattended-Upgrade \"1\";'").await;
        assert_eq!(code, 0, "{n}: {out}");
    }
    let (code, out) = sh(&env, &a, "useradd --system --no-create-home --shell /usr/sbin/nologin sbe2e-late").await;
    assert_eq!(code, 0, "{out}");
    let as_late = |cmd: String| format!("setpriv --reuid=sbe2e-late --regid=sbe2e-late --clear-groups {cmd}");
    let tcp = |host: &str, port: u16| format!("timeout 5 bash -c 'exec 3<>/dev/tcp/{host}/{port}' 2>/dev/null");
    let (code, _) = sh(&env, &a, &as_late(tcp(&gw, env.machine_port))).await;
    assert_ne!(code, 0, "a new user in A reached botd's machine port");
    let (code, _) = sh(&env, &a, &as_late(tcp("169.254.169.254", 80))).await;
    assert_ne!(code, 0, "a new user in A reached the metadata address");
    if internet {
        let (code, _) = sh(&env, &a, &as_late(tcp("1.1.1.1", 443))).await;
        assert_eq!(code, 0, "control: a new user in A reaches the internet");
    }
    let (code, out) = sh(&env, &a, &as_late("timeout 10 getent hosts github.com".into())).await;
    assert_eq!(code, 0, "a new user in A resolves names: {out}");
    sh(&env, &a, "userdel sbe2e-late").await;
    until(&env, "both reported hardened", &ids, Duration::from_secs(60), |m| {
        m.agent_upkeep.as_ref().is_some_and(|u| u["hardening"]["egress"] == true)
    })
    .await;
    let hardened = events(&env, "machine.hardened").await;
    assert_eq!(hardened.len(), 2, "{hardened:?}");
    env.say("hardened: ssh, kernel, updates, egress");

    // Run limits and an allow-list (ADR 0135): each agent holds runs in cgroups of its
    // own, and with a list a user made now reaches only its entries, and names resolve.
    until(&env, "both hold runs to limits", &ids, Duration::from_secs(60), |m| {
        m.agent_upkeep.as_ref().is_some_and(|u| u["runLimits"]["state"] == "on")
    })
    .await;
    let (code, v) = json_call(&env, "PUT", "/api/machines/egress-policy", r#"{"mode":"allow_list","allow":["1.1.1.1"]}"#).await;
    assert_eq!(code, 200, "{v}");
    until(&env, "both loaded the allow-list", &ids, Duration::from_secs(60), |m| {
        m.agent_upkeep.as_ref().is_some_and(|u| u["egressPolicy"]["state"] == "on" && u["egressPolicy"]["mode"] == "allow_list")
    })
    .await;
    let (code, out) = sh(&env, &a, "nft list table inet superbot_allow").await;
    assert!(code == 0 && out.contains("1.1.1.1"), "{out}");
    sh(&env, &a, "useradd --system --no-create-home --shell /usr/sbin/nologin sbe2e-late").await;
    if internet {
        let (code, _) = sh(&env, &a, &as_late(tcp("1.1.1.1", 443))).await;
        assert_eq!(code, 0, "a new user in A reaches a listed address");
        let (code, _) = sh(&env, &a, &as_late(tcp("1.0.0.1", 443))).await;
        assert_ne!(code, 0, "a new user in A reached an unlisted address");
        let (code, _) = sh(&env, &a, &tcp("1.0.0.1", 443)).await;
        assert_eq!(code, 0, "root in A isn't held to the list");
    }
    let (code, out) = sh(&env, &a, &as_late("timeout 10 getent hosts github.com".into())).await;
    assert_eq!(code, 0, "a new user in A still resolves names: {out}");
    sh(&env, &a, "userdel sbe2e-late").await;
    let (code, v) = json_call(&env, "PUT", "/api/machines/egress-policy", r#"{"mode":"open"}"#).await;
    assert_eq!(code, 200, "{v}");
    until(&env, "both open again", &ids, Duration::from_secs(60), |m| {
        m.agent_upkeep.as_ref().is_some_and(|u| u["egressPolicy"]["state"] == "open")
    })
    .await;
    let (code, _) = sh(&env, &a, "nft list table inet superbot_allow").await;
    assert_ne!(code, 0, "the allow-list's table is gone");
    env.say("run limits on; allow-list loaded, held, and lifted");

    // Suspend and resume: a stop and a start; the agent answers again.
    let (uid_a, ma) = &users[0];
    let (code, s) = json_call(&env, "POST", &format!("/api/users/{uid_a}/machine/suspend"), "").await;
    assert_eq!((code, s["state"].as_str()), (200, Some("suspended")), "{s}");
    assert_eq!(instance(&env, &a).await["status"], "Stopped");
    env.say("suspended A");
    let (code, s) = json_call(&env, "POST", &format!("/api/users/{uid_a}/machine/resume"), "").await;
    assert_eq!((code, s["state"].as_str()), (200, Some("running")), "{s}");
    let resumed = crate::db::now();
    until(&env, "A heartbeats after resume", &[ma.id.as_str()], Duration::from_secs(180), |m| {
        m.state == State::Running && m.agent_seen_at.is_some_and(|t| t >= resumed)
    })
    .await;

    // Resize, applied to the running container.
    let (code, s) = json_call(&env, "POST", &format!("/api/users/{uid_a}/machine/resize"), r#"{"tier":"max"}"#).await;
    assert_eq!(code, 200, "{s}");
    let i = instance(&env, &a).await;
    assert_eq!(i["status"], "Running");
    assert_eq!(i["devices"]["root"]["size"], format!("{}GiB", MAX.2));
    sized(&env, &a, MAX).await;
    env.say("resized A");

    // The reconciler converges, and puts back what is changed behind its back.
    reconcile(&env).await;
    let r = reconcile(&env).await;
    assert_eq!((r["changed"].as_u64(), r["firewallAttached"].as_u64()), (Some(0), Some(0)), "{r}");
    let mut nic = i["devices"]["eth0"].clone();
    nic["security.acls.default.ingress.action"] = json!("allow");
    env.incus
        .raw(Method::PATCH, &format!("/1.0/instances/{a}"), Some(&json!({ "devices": { "eth0": nic } })), 30)
        .await
        .unwrap();
    let r = reconcile(&env).await;
    assert_eq!(r["firewallAttached"], 1, "{r}");
    assert_eq!(instance(&env, &a).await["devices"]["eth0"]["security.acls.default.ingress.action"], "drop");
    let fw = ma.firewall_id.clone().unwrap();
    let acl = env.incus.raw(Method::GET, &format!("/1.0/network-acls/{fw}"), None, 10).await.unwrap();
    let egress = acl["egress"].clone();
    assert!(egress.as_array().is_some_and(|e| !e.is_empty()));
    env.incus
        .raw(Method::PUT, &format!("/1.0/network-acls/{fw}"), Some(&json!({ "description": acl["description"], "config": acl["config"], "ingress": acl["ingress"], "egress": [] })), 10)
        .await
        .unwrap();
    reconcile(&env).await;
    let after = env.incus.raw(Method::GET, &format!("/1.0/network-acls/{fw}"), None, 10).await.unwrap();
    assert_eq!(after["egress"], egress, "outbound rules put back");
    let r = reconcile(&env).await;
    assert_eq!((r["changed"].as_u64(), r["firewallAttached"].as_u64()), (Some(0), Some(0)), "{r}");
    assert!(!reaches(&env, &a, &b4, B_PORT).await, "still apart after the repairs");
    env.say("reconciler converged");

    if env.backup_identity.is_some() {
        backup_and_restore(&env, &users[1].0, &users[1].1, &a).await;
    }

    // A rebuild (ADR 0056) wipes the container in place and seeds cloud-init again
    // from the new user data. The API rebuilds only pre-0039 agents, so the provider
    // is asked directly, with user data that leaves a mark.
    let t = Instant::now();
    let spec = crate::machines::provider::RebuildSpec {
        image: crate::machines::incus::DEFAULT_IMAGE.into(),
        authorized_keys: Vec::new(),
        user_data: "#cloud-config\nwrite_files:\n  - path: /root/rebuilt\n    content: \"yes\"\n".into(),
    };
    env.incus.rebuild(&a, &spec).await.unwrap();
    let (code, out) = sh(&env, &a, "cloud-init status --wait; cat /root/rebuilt; test ! -e /usr/local/lib/superbot/superbot-machine").await;
    assert!(code == 0 && out.ends_with("yes"), "the new user data ran on a wiped disk: {out}");
    let i = instance(&env, &a).await;
    assert_eq!((i["status"].as_str(), address(&i, "inet")), (Some("Running"), a4.clone()), "same address");
    assert_eq!(i["devices"]["eth0"]["security.acls"].as_str(), Some(fw.as_str()), "same firewall");
    env.say(&format!("rebuilt A ({}s to cloud-init done)", t.elapsed().as_secs()));

    // Destroyed: both containers, then the ACL with the last of them.
    for (uid, m) in &users {
        let (code, d) = json_call(&env, "DELETE", &format!("/api/users/{uid}/machine"), "").await;
        assert_eq!((code, d["state"].as_str()), (200, Some("destroyed")), "{d}");
        assert_eq!(env.incus.get(&m.label).await, Err(crate::machines::provider::ProviderError::NotFound));
    }
    assert!(env.incus.find_firewall(&fw).await.unwrap().is_none(), "the ACL went with the last machine");
    assert_eq!(events(&env, "machine.firewall_deleted").await.len(), 1);
    env.say("destroyed both");
}

/// Polls `f` every two seconds until it gives something, for up to `within`.
async fn wait<T>(env: &Env, what: &str, within: Duration, mut f: impl FnMut() -> Option<T>) -> T {
    let t = Instant::now();
    loop {
        if let Some(v) = f() {
            env.say(&format!("{what} ({}s)", t.elapsed().as_secs()));
            return v;
        }
        assert!(t.elapsed() < within, "{what}: not within {}s", within.as_secs());
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

/// Off-host backup and restore (ADR 0071): `m`'s container is exported, encrypted, sent
/// to the store, changed, then made again from the backup. It comes back with the
/// backup's files, today's firewall and settings, and a new identity it enrolled for;
/// the old one and any token stay gone. `other` still can't reach it.
async fn backup_and_restore(env: &Env, uid: &str, m: &crate::db::Machine, other: &str) {
    use age::secrecy::ExposeSecret;
    let cp = env.app.control_plane.get().unwrap().clone();
    let off = cp.offsite.clone().unwrap();
    let n = m.label.as_str();
    let id_sum = "sha256sum /var/lib/superbot-machine/identity.pem | cut -d' ' -f1";
    let (code, old_identity) = sh(env, n, &format!("echo before > /root/marker && sync && {id_sum}")).await;
    assert_eq!(code, 0, "{old_identity}");

    let (code, b) = json_call(env, "POST", &format!("/api/users/{uid}/machine/backups"), "").await;
    assert_eq!(code, 202, "{b}");
    let bid = b["id"].as_str().unwrap().to_string();
    let b = wait(env, "backed up to the store", Duration::from_secs(900), || env.app.db.machine_backup(&bid).filter(|b| b.state != "running")).await;
    assert_eq!((b.state.as_str(), b.encrypted), ("done", true), "{:?}", b.error);
    let keys = off.s3.list(&format!("{PREFIX}/machines/{}/", m.id)).await.unwrap();
    assert!(keys.contains(&b.object_key) && keys.iter().any(|k| k.ends_with(&format!("{bid}.json"))), "{keys:?}");
    env.say(&format!("backup {bid}: {} MB, encrypted", b.size.unwrap_or(0) >> 20));
    let backups = env.incus.raw(Method::GET, &format!("/1.0/instances/{n}/backups"), None, 10).await.unwrap();
    assert_eq!(backups.as_array().map(Vec::len), Some(0), "the provider's copy is deleted: {backups}");

    let (code, _) = sh(env, n, "echo after > /root/marker").await;
    assert_eq!(code, 0);
    let identity = env.backup_identity.as_ref().unwrap().to_string().expose_secret().to_string();
    let (code, r) = json_call(env, "POST", &format!("/api/users/{uid}/machine/restore"), &json!({ "backupId": bid, "identity": identity }).to_string()).await;
    assert_eq!(code, 202, "{r}");
    let rid = r["restore"]["id"].as_str().unwrap().to_string();
    let r = wait(env, "restored in its place", Duration::from_secs(900), || env.app.db.machine_restore(&rid).filter(|r| !matches!(r.state.as_str(), "importing" | "replacing"))).await;
    assert_eq!(r.state, "enrolling", "{:?}", r.error);
    let replaced = r.replaced_at.unwrap();
    let t = Instant::now();
    loop {
        reconcile(env).await;
        crate::machines::backup::follow_up(&env.app, &cp).await;
        let r = env.app.db.machine_restore(&rid).unwrap();
        let row = env.app.db.machine(&m.id).unwrap();
        if r.state == "done" && row.agent_seen_at.is_some_and(|s| s >= replaced) {
            break;
        }
        assert!(r.state == "enrolling" || r.state == "done", "{:?}", r.error);
        assert!(t.elapsed() < ENROLL_WITHIN, "the restored container didn't enroll: {row:?}");
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
    env.say(&format!("restored container enrolled anew ({}s)", t.elapsed().as_secs()));

    // The restore drill (ADR 0074): timed from the request to enrollment, within the tier's RTO.
    let r = env.app.db.machine_restore(&rid).unwrap();
    let (took, rto) = (r.duration_ms.expect("a finished restore is timed"), r.rto_ms.unwrap());
    let drill = json!({
        "restoreId": r.id, "tier": r.tier, "durationMs": took, "rtoMs": rto, "withinRto": took <= rto,
        "backupBytes": b.size, "replacedAfterMs": replaced - r.created_at, "incus": std::env::var("INCUS_SOURCE").ok(),
    });
    env.say(&format!("restore drill: {}s of an RTO of {} minutes ({drill})", took / 1000, rto / 60_000));
    if let Ok(out) = std::env::var("SUPERBOT_INCUS_E2E_DRILL_OUT") {
        std::fs::write(&out, serde_json::to_vec_pretty(&drill).unwrap()).unwrap();
    }
    assert!(took <= rto, "the restore took {took} ms, past its RTO of {rto} ms");
    let restored = events(env, "machine.restored").await;
    assert_eq!(restored[0]["details"]["withinRto"].as_bool(), Some(true), "{restored:?}");
    let (code, rec) = json_call(env, "GET", "/api/machines/recovery", "").await;
    assert_eq!(code, 200, "{rec}");
    let row = rec["machines"].as_array().unwrap().iter().find(|v| v["machineId"] == m.id.as_str()).cloned().unwrap();
    assert_eq!((row["tracked"].as_bool(), row["breach"].as_bool(), row["lastRestore"]["withinRto"].as_bool()), (Some(true), Some(false), Some(true)), "{row}");

    let (code, marker) = sh(env, n, "cat /root/marker").await;
    assert_eq!((code, marker.trim()), (0, "before"), "the backup's files");
    let (code, new_identity) = sh(env, n, id_sum).await;
    assert!(code == 0 && new_identity.trim().len() == 64 && new_identity != old_identity, "a new identity: {new_identity}");
    let (code, out) = sh(env, n, "test ! -e /etc/superbot/enroll-token && ! grep -rls sbe_ /etc/superbot /var/lib/cloud && systemctl is-active superbot-machine").await;
    assert_eq!(code, 0, "the token is spent and gone: {out}");
    let i = instance(env, n).await;
    assert!(!i["config"].to_string().contains("sbe_") && i["config"].get("cloud-init.user-data").is_none(), "{}", i["config"]);
    assert_eq!(i["devices"]["eth0"]["security.acls"].as_str(), m.firewall_id.as_deref(), "today's firewall");
    assert_eq!(i["config"]["security.idmap.isolated"], "true");
    let pins = env.app.db.machine_pins(&m.id);
    assert_eq!(pins.len(), 1, "only the new certificate: {pins:?}");
    assert_eq!(events(env, "machine.restored").await.len(), 1);
    let b4 = address(&i, "inet");
    assert!(!reaches(env, other, &b4, crate::machines::enroll::DEFAULT_AGENT_PORT).await, "still apart after the restore");
    until(env, "snapshots on again once enrolled", &[m.id.as_str()], Duration::from_secs(60), |m| m.backups).await;
}

/// A TCP forwarder on loopback to `to`: an Incus host botd reaches at another address,
/// which the test can take away. Dropping it closes the port and every connection.
struct Forwarder {
    port: u16,
    task: tokio::task::JoinHandle<()>,
}

impl Forwarder {
    async fn start(to: std::net::SocketAddr) -> Forwarder {
        let l = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = l.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let mut conns = tokio::task::JoinSet::new();
            while let Ok((mut c, _)) = l.accept().await {
                conns.spawn(async move {
                    if let Ok(mut up) = tokio::net::TcpStream::connect(to).await {
                        let _ = tokio::io::copy_bidirectional(&mut c, &mut up).await;
                    }
                });
            }
        });
        Forwarder { port, task }
    }

    fn stop(&self) {
        self.task.abort();
    }
}

/// Losing a whole host (ADR 0076), on one real Incus: host `a` is the `superbot`
/// project, reached through a forwarder on loopback; host `b` is the second project.
/// A container on `a` is backed up off-host, then `a` is gone: the forwarder closes and
/// its container is deleted, as with a host that burned down. botd finds `a` down, an
/// admin declares it lost, and the container is made again on `b` from the backup,
/// enrolls anew, and is behind the firewall there, within its tier's RTO.
#[tokio::test]
#[ignore = "needs a real Incus host with a second project: SUPERBOT_INCUS_E2E=1, SUPERBOT_INCUS_E2E_PROJECT_B, an S3 store, and INCUS_* (deploy/incus-e2e-host.sh), as CI's incus-e2e job runs it"]
async fn real_incus_host_loss_restores_onto_another_host() {
    use age::secrecy::ExposeSecret;
    let project_b = std::env::var("SUPERBOT_INCUS_E2E_PROJECT_B").unwrap_or_default();
    if std::env::var("SUPERBOT_INCUS_E2E").as_deref() != Ok("1") || project_b.is_empty() || std::env::var("SUPERBOT_INCUS_E2E_S3_ENDPOINT").is_err() {
        eprintln!("skipped: needs SUPERBOT_INCUS_E2E=1, SUPERBOT_INCUS_E2E_PROJECT_B, an S3 store and a real Incus host");
        return;
    }
    let url = std::env::var("INCUS_URL").unwrap();
    let real: std::net::SocketAddr = url.trim_start_matches("https://").parse().expect("INCUS_URL is https://<ip>:<port>");
    let fixed = HashMap::new();
    let var = settings(&fixed);
    let in_b = |k: &str| if k == "INCUS_PROJECT" { project_b.clone() } else { var(k) };
    let b = Incus::new(Settings::from_env(&in_b).unwrap(), Credentials::from_store(&EnvStore::process()).unwrap()).unwrap();
    // Before `serve` cleans the first project's: both projects' containers use one ACL.
    clean_instances(&b).await;
    let fwd = Forwarder::start(real).await;
    let env = serve_with(vec![
        ("INCUS_URL", format!("https://127.0.0.1:{}", fwd.port)),
        ("INCUS_HOST_NAME", "a".into()),
        ("INCUS_HOSTS", format!("b={url}")),
        ("INCUS_PROJECT_B", project_b.clone()),
    ])
    .await;
    let cp = env.app.control_plane.get().unwrap().clone();
    let (code, h) = json_call(&env, "GET", "/api/machines/hosts?check=true", "").await;
    assert_eq!(code, 200, "{h}");
    assert_eq!((h["hosts"][0]["state"].as_str(), h["hosts"][1]["state"].as_str(), h["placement"].as_str()), (Some("up"), Some("up"), Some("a")), "{h}");
    let (code, s) = json_call(&env, "GET", "/api/machines/substrate?check=true", "").await;
    assert_eq!(code, 200, "{s}");
    for c in s["checks"].as_array().unwrap() {
        assert!(c["ok"] == true || c["check"] == "storage pool", "{c}");
    }
    env.say("two hosts: a through a forwarder, b as a second project");

    let (uid, _) = user_with(env.port, &env.admin, "ada@example.com", "member").await;
    let (code, m) = json_call(&env, "POST", &format!("/api/users/{uid}/machine"), "").await;
    assert_eq!(code, 202, "{m}");
    let m = env.app.db.machine(m["id"].as_str().unwrap()).unwrap();
    assert_eq!(m.provider_id.as_deref(), Some(format!("a/{}", m.label).as_str()));
    until(&env, "enrolled and heartbeating on a", &[m.id.as_str()], ENROLL_WITHIN, |m| {
        m.state == State::Running && m.enrollment == "enrolled" && m.agent_seen_at.is_some() && m.backups
    })
    .await;
    let n = m.label.as_str();
    let id_sum = "sha256sum /var/lib/superbot-machine/identity.pem | cut -d' ' -f1";
    let (code, old_identity) = sh(&env, n, &format!("echo before > /root/marker && sync && {id_sum}")).await;
    assert_eq!(code, 0, "{old_identity}");
    let (code, bk) = json_call(&env, "POST", &format!("/api/users/{uid}/machine/backups"), "").await;
    assert_eq!(code, 202, "{bk}");
    let bid = bk["id"].as_str().unwrap().to_string();
    let bk = wait(&env, "backed up to the store", Duration::from_secs(900), || env.app.db.machine_backup(&bid).filter(|b| b.state != "running")).await;
    assert_eq!(bk.state, "done", "{:?}", bk.error);

    // Host a is gone, with its container.
    fwd.stop();
    env.incus.delete(n).await.unwrap();
    let r = reconcile(&env).await;
    assert_eq!(r["hostsDown"].as_u64(), Some(0), "{r}");
    env.app.db.machine_host_failing_backdate("a", 3_600_000);
    let r = reconcile(&env).await;
    assert_eq!(r["hostsDown"].as_u64(), Some(1), "{r}");
    assert_eq!(env.app.db.machine(&m.id).unwrap().state, State::Running, "down isn't lost");
    assert!(events(&env, "machine.lost").await.is_empty());
    assert_eq!(events(&env, "machine.host_down").await.len(), 1);
    env.say("host a found down");

    let identity = env.backup_identity.as_ref().unwrap().to_string().expose_secret().to_string();
    let (code, out) = json_call(&env, "POST", "/api/machines/hosts/a/recover", &json!({ "identity": identity }).to_string()).await;
    assert_eq!(code, 202, "{out}");
    assert_eq!((&out["toHosts"], out["restoring"].as_array().map(Vec::len)), (&json!(["b"]), Some(1)), "{out}");
    assert_eq!(out["restoring"][0]["toHost"], "b", "{out}");
    let rid = out["restoring"][0]["restore"]["id"].as_str().unwrap().to_string();
    let r = wait(&env, "restored onto b", Duration::from_secs(900), || env.app.db.machine_restore(&rid).filter(|r| !matches!(r.state.as_str(), "importing" | "replacing"))).await;
    assert_eq!(r.state, "enrolling", "{:?}", r.error);
    let replaced = r.replaced_at.unwrap();
    let t = Instant::now();
    loop {
        reconcile(&env).await;
        crate::machines::backup::follow_up(&env.app, &cp).await;
        let r = env.app.db.machine_restore(&rid).unwrap();
        let row = env.app.db.machine(&m.id).unwrap();
        if r.state == "done" && row.agent_seen_at.is_some_and(|s| s >= replaced) {
            break;
        }
        assert!(r.state == "enrolling" || r.state == "done", "{:?}", r.error);
        assert!(t.elapsed() < ENROLL_WITHIN, "the restored container didn't enroll: {row:?}");
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
    env.say(&format!("restored onto b and enrolled anew ({}s)", t.elapsed().as_secs()));

    let r = env.app.db.machine_restore(&rid).unwrap();
    let (took, rto) = (r.duration_ms.expect("a finished restore is timed"), r.rto_ms.unwrap());
    let drill = json!({
        "restoreId": r.id, "tier": r.tier, "durationMs": took, "rtoMs": rto, "withinRto": took <= rto, "fromHost": r.from_host,
        "toHost": r.to_host, "backupBytes": bk.size, "replacedAfterMs": replaced - r.created_at, "incus": std::env::var("INCUS_SOURCE").ok(),
    });
    env.say(&format!("host-loss drill: {}s of an RTO of {} minutes ({drill})", took / 1000, rto / 60_000));
    if let Ok(out) = std::env::var("SUPERBOT_INCUS_E2E_HOST_DRILL_OUT") {
        std::fs::write(&out, serde_json::to_vec_pretty(&drill).unwrap()).unwrap();
    }
    assert!(took <= rto, "the restore took {took} ms, past its RTO of {rto} ms");
    let row = env.app.db.machine(&m.id).unwrap();
    assert_eq!(row.provider_id.as_deref(), Some(format!("b/{n}").as_str()));
    let (code, marker, _) = b.exec(n, &["cat", "/root/marker"]).await.unwrap();
    assert_eq!((code, marker.trim()), (0, "before"), "the backup's files");
    let (code, new_identity, _) = b.exec(n, &["sh", "-c", id_sum]).await.unwrap();
    assert!(code == 0 && new_identity.trim().len() == 64 && new_identity != old_identity, "a new identity: {new_identity}");
    let i = b.raw(Method::GET, &format!("/1.0/instances/{n}?recursion=1"), None, 10).await.unwrap();
    assert_eq!(i["devices"]["eth0"]["security.acls"].as_str(), row.firewall_id.as_deref(), "behind the firewall on b");
    assert!(!i["config"].to_string().contains("sbe_"));
    assert_eq!(env.app.db.machine_pins(&m.id).len(), 1, "only the new certificate");
    let restored = events(&env, "machine.restored").await;
    assert_eq!((restored[0]["details"]["toHost"].as_str(), restored[0]["details"]["withinRto"].as_bool()), (Some("b"), Some(true)), "{restored:?}");

    let (code, d) = json_call(&env, "DELETE", &format!("/api/users/{uid}/machine"), "").await;
    assert_eq!((code, d["state"].as_str()), (200, Some("destroyed")), "{d}");
    assert_eq!(b.get(n).await, Err(crate::machines::provider::ProviderError::NotFound));
    env.say("destroyed on b");
}
