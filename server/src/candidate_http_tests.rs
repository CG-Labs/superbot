//! C4, the candidate gate (ADR 0392): per build, one evidence bundle that says whether this
//! commit is a Phase 1 release candidate as far as CI can tell, and the enable and rollback
//! rehearsal on the internal cohort.
//!
//! `protocol/checkpoints/candidate.json` names, for botd and each Window Client, the tests that
//! prove each of M1 to M5, each step of the Daily Briefing journey, and the enable and rollback.
//! `protocol/checkpoints/candidate.sh` runs each suite through its own runner and keeps what
//! the runner reported; [`candidate_bundle`] reads those reports, C2's conformance reports and
//! C3's `report.json`, and writes `candidate.json` and `candidate.md`. It fails closed: a test
//! that is missing, skipped or failed, a suite that didn't run or exited badly, a report it
//! can't read and anything the manifest doesn't list all fail the bundle. Nothing is assumed
//! to have passed. The people who sign a candidate off do what the bundle's `signOff` lists.
//!
//! [`rehearsal_the_internal_cohort_enables_and_rolls_back_cleanly`] is the rehearsal: the real
//! router, the real cohort routes, an in-memory Microsoft, and a restart on the same database.

use crate::acl::Visibility;
use crate::audit::Filter;
use crate::audit_line::hex;
use crate::briefing::{DailyBriefing, thread_id};
use crate::daily_routine::{Outcome as Ran, ROUTINE, tick};
use crate::notify::{self, push};
use crate::policy::Action;
use crate::protocol::cohort::DAILY_BRIEFING;
use crate::source::http_tests::{ANA, Fake, READ_ONLY, TID, microsoft, reinstall_microsoft};
use crate::tests::{basic, call, call_with};
use crate::users_http_tests::{parse, user_with};
use crate::*;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::time::Duration;

const MANIFEST: &str = include_str!("../../protocol/checkpoints/candidate.json");
const CONFORMANCE: &str = include_str!("../../protocol/v1/conformance.json");

fn manifest() -> Value {
    serde_json::from_str(MANIFEST).unwrap()
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array().map(|a| a.iter().filter_map(|s| s.as_str().map(String::from)).collect()).unwrap_or_default()
}

// ---- What each runner reported ----

/// A test's outcome, worst last, so a name reported twice keeps the worse one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Outcome {
    Passed,
    Skipped,
    Failed,
}

impl Outcome {
    fn name(self) -> &'static str {
        match self {
            Outcome::Passed => "passed",
            Outcome::Skipped => "skipped",
            Outcome::Failed => "failed",
        }
    }
}

/// Every test one suite's run reported, by full name.
type Results = BTreeMap<String, Outcome>;

fn record(r: &mut Results, name: String, o: Outcome) {
    let e = r.entry(name).or_insert(o);
    *e = (*e).max(o);
}

/// Rust's test harness: `test <path> ... ok | FAILED | ignored`.
fn libtest(log: &str) -> Results {
    let mut r = Results::new();
    for line in log.lines() {
        let Some((name, status)) = line.strip_prefix("test ").and_then(|l| l.split_once(" ... ")) else { continue };
        let o = match status.trim() {
            "ok" => Outcome::Passed,
            "FAILED" => Outcome::Failed,
            s if s.starts_with("ignored") => Outcome::Skipped,
            _ => continue,
        };
        record(&mut r, name.trim().to_string(), o);
    }
    r
}

/// Jest's `--json` report. A test is its describe titles and its own, joined by " > "; a file
/// that failed to run counts as one failed test.
fn jest(report: &Value) -> Option<Results> {
    let mut r = Results::new();
    for file in report["testResults"].as_array()? {
        let mut failed = false;
        for a in file["assertionResults"].as_array()? {
            let mut parts = strings(&a["ancestorTitles"]);
            parts.push(a["title"].as_str()?.to_string());
            let o = match a["status"].as_str()? {
                "passed" => Outcome::Passed,
                "failed" => Outcome::Failed,
                _ => Outcome::Skipped,
            };
            failed |= o == Outcome::Failed;
            record(&mut r, parts.join(" > "), o);
        }
        if file["status"] == "failed" && !failed {
            let name = file["name"].as_str().unwrap_or("?");
            record(&mut r, format!("{} (file)", name.rsplit('/').next().unwrap_or(name)), Outcome::Failed);
        }
    }
    Some(r)
}

/// `candidate-node-reporter.mjs`'s lines for `node --test`.
fn node(lines: &str) -> Option<Results> {
    let mut r = Results::new();
    for line in lines.lines().filter(|l| !l.trim().is_empty()) {
        let v: Value = serde_json::from_str(line).ok()?;
        let o = match v["outcome"].as_str()? {
            "passed" => Outcome::Passed,
            "skipped" => Outcome::Skipped,
            _ => Outcome::Failed,
        };
        record(&mut r, v["name"].as_str()?.to_string(), o);
    }
    Some(r)
}

/// JUnit XML from `swift test --xunit-output`: a test is `<classname>/<name>`.
fn xunit(xml: &str) -> Option<Results> {
    let doc = roxmltree::Document::parse(xml).ok()?;
    let mut r = Results::new();
    for case in doc.descendants().filter(|n| n.has_tag_name("testcase")) {
        let name = format!("{}/{}", case.attribute("classname")?, case.attribute("name")?);
        let o = if case.children().any(|c| c.has_tag_name("failure") || c.has_tag_name("error")) {
            Outcome::Failed
        } else if case.children().any(|c| c.has_tag_name("skipped")) {
            Outcome::Skipped
        } else {
            Outcome::Passed
        };
        record(&mut r, name, o);
    }
    Some(r)
}

/// The extension each runtime's reports have.
fn extension(runtime: &str) -> Option<&'static str> {
    Some(match runtime {
        "libtest" => "log",
        "jest" => "json",
        "node" => "jsonl",
        "xunit" => "xml",
        _ => return None,
    })
}

/// One suite's run, read from `results/<suite>/`: its tests, the files they came from with
/// their digests, what `candidate.sh` recorded about the run, and anything wrong with it.
struct Suite {
    results: Results,
    files: Vec<Value>,
    meta: Value,
    problems: Vec<String>,
}

fn read_suite(dir: &Path, id: &str, runtime: &str, commit: Option<&str>) -> Suite {
    let mut s = Suite { results: Results::new(), files: Vec::new(), meta: Value::Null, problems: Vec::new() };
    let Some(ext) = extension(runtime) else {
        s.problems.push(format!("{id}: unknown runtime {runtime}"));
        return s;
    };
    let mut entries: Vec<PathBuf> = std::fs::read_dir(dir).into_iter().flatten().flatten().map(|e| e.path()).collect();
    entries.sort();
    if entries.is_empty() {
        s.problems.push(format!("{id}: didn't run (no results)"));
        return s;
    }
    for path in entries {
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        let Ok(bytes) = std::fs::read(&path) else {
            s.problems.push(format!("{id}: can't read {name}"));
            continue;
        };
        if name == "meta.json" {
            s.meta = serde_json::from_slice(&bytes).unwrap_or_else(|_| {
                s.problems.push(format!("{id}: meta.json isn't JSON"));
                Value::Null
            });
            continue;
        }
        if path.extension().and_then(|e| e.to_str()) != Some(ext) {
            s.problems.push(format!("{id}: {name} isn't a {runtime} report"));
            continue;
        }
        let text = String::from_utf8_lossy(&bytes);
        let parsed = match runtime {
            "libtest" => Some(libtest(&text)),
            "jest" => serde_json::from_str(&text).ok().and_then(|v| jest(&v)),
            "node" => node(&text),
            _ => xunit(&text),
        };
        match parsed {
            Some(r) => {
                s.files.push(json!({ "file": name, "sha256": hex(&Sha256::digest(&bytes)), "bytes": bytes.len(), "tests": r.len() }));
                for (t, o) in r {
                    record(&mut s.results, t, o);
                }
            }
            None => s.problems.push(format!("{id}: {name} isn't a readable {runtime} report")),
        }
    }
    match s.meta["status"].as_i64() {
        Some(0) => {}
        Some(n) => s.problems.push(format!("{id}: exited with status {n}")),
        None => s.problems.push(format!("{id}: no exit status (meta.json), so it didn't run through candidate.sh")),
    }
    if s.meta.is_object() {
        match (s.meta["commit"].as_str().filter(|c| !c.is_empty()), commit) {
            (None, _) => s.problems.push(format!("{id}: meta.json names no commit")),
            (Some(theirs), Some(ours)) if theirs != ours => s.problems.push(format!("{id}: ran at {theirs}, not {ours}")),
            _ => {}
        }
    }
    if s.results.is_empty() {
        s.problems.push(format!("{id}: reported no tests"));
    }
    for (t, o) in &s.results {
        if *o == Outcome::Failed {
            s.problems.push(format!("{id}: {t} failed"));
        }
    }
    s
}

// ---- The bundle ----

/// Where and for what the bundle is made.
struct Build {
    commit: Option<String>,
    git_ref: Option<String>,
    run: Value,
    /// Made by CI, so C3's report must name the same commit.
    ci: bool,
    at: i64,
}

impl Build {
    fn from_env() -> Build {
        let env = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
        let run = match (env("GITHUB_SERVER_URL"), env("GITHUB_REPOSITORY"), env("GITHUB_RUN_ID")) {
            (Some(s), Some(r), Some(id)) => json!({ "id": id, "attempt": env("GITHUB_RUN_ATTEMPT"), "url": format!("{s}/{r}/actions/runs/{id}") }),
            _ => Value::Null,
        };
        Build { commit: env("GITHUB_SHA").or_else(|| env("SUPERBOT_CANDIDATE_COMMIT")), git_ref: env("GITHUB_REF"), ci: env("GITHUB_SHA").is_some(), run, at: db::now() }
    }
}

/// One proof's outcome: `Ok` with what it is, or why it doesn't count.
fn proof(p: &Value, suites: &BTreeMap<String, Suite>, dir: &Path) -> (Value, Option<String>) {
    if let (Some(suite), Some(test)) = (p["suite"].as_str(), p["test"].as_str()) {
        let got = suites.get(suite).and_then(|s| s.results.get(test));
        let outcome = got.map_or("not run", |o| o.name());
        let v = json!({ "suite": suite, "test": test, "outcome": outcome });
        return (v, (got != Some(&Outcome::Passed)).then(|| format!("{suite}: {test}: {outcome}")));
    }
    if let (Some(runtime), Some(fixture)) = (p["conformance"].as_str(), p["fixture"].as_str()) {
        let got = std::fs::read_to_string(dir.join("c2").join(runtime).join("canonical").join(fixture)).ok().map(|s| s.trim().to_string());
        let outcome = got.as_deref().unwrap_or("not replayed").to_string();
        let v = json!({ "conformance": runtime, "fixture": fixture, "outcome": outcome });
        return (v, (outcome != "replayed").then(|| format!("C2 {runtime}: {fixture}: {outcome}")));
    }
    (p.clone(), Some(format!("unreadable proof {p}")))
}

/// What `candidate.sh` recorded of an upstream gate's own run (`upstream/<gate>.json`): it
/// must have exited 0, at this commit.
fn gate_run(gate: &str, dir: &Path, b: &Build, failures: &mut Vec<String>) -> Value {
    let Some(r) = std::fs::read(dir.join("upstream").join(format!("{gate}.json"))).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok()) else {
        failures.push(format!("{gate}: no record of how its run ended (upstream/{gate}.json)"));
        return Value::Null;
    };
    match r["status"].as_i64() {
        Some(0) => {}
        Some(n) => failures.push(format!("{gate}: its run exited with status {n}")),
        None => failures.push(format!("{gate}: its record has no exit status")),
    }
    match (r["commit"].as_str().filter(|c| !c.is_empty()), &b.commit) {
        (None, _) => failures.push(format!("{gate}: its record names no commit")),
        (Some(theirs), Some(ours)) if theirs != ours => failures.push(format!("{gate}: ran at {theirs}, not {ours}")),
        _ => {}
    }
    r
}

/// C2: its own run passed at this commit, its parity test passed in this run, and its conformance reports, read here, cover every
/// canonical fixture in every runtime.
fn upstream_c2(m: &Value, suites: &BTreeMap<String, Suite>, dir: &Path, b: &Build, failures: &mut Vec<String>) -> Value {
    let spec = &m["upstream"]["C2"];
    let before = failures.len();
    let run = gate_run("C2", dir, b, failures);
    let (parity, why) = proof(spec, suites, dir);
    failures.extend(why.map(|w| format!("C2: parity: {w}")));
    let conformance: Value = serde_json::from_str(CONFORMANCE).unwrap();
    let mut runtimes = Map::new();
    let mut ok = parity["outcome"] == "passed" && failures.len() == before;
    for rt in strings(&conformance["runtimes"]) {
        let mut replayed = Vec::new();
        for (fixture, scenario) in conformance["canonical"].as_object().unwrap() {
            let got = std::fs::read_to_string(dir.join("c2").join(&rt).join("canonical").join(fixture)).unwrap_or_default();
            if got.trim() == "replayed" {
                replayed.push(json!(scenario));
            } else {
                ok = false;
                failures.push(format!("C2: {rt} didn't replay {fixture}"));
            }
        }
        let invalid = std::fs::read_dir(dir.join("c2").join(&rt).join("invalid")).map(|d| d.count()).unwrap_or(0);
        runtimes.insert(rt, json!({ "canonical": replayed, "invalid": invalid }));
    }
    json!({ "result": if ok { "pass" } else { "fail" }, "adr": spec["adr"], "run": run, "parity": parity, "runtimes": runtimes })
}

/// C3: its own run passed at this commit, and its report passed, for this commit, with every
/// surface proved.
fn upstream_c3(m: &Value, dir: &Path, b: &Build, failures: &mut Vec<String>) -> Value {
    let spec = &m["upstream"]["C3"];
    let before = failures.len();
    let run = gate_run("C3", dir, b, failures);
    let path = dir.join(spec["report"].as_str().unwrap());
    let Some(r) = std::fs::read(&path).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok()) else {
        failures.push(format!("C3: no readable report at {}", spec["report"].as_str().unwrap()));
        return json!({ "result": "fail", "adr": spec["adr"], "gateRun": run, "report": null });
    };
    if r["checkpoint"] != "C3" || r["result"] != "pass" {
        failures.push(format!("C3: the report says {} for {}", r["result"], r["checkpoint"]));
    }
    for f in r["failures"].as_array().into_iter().flatten() {
        failures.push(format!("C3: {}", f.as_str().unwrap_or_default()));
    }
    let surfaces = r["surfaces"].as_object().cloned().unwrap_or_default();
    if surfaces.is_empty() {
        failures.push("C3: the report lists no surfaces".into());
    }
    let mut results = Map::new();
    for (surface, s) in &surfaces {
        if s["result"] != "pass" {
            failures.push(format!("C3: {surface}: {}", s["result"]));
        }
        results.insert(surface.clone(), s["result"].clone());
    }
    match (&b.commit, r["commit"].as_str()) {
        (Some(ours), Some(theirs)) if ours != theirs => failures.push(format!("C3: the report is for {theirs}, not {ours}")),
        (Some(_), None) if b.ci => failures.push("C3: the report names no commit".into()),
        _ => {}
    }
    json!({ "result": if failures.len() == before { "pass" } else { "fail" }, "adr": spec["adr"], "gateRun": run, "commit": r["commit"], "run": r["run"], "surfaces": results })
}

/// Reads everything under `dir` against the manifest. `failures` empty means pass.
fn assemble(m: &Value, dir: &Path, b: &Build) -> Value {
    let mut failures = Vec::new();
    if b.commit.is_none() {
        failures.push("no commit: set GITHUB_SHA or SUPERBOT_CANDIDATE_COMMIT".into());
    }
    let mut suites = BTreeMap::new();
    let mut suite_view = Map::new();
    for (id, spec) in m["suites"].as_object().unwrap() {
        let runtime = spec["runtime"].as_str().unwrap_or_default();
        let s = read_suite(&dir.join("results").join(id), id, runtime, b.commit.as_deref());
        let count = |o: Outcome| s.results.values().filter(|x| **x == o).count();
        suite_view.insert(
            id.clone(),
            json!({
                "result": if s.problems.is_empty() { "pass" } else { "fail" },
                "runtime": runtime, "runs": spec["runs"], "runner": s.meta["runner"], "command": s.meta["command"],
                "tests": s.results.len(), "passed": count(Outcome::Passed), "skipped": count(Outcome::Skipped), "failed": count(Outcome::Failed),
                "files": s.files,
            }),
        );
        failures.extend(s.problems.iter().cloned());
        suites.insert(id.clone(), s);
    }
    for e in std::fs::read_dir(dir.join("results")).into_iter().flatten().flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        if !suites.contains_key(&name) {
            failures.push(format!("{name}: results from a suite the manifest doesn't list"));
        }
    }

    let requirements: Vec<String> = m["requirements"].as_object().unwrap().keys().cloned().collect();
    let mut surfaces = Map::new();
    for (surface, spec) in m["surfaces"].as_object().unwrap() {
        let mut proved = Map::new();
        let mut missing = Vec::new();
        for req in &requirements {
            let listed = spec["proofs"][req].as_array().cloned().unwrap_or_default();
            if listed.is_empty() {
                failures.push(format!("{surface}: {req}: the manifest lists no proof"));
                missing.push(req.clone());
                continue;
            }
            let mut outcomes = Vec::new();
            let mut ok = true;
            for p in &listed {
                let (v, why) = proof(p, &suites, dir);
                if let Some(why) = why {
                    ok = false;
                    failures.push(format!("{surface}: {req}: {why}"));
                }
                outcomes.push(v);
            }
            if !ok {
                missing.push(req.clone());
            }
            proved.insert(req.clone(), json!({ "result": if ok { "pass" } else { "fail" }, "proofs": outcomes }));
        }
        for req in spec["proofs"].as_object().into_iter().flat_map(|o| o.keys()) {
            if !requirements.contains(req) {
                failures.push(format!("{surface}: {req}: proved, but the manifest doesn't require it"));
            }
        }
        surfaces.insert(
            surface.clone(),
            json!({ "client": spec["client"], "runner": spec["runner"], "result": if missing.is_empty() { "pass" } else { "fail" }, "requirements": proved, "missing": missing }),
        );
    }

    let c2 = upstream_c2(m, &suites, dir, b, &mut failures);
    let c3 = upstream_c3(m, dir, b, &mut failures);
    json!({
        "gate": m["gate"],
        "name": m["name"],
        "schemaVersion": m["schemaVersion"],
        "result": if failures.is_empty() { "pass" } else { "fail" },
        "commit": b.commit,
        "ref": b.git_ref,
        "run": b.run,
        "generatedAt": b.at,
        "protocolVersion": crate::protocol::VERSION,
        "flag": m["flag"],
        "cohort": m["cohort"],
        "requirements": m["requirements"],
        "groups": m["groups"],
        "surfaces": surfaces,
        "upstream": { "C2": c2, "C3": c3 },
        "suites": suite_view,
        "signOff": { "state": "pending", "note": "CI checks none of these. The release owner records each with its evidence before the cohort is enabled.", "items": m["signOff"] },
        "failures": failures,
    })
}

fn cell(v: &Value) -> &'static str {
    match v.as_str() {
        Some("pass") => "pass",
        Some(_) => "**fail**",
        None => "**missing**",
    }
}

/// The bundle as Markdown, for the job summary and for people.
fn markdown(b: &Value) -> String {
    let result = b["result"].as_str().unwrap_or("fail");
    let mut md = format!("## C4 candidate gate: {result}\n\n");
    let commit = b["commit"].as_str().map_or("unknown commit".to_string(), |c| format!("`{c}`"));
    let run = b["run"]["url"].as_str().map_or(String::new(), |u| format!(" · [run]({u})"));
    md += &format!("{commit}{run} · Protocol Version {} · flag `{}` · cohort `{}`\n\n", b["protocolVersion"].as_str().unwrap_or("?"), b["flag"].as_str().unwrap_or("?"), b["cohort"].as_str().unwrap_or("?"));
    md += "This is CI's evidence only. A release candidate also needs the human sign-off at the end.\n";
    let surfaces = b["surfaces"].as_object().cloned().unwrap_or_default();
    let names: Vec<&String> = surfaces.keys().collect();
    for (group, title) in [("mirror", "M1 to M5"), ("journey", "Daily Briefing journey"), ("rehearsal", "Enable and rollback rehearsal")] {
        md += &format!("\n### {title}\n\n| | {} |\n|---|{}\n", names.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(" | "), "---|".repeat(names.len()));
        for req in strings(&b["groups"][group]) {
            let cells: Vec<&str> = names.iter().map(|s| cell(&surfaces[s.as_str()]["requirements"][&req]["result"])).collect();
            md += &format!("| {req} | {} |\n", cells.join(" | "));
        }
    }
    md += "\n### Upstream gates\n\n| Gate | Result |\n|---|---|\n";
    for gate in ["C2", "C3"] {
        md += &format!("| {gate} | {} |\n", cell(&b["upstream"][gate]["result"]));
    }
    md += "\n### Suites\n\n| Suite | Runtime | Runner | Tests | Passed | Skipped | Failed | Result |\n|---|---|---|---|---|---|---|---|\n";
    for (id, s) in b["suites"].as_object().into_iter().flatten() {
        md += &format!(
            "| {id} | {} | {} | {} | {} | {} | {} | {} |\n",
            s["runtime"].as_str().unwrap_or("?"),
            s["runner"].as_str().unwrap_or("?"),
            s["tests"],
            s["passed"],
            s["skipped"],
            s["failed"],
            cell(&s["result"])
        );
    }
    let failures = strings(&b["failures"]);
    if !failures.is_empty() {
        md += "\n### Failures\n\n";
        for f in failures {
            md += &format!("- {f}\n");
        }
    }
    md += "\n### Human sign-off (not checked by CI)\n\n";
    for item in strings(&b["signOff"]["items"]) {
        md += &format!("- [ ] {item}\n");
    }
    md
}

#[test]
#[ignore = "needs every suite's results; protocol/checkpoints/candidate.sh bundle runs it"]
fn candidate_bundle() {
    let dir = PathBuf::from(std::env::var("SUPERBOT_CANDIDATE_DIR").expect("SUPERBOT_CANDIDATE_DIR holds the results"));
    let bundle = assemble(&manifest(), &dir, &Build::from_env());
    let md = markdown(&bundle);
    std::fs::write(dir.join("candidate.json"), serde_json::to_vec_pretty(&bundle).unwrap()).unwrap();
    std::fs::write(dir.join("candidate.md"), &md).unwrap();
    if let Ok(path) = std::env::var("GITHUB_STEP_SUMMARY") {
        let mut file = std::fs::OpenOptions::new().append(true).create(true).open(path).unwrap();
        std::io::Write::write_all(&mut file, format!("{md}\n").as_bytes()).unwrap();
    }
    assert!(bundle["result"] == "pass", "this build isn't a candidate:\n{}", strings(&bundle["failures"]).join("\n"));
}

// ---- The enable and rollback rehearsal ----

const V1: &str = "SuperBot-Protocol-Version: 1.0\r\n";
const COHORT: &str = "internal";
const HOUR: i64 = 3_600_000;
const DAY: i64 = 24 * HOUR;
const PHONE: &str = "ExponentPushToken[ana-phone]";

/// 07:30 in London on Monday 21 December 2026: the first briefing is due then.
fn due() -> i64 {
    chrono::DateTime::parse_from_rfc3339("2026-12-21T07:30:00Z").unwrap().timestamp_millis()
}

/// A running botd, in its own runtime as in its own process: `stop` ends it as a stopped
/// botd ends, taking every task it started (timers, notices, workers) with it.
struct Botd {
    port: u16,
    app: AppState,
    rt: tokio::runtime::Runtime,
    shutdown: tokio::sync::oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
}

impl Botd {
    /// Runs `f` inside this botd, so anything it starts ends with it.
    fn spawn<F: std::future::Future + Send + 'static>(&self, f: F) -> tokio::task::JoinHandle<F::Output>
    where
        F::Output: Send + 'static,
    {
        self.rt.spawn(f)
    }

    /// Shuts down as botd does, waits for the server to end and its runtime to go, and checks
    /// nothing still holds this botd's state or its database, so the next botd on the same
    /// directory really is a restart.
    async fn stop(self) {
        let Botd { port, app, rt, shutdown, task } = self;
        app.shutdown();
        let _ = shutdown.send(());
        tokio::time::timeout(Duration::from_secs(5), task).await.expect("botd stops").unwrap();
        rt.shutdown_background();
        assert!(tokio::net::TcpStream::connect(("127.0.0.1", port)).await.is_err(), "the old botd no longer answers");
        for _ in 0..500 {
            if Arc::strong_count(&app) == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(Arc::strong_count(&app), 1, "nothing still holds the old botd's state");
        drop(app);
    }
}

/// botd on `dir`'s database, as `serve_app` serves it, with the Daily Briefing and an
/// in-memory push provider: after `stop`, a second call on the same `dir` is a restart.
fn serve_on(dir: &Path, password: &str, fake: &Arc<Fake>, rec: &push::fake::Recorder) -> Botd {
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let app = runner::test_app_in(dir.to_path_buf());
    users::ensure_operator(&app.db, "Owner", None);
    let auth = Auth { password: password.to_string(), hosts: allowed_hosts("127.0.0.1", port, ""), ..Auth::new(Some(app.clone())) };
    let _ = app.control_plane.set(auth.machines.clone());
    reinstall_microsoft(&app, fake);
    app.routines.set_briefer(Arc::new(DailyBriefing));
    let p = push::Push::new(Box::new(rec.clone()), users::SessionConfig::default());
    assert!(app.notifier.set(Arc::new(notify::Notifier::new(None, Some("https://bots.example.com".into())).with_push(p))).is_ok());
    let r = router(app.clone(), Arc::new(auth));
    let (shutdown, stopped) = tokio::sync::oneshot::channel::<()>();
    let task = rt.spawn(async move {
        let listener = tokio::net::TcpListener::from_std(listener).unwrap();
        axum::serve(listener, r.into_make_service_with_connect_info::<SocketAddr>())
            .with_graceful_shutdown(async move {
                let _ = stopped.await;
            })
            .await
            .unwrap();
    });
    Botd { port, app, rt, shutdown, task }
}

/// One scheduler tick inside `botd`, at `at`.
async fn ticked(botd: &Botd, at: i64) -> Vec<Ran> {
    let app = botd.app.clone();
    botd.spawn(async move { tick(&app, at).await.unwrap() }).await.unwrap()
}

async fn v1(port: u16, method: &str, path: &str, auth: &str, body: &Value) -> (u16, Value) {
    let body = if body.is_null() { String::new() } else { body.to_string() };
    let (code, _, got) = call_with(port, method, path, auth, V1, &body).await;
    (code, if got.is_empty() { Value::Null } else { parse(&got) })
}

async fn api(port: u16, method: &str, path: &str, auth: &str, body: &Value) -> (u16, Value) {
    let body = if body.is_null() { String::new() } else { body.to_string() };
    let (code, got) = call(port, method, path, auth, &body).await;
    (code, if got.trim().is_empty() { Value::Null } else { parse(&got) })
}

async fn set_flag(port: u16, admin: &str, cohort: &str, enabled: bool, reason: &str) -> Value {
    let (code, got) = api(port, "PUT", &format!("/api/admin/cohorts/{cohort}/workflows/{DAILY_BRIEFING}"), admin, &json!({ "enabled": enabled, "reason": reason })).await;
    assert_eq!(code, 200, "{got}");
    got
}

async fn flag(port: u16, auth: &str) -> Value {
    let (code, got) = v1(port, "GET", "/api/v1/capabilities", auth, &Value::Null).await;
    assert_eq!(code, 200, "{got}");
    got["workflows"].as_array().and_then(|w| w.iter().find(|f| f["id"] == DAILY_BRIEFING)).cloned().unwrap_or(Value::Null)
}

/// Refused because the workflow is off for this person: botd's 403 `workflow_disabled`.
fn refused_off(what: &str, (code, got): (u16, Value)) {
    assert_eq!((code, got["code"].as_str()), (403, Some("workflow_disabled")), "{what}: {got}");
}

/// Starts a consent, approves it at Microsoft for Ana's mailbox, read-only, and follows the
/// redirect back.
async fn connect(port: u16, auth: &str, fake: &Fake) {
    let (code, got) = api(port, "POST", "/api/sources/m365/connect", auth, &Value::Null).await;
    assert_eq!(code, 200, "{got}");
    let u = url::Url::parse(got["authorizeUrl"].as_str().unwrap()).unwrap();
    assert_eq!(u.host_str(), Some("login.microsoftonline.com"), "Microsoft's own consent page");
    let q: HashMap<String, String> = u.query_pairs().into_owned().collect();
    let code = fake.approve(&q["code_challenge"], ANA, READ_ONLY);
    let (status, _, page) = call_with(port, "GET", &format!("/api/sources/m365/callback?code={code}&state={}", q["state"]), "", "", "").await;
    assert_eq!(status, 200, "{page}");
}

async fn snapshot(port: u16, auth: &str) -> Value {
    let (code, got) = v1(port, "GET", "/api/v1/snapshot", auth, &Value::Null).await;
    assert_eq!(code, 200, "{got}");
    got
}

async fn briefings(port: u16, auth: &str, user: &str) -> Vec<Value> {
    let thread = thread_id(user);
    snapshot(port, auth).await["messages"].as_array().unwrap().iter().filter(|m| m["threadId"] == thread.as_str()).cloned().collect()
}

/// Moves the Routine's start back to `from`, as if it had been set then: the scheduler makes
/// nothing due before it.
fn active_from(app: &AppState, user: &str, from: i64) {
    let n = app.db.with_conn(|c| c.execute("UPDATE daily_routines SET active_from = ?1 WHERE user_id = ?2 AND routine = ?3", rusqlite::params![from, user, ROUTINE])).unwrap();
    assert_eq!(n, 1);
}

fn delivered(out: &[Ran]) -> usize {
    out.iter().filter(|o| **o == Ran::Delivered).count()
}

fn healthy(app: &AppState) {
    let (check, broken): (String, i64) = app
        .db
        .with_conn(|c| Ok::<_, rusqlite::Error>((c.query_row("PRAGMA integrity_check", [], |r| r.get(0))?, c.prepare("PRAGMA foreign_key_check")?.query_map([], |_| Ok(()))?.count() as i64)))
        .unwrap();
    assert_eq!((check.as_str(), broken), ("ok", 0), "the database is whole");
}

/// What a person's windows hold, without what moves on its own (the cursor, the time).
fn held(snap: &Value) -> Value {
    json!({ "threads": snap["threads"], "messages": snap["messages"], "cards": snap["cards"], "drafts": snap["drafts"], "readMarkers": snap["readMarkers"], "unread": snap["unread"], "runs": snap["runs"], "capabilities": snap["capabilities"] })
}

#[tokio::test]
async fn rehearsal_the_internal_cohort_enables_and_rolls_back_cleanly() {
    let dir = db::temp_path("candidate");
    let password = random_hex(16);
    let admin = basic(&password);
    let fake = microsoft();
    let rec = push::fake::Recorder::default();
    let botd = serve_on(&dir, &password, &fake, &rec);
    let (port, app) = (botd.port, botd.app.clone());
    let t = due();

    // Ana is in the internal cohort, signed in with Entra; Bo is in another pilot cohort that
    // already has the workflow on, so a rollback of the internal cohort must not touch him.
    let (ana, ana_auth) = user_with(port, &admin, "ana@example.com", "member").await;
    let issuer = format!("https://login.microsoftonline.com/{TID}/v2.0");
    app.db.link_identity(&ana, &db::NewIdentity { provider: "entra", issuer: &issuer, subject: ANA, tenant: Some(TID), email: None, created_by: Some("test") }).unwrap();
    let (bo, bo_auth) = user_with(port, &admin, "bo@example.com", "member").await;
    for (cohort, who) in [(COHORT, &ana), ("pilot_b", &bo)] {
        let (code, got) = api(port, "PUT", &format!("/api/admin/cohorts/{cohort}/members/{who}"), &admin, &Value::Null).await;
        assert_eq!(code, 200, "{got}");
    }
    set_flag(port, &admin, "pilot_b", true, "Pilot B is on already").await;
    let (code, got) = api(port, "PUT", "/api/me/push", &ana_auth, &json!({ "token": PHONE, "platform": "ios" })).await;
    assert_eq!(code, 200, "{got}");

    // Before: off for the internal cohort. Nothing new starts; everything else works.
    assert_eq!(flag(port, &ana_auth).await["enabled"], false);
    refused_off("connecting", api(port, "POST", "/api/sources/m365/connect", &ana_auth, &Value::Null).await);
    refused_off("scheduling", api(port, "PUT", "/api/briefing/routine", &ana_auth, &json!({ "time": "07:30", "timezone": "Europe/London" })).await);
    snapshot(port, &ana_auth).await;

    // Enable, with a reason: the pilot turns on for Ana, and only the flag changed.
    let on = set_flag(port, &admin, COHORT, true, "C4 candidate passed").await;
    assert_eq!(on["changed"], true, "{on}");
    let enabled = flag(port, &ana_auth).await;
    assert_eq!((enabled["enabled"].as_bool(), enabled["cohort"].as_str()), (Some(true), Some(COHORT)), "{enabled}");
    assert_eq!(snapshot(port, &ana_auth).await["capabilities"]["workflows"][0], enabled, "the mirror carries the flag");

    // The journey: connect read-only, schedule, a due run delivers a cited briefing.
    connect(port, &ana_auth, &fake).await;
    let (code, got) = api(port, "GET", "/api/sources", &ana_auth, &Value::Null).await;
    assert_eq!(code, 200, "{got}");
    assert!(got.to_string().contains("m365"), "{got}");
    let (code, got) = api(port, "PUT", "/api/briefing/routine", &ana_auth, &json!({ "time": "07:30", "timezone": "Europe/London" })).await;
    assert_eq!(code, 200, "{got}");
    active_from(&app, &ana, t - 2 * DAY);
    fake.deliver(ANA, "m-1", t - 3 * HOUR, "Budget review");
    fake.deliver(ANA, "m-2", t - HOUR, "Lunch");
    assert_eq!(delivered(&ticked(&botd, t + 1000).await), 1);
    let first = briefings(port, &ana_auth, &ana).await;
    assert_eq!(first.len(), 1, "{first:?}");
    assert!(first[0]["text"].as_str().unwrap().contains("Budget review") && first[0]["citations"].as_array().is_some_and(|c| c.len() == 2), "{}", first[0]);
    assert_eq!(rec.to(PHONE).len(), 1);

    // A Review Card opens for Ana while the pilot is on.
    let bot = app.db.create_bot_owned("Ops", "#fff", "waddle", "claude", None, true, &ana, Visibility::Private);
    let hook = botd.spawn({
        let (app, bot) = (app.clone(), bot.clone());
        async move { app.check(&bot, "claude", "Bash", json!({ "command": "git push origin main" }), None, None).await }
    });
    let mut card = Value::Null;
    for _ in 0..300 {
        if let Some(c) = snapshot(port, &ana_auth).await["cards"].as_array().and_then(|c| c.first().cloned()) {
            card = c;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(card["state"], "open", "{card}");

    // Roll back: the pilot turns off for Ana at once, with a new revision; Bo keeps his.
    let off = set_flag(port, &admin, COHORT, false, "Rollback rehearsal").await;
    assert_eq!(off["changed"], true, "{off}");
    let rolled = flag(port, &ana_auth).await;
    assert_eq!(rolled["enabled"], false, "{rolled}");
    assert_ne!(rolled["revision"], enabled["revision"], "clients see a newer revision");
    assert_eq!(flag(port, &bo_auth).await["enabled"], true, "another cohort's flag is untouched");
    refused_off("connecting", api(port, "POST", "/api/sources/m365/connect", &ana_auth, &Value::Null).await);
    refused_off("rescheduling", api(port, "PUT", "/api/briefing/routine", &ana_auth, &json!({ "time": "08:00", "timezone": "Europe/London" })).await);

    // The next day's run starts nothing: no briefing, no push. Past briefings stay.
    let out = ticked(&botd, t + DAY + 1000).await;
    assert_eq!(delivered(&out), 0, "{out:?}");
    assert_eq!(briefings(port, &ana_auth, &ana).await, first, "past briefings stay as they were");
    assert_eq!(rec.to(PHONE).len(), 1);

    // Stopping still works with the flag off: pause, but not resume.
    let (code, got) = api(port, "POST", "/api/briefing/routine/pause", &ana_auth, &Value::Null).await;
    assert_eq!(code, 200, "{got}");
    refused_off("resuming", api(port, "POST", "/api/briefing/routine/resume", &ana_auth, &Value::Null).await);

    // The open card isn't stuck: Ana reviews and decides it, once.
    let id = card["id"].as_str().unwrap();
    let (code, got) = v1(port, "POST", &format!("/api/v1/cards/{id}/challenges"), &ana_auth, &json!({ "protocolVersion": "1.0", "rev": card["rev"], "digest": card["digest"] })).await;
    assert_eq!(code, 201, "{got}");
    let decide = json!({ "protocolVersion": "1.0", "commandId": "cmd_rehearsal_0001", "kind": "card.decide", "cardId": id, "rev": card["rev"], "digest": card["digest"], "optionId": "approve", "challenge": got["challenge"] });
    let (code, got) = v1(port, "POST", "/api/v1/commands", &ana_auth, &decide).await;
    assert_eq!((code, got["state"].as_str()), (200, Some("committed")), "{got}");
    assert_eq!(tokio::time::timeout(Duration::from_secs(5), hook).await.unwrap().unwrap().action, Action::Allow);
    assert!(app.db.approvals(Some("pending"), None, 100).is_empty(), "no approval left waiting");

    // Bo's surfaces are as they were.
    snapshot(port, &bo_auth).await;
    let (code, _) = api(port, "GET", "/api/auth/me", &bo_auth, &Value::Null).await;
    assert_eq!(code, 200);

    // Restart on the same database: still off, sessions still good, nothing corrupt or lost.
    let before = held(&snapshot(port, &ana_auth).await);
    drop(app);
    botd.stop().await;
    let botd = serve_on(&dir, &password, &fake, &rec);
    let (port, app) = (botd.port, botd.app.clone());
    healthy(&app);
    assert_eq!(flag(port, &ana_auth).await, rolled, "the rollback survives the restart");
    assert_eq!(held(&snapshot(port, &ana_auth).await), before, "every window reads what it read before");
    for auth in [&ana_auth, &bo_auth] {
        assert_eq!(api(port, "GET", "/api/auth/me", auth, &Value::Null).await.0, 200, "sessions survive the restart");
    }
    assert_eq!(delivered(&ticked(&botd, t + DAY + 2000).await), 0);

    // Disconnecting never needs the flag.
    let (code, got) = api(port, "DELETE", "/api/sources/m365", &ana_auth, &Value::Null).await;
    assert_eq!((code, got["disconnected"].as_bool()), (200, Some(true)), "{got}");

    // Re-enable: it all works again, and the next run delivers exactly once.
    set_flag(port, &admin, COHORT, true, "Rollback rehearsal: back on").await;
    assert_eq!(flag(port, &ana_auth).await["enabled"], true);
    connect(port, &ana_auth, &fake).await;
    let (code, got) = api(port, "POST", "/api/briefing/routine/resume", &ana_auth, &Value::Null).await;
    assert_eq!(code, 200, "{got}");
    active_from(&app, &ana, t + DAY);
    fake.deliver(ANA, "m-3", t + 2 * DAY - HOUR, "Offsite");
    assert_eq!(delivered(&ticked(&botd, t + 2 * DAY + 1000).await), 1);
    assert_eq!(delivered(&ticked(&botd, t + 2 * DAY + 2000).await), 0, "once per day");
    let now = briefings(port, &ana_auth, &ana).await;
    assert_eq!(now.len(), 2, "{now:?}");
    assert!(now[1]["text"].as_str().unwrap().contains("Offsite"), "{}", now[1]);
    assert_eq!(rec.to(PHONE).len(), 2);

    // The audit log has every change, in order, with its reason.
    let changes: Vec<(String, Value)> = app
        .db
        .audit_events(&Filter { actions: vec!["cohort.*".into()], ..Default::default() }, 100, true)
        .into_iter()
        .filter(|e| e.target_id.as_deref() == Some(COHORT) && e.action.starts_with("cohort.workflow_"))
        .map(|e| (e.action, e.details["reason"].clone()))
        .collect();
    assert_eq!(
        changes,
        [
            ("cohort.workflow_enabled".to_string(), json!("C4 candidate passed")),
            ("cohort.workflow_disabled".to_string(), json!("Rollback rehearsal")),
            ("cohort.workflow_enabled".to_string(), json!("Rollback rehearsal: back on")),
        ]
    );

    // Signing out ends the session; nothing reads with it after.
    let (code, _) = api(port, "POST", "/api/auth/logout", &ana_auth, &Value::Null).await;
    assert_eq!(code, 200);
    assert_eq!(v1(port, "GET", "/api/v1/snapshot", &ana_auth, &Value::Null).await.0, 401);
    assert_eq!(api(port, "GET", "/api/auth/me", &bo_auth, &Value::Null).await.0, 200, "only Ana's session ended");
    healthy(&app);
    drop(app);
    botd.stop().await;
}

// ---- The bundle fails closed ----

#[test]
fn each_runner_report_reads_as_names_and_outcomes_and_a_repeat_keeps_the_worse() {
    let log = "running 4 tests\ntest a::b ... ok\ntest a::c ... FAILED\ntest a::d ... ignored, needs X\ntest a::b ... FAILED\ntest result: FAILED. 1 passed\n";
    let r = libtest(log);
    assert_eq!(r.get("a::b"), Some(&Outcome::Failed), "the worse of two");
    assert_eq!((r.get("a::c"), r.get("a::d"), r.len()), (Some(&Outcome::Failed), Some(&Outcome::Skipped), 3));

    let report = json!({ "testResults": [
        { "name": "/x/src/__tests__/protocolA.test.ts", "status": "passed", "assertionResults": [
            { "ancestorTitles": ["A", "B"], "title": "works", "status": "passed" },
            { "ancestorTitles": [], "title": "later", "status": "todo" },
            { "ancestorTitles": ["A"], "title": "skipped", "status": "pending" },
        ] },
        { "name": "/x/src/__tests__/protocolB.test.ts", "status": "failed", "assertionResults": [] },
    ] });
    let r = jest(&report).unwrap();
    assert_eq!(r.get("A > B > works"), Some(&Outcome::Passed));
    assert_eq!((r.get("later"), r.get("A > skipped")), (Some(&Outcome::Skipped), Some(&Outcome::Skipped)));
    assert_eq!(r.get("protocolB.test.ts (file)"), Some(&Outcome::Failed), "a file that didn't run fails");
    assert!(jest(&json!({ "nothing": [] })).is_none());

    let r = node("{\"file\":\"f\",\"name\":\"S > t\",\"outcome\":\"passed\"}\n{\"file\":\"f\",\"name\":\"S > u\",\"outcome\":\"skipped\"}\n{\"file\":\"f\",\"name\":\"S (suite)\",\"outcome\":\"failed\"}\n").unwrap();
    assert_eq!((r["S > t"], r["S > u"], r["S (suite)"]), (Outcome::Passed, Outcome::Skipped, Outcome::Failed));
    assert!(node("not json").is_none());

    let xml = r#"<?xml version="1.0"?><testsuites><testsuite name="T" tests="3">
        <testcase classname="M.S" name="a()" time="0"/>
        <testcase classname="M.S" name="b(x:)" time="0"><failure message="no"/></testcase>
        <testcase classname="M.S" name="c()" time="0"><skipped/></testcase>
    </testsuite></testsuites>"#;
    let r = xunit(xml).unwrap();
    assert_eq!((r["M.S/a()"], r["M.S/b(x:)"], r["M.S/c()"]), (Outcome::Passed, Outcome::Failed, Outcome::Skipped));
    assert!(xunit("<testsuites><testcase").is_none());
}

/// A small manifest of the real shape: two suites, two surfaces, one requirement each way.
fn tiny() -> Value {
    json!({
        "gate": "C4", "name": "Candidate gate", "schemaVersion": 1, "flag": DAILY_BRIEFING, "cohort": COHORT,
        "requirements": { "M1": "one", "enable": "two" },
        "groups": { "mirror": ["M1"], "journey": [], "rehearsal": ["enable"] },
        "suites": { "botd": { "runtime": "libtest", "runs": "cargo test" }, "client": { "runtime": "jest", "runs": "jest" } },
        "upstream": { "C2": { "suite": "botd", "test": "parity", "adr": "a" }, "C3": { "report": "c3/report.json", "adr": "b" } },
        "surfaces": {
            "server": { "client": "botd", "runner": "Linux", "proofs": {
                "M1": [{ "suite": "botd", "test": "m::m1" }, { "conformance": "rust", "fixture": "m1-history-merge.json" }],
                "enable": [{ "suite": "botd", "test": "m::on" }],
            } },
            "web": { "client": "web", "runner": "Linux", "proofs": {
                "M1": [{ "suite": "client", "test": "Mirror > m1" }],
                "enable": [{ "suite": "client", "test": "Flag > on" }],
            } },
        },
        "signOff": ["A person checks it on a device."],
    })
}

fn write(dir: &Path, path: &str, text: &str) {
    let p = dir.join(path);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, text).unwrap();
}

/// Every report a passing build of [`tiny`] leaves.
fn passing() -> PathBuf {
    let dir = db::temp_path("candidate-bundle");
    let meta = |s: &str| json!({ "suite": s, "status": 0, "commit": "abc", "runner": "test", "command": "test" }).to_string();
    write(&dir, "results/botd/meta.json", &meta("botd"));
    write(&dir, "results/botd/botd.log", "test m::m1 ... ok\ntest m::on ... ok\ntest parity ... ok\ntest m::slow ... ignored\n");
    write(&dir, "results/client/meta.json", &meta("client"));
    let jest_report = json!({ "testResults": [{ "name": "p.test.ts", "status": "passed", "assertionResults": [
        { "ancestorTitles": ["Mirror"], "title": "m1", "status": "passed" },
        { "ancestorTitles": ["Flag"], "title": "on", "status": "passed" },
    ] }] });
    write(&dir, "results/client/client.json", &jest_report.to_string());
    let conformance: Value = serde_json::from_str(CONFORMANCE).unwrap();
    for rt in strings(&conformance["runtimes"]) {
        for fixture in conformance["canonical"].as_object().unwrap().keys() {
            write(&dir, &format!("c2/{rt}/canonical/{fixture}"), "replayed\n");
        }
    }
    let c3 = json!({ "checkpoint": "C3", "result": "pass", "commit": "abc", "failures": [], "surfaces": { "ios": { "result": "pass" }, "web": { "result": "pass" } } });
    write(&dir, "c3/report.json", &c3.to_string());
    for gate in ["C2", "C3"] {
        write(&dir, &format!("upstream/{gate}.json"), &json!({ "gate": gate, "status": 0, "commit": "abc" }).to_string());
    }
    dir
}

fn build(commit: Option<&str>, ci: bool) -> Build {
    Build { commit: commit.map(String::from), git_ref: None, run: Value::Null, ci, at: 1 }
}

/// The bundle's failures for `dir` after `change`.
fn failures_after(change: impl FnOnce(&Path)) -> Vec<String> {
    let dir = passing();
    change(&dir);
    strings(&assemble(&tiny(), &dir, &build(Some("abc"), true))["failures"])
}

#[test]
fn a_passing_build_makes_a_bundle_with_its_commit_matrix_and_provenance() {
    let dir = passing();
    let b = assemble(&tiny(), &dir, &build(Some("abc"), true));
    assert_eq!(b["result"], "pass", "{}", b["failures"]);
    assert_eq!((b["gate"].as_str(), b["commit"].as_str(), b["flag"].as_str()), (Some("C4"), Some("abc"), Some(DAILY_BRIEFING)));
    assert_eq!(b["surfaces"]["server"]["requirements"]["M1"]["result"], "pass");
    assert_eq!(b["surfaces"]["web"]["requirements"]["enable"]["proofs"][0]["outcome"], "passed");
    assert_eq!((b["upstream"]["C2"]["result"].as_str(), b["upstream"]["C3"]["result"].as_str()), (Some("pass"), Some("pass")));
    let botd = &b["suites"]["botd"];
    assert_eq!((botd["tests"].as_u64(), botd["passed"].as_u64(), botd["skipped"].as_u64()), (Some(4), Some(3), Some(1)), "a skipped test that proves nothing is only counted");
    let file = &botd["files"][0];
    assert_eq!(file["sha256"].as_str().map(str::len), Some(64), "{file}");
    assert_eq!(b["signOff"]["state"], "pending", "CI never signs off");
    let md = markdown(&b);
    assert!(md.starts_with("## C4 candidate gate: pass") && md.contains("`abc`") && md.contains("| M1 | pass | pass |") && md.contains("- [ ] A person checks it on a device."), "{md}");
}

#[test]
fn anything_missing_skipped_or_failed_fails_the_bundle() {
    let has = |got: &[String], want: &str| assert!(got.iter().any(|f| f.contains(want)), "wanted {want:?} in {got:#?}");
    has(&failures_after(|d| write(d, "results/botd/botd.log", "test m::on ... ok\ntest parity ... ok\n")), "server: M1: botd: m::m1: not run");
    has(&failures_after(|d| write(d, "results/botd/botd.log", "test m::m1 ... ignored\ntest m::on ... ok\ntest parity ... ok\n")), "botd: m::m1: skipped");
    has(&failures_after(|d| write(d, "results/botd/botd.log", "test m::m1 ... ok\ntest m::on ... ok\ntest parity ... ok\ntest other ... FAILED\n")), "botd: other failed");
    has(&failures_after(|d| std::fs::remove_file(d.join("results/botd/meta.json")).unwrap()), "botd: no exit status");
    has(&failures_after(|d| write(d, "results/botd/meta.json", &json!({ "status": 101, "commit": "abc" }).to_string())), "botd: exited with status 101");

    // Reports from another commit, or that name none, certify nothing about this one.
    has(&failures_after(|d| write(d, "results/client/meta.json", &json!({ "status": 0, "commit": "old" }).to_string())), "client: ran at old, not abc");
    has(&failures_after(|d| write(d, "results/client/meta.json", &json!({ "status": 0 }).to_string())), "client: meta.json names no commit");
    has(&failures_after(|d| write(d, "upstream/C3.json", &json!({ "gate": "C3", "status": 0, "commit": "old" }).to_string())), "C3: ran at old, not abc");
    has(&failures_after(|d| write(d, "upstream/C2.json", &json!({ "gate": "C2", "status": 0 }).to_string())), "C2: its record names no commit");
    let dir = passing();
    let got = strings(&assemble(&tiny(), &dir, &build(None, false))["failures"]);
    has(&got, "no commit: set GITHUB_SHA or SUPERBOT_CANDIDATE_COMMIT");

    // An upstream gate that failed, or whose run left no record, fails the bundle even when
    // every report it left looks complete.
    has(&failures_after(|d| write(d, "upstream/C2.json", &json!({ "gate": "C2", "status": 1, "commit": "abc" }).to_string())), "C2: its run exited with status 1");
    has(&failures_after(|d| std::fs::remove_file(d.join("upstream/C3.json")).unwrap()), "C3: no record of how its run ended");
    let dir = passing();
    write(&dir, "upstream/C2.json", &json!({ "gate": "C2", "status": 1, "commit": "abc" }).to_string());
    let b = assemble(&tiny(), &dir, &build(Some("abc"), true));
    assert_eq!((b["result"].as_str(), b["upstream"]["C2"]["result"].as_str()), (Some("fail"), Some("fail")), "{}", b["upstream"]["C2"]);
    has(&failures_after(|d| std::fs::remove_dir_all(d.join("results/client")).unwrap()), "client: didn't run");
    has(&failures_after(|d| write(d, "results/client/client.json", "{ not json")), "client: client.json isn't a readable jest report");
    has(&failures_after(|d| write(d, "results/client/client.xml", "<x/>")), "client: client.xml isn't a jest report");
    has(&failures_after(|d| write(d, "results/client/client.json", "{\"testResults\":[]}")), "client: reported no tests");
    has(&failures_after(|d| write(d, "results/extra/meta.json", "{}")), "extra: results from a suite the manifest doesn't list");
    has(&failures_after(|d| write(d, "c2/rust/canonical/m1-history-merge.json", "refused")), "server: M1: C2 rust: m1-history-merge.json: refused");
    has(&failures_after(|d| std::fs::remove_file(d.join("c2/swift/canonical/m5-isolation.json")).unwrap()), "C2: swift didn't replay m5-isolation.json");
    has(&failures_after(|d| write(d, "results/botd/botd.log", "test m::m1 ... ok\ntest m::on ... ok\n")), "C2: parity: botd: parity: not run");
    has(&failures_after(|d| std::fs::remove_file(d.join("c3/report.json")).unwrap()), "C3: no readable report");
    has(&failures_after(|d| write(d, "c3/report.json", &json!({ "checkpoint": "C3", "result": "fail", "commit": "abc", "failures": ["ios: I3"], "surfaces": { "ios": { "result": "fail" } } }).to_string())), "C3: ios: I3");
    has(&failures_after(|d| write(d, "c3/report.json", &json!({ "checkpoint": "C3", "result": "pass", "commit": "def", "failures": [], "surfaces": { "ios": { "result": "pass" } } }).to_string())), "C3: the report is for def, not abc");
    has(&failures_after(|d| write(d, "c3/report.json", &json!({ "checkpoint": "C3", "result": "pass", "failures": [], "surfaces": { "ios": { "result": "pass" } } }).to_string())), "C3: the report names no commit");
    has(&failures_after(|d| write(d, "c3/report.json", &json!({ "checkpoint": "C3", "result": "pass", "commit": "abc", "failures": [], "surfaces": {} }).to_string())), "C3: the report lists no surfaces");

    // A surface that doesn't list a proof for a requirement, or lists one it doesn't need.
    let dir = passing();
    let mut m = tiny();
    m["surfaces"]["web"]["proofs"]["enable"] = json!([]);
    m["surfaces"]["web"]["proofs"]["M9"] = json!([{ "suite": "client", "test": "Mirror > m1" }]);
    let got = strings(&assemble(&m, &dir, &build(Some("abc"), true))["failures"]);
    has(&got, "web: enable: the manifest lists no proof");
    has(&got, "web: M9: proved, but the manifest doesn't require it");

    // Each fails the bundle, and its Markdown says so.
    let dir = passing();
    std::fs::remove_dir_all(dir.join("results/client")).unwrap();
    let b = assemble(&tiny(), &dir, &build(None, false));
    assert_eq!(b["result"], "fail");
    let md = markdown(&b);
    assert!(md.starts_with("## C4 candidate gate: fail") && md.contains("unknown commit") && md.contains("| M1 | pass | **fail** |") && md.contains("### Failures"), "{md}");
}

// ---- The manifest ----

/// The source file a libtest path's test lives in: `a::b::name` is in `server/src/a/b.rs`.
fn rust_source(root: &Path, path: &str) -> String {
    let parts: Vec<&str> = path.split("::").collect();
    let file = root.join("server/src").join(format!("{}.rs", parts[..parts.len() - 1].join("/")));
    std::fs::read_to_string(&file).unwrap_or_else(|e| panic!("{path}: {}: {e}", file.display()))
}

fn sources(dir: &Path, keep: &dyn Fn(&str) -> bool) -> String {
    let mut out = String::new();
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        let p = e.path();
        let name = p.file_name().unwrap().to_string_lossy().to_string();
        if p.is_dir() {
            out += &sources(&p, keep);
        } else if keep(&name) {
            out += &std::fs::read_to_string(&p).unwrap();
        }
    }
    out
}

/// Whether `title` is in `src`: written out, or made by a template literal whose
/// `${...}` parts stand for anything.
fn titled(src: &str, title: &str) -> bool {
    let words = title.split_once(": ").map_or(title, |(_, rest)| rest);
    if src.contains(words) {
        return true;
    }
    src.split('`').skip(1).step_by(2).filter(|t| t.contains("${")).any(|t| {
        let mut pieces = Vec::new();
        let mut rest = t;
        while let Some(at) = rest.find("${") {
            pieces.push(&rest[..at]);
            rest = rest[at..].find('}').map_or("", |end| &rest[at + end + 1..]);
        }
        pieces.push(rest);
        let (first, last) = (pieces[0], pieces[pieces.len() - 1]);
        let Some(mut left) = title.strip_prefix(first) else { return false };
        for p in &pieces[1..pieces.len() - 1] {
            match left.find(p) {
                Some(at) => left = &left[at + p.len()..],
                None => return false,
            }
        }
        left.ends_with(last)
    })
}

#[test]
fn the_manifest_holds_together_and_names_tests_that_exist_and_run() {
    assert!(titled("it(`${optionId}s with one command`, ...)", "approves with one command"));
    assert!(titled("it(\"plain words\")", "mode: plain words"));
    assert!(!titled("it(`${optionId}s with one command`, ...)", "approves with two commands"));
    let m = manifest();
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    assert_eq!((m["gate"].as_str(), m["schemaVersion"].as_u64(), m["flag"].as_str(), m["cohort"].as_str()), (Some("C4"), Some(1), Some(DAILY_BRIEFING), Some(COHORT)));
    for doc in ["adr", "runbook"] {
        assert!(root.join(m[doc].as_str().unwrap()).is_file(), "the {doc}");
    }
    for gate in ["C2", "C3"] {
        assert!(root.join(m["upstream"][gate]["adr"].as_str().unwrap()).is_file(), "{gate}'s ADR");
    }
    let requirements: Vec<String> = m["requirements"].as_object().unwrap().keys().cloned().collect();
    let mut grouped: Vec<String> = ["mirror", "journey", "rehearsal"].iter().flat_map(|g| strings(&m["groups"][g])).collect();
    grouped.sort();
    let mut sorted = requirements.clone();
    sorted.sort();
    assert_eq!(grouped, sorted, "every requirement is in exactly one group");
    assert!(!strings(&m["signOff"]).is_empty());

    let conformance: Value = serde_json::from_str(CONFORMANCE).unwrap();
    let runtime_of = |surface: &str| match surface {
        "server" => "rust",
        "apple" => "swift",
        _ => "typescript",
    };
    let suites = m["suites"].as_object().unwrap();
    let client = root.join("apps/client");
    let jest_src = sources(&client.join("src/__tests__"), &|n| n.starts_with("protocol") && n.ends_with(".test.ts"));
    let node_src = sources(&client.join("electron"), &|n| n.ends_with(".test.mjs"));
    let botd_filters: Vec<String> = suites["botd"]["runs"].as_str().unwrap().split(" -- ").nth(1).unwrap().split_whitespace().map(String::from).collect();
    let mut surfaces: Vec<&String> = m["surfaces"].as_object().unwrap().keys().collect();
    surfaces.sort();
    assert_eq!(surfaces, ["apple", "server", "web", "windows"]);
    for (surface, s) in m["surfaces"].as_object().unwrap() {
        let proofs = s["proofs"].as_object().unwrap();
        let mut keys: Vec<&String> = proofs.keys().collect();
        keys.sort();
        assert_eq!(keys, sorted.iter().collect::<Vec<_>>(), "{surface} proves every requirement and nothing else");
        for (req, list) in proofs {
            assert!(!list.as_array().unwrap().is_empty(), "{surface}: {req}");
            for p in list.as_array().unwrap() {
                if let Some(rt) = p["conformance"].as_str() {
                    assert_eq!(rt, runtime_of(surface), "{surface}: {req}: {p}");
                    assert!(conformance["canonical"].get(p["fixture"].as_str().unwrap()).is_some(), "{surface}: {req}: {p}");
                    continue;
                }
                let (suite, test) = (p["suite"].as_str().unwrap(), p["test"].as_str().unwrap());
                let runtime = suites.get(suite).unwrap_or_else(|| panic!("{surface}: {req}: no suite {suite}"))["runtime"].as_str().unwrap();
                let leaf = test.rsplit(" > ").next().unwrap();
                match (suite, runtime) {
                    ("botd" | "rehearsal", "libtest") => {
                        let name = test.rsplit("::").next().unwrap();
                        assert!(rust_source(&root, test).contains(&format!("fn {name}(")), "{test} exists");
                        if suite == "botd" {
                            assert!(botd_filters.iter().any(|f| test.contains(f.as_str())), "{test} is in what the botd suite runs");
                        } else {
                            assert!(suites["rehearsal"]["runs"].as_str().unwrap().ends_with(test), "{test} is what the rehearsal suite runs");
                        }
                    }
                    ("client", "jest") => assert!(titled(&jest_src, leaf), "{surface}: {req}: no test says {leaf:?}"),
                    ("electron", "node") => assert!(titled(&node_src, leaf), "{surface}: {req}: no test says {leaf:?}"),
                    ("apple", "xunit") => {
                        let (class, func) = test.split_once('/').unwrap();
                        let (module, strukt) = class.split_once('.').unwrap();
                        let package = module.strip_suffix("Tests").unwrap();
                        let src = sources(&root.join("apps/apple/Packages").join(package).join("Tests").join(module), &|n| n.ends_with(".swift"));
                        let func = func.split('(').next().unwrap();
                        assert!(src.contains(&format!("struct {strukt}")) && src.contains(&format!("func {func}(")), "{test} exists");
                    }
                    _ => panic!("{surface}: {req}: {suite} isn't a suite proofs can name"),
                }
            }
        }
    }

    let script = std::fs::read_to_string(root.join("protocol/checkpoints/candidate.sh")).unwrap();
    for needle in ["candidate_http_tests::candidate_bundle", "candidate_http_tests::rehearsal_the_internal_cohort_enables_and_rolls_back_cleanly", "every_runtime_covered_every_fixture", "candidate-node-reporter.mjs"] {
        assert!(script.contains(needle), "candidate.sh runs {needle}");
    }
    for (id, s) in suites {
        assert!(script.contains(&format!("\"{id}\"")), "candidate.sh writes {id}'s results");
        assert!(extension(s["runtime"].as_str().unwrap()).is_some(), "{id}");
    }
    for filter in &botd_filters {
        assert!(script.contains(filter.as_str()), "candidate.sh runs botd with {filter}");
    }
    let workflow = std::fs::read_to_string(root.join(".github/workflows/candidate-gate.yml")).unwrap();
    for command in ["server", "rehearsal", "client", "apple", "parity", "bundle"] {
        assert!(workflow.lines().any(|l| l.contains("protocol/checkpoints/candidate.sh") && l.trim_end().ends_with(&format!(" {command}"))), "the workflow runs candidate.sh {command}");
    }
    for (gate, job) in [("C2", "contracts"), ("C3", "entra")] {
        assert!(workflow.contains(&format!("{gate}_RESULT: ${{{{ needs.{job}.result }}}}")) && workflow.contains(&format!("gate {gate} \"${gate}_RESULT\"")), "the bundle records how {gate}'s workflow ended");
    }
}

