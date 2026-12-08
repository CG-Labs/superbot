//! ADR 0148: `superbot-evidence github` against a stand-in for the GitHub API that answers
//! with recorded responses (`tests/fixtures/github/`): pages followed by their `Link`
//! headers and no further than the period needs, a rate limit waited out, the token sent
//! on every request and never written, and a bundle any `tar` and `sha256sum -c` accept,
//! holding each merged pull request's approvals and checks, the exceptions an auditor
//! samples, the branch's protection and the CI runs on it. ADR 0086: `superbot-evidence
//! vulnerabilities` against the same stand-in, with Dependabot alerts over two pages and
//! code scanning alerts judged against their remediation windows, the accepted findings
//! read from the repository, and a token without Dependabot access recorded, not fatal.
//! Also checks the workflow that runs them monthly (and the drill export, ADR 0177) asks
//! for read access only.

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use serde_json::Value;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

const REPO: &str = "/repos/example-org/example-repo";
const TOKEN: &str = "test-token-3f9c1e7a5b2d4c6e8f0a";
const HEAD102: &str = "a102a102a102a102a102a102a102a102a102a102";
const HEAD101: &str = "a101a101a101a101a101a101a101a101a101a101";
const DIRECT: &str = "d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0";
const PUSHED_LATER: &str = "e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0";
/// A token the stand-in refuses Dependabot alerts to, as GitHub does without the permission.
const NO_DEPENDABOT: &str = "test-token-no-dependabot-7c1d";
/// A token the stand-in shows the ruleset's bypass list to, as GitHub does to its admins.
const ADMIN: &str = "test-token-ruleset-admin-5e2b";

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

fn fixture(name: &str) -> String {
    fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/github").join(name)).unwrap_or_else(|_| panic!("fixture {name}"))
}

struct Mock {
    base: Mutex<String>,
    requests: Mutex<Vec<(String, Option<String>)>>,
    limited: AtomicBool,
}

fn reply(status: u16, body: String, link: Option<String>) -> Response {
    let mut r = (StatusCode::from_u16(status).unwrap(), body).into_response();
    let h = r.headers_mut();
    h.insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
    h.insert("x-oauth-scopes", "repo, read:org".parse().unwrap());
    if let Some(l) = link {
        h.insert(header::LINK, l.parse().unwrap());
    }
    r
}

async fn github(State(m): State<Arc<Mock>>, uri: Uri, headers: HeaderMap) -> Response {
    let auth = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).map(String::from);
    m.requests.lock().unwrap().push((uri.to_string(), auth.clone()));
    let q: HashMap<String, String> = url::form_urlencoded::parse(uri.query().unwrap_or_default().as_bytes()).into_owned().collect();
    let base = m.base.lock().unwrap().clone();
    let path = uri.path();
    if path == REPO && !m.limited.swap(true, Ordering::SeqCst) {
        let reset = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() + 1;
        let mut r = reply(403, r#"{"message":"API rate limit exceeded"}"#.into(), None);
        r.headers_mut().insert("x-ratelimit-remaining", "0".parse().unwrap());
        r.headers_mut().insert("x-ratelimit-reset", reset.to_string().parse().unwrap());
        return r;
    }
    let ok = |name: &str| reply(200, fixture(name), None);
    let Some(rest) = path.strip_prefix(REPO) else { return reply(404, r#"{"message":"Not Found"}"#.into(), None) };
    let pulls = format!("{base}{REPO}/pulls?state=closed&base=main&sort=updated&direction=desc&per_page=100&page=");
    match rest {
        "" => ok("repo.json"),
        "/branches/main" => ok("branch-main.json"),
        "/branches/main/protection" => reply(403, fixture("protection-main.json"), None),
        "/rules/branches/main" => ok("rules-main.json"),
        "/rulesets/42" => {
            // GitHub shows who can bypass a ruleset only to those who can edit it.
            let mut r: Value = serde_json::from_str(&fixture("ruleset-42.json")).unwrap();
            if auth.as_deref() == Some(&format!("Bearer {ADMIN}")) {
                r["bypass_actors"] = serde_json::json!([]);
            }
            reply(200, r.to_string(), None)
        }
        "/pulls" => {
            assert_eq!((q["state"].as_str(), q["base"].as_str(), q["sort"].as_str(), q["direction"].as_str()), ("closed", "main", "updated", "desc"));
            match q.get("page").map(String::as_str) {
                None => reply(200, fixture("pulls-page1.json"), Some(format!("<{pulls}2>; rel=\"next\", <{pulls}3>; rel=\"last\""))),
                Some("2") => reply(200, fixture("pulls-page2.json"), Some(format!("<{pulls}3>; rel=\"next\""))),
                _ => reply(500, r#"{"message":"page 3 is past the period and must not be read"}"#.into(), None),
            }
        }
        "/activity" => {
            assert_eq!((q["ref"].as_str(), q.get("time_period")), ("refs/heads/main", None), "the branch's updates, back to the period");
            let activity = format!("{base}{REPO}/activity?ref=refs%2Fheads%2Fmain&direction=desc&per_page=100&after=");
            match q.get("after").map(String::as_str) {
                None => reply(200, fixture("activity-page1.json"), Some(format!("<{activity}c1>; rel=\"next\""))),
                Some("c1") => reply(200, fixture("activity-page2.json"), Some(format!("<{activity}c2>; rel=\"next\""))),
                _ => reply(500, r#"{"message":"updates before the period must not be read"}"#.into(), None),
            }
        }
        "/pulls/102" => ok("pull-102.json"),
        "/pulls/101" => ok("pull-101.json"),
        "/pulls/102/reviews" => ok("reviews-102.json"),
        "/pulls/101/reviews" => ok("reviews-101.json"),
        "/actions/runs" if q.contains_key("head_sha") => match q["head_sha"].as_str() {
            "b102b102b102b102b102b102b102b102b102b102" => ok("runs-b102.json"),
            sha => {
                let mut all: Value = serde_json::from_str(&fixture("runs.json")).unwrap();
                all["workflow_runs"].as_array_mut().unwrap().retain(|r| r["head_sha"] == sha);
                reply(200, all.to_string(), None)
            }
        },
        "/actions/runs" => {
            assert_eq!((q["branch"].as_str(), q["created"].as_str()), ("main", "2026-10-01T00:00:00Z..2026-10-31T23:59:59Z"));
            ok("runs.json")
        }
        "/commits" => {
            assert_eq!((q["sha"].as_str(), q["since"].as_str(), q["until"].as_str()), ("main", "2026-10-01T00:00:00Z", "2026-11-01T00:00:00Z"));
            ok("commits.json")
        }
        r if r.ends_with("/check-runs") => {
            assert_eq!(q.get("filter").map(String::as_str), Some("all"), "every run, not only the latest");
            match r.strip_prefix("/commits/").and_then(|x| x.strip_suffix("/check-runs")) {
                Some(HEAD102) => ok("check-runs-102.json"),
                Some(HEAD101) => ok("check-runs-101.json"),
                _ => reply(404, r#"{"message":"Not Found"}"#.into(), None),
            }
        }
        r if r == format!("/commits/{HEAD102}/statuses") => ok("statuses-102.json"),
        r if r == format!("/commits/{HEAD101}/statuses") => match q.get("page").map(String::as_str) {
            None => reply(200, fixture("statuses-101-page1.json"), Some(format!("<{base}{REPO}/commits/{HEAD101}/statuses?per_page=100&page=2>; rel=\"next\""))),
            _ => ok("statuses-101-page2.json"),
        },
        r if r == format!("/commits/{DIRECT}/pulls") => ok("commit-pulls-direct.json"),
        "/dependabot/alerts" => {
            if auth.as_deref() == Some(&format!("Bearer {NO_DEPENDABOT}")) {
                return reply(403, r#"{"message":"Resource not accessible by integration"}"#.into(), None);
            }
            assert_eq!((q["sort"].as_str(), q["direction"].as_str()), ("created", "asc"));
            match q.get("after").map(String::as_str) {
                None => reply(200, fixture("dependabot-alerts-page1.json"), Some(format!("<{base}{REPO}/dependabot/alerts?sort=created&direction=asc&per_page=100&after=k1>; rel=\"next\""))),
                _ => ok("dependabot-alerts-page2.json"),
            }
        }
        "/code-scanning/alerts" => {
            assert_eq!(q["ref"].as_str(), "refs/heads/main", "the default branch's analysis");
            ok("code-scanning-alerts.json")
        }
        "/contents/.cargo/audit.toml" | "/contents/.grype.yaml" | "/contents/apps/client/npm-audit-allow.json" => {
            assert_eq!(q["ref"].as_str(), "main");
            use base64::Engine;
            let text = fs::read(repo().join(rest.trim_start_matches("/contents/"))).unwrap();
            let b64 = base64::engine::general_purpose::STANDARD.encode(text);
            let wrapped: Vec<String> = b64.as_bytes().chunks(60).map(|c| String::from_utf8_lossy(c).into_owned()).collect();
            reply(200, serde_json::json!({ "path": rest, "sha": "0123abcd", "content": wrapped.join("\n"), "encoding": "base64" }).to_string(), None)
        }
        _ => reply(404, r#"{"message":"Not Found"}"#.into(), None),
    }
}

fn serve() -> Arc<Mock> {
    let m = Arc::new(Mock { base: Mutex::new(String::new()), requests: Mutex::new(Vec::new()), limited: AtomicBool::new(false) });
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    *m.base.lock().unwrap() = format!("http://{}", listener.local_addr().unwrap());
    let app = axum::Router::new().fallback(github).with_state(m.clone());
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async move {
            let l = tokio::net::TcpListener::from_std(listener).unwrap();
            axum::serve(l, app).await.unwrap();
        });
    });
    m
}

fn temp() -> PathBuf {
    static N: AtomicUsize = AtomicUsize::new(0);
    let d = std::env::temp_dir().join(format!("superbot-change-evidence-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn export(dir: &Path, api: &str, env: &[(&str, &str)], args: &[&str]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_superbot-evidence"));
    cmd.current_dir(dir).env_remove("GITHUB_TOKEN").env_remove("GH_TOKEN").env("GITHUB_API_URL", api);
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd.args(["github", "--repo", "example-org/example-repo", "--from", "2026-10-01", "--to", "2026-11-01"]).args(args).output().unwrap()
}

fn export_vulns(dir: &Path, api: &str, token: &str, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_superbot-evidence"))
        .current_dir(dir)
        .env_remove("GH_TOKEN")
        .env("GITHUB_TOKEN", token)
        .env("GITHUB_API_URL", api)
        .args(["vulnerabilities", "--repo", "example-org/example-repo", "--from", "2026-10-01", "--to", "2026-11-01"])
        .args(args)
        .output()
        .unwrap()
}

fn text(o: &Output) -> (String, String) {
    (String::from_utf8_lossy(&o.stdout).into_owned(), String::from_utf8_lossy(&o.stderr).into_owned())
}

fn json(dir: &Path, name: &str) -> Value {
    serde_json::from_str(&fs::read_to_string(dir.join(name)).unwrap_or_else(|_| panic!("{name} in the bundle"))).unwrap()
}

#[test]
fn exports_merged_pull_requests_checks_protection_and_runs_as_a_checkable_bundle() {
    let m = serve();
    let api = m.base.lock().unwrap().clone();
    let dir = temp();
    let o = export(&dir, &api, &[("GITHUB_TOKEN", TOKEN)], &[]);
    let (out, err) = text(&o);
    assert!(o.status.success(), "superbot-evidence failed:\n{out}\n{err}");
    assert!(err.contains("rate limit"), "the rate limit is waited out and said so: {err}");
    assert!(err.contains("this token can write"), "a classic token with repo scope is warned about: {err}");
    assert!(out.contains("2 pull requests merged into main, 3 workflow runs on it."), "{out}");
    assert!(out.contains("Merged without an approval by someone else: #101"), "{out}");
    assert!(out.contains("Merged without every required check passing: #101"), "{out}");
    assert!(out.contains("Commits without a merged pull request: d0d0d0d0d0d0"), "{out}");
    assert!(out.contains("Pushes, not pull request merges, to the branch: e0e0e0e0e0e0, d0d0d0d0d0d0"), "{out}");
    assert!(out.contains("main's protection can't be judged against the change management policy with this token: it can't see whether administrators included."), "{out}");

    let requests = m.requests.lock().unwrap().clone();
    assert_eq!(requests.iter().filter(|(u, _)| u.starts_with(&format!("{REPO}/rulesets/42"))).count(), 1, "each ruleset the rules come from is read once");
    assert!(requests.iter().all(|(_, auth)| auth.as_deref() == Some(&format!("Bearer {TOKEN}"))), "every request carries the token as a bearer");
    assert!(requests.iter().all(|(u, _)| !u.contains(TOKEN)), "never in a URL");
    assert!(!requests.iter().any(|(u, _)| u.contains("page=3")), "the page past the period isn't read");

    let tars: Vec<PathBuf> = fs::read_dir(&dir).unwrap().map(|e| e.unwrap().path()).filter(|p| p.extension().is_some_and(|x| x == "tar")).collect();
    assert_eq!(tars.len(), 1);
    let tar = &tars[0];
    let name = tar.file_stem().unwrap().to_string_lossy().into_owned();
    assert!(name.starts_with("superbot-changes-2026-10-01_2026-11-01-"), "{name}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(tar).unwrap().permissions().mode() & 0o777, 0o600, "private to its owner");
    }
    let raw = fs::read(tar).unwrap();
    assert!(!raw.windows(TOKEN.len()).any(|w| w == TOKEN.as_bytes()), "the token is never written");
    for never in ["Secret body", "Please rename", "Looks good", "Automated summary", "Commit message never kept", "Direct push message", "author@example.com", "log text never kept", "Author Name"] {
        assert!(!raw.windows(never.len()).any(|w| w == never.as_bytes()), "{never:?} is in the bundle");
    }
    assert!(Command::new("tar").arg("-xf").arg(tar).current_dir(&dir).status().unwrap().success(), "any tar reads it");
    let folder = dir.join(&name);
    let check = Command::new("sha256sum").args(["-c", "SHA256SUMS"]).current_dir(&folder).output().unwrap();
    assert!(check.status.success(), "sha256sum -c: {}", String::from_utf8_lossy(&check.stdout));

    let manifest = json(&folder, "manifest.json");
    let digest = |b: &[u8]| -> String {
        let o = Command::new("sha256sum").arg(folder.join(String::from_utf8_lossy(b).as_ref())).output().unwrap();
        String::from_utf8_lossy(&o.stdout).split_whitespace().next().unwrap().to_string()
    };
    assert!(out.contains(&format!("Manifest SHA-256: {}", digest(b"manifest.json"))), "the printed digest is the manifest's");
    assert_eq!((manifest["kind"].as_str(), manifest["format"].as_u64()), (Some("change-management"), Some(2)));
    assert_eq!(manifest["protectionMeetsPolicy"], Value::Null);
    assert_eq!(manifest["period"], serde_json::json!({ "from": "2026-10-01", "to": "2026-11-01", "days": 31 }));
    assert_eq!(manifest["source"]["repository"], "example-org/example-repo");
    assert_eq!((manifest["source"]["tokenScopes"].as_str(), manifest["source"]["tokenCanWrite"].as_bool()), (Some("repo, read:org"), Some(true)));
    assert_eq!(manifest["source"]["requests"].as_u64(), Some(requests.len() as u64), "every request is counted");
    let files: Vec<&str> = manifest["files"].as_array().unwrap().iter().map(|f| f["name"].as_str().unwrap()).collect();
    assert_eq!(files, ["README.txt", "pull-requests.json", "branch-protection.json", "workflow-runs.json"]);
    for f in manifest["files"].as_array().unwrap() {
        assert_eq!(f["sha256"].as_str().unwrap(), digest(f["name"].as_str().unwrap().as_bytes()), "{}", f["name"]);
    }
    assert_eq!(manifest["files"][1]["checklist"], serde_json::json!(["CC3.4-1", "CC8.1-2"]), "CC8.1-1 isn't named while the protection can't be shown to meet the policy");
    assert_eq!((manifest["files"][2]["criteria"].clone(), manifest["files"][2]["checklist"].clone()), (serde_json::json!([]), serde_json::json!([])));

    let prs = json(&folder, "pull-requests.json");
    let list = prs["pullRequests"].as_array().unwrap();
    assert_eq!(list.iter().map(|p| p["number"].as_u64().unwrap()).collect::<Vec<_>>(), [101, 102], "merged in the period, oldest first; not 99, 100 or 103");
    let (p101, p102) = (&list[0], &list[1]);
    assert_eq!(p102["title"], "Add the widget");
    assert_eq!((p102["author"].as_str(), p102["mergedBy"].as_str(), p102["mergeCommit"].as_str()), (Some("author-a"), Some("maintainer-m"), Some("b102b102b102b102b102b102b102b102b102b102")));
    assert_eq!((p102["approvers"].clone(), p102["approvedFinalCommit"].as_bool()), (serde_json::json!(["reviewer-b"]), Some(true)));
    assert_eq!(p102["automatedReviewers"], serde_json::json!(["review-bot[bot]"]));
    assert_eq!(p102["checks"]["allRequiredPassed"], true, "docs passed on its re-run");
    assert_eq!(p102["postMergeRuns"].as_array().unwrap().iter().map(|r| r["id"].as_u64().unwrap()).collect::<Vec<_>>(), [9001, 9004], "read by commit, so a run after the period counts; not another branch's");
    assert_eq!(p101["postMergeRuns"][0]["id"], 9002);
    assert_eq!(p101["approvers"], serde_json::json!([]), "approved only after the merge");
    assert_eq!(p101["reviews"][1]["beforeMerge"], false);
    assert_eq!(p101["mergedBy"], "author-b", "from the pull request itself; the list leaves it out");
    assert_eq!(p101["checks"]["failing"], serde_json::json!(["ci/extra", "docs"]), "a failing status on the second page counts");
    let docs = p101["checks"]["required"].as_array().unwrap().iter().find(|r| r["name"] == "docs").unwrap();
    assert_eq!((docs["passed"].as_bool(), docs["passedNow"].as_bool(), docs["fromOtherApps"].as_u64()), (Some(false), Some(true), Some(1)), "another app's pass doesn't count, and the re-run after the merge passed only then");
    assert_eq!(p101["checks"]["statuses"][0]["context"], "ci/legacy");
    assert_eq!(prs["exceptions"]["noIndependentApproval"], serde_json::json!([101]));
    assert_eq!(prs["exceptions"]["requiredChecksNotPassed"], serde_json::json!([101]));
    assert_eq!(prs["exceptions"]["requiredChecksPassedOnlyAfterMerge"], serde_json::json!([101]));
    assert_eq!(prs["exceptions"]["directCommits"], serde_json::json!([DIRECT]));
    assert_eq!(prs["exceptions"]["directPushes"], serde_json::json!([PUSHED_LATER, DIRECT]), "a force push of a commit dated before the period is caught from the branch's activity");
    assert_eq!((prs["branchUpdates"]["total"].as_u64(), prs["branchUpdates"]["byType"]["pr_merge"].as_u64()), (Some(4), Some(2)));
    assert!(!requests.iter().any(|(u, _)| u.contains("after=c2")), "updates before the period aren't read");
    assert_eq!((prs["summary"]["merged"].as_u64(), prs["summary"]["commitsOnBranch"].as_u64()), (Some(2), Some(3)));
    assert_eq!(prs["periodCovered"]["days"], 31);

    let bp = json(&folder, "branch-protection.json");
    assert_eq!(bp["summary"]["requiredChecks"], serde_json::json!(["docs", "rust"]));
    assert_eq!(bp["summary"]["requiredCheckApps"], serde_json::json!({ "docs": 15368, "rust": 15368 }));
    assert_eq!((bp["summary"]["requiredApprovals"].as_u64(), bp["summary"]["forcePushesBlocked"].as_bool(), bp["summary"]["deletionsBlocked"].as_bool()), (Some(1), Some(true), Some(true)));
    assert_eq!((bp["classic"]["available"].as_bool(), bp["classic"]["status"].as_u64()), (Some(false), Some(403)), "a read-only token can't see classic protection; said so");
    assert!(bp["snapshotAt"].is_string());
    let req = &bp["policy"]["requirements"];
    assert_eq!(
        ["requiredApproval", "requiredChecks", "forcePushesBlocked", "deletionsBlocked", "administratorsIncluded"].map(|k| req[k]["state"].as_str().unwrap()),
        ["met", "met", "met", "met", "unknown"],
        "the ruleset enforces each, but who can bypass it is hidden from this token"
    );
    assert_eq!((bp["policy"]["rulesets"][0]["id"].as_u64(), bp["policy"]["rulesets"][0]["bypassActors"].clone()), (Some(42), Value::Null));
    assert_eq!(bp["exceptions"], serde_json::json!({ "notMet": [], "unseen": ["administratorsIncluded"], "bypass": [] }));

    let runs = json(&folder, "workflow-runs.json");
    assert_eq!(runs["total"], 3);
    assert_eq!(runs["byWorkflow"][".github/workflows/docs.yml"]["failure"], 1);
    assert_eq!(runs["failed"].as_array().unwrap().iter().map(|r| r["id"].as_u64().unwrap()).collect::<Vec<_>>(), [9002]);
    assert_eq!(runs["runs"][0]["id"], 9002, "oldest first");

    let o = export(&dir, &api, &[("GH_TOKEN", TOKEN)], &["--no-titles", "-o", "october.tar"]);
    assert!(o.status.success(), "{:?}", text(&o));
    let raw = fs::read(dir.join("october.tar")).unwrap();
    assert!(!raw.windows("Add the widget".len()).any(|w| w == b"Add the widget"), "--no-titles leaves titles out");
    let o = export(&dir, &api, &[("GITHUB_TOKEN", TOKEN)], &["-o", "october.tar"]);
    assert!(!o.status.success() && text(&o).1.contains("october.tar"), "never over an existing file");
    assert_eq!(fs::read(dir.join("october.tar")).unwrap(), raw);

    let o = export(&dir, &api, &[("GITHUB_TOKEN", ADMIN)], &["-o", "admin.tar"]);
    let (out, err) = text(&o);
    assert!(o.status.success(), "{out}\n{err}");
    assert!(out.contains("main's protection meets the change management policy, as this token sees it."), "{out}");
    let read = |file: &str| -> Value {
        let o = Command::new("tar").args(["-xOf", "admin.tar", "--wildcards", &format!("*/{file}")]).current_dir(&dir).output().unwrap();
        serde_json::from_slice(&o.stdout).unwrap()
    };
    let manifest = read("manifest.json");
    assert_eq!(manifest["protectionMeetsPolicy"], true);
    assert_eq!(manifest["files"][1]["checklist"], serde_json::json!(["CC3.4-1", "CC8.1-1", "CC8.1-2"]));
    assert_eq!((manifest["files"][2]["criteria"].clone(), manifest["files"][2]["checklist"].clone()), (serde_json::json!(["CC8.1"]), serde_json::json!(["CC8.1-1"])));
    assert_eq!(read("branch-protection.json")["policy"]["rulesets"][0]["bypassActors"], serde_json::json!([]), "nobody can bypass it");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn refuses_without_a_token_off_https_and_with_a_token_on_the_command_line() {
    let dir = temp();
    let o = export(&dir, "", &[], &[]);
    assert!(!o.status.success() && text(&o).1.contains("GITHUB_TOKEN"), "{:?}", text(&o));
    let o = export(&dir, "http://api.example.com", &[("GITHUB_TOKEN", TOKEN)], &[]);
    assert!(!o.status.success() && text(&o).1.contains("https"), "{:?}", text(&o));
    let o = export(&dir, "", &[], &["--token", TOKEN]);
    let (_, err) = text(&o);
    assert!(!o.status.success() && err.contains("never on the command line") && !err.contains(TOKEN), "{err}");
    let o = export(&dir, "", &[("GITHUB_TOKEN", TOKEN)], &["--to", "2026-12-31"]);
    assert!(!o.status.success(), "{:?}", text(&o));
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 0, "nothing written");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn exports_vulnerability_alerts_judged_against_their_windows_as_a_checkable_bundle() {
    let m = serve();
    let api = m.base.lock().unwrap().clone();
    let dir = temp();
    let o = export_vulns(&dir, &api, TOKEN, &["-o", "vulns.tar"]);
    let (out, err) = text(&o);
    assert!(o.status.success(), "superbot-evidence failed:\n{out}\n{err}");
    assert!(out.contains("6 alerts open at some time in the period: 4 closed in it (2 fixed, 2 dismissed), 2 open at its end."), "{out}");
    assert!(out.contains("Closed after their due date: dependabot#2"), "{out}");
    assert!(out.contains("Open past their due date at the period's end: dependabot#5"), "{out}");
    assert!(out.contains("Dismissed without a reason: code-scanning#12"), "{out}");
    assert!(out.contains(".cargo/audit.toml: 0 accepted findings, 0 without a reason."), "{out}");
    assert!(out.lines().any(|l| l.trim_start().starts_with("apps/client/npm-audit-allow.json: ") && l.ends_with(" accepted findings, 0 without a reason.")), "{out}");
    let requests = m.requests.lock().unwrap().clone();
    assert!(requests.iter().all(|(_, auth)| auth.as_deref() == Some(&format!("Bearer {TOKEN}"))));
    assert!(requests.iter().any(|(u, _)| u.contains("after=k1")), "the second page of Dependabot alerts is read");

    let tar = dir.join("vulns.tar");
    let raw = fs::read(&tar).unwrap();
    assert!(!raw.windows(TOKEN.len()).any(|w| w == TOKEN.as_bytes()), "the token is never written");
    for never in ["never kept", "maintainer@example.com"] {
        assert!(!raw.windows(never.len()).any(|w| w == never.as_bytes()), "{never:?} is in the bundle");
    }
    assert!(Command::new("tar").arg("-xf").arg(&tar).current_dir(&dir).status().unwrap().success(), "any tar reads it");
    let folder = fs::read_dir(&dir).unwrap().map(|e| e.unwrap().path()).find(|p| p.is_dir()).unwrap();
    let name = folder.file_name().unwrap().to_string_lossy().into_owned();
    assert!(name.starts_with("superbot-vulns-2026-10-01_2026-11-01-"), "{name}");
    let check = Command::new("sha256sum").args(["-c", "SHA256SUMS"]).current_dir(&folder).output().unwrap();
    assert!(check.status.success(), "sha256sum -c: {}", String::from_utf8_lossy(&check.stdout));

    let manifest = json(&folder, "manifest.json");
    assert_eq!((manifest["kind"].as_str(), manifest["format"].as_u64(), manifest["alerts"].as_u64()), (Some("vulnerability-management"), Some(1), Some(6)));
    assert_eq!(manifest["windows"]["days"], serde_json::json!({ "critical": 30, "high": 30, "medium": 90, "low": 90 }));
    assert_eq!((manifest["source"]["dependabot"].as_bool(), manifest["source"]["codeScanning"].as_bool()), (Some(true), Some(true)));
    let files: Vec<&str> = manifest["files"].as_array().unwrap().iter().map(|f| f["name"].as_str().unwrap()).collect();
    assert_eq!(files, ["README.txt", "vulnerability-alerts.json", "accepted-findings.json"]);
    assert_eq!(manifest["files"][1]["checklist"], serde_json::json!(["CC4.2-1", "CC7.1-2", "CC7.1-3"]));

    let v = json(&folder, "vulnerability-alerts.json");
    let ids: Vec<&str> = v["alerts"].as_array().unwrap().iter().map(|a| a["id"].as_str().unwrap()).collect();
    assert_eq!(ids, ["dependabot#5", "dependabot#2", "dependabot#3", "code-scanning#11", "code-scanning#12", "dependabot#4"], "open in the period, oldest first; not #1, closed before it, or #6, opened after");
    let by = &v["summary"]["bySeverity"];
    assert_eq!((by["critical"]["closed"].as_u64(), by["critical"]["closedLate"].as_u64(), by["critical"]["closedWithinWindow"].as_u64()), (Some(2), Some(1), Some(1)), "dependabot#2 took 35 days; code-scanning#11 one");
    assert_eq!((by["high"]["overdueAtEnd"].as_u64(), by["medium"]["openAtEnd"].as_u64(), by["medium"]["overdueAtEnd"].as_u64()), (Some(1), Some(1), Some(0)), "code-scanning#12 is a warning, so Medium, and closed");
    assert_eq!(v["exceptions"]["closedLate"], serde_json::json!(["dependabot#2"]));
    let a3 = &v["alerts"][2];
    assert_eq!((a3["dismissedReason"].as_str(), a3["dismissedBy"].as_str(), a3["advisory"]["ghsa"].as_str()), (Some("tolerable_risk"), Some("maintainer-m"), Some("GHSA-xxxx-xxxx-0003")));
    assert_eq!(v["alerts"][3]["rule"]["tool"], "Grype");
    assert_eq!((v["sources"]["dependabot"]["alertsRead"].as_u64(), v["sources"]["codeScanning"]["inPeriod"].as_u64()), (Some(6), Some(2)));
    assert_eq!(v["periodCovered"]["days"], 31);

    let acc = json(&folder, "accepted-findings.json");
    let cargo = &acc["files"][0];
    assert_eq!((cargo["tool"].as_str(), cargo["blobSha"].as_str(), cargo["withoutReason"].as_u64()), (Some("cargo-audit"), Some("0123abcd"), Some(0)));
    assert!(cargo["findings"].as_array().unwrap().iter().all(|f| f["id"].as_str().unwrap().starts_with("RUSTSEC-")));
    let grype = &acc["files"][1];
    assert!(grype["total"].as_u64().unwrap() >= 1 && grype["withoutReason"] == 0, "{grype}");
    let npm = &acc["files"][2];
    assert_eq!(npm["tool"], "npm-audit");
    assert!(npm["total"].as_u64().unwrap() >= 1 && npm["withoutReason"] == 0 && npm["findings"][0]["id"].as_str().unwrap().starts_with("GHSA-"), "{npm}");

    let o = export_vulns(&dir, &api, NO_DEPENDABOT, &["-o", "limited.tar", "--windows", "high=60"]);
    let (out, err) = text(&o);
    assert!(o.status.success(), "a source the token can't read is recorded, not fatal:\n{out}\n{err}");
    assert!(out.contains("Dependabot alerts weren't readable (GitHub answered 403)"), "{out}");
    let o = export_vulns(&dir, &api, TOKEN, &["-o", "limited.tar"]);
    assert!(!o.status.success() && text(&o).1.contains("limited.tar"), "never over an existing file");
    let o = export_vulns(&dir, &api, TOKEN, &["--windows", "high=0"]);
    assert!(!o.status.success() && text(&o).1.contains("--windows"), "{:?}", text(&o));
    let _ = fs::remove_dir_all(&dir);
}

/// The workflow that runs it monthly: read access only, the export pinned to this
/// repository's own code, dispatch inputs through the environment, never into the script.
#[test]
fn the_monthly_workflow_reads_only() {
    let wf = fs::read_to_string(repo().join(".github/workflows/change-evidence.yml")).expect(".github/workflows/change-evidence.yml exists");
    let perms: Vec<&str> = wf.lines().skip_while(|l| *l != "permissions:").skip(1).take_while(|l| l.starts_with("  ")).map(str::trim).collect();
    assert!(!perms.is_empty(), "a top-level permissions block");
    for want in ["contents: read", "pull-requests: read", "actions: read", "checks: read", "statuses: read", "security-events: read", "vulnerability-alerts: read"] {
        assert!(perms.contains(&want), "permissions need {want}: {perms:?}");
    }
    assert!(perms.iter().all(|p| p.ends_with(": read")), "read access only: {perms:?}");
    assert!(!wf.contains("write"), "nothing in it may write");
    assert!(wf.contains("cron:") && wf.contains("workflow_dispatch:"), "monthly, and on demand");
    assert!(wf.contains("--bin superbot-evidence"), "builds the exporter from this commit");
    assert!(wf.contains("superbot-evidence\" github ") && wf.contains("superbot-evidence\" vulnerabilities ") && wf.contains("superbot-evidence\" drills "), "exports all three bundles");
    assert!(wf.contains("GITHUB_TOKEN: ${{ github.token }}"), "uses the workflow's own token");
    let tokens: Vec<&str> = wf.lines().map(str::trim).filter(|l| l.starts_with("GITHUB_TOKEN:")).collect();
    assert!(
        tokens.iter().all(|t| *t == "GITHUB_TOKEN: ${{ github.token }}" || *t == "GITHUB_TOKEN: ${{ secrets.CHANGE_EVIDENCE_TOKEN || github.token }}"),
        "the workflow's own token, or the read-only one set for the change-management export: {tokens:?}"
    );
    assert_eq!(tokens.iter().filter(|t| t.contains("CHANGE_EVIDENCE_TOKEN")).count(), 1, "only the change-management export, which reads branch protection, takes it");
    let indent = |l: &str| l.len() - l.trim_start().len();
    let mut block: Option<usize> = None;
    let mut scripts = 0;
    for l in wf.lines() {
        if let Some(at) = block {
            if l.trim().is_empty() || indent(l) > at {
                assert!(!l.contains("${{"), "expressions go through env, never into a script: {l}");
                continue;
            }
            block = None;
        }
        let t = l.trim_start().trim_start_matches("- ");
        if let Some(rest) = t.strip_prefix("run:") {
            scripts += 1;
            assert!(!rest.contains("${{"), "expressions go through env, never into a script: {l}");
            if matches!(rest.trim(), "|" | ">") {
                block = Some(indent(l));
            }
        }
    }
    assert!(scripts > 0, "found no run steps");
    assert!(wf.contains("actions/upload-artifact@"), "keeps the bundle as an artifact");
}
