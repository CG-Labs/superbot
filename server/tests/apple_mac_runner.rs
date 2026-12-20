//! ADR 0361: the self-hosted Apple silicon Mac runs only the apple workflow's `mac` job, and
//! that job never runs a fork's code and never signs. The job's `if:` is evaluated here against
//! the events that matter (a fork's pull request, a same-repository one, Dependabot's, a manual
//! run, `pull_request_target`, the switch off), the job holds no secrets, environment or
//! signing settings, and the scripts it runs only call `xcodebuild` unsigned. The runner's
//! pre-job hook checks the events again on the Mac; `apps/apple/scripts/test-scripts.sh`
//! tests it. Reads lines, like `release_workflow.rs`, and uses only std, so the apple workflow
//! builds it alone with `rustc --test`.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

const LABELS: &str = "[self-hosted, macOS, ARM64, superbot-apple-unsigned]";

fn repo() -> PathBuf {
    // `cargo test` sets this; `rustc --test` from the repository root doesn't.
    option_env!("CARGO_MANIFEST_DIR").map_or_else(|| PathBuf::from("."), |dir| Path::new(dir).join(".."))
}

fn read(rel: &str) -> String {
    fs::read_to_string(repo().join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

fn indent(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

fn is_comment(line: &str) -> bool {
    line.trim_start().starts_with('#')
}

/// The blocks of lines under `parent` that start at `at` columns.
fn blocks<'a>(lines: &[&'a str], parent: usize, at: usize) -> Vec<Vec<&'a str>> {
    let mut out: Vec<Vec<&str>> = Vec::new();
    for line in &lines[parent + 1..] {
        if line.trim().is_empty() || is_comment(line) {
            continue;
        }
        if indent(line) < at {
            break;
        }
        if indent(line) == at {
            out.push(Vec::new());
        }
        if let Some(last) = out.last_mut() {
            last.push(line);
        }
    }
    out
}

fn top_level<'a>(lines: &[&'a str], key: &str) -> Vec<Vec<&'a str>> {
    let at = lines.iter().position(|l| *l == key).unwrap_or_else(|| panic!("a top-level {key}"));
    blocks(lines, at, 2)
}

fn jobs(yaml: &str) -> Vec<(String, Vec<&str>)> {
    let lines: Vec<&str> = yaml.lines().collect();
    top_level(&lines, "jobs:").into_iter().map(|b| (b[0].trim().trim_end_matches(':').to_string(), b)).collect()
}

fn job<'a>(all: &'a [(String, Vec<&'a str>)], id: &str) -> &'a [&'a str] {
    &all.iter().find(|(j, _)| j == id).unwrap_or_else(|| panic!("apple.yml has no `{id}` job")).1
}

/// The value of `key` directly under the job (one level in), joining a folded `>-` block.
fn job_value(job: &[&str], key: &str) -> Option<String> {
    let at = indent(job[0]) + 2;
    let prefix = format!("{key}:");
    let i = job.iter().position(|l| indent(l) == at && l.trim_start().starts_with(&prefix))?;
    let value = job[i].trim_start()[prefix.len()..].trim();
    if !value.starts_with(['>', '|']) {
        return Some(value.to_string());
    }
    let body: Vec<&str> = job[i + 1..].iter().take_while(|l| indent(l) > at).map(|l| l.trim()).collect();
    Some(body.join(" "))
}

/// The keys of the block opened by the line `key:` directly under the job.
fn job_block(job: &[&str], key: &str) -> Vec<String> {
    let at = indent(job[0]) + 2;
    let Some(i) = job.iter().position(|l| indent(l) == at && l.trim() == format!("{key}:")) else {
        return Vec::new();
    };
    let mut out: Vec<String> = blocks(job, i, at + 2).iter().map(|b| b[0].trim().to_string()).collect();
    out.sort();
    out
}

fn workflows() -> Vec<(String, String)> {
    let dir = repo().join(".github/workflows");
    let mut out: Vec<(String, String)> = fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "yml" || x == "yaml"))
        .map(|p| (p.file_name().unwrap().to_string_lossy().into_owned(), fs::read_to_string(&p).unwrap()))
        .collect();
    out.sort();
    out
}

#[test]
fn only_the_apple_mac_job_runs_on_a_self_hosted_runner() {
    let all = workflows();
    assert!(all.iter().any(|(f, _)| f == "apple.yml"), "found no apple.yml under .github/workflows");
    let mut found = Vec::new();
    for (file, yaml) in &all {
        for (n, line) in yaml.lines().enumerate() {
            if !is_comment(line) && line.contains("self-hosted") {
                found.push(format!("{file}:{}: {}", n + 1, line.trim()));
            }
        }
    }
    let apple = read(".github/workflows/apple.yml");
    let jobs = jobs(&apple);
    let mac = job(&jobs, "mac");
    assert_eq!(job_value(mac, "runs-on").as_deref(), Some(LABELS), "the mac job's runner labels");
    assert_eq!(found.len(), 1, "only apple.yml's mac job may name a self-hosted runner (ADR 0361):\n{}", found.join("\n"));
    assert!(found[0].starts_with("apple.yml:") && found[0].ends_with(&format!("runs-on: {LABELS}")), "{}", found[0]);
}

#[test]
fn the_workflow_has_no_trigger_that_runs_untrusted_code_with_trust() {
    let yaml = read(".github/workflows/apple.yml");
    let lines: Vec<&str> = yaml.lines().collect();
    let mut triggers: Vec<String> =
        top_level(&lines, "on:").iter().map(|b| b[0].trim().trim_end_matches(':').to_string()).collect();
    triggers.sort();
    assert_eq!(triggers, ["pull_request", "push", "workflow_dispatch"], "apple.yml's triggers (no pull_request_target, workflow_run or comments)");
    let top: Vec<&str> = lines.iter().copied().take_while(|l| *l != "jobs:").collect();
    let at = top.iter().position(|l| *l == "permissions:").expect("workflow-level permissions:");
    let perms: Vec<&str> = blocks(&top, at, 2).iter().map(|b| b[0].trim()).collect();
    assert_eq!(perms, ["contents: read"], "workflow-level permissions stay read-only");
}

#[test]
fn the_mac_job_runs_only_for_trusted_events_and_waits_for_the_switch() {
    let yaml = read(".github/workflows/apple.yml");
    let jobs = jobs(&yaml);
    let condition = job_value(job(&jobs, "mac"), "if").expect("the mac job needs an if:");
    let condition = condition.trim().trim_start_matches("${{").trim_end_matches("}}").trim().to_string();
    let us = "CG-Labs/superbot";
    let fork = "someone/superbot";
    // (why, event, ref, pull request head repository, pull request author, APPLE_MAC_RUNNER_ENABLED, runs)
    let cases: &[(&str, &str, &str, &str, &str, &str, bool)] = &[
        ("a manual run, switch off", "workflow_dispatch", "refs/heads/main", "", "", "", true),
        ("a manual run on a branch", "workflow_dispatch", "refs/heads/topic", "", "", "false", true),
        ("a push to main, switch on", "push", "refs/heads/main", "", "", "true", true),
        ("a push to main, switch off", "push", "refs/heads/main", "", "", "", false),
        ("a push to main, switch false", "push", "refs/heads/main", "", "", "false", false),
        ("a push to another branch", "push", "refs/heads/topic", "", "", "true", false),
        ("a same-repository pull request, switch on", "pull_request", "refs/pull/1/merge", us, "dev", "true", true),
        ("a same-repository pull request, switch off", "pull_request", "refs/pull/1/merge", us, "dev", "", false),
        ("a fork's pull request", "pull_request", "refs/pull/2/merge", fork, "dev", "true", false),
        ("a fork's pull request with no head repository", "pull_request", "refs/pull/2/merge", "", "dev", "true", false),
        ("a Dependabot pull request", "pull_request", "refs/pull/3/merge", us, "dependabot[bot]", "true", false),
        ("pull_request_target from a fork", "pull_request_target", "refs/heads/main", fork, "dev", "true", false),
        ("pull_request_target from this repository", "pull_request_target", "refs/heads/main", us, "dev", "true", false),
        ("a comment", "issue_comment", "refs/heads/main", "", "", "true", false),
        ("workflow_run", "workflow_run", "refs/heads/main", "", "", "true", false),
        ("a schedule", "schedule", "refs/heads/main", "", "", "true", false),
    ];
    let mut wrong = Vec::new();
    for (why, event, git_ref, head, author, switch, want) in cases {
        let mut ctx: HashMap<&str, &str> = HashMap::new();
        ctx.insert("github.event_name", event);
        ctx.insert("github.ref", git_ref);
        ctx.insert("github.repository", us);
        if !head.is_empty() {
            ctx.insert("github.event.pull_request.head.repo.full_name", head);
        }
        if !author.is_empty() {
            ctx.insert("github.event.pull_request.user.login", author);
        }
        if !switch.is_empty() {
            ctx.insert("vars.APPLE_MAC_RUNNER_ENABLED", switch);
        }
        let got = eval(&condition, &ctx).unwrap_or_else(|e| panic!("can't read the mac job's if: {e}\n{condition}")).truthy();
        if got != *want {
            wrong.push(format!("{why}: runs = {got}, want {want}"));
        }
    }
    assert!(wrong.is_empty(), "the mac job's if: is wrong (ADR 0361):\n{}\n\n{condition}", wrong.join("\n"));
}

#[test]
fn the_mac_job_holds_nothing_that_signs() {
    let yaml = read(".github/workflows/apple.yml");
    let jobs = jobs(&yaml);
    let mac = job(&jobs, "mac");
    let body = mac.join("\n");
    for banned in ["secrets.", "environment:", "id-token", "GITHUB_TOKEN", "github.token", "continue-on-error", "notarytool", "codesign", "security import"] {
        assert!(!body.contains(banned), "the unsigned mac job must not use `{banned}` (ADR 0361)");
    }
    assert_eq!(job_block(mac, "permissions"), ["contents: read"], "the mac job only reads");
    assert_eq!(job_block(mac, "env"), [r#"CODE_SIGNING_ALLOWED: "NO""#, r#"CODE_SIGNING_REQUIRED: "NO""#, r#"CODE_SIGN_IDENTITY: """#]);
    let uses: Vec<&str> = mac.iter().filter_map(|l| l.trim_start().trim_start_matches("- ").strip_prefix("uses: ")).collect();
    assert!(!uses.is_empty());
    for u in &uses {
        assert!(
            u.starts_with("actions/checkout@") || u.starts_with("actions/upload-artifact@"),
            "only checkout and upload-artifact run on the Mac, not `{u}`"
        );
    }
    assert!(body.contains("persist-credentials: false"), "the Mac's checkout keeps no token");
    assert!(body.contains("apps/apple/scripts/ci-mac.sh --runner"), "the job runs ci-mac.sh with the runner's isolation checks");
}

#[test]
fn the_linux_jobs_still_run() {
    let yaml = read(".github/workflows/apple.yml");
    let jobs = jobs(&yaml);
    let packages = job(&jobs, "packages").join("\n");
    assert!(packages.contains("runs-on: ubuntu-"), "packages runs on GitHub's Linux runners");
    assert!(packages.contains("apps/apple/scripts/test-packages.sh"), "packages runs every package's tests");
    let checks = job(&jobs, "runner-checks").join("\n");
    assert!(checks.contains("runs-on: ubuntu-"), "runner-checks runs on GitHub's Linux runners");
    for needed in ["shellcheck -x", "apps/apple/scripts/test-scripts.sh", "server/tests/apple_mac_runner.rs", "rhysd/actionlint"] {
        assert!(checks.contains(needed), "runner-checks runs {needed}");
    }
}

fn scripts(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in fs::read_dir(dir).unwrap().flatten() {
        let p = e.path();
        if p.is_dir() {
            scripts(&p, out);
        } else if p.extension().is_some_and(|x| x == "sh") {
            out.push(p);
        }
    }
}

/// The word that ends a heredoc this line opens (`cat <<'EOF'`, `<<-EOF`), if it opens one.
fn heredoc_end(line: &str) -> Option<String> {
    let at = line.find("<<")?;
    let rest = line[at + 2..].trim_start_matches('-');
    if rest.starts_with('<') {
        return None;
    }
    let word: String = rest
        .trim_start_matches(['\'', '"'])
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    (!word.is_empty()).then_some(word)
}

/// Whether byte `at` of `line` sits inside a quoted string, counting quotes before it.
fn quoted(line: &str, at: usize) -> bool {
    let before = &line[..at];
    before.matches('"').count() % 2 == 1 || before.matches('\'').count() % 2 == 1
}

#[test]
fn the_scripts_only_build_unsigned() {
    let lib = read("apps/apple/scripts/lib.sh");
    for setting in ["CODE_SIGNING_ALLOWED=NO", "CODE_SIGNING_REQUIRED=NO", r#"CODE_SIGN_IDENTITY="""#, r#"DEVELOPMENT_TEAM="""#] {
        assert!(lib.contains(setting), "lib.sh's UNSIGNED_SETTINGS has {setting}");
    }
    let wrapper = r#"run xcodebuild "$@" "${UNSIGNED_SETTINGS[@]}""#;
    assert!(lib.contains(wrapper), "lib.sh's xcodebuild_unsigned adds the unsigned settings");

    let mut files = Vec::new();
    scripts(&repo().join("apps/apple/scripts"), &mut files);
    files.sort();
    assert!(files.len() >= 8, "found the apple scripts");
    let mut bad = Vec::new();
    for f in &files {
        let rel = f.strip_prefix(repo()).unwrap_or(f).display().to_string();
        let text = fs::read_to_string(f).unwrap();
        let mut heredoc: Option<String> = None;
        for (n, line) in text.lines().enumerate() {
            if let Some(end) = &heredoc {
                if line.trim() == end {
                    heredoc = None;
                }
                continue;
            }
            heredoc = heredoc_end(line);
            if is_comment(line) || line.trim() == wrapper {
                continue;
            }
            for (at, _) in line.match_indices("xcodebuild") {
                let after = &line[at + "xcodebuild".len()..];
                let before = line[..at].trim_end();
                let fine = after.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
                    || after.starts_with(" -version")
                    || before.ends_with("require_tool")
                    || before.ends_with("command -v")
                    || quoted(line, at);
                if !fine {
                    bad.push(format!("{rel}:{}: call xcodebuild through xcodebuild_unsigned: {}", n + 1, line.trim()));
                }
            }
            // test-scripts.sh names these to check the dry run never runs them.
            if rel.ends_with("test-scripts.sh") {
                continue;
            }
            for banned in ["-allowProvisioningUpdates", "notarytool", "altool", "productsign", "security import", "codesign --sign", "codesign -s ", "codesign -f"] {
                if line.contains(banned) {
                    bad.push(format!("{rel}:{}: the unsigned lane never runs `{banned}`", n + 1));
                }
            }
        }
    }
    assert!(bad.is_empty(), "Apple scripts that could sign (ADR 0361):\n{}", bad.join("\n"));
}

// A small evaluator for GitHub Actions expressions: enough for a job's `if:` (strings, context
// paths, ==, !=, !, &&, || and parentheses), with GitHub's case-insensitive string equality.

#[derive(Debug, Clone, PartialEq)]
enum Value {
    Null,
    Bool(bool),
    Str(String),
}

impl Value {
    fn truthy(&self) -> bool {
        match self {
            Value::Null => false,
            Value::Bool(b) => *b,
            Value::Str(s) => !s.is_empty(),
        }
    }

    fn number(&self) -> f64 {
        match self {
            Value::Null => 0.0,
            Value::Bool(b) => f64::from(u8::from(*b)),
            Value::Str(s) if s.trim().is_empty() => 0.0,
            Value::Str(s) => s.trim().parse().unwrap_or(f64::NAN),
        }
    }

    fn equals(&self, other: &Value) -> bool {
        match (self, other) {
            (Value::Str(a), Value::Str(b)) => a.to_lowercase() == b.to_lowercase(),
            (Value::Null, Value::Null) => true,
            (Value::Bool(a), Value::Bool(b)) => a == b,
            _ => self.number() == other.number(),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
enum Token {
    Open,
    Close,
    And,
    Or,
    Not,
    Eq,
    Ne,
    Str(String),
    Path(String),
}

fn tokens(src: &str) -> Result<Vec<Token>, String> {
    let chars: Vec<char> = src.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let pair: String = chars[i..chars.len().min(i + 2)].iter().collect();
        let op = match pair.as_str() {
            "&&" => Some(Token::And),
            "||" => Some(Token::Or),
            "==" => Some(Token::Eq),
            "!=" => Some(Token::Ne),
            _ => None,
        };
        if let Some(op) = op {
            out.push(op);
            i += 2;
            continue;
        }
        match chars[i] {
            ' ' | '\t' | '\n' => i += 1,
            '(' | ')' | '!' => {
                out.push(match chars[i] {
                    '(' => Token::Open,
                    ')' => Token::Close,
                    _ => Token::Not,
                });
                i += 1;
            }
            '\'' => {
                let mut s = String::new();
                i += 1;
                loop {
                    match chars.get(i) {
                        None => return Err("an unclosed string".into()),
                        Some('\'') if chars.get(i + 1) == Some(&'\'') => {
                            s.push('\'');
                            i += 2;
                        }
                        Some('\'') => break,
                        Some(&ch) => {
                            s.push(ch);
                            i += 1;
                        }
                    }
                }
                i += 1;
                out.push(Token::Str(s));
            }
            c if c.is_ascii_alphanumeric() || c == '_' => {
                let start = i;
                while i < chars.len() && (chars[i].is_ascii_alphanumeric() || matches!(chars[i], '_' | '.' | '-')) {
                    i += 1;
                }
                out.push(Token::Path(chars[start..i].iter().collect()));
            }
            other => return Err(format!("unexpected `{other}`")),
        }
    }
    Ok(out)
}

struct Parser<'a> {
    tokens: Vec<Token>,
    at: usize,
    ctx: &'a HashMap<&'a str, &'a str>,
}

impl Parser<'_> {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.at)
    }

    fn or(&mut self) -> Result<Value, String> {
        let mut left = self.and()?;
        while self.peek() == Some(&Token::Or) {
            self.at += 1;
            let right = self.and()?;
            left = if left.truthy() { left } else { right };
        }
        Ok(left)
    }

    fn and(&mut self) -> Result<Value, String> {
        let mut left = self.comparison()?;
        while self.peek() == Some(&Token::And) {
            self.at += 1;
            let right = self.comparison()?;
            left = if left.truthy() { right } else { left };
        }
        Ok(left)
    }

    fn comparison(&mut self) -> Result<Value, String> {
        let mut left = self.unary()?;
        while let Some(op) = self.peek().filter(|t| matches!(t, Token::Eq | Token::Ne)).cloned() {
            self.at += 1;
            let right = self.unary()?;
            let same = left.equals(&right);
            left = Value::Bool(if op == Token::Eq { same } else { !same });
        }
        Ok(left)
    }

    fn unary(&mut self) -> Result<Value, String> {
        if self.peek() == Some(&Token::Not) {
            self.at += 1;
            return Ok(Value::Bool(!self.unary()?.truthy()));
        }
        self.primary()
    }

    fn primary(&mut self) -> Result<Value, String> {
        let token = self.peek().cloned().ok_or("an expression that ends early")?;
        self.at += 1;
        match token {
            Token::Open => {
                let v = self.or()?;
                if self.peek() != Some(&Token::Close) {
                    return Err("a missing `)`".into());
                }
                self.at += 1;
                Ok(v)
            }
            Token::Str(s) => Ok(Value::Str(s)),
            Token::Path(p) => Ok(match p.as_str() {
                "true" => Value::Bool(true),
                "false" => Value::Bool(false),
                "null" => Value::Null,
                _ => self.ctx.get(p.as_str()).map_or(Value::Null, |v| Value::Str((*v).to_string())),
            }),
            other => Err(format!("unexpected {other:?}")),
        }
    }
}

fn eval(src: &str, ctx: &HashMap<&str, &str>) -> Result<Value, String> {
    let mut p = Parser { tokens: tokens(src)?, at: 0, ctx };
    let v = p.or()?;
    if p.at != p.tokens.len() {
        return Err(format!("unexpected {:?}", p.tokens[p.at]));
    }
    Ok(v)
}

#[test]
fn the_evaluator_reads_what_it_should() {
    let mut ctx = HashMap::new();
    ctx.insert("github.event_name", "push");
    ctx.insert("vars.ON", "true");
    let t = |src: &str| eval(src, &ctx).unwrap().truthy();
    assert!(t("github.event_name == 'push'"));
    assert!(t("github.event_name == 'PUSH'"), "GitHub compares strings without case");
    assert!(!t("github.event_name != 'push'"));
    assert!(!t("vars.MISSING == 'true'"));
    assert!(t("vars.MISSING != 'true'"));
    assert!(!t("vars.MISSING"));
    assert!(t("true || false && false"), "&& binds tighter than ||");
    assert!(!t("(true || false) && false"));
    assert!(t("!(github.event_name == 'pull_request')"));
    assert!(t("'it''s' == 'IT''S'"));
    assert!(t("vars.ON == 'true' && (github.event_name == 'push' || github.event_name == 'workflow_dispatch')"));
    assert!(eval("(true", &ctx).is_err());
    assert!(eval("true true", &ctx).is_err());
    assert!(eval("'open", &ctx).is_err());
    assert!(eval("a = b", &ctx).is_err());
    assert!(!quoted(r#"run xcodebuild "$@""#, 4));
    assert!(quoted(r#"die "run xcodebuild -x""#, 9));
    assert_eq!(heredoc_end("  cat <<'EOF'").as_deref(), Some("EOF"));
    assert_eq!(heredoc_end("cat <<-END >x").as_deref(), Some("END"));
    assert_eq!(heredoc_end("grep x <<<\"$line\""), None);
}
