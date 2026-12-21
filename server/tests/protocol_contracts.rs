//! Phase 1 slice C2 (ADR 0368): protocol v1's contract gate across Rust, Swift and TypeScript.
//!
//! - `protocol/v1/conformance.json` lists every fixture, and says for each negative trace
//!   whether each runtime refuses it or can't see it from one window. Swift and TypeScript are
//!   both Window Clients, so they must agree.
//! - Every input to the generated bindings is pinned and in step: the Swift package generates
//!   from a symlink to `openapi.yaml` with exact generator pins that every Apple package
//!   resolves alike, the TypeScript generator is pinned exactly, and every runtime names the
//!   contract's Protocol Version. `npm run check` compares the committed TypeScript itself.
//! - With `SUPERBOT_CONFORMANCE_DIR` set (as `protocol/v1/check.sh` and CI do), the ignored
//!   test checks that the Rust, Swift and TypeScript suites each reported every fixture with
//!   the manifest's outcome, so none can skip one silently.

use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use yaml_rust2::YamlLoader;

const RUNTIMES: [&str; 3] = ["rust", "swift", "typescript"];
const SCENARIOS: [&str; 7] = ["M1", "M2", "M3", "M4", "M5", "Q20", "Q21"];
const CHECK: &str = "protocol/v1/check.sh";

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").canonicalize().unwrap()
}

fn read(path: &str) -> String {
    fs::read_to_string(root().join(path)).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn json(path: &str) -> Value {
    serde_json::from_str(&read(path)).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn manifest() -> Value {
    json("protocol/v1/conformance.json")
}

fn contract_version() -> String {
    let doc = &YamlLoader::load_from_str(&read("protocol/v1/openapi.yaml")).expect("openapi.yaml parses")[0];
    doc["info"]["version"].as_str().expect("info.version").to_string()
}

/// The fixture files in a directory, without the trace schema.
fn fixture_files(dir: &str) -> BTreeSet<String> {
    fs::read_dir(root().join(dir))
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".json") && n != "fixture.schema.json")
        .collect()
}

fn keys(v: &Value) -> BTreeSet<String> {
    v.as_object().expect("an object").keys().cloned().collect()
}

/// `{"refuses": text}` or `"unseen"`.
fn verdict(v: &Value, at: &str) -> Option<String> {
    match v {
        Value::String(s) if s == "unseen" => None,
        Value::Object(o) if o.len() == 1 => {
            let text = o.get("refuses").and_then(Value::as_str).unwrap_or_else(|| panic!("{at}: {{\"refuses\": text}} or \"unseen\""));
            assert!(!text.trim().is_empty(), "{at}: refuses with some text");
            Some(text.to_string())
        }
        other => panic!("{at}: {{\"refuses\": text}} or \"unseen\", not {other}"),
    }
}

/// `"identity": (version, revision)` for every pin in a Package.resolved.
fn pins(path: &str) -> BTreeMap<String, (String, String)> {
    let resolved = json(path);
    resolved["pins"]
        .as_array()
        .unwrap_or_else(|| panic!("{path}: pins"))
        .iter()
        .map(|p| {
            let state = &p["state"];
            let version = state["version"].as_str().unwrap_or_else(|| panic!("{path}: {} is pinned to a version", p["identity"]));
            (p["identity"].as_str().unwrap().to_string(), (version.to_string(), state["revision"].as_str().unwrap().to_string()))
        })
        .collect()
}

/// The string in `prefix"…"` on the one line that starts with `prefix`.
fn quoted_after(text: &str, prefix: &str, path: &str) -> String {
    let lines: Vec<&str> = text.lines().filter(|l| l.trim_start().starts_with(prefix)).collect();
    assert_eq!(lines.len(), 1, "{path}: one line starting {prefix}");
    let rest = &lines[0].trim_start()[prefix.len()..];
    let rest = rest.strip_prefix('"').unwrap_or_else(|| panic!("{path}: {prefix} is followed by a string"));
    rest[..rest.find('"').unwrap()].to_string()
}

#[test]
fn the_manifest_lists_every_fixture_with_a_verdict_per_runtime() {
    let m = manifest();
    assert_eq!(m["protocolVersion"], contract_version(), "conformance.json names openapi.yaml's info.version");
    assert_eq!(m["runtimes"], serde_json::json!(RUNTIMES), "conformance.json covers exactly Rust, Swift and TypeScript");

    let canonical = fixture_files("protocol/v1/fixtures");
    assert_eq!(
        keys(&m["canonical"]),
        canonical,
        "conformance.json's canonical list is the files in protocol/v1/fixtures/; add a new fixture there and to every runtime's suite"
    );
    let mut scenarios = BTreeSet::new();
    for name in &canonical {
        let fixture = json(&format!("protocol/v1/fixtures/{name}"));
        assert_eq!(m["canonical"][name], fixture["scenario"], "{name}: conformance.json names its scenario");
        assert_eq!(fixture["protocolVersion"], contract_version(), "{name}: the contract's Protocol Version");
        scenarios.insert(fixture["scenario"].as_str().unwrap().to_string());
    }
    for want in SCENARIOS {
        assert!(scenarios.contains(want), "a canonical trace for {want}");
    }

    let invalid = fixture_files("protocol/v1/fixtures/invalid");
    assert_eq!(
        keys(&m["invalid"]),
        invalid,
        "conformance.json's invalid list is the files in protocol/v1/fixtures/invalid/; give each new trace a verdict for every runtime"
    );
    let mut seen_by_a_window = 0;
    for name in &invalid {
        let fixture = json(&format!("protocol/v1/fixtures/invalid/{name}"));
        let entry = &m["invalid"][name];
        let at = format!("conformance.json invalid {name}");
        let mut fields = keys(entry);
        fields.remove("violates");
        assert_eq!(fields, RUNTIMES.iter().map(|r| r.to_string()).collect(), "{at}: a verdict for each runtime");
        assert_eq!(entry["violates"], fixture["violates"], "{at}: the check the trace names");
        let rust = verdict(&entry["rust"], &format!("{at} rust"));
        assert_eq!(rust.as_deref(), fixture["violates"].as_str(), "{at}: Rust replays every rule, so it refuses with the check named");
        let swift = verdict(&entry["swift"], &format!("{at} swift"));
        let typescript = verdict(&entry["typescript"], &format!("{at} typescript"));
        assert_eq!(
            swift.is_some(),
            typescript.is_some(),
            "{at}: Swift and TypeScript see the same window, so both refuse it or neither does"
        );
        seen_by_a_window += usize::from(swift.is_some());
    }
    assert!(seen_by_a_window > 0, "some negative traces are refused by the Window Clients");
}

#[test]
fn the_bindings_generate_from_the_contract_with_pinned_generators() {
    let root = root();
    let regenerate = "cd protocol/v1/codegen/typescript && npm ci && npm run generate";

    // Swift: the package generates at build time from a symlink to the one contract.
    let link = root.join("protocol/v1/codegen/swift/Sources/SuperBotProtocol/openapi.yaml");
    let meta = fs::symlink_metadata(&link).expect("the Swift package's openapi.yaml");
    assert!(
        meta.file_type().is_symlink(),
        "{}: a symlink to ../../../../openapi.yaml, never a copy (ln -sf ../../../../openapi.yaml {})",
        link.display(),
        link.display()
    );
    assert_eq!(
        link.canonicalize().unwrap(),
        root.join("protocol/v1/openapi.yaml").canonicalize().unwrap(),
        "the Swift package generates from protocol/v1/openapi.yaml"
    );
    let config = read("protocol/v1/codegen/swift/Sources/SuperBotProtocol/openapi-generator-config.yaml");
    for line in ["- types", "- client", "accessModifier: public", "namingStrategy: idiomatic"] {
        assert!(config.lines().any(|l| l.trim() == line), "openapi-generator-config.yaml: {line}");
    }

    let manifest = read("protocol/v1/codegen/swift/Package.swift");
    let codegen = pins("protocol/v1/codegen/swift/Package.resolved");
    for package in ["swift-openapi-generator", "swift-openapi-runtime"] {
        let line = manifest
            .lines()
            .find(|l| l.contains(&format!("/{package}\"")))
            .unwrap_or_else(|| panic!("Package.swift depends on {package}"));
        let exact = quoted_after(&line[line.find("exact:").unwrap_or_else(|| panic!("{package} is pinned exact:"))..], "exact: ", "Package.swift");
        assert_eq!(
            codegen.get(package).map(|p| p.0.as_str()),
            Some(exact.as_str()),
            "protocol/v1/codegen/swift/Package.resolved pins {package} at {exact}; run `swift package resolve --package-path protocol/v1/codegen/swift`"
        );
    }

    // Every Apple package resolves the generator, its runtime and their dependencies exactly as
    // the bindings package does, so the app builds the same generated code that was tested.
    let mut apple = 0;
    for entry in fs::read_dir(root.join("apps/apple/Packages")).unwrap().flatten() {
        let resolved = entry.path().join("Package.resolved");
        if !resolved.exists() {
            continue;
        }
        let rel = resolved.strip_prefix(&root).unwrap().to_string_lossy().into_owned();
        let theirs = pins(&rel);
        if !theirs.contains_key("swift-openapi-generator") {
            continue;
        }
        apple += 1;
        for (identity, pin) in &codegen {
            assert_eq!(
                theirs.get(identity),
                Some(pin),
                "{rel}: {identity} differs from protocol/v1/codegen/swift/Package.resolved; run `swift package resolve --package-path {}` and commit it",
                entry.path().strip_prefix(&root).unwrap().display()
            );
        }
    }
    assert!(apple > 0, "BotAPI and the packages above it resolve the protocol bindings");
    assert!(
        read("apps/apple/Packages/BotAPI/Package.swift").contains(r#"path: "../../../../protocol/v1/codegen/swift""#),
        "BotAPI depends on the in-repo SuperBotProtocol package"
    );

    // TypeScript: one pinned generator, and `check` runs exactly what `generate` writes.
    let package = json("protocol/v1/codegen/typescript/package.json");
    let lock = json("protocol/v1/codegen/typescript/package-lock.json");
    for (name, version) in package["devDependencies"].as_object().unwrap() {
        let version = version.as_str().unwrap();
        assert!(version.chars().all(|c| c.is_ascii_digit() || c == '.'), "{name} is pinned exactly, not {version}");
        assert_eq!(
            lock["packages"][format!("node_modules/{name}")]["version"],
            version,
            "package-lock.json resolves {name} at {version}; run `npm install` in protocol/v1/codegen/typescript"
        );
    }
    let scripts = &package["scripts"];
    let generate = scripts["generate"].as_str().unwrap();
    let check = scripts["check"].as_str().unwrap();
    let gen_cmd = generate.split(" && ").next().unwrap();
    assert!(gen_cmd.starts_with("openapi-typescript ../../openapi.yaml "), "generate reads the contract");
    assert!(gen_cmd.contains("--output ../../generated/typescript/schema.d.ts"), "generate writes the committed file");
    assert!(
        check.starts_with(&format!("{gen_cmd} --check ")),
        "npm run check compares exactly what npm run generate writes"
    );
    assert!(check.contains(regenerate), "a drift failure names the command that fixes it: {regenerate}");
    let generated = read("protocol/v1/generated/typescript/schema.d.ts");
    assert!(generated.starts_with("/**\n * This file was auto-generated by openapi-typescript."), "schema.d.ts is generated, never edited");
    let tsconfig = read("apps/client/tsconfig.json");
    assert!(
        tsconfig.contains(r#""@superbot/protocol-v1": ["../../protocol/v1/generated/typescript/schema"]"#),
        "the client imports the committed generated types"
    );
}

#[test]
fn every_runtime_speaks_the_contracts_protocol_version() {
    let version = contract_version();
    let path = "protocol/v1/codegen/swift/Sources/SuperBotProtocol/ProtocolVersion.swift";
    assert_eq!(quoted_after(&read(path), "public let superBotProtocolVersion = ", path), version, "{path}");
    let path = "apps/client/src/protocol/schema.ts";
    assert_eq!(quoted_after(&read(path), "export const PROTOCOL_VERSION = ", path), version, "{path}");
    let path = "apps/client/electron/transport.mjs";
    assert_eq!(quoted_after(&read(path), "export const PROTOCOL_VERSION = ", path), version, "{path}");
    let path = "server/tests/protocol_v1.rs";
    assert_eq!(quoted_after(&read(path), "const PROTOCOL_VERSION: &str = ", path), version, "{path}");
    let (major, minor) = version.split_once('.').unwrap();
    let path = "server/src/protocol/mod.rs";
    assert!(
        read(path).contains(&format!("pub const VERSION: Version = Version {{ major: {major}, minor: {minor} }};")),
        "{path}: botd speaks {version}"
    );
    assert!(
        read("apps/apple/Packages/BotAPI/Sources/BotAPI/ProtocolVersion.swift").contains("ProtocolVersion(superBotProtocolVersion)"),
        "BotAPI speaks the generated package's version"
    );
}

/// Run by `protocol/v1/check.sh` and CI, after every runtime's suite has written its report.
#[test]
#[ignore = "needs SUPERBOT_CONFORMANCE_DIR with reports from all three runtimes; run protocol/v1/check.sh"]
fn every_runtime_covered_every_fixture() {
    let dir = std::env::var_os("SUPERBOT_CONFORMANCE_DIR")
        .filter(|d| !d.is_empty())
        .unwrap_or_else(|| panic!("set SUPERBOT_CONFORMANCE_DIR to the runtimes' reports, or run {CHECK}"));
    let dir = PathBuf::from(dir);
    let m = manifest();
    let mut problems = Vec::new();
    for runtime in RUNTIMES {
        let mut expected: Vec<(&str, String, String)> = Vec::new();
        for name in keys(&m["canonical"]) {
            expected.push(("canonical", name, "replayed".into()));
        }
        for name in keys(&m["invalid"]) {
            let outcome = if verdict(&m["invalid"][&name][runtime], &name).is_some() { "refused" } else { "unseen" };
            expected.push(("invalid", name, outcome.into()));
        }
        for kind in ["canonical", "invalid"] {
            let reported: BTreeSet<String> = fs::read_dir(dir.join(runtime).join(kind))
                .map(|d| d.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect())
                .unwrap_or_default();
            let listed: BTreeSet<String> = expected.iter().filter(|e| e.0 == kind).map(|e| e.1.clone()).collect();
            for extra in reported.difference(&listed) {
                problems.push(format!("{runtime} reported {kind}/{extra}, which conformance.json doesn't list"));
            }
        }
        for (kind, name, outcome) in &expected {
            match fs::read_to_string(dir.join(runtime).join(kind).join(name)) {
                Ok(got) if got.trim() == outcome => {}
                Ok(got) => problems.push(format!("{runtime} {kind}/{name}: {}, not {outcome}", got.trim())),
                Err(_) => problems.push(format!("{runtime} never covered {kind}/{name}")),
            }
        }
    }
    assert!(problems.is_empty(), "cross-runtime parity (ADR 0368):\n{}", problems.join("\n"));
}
