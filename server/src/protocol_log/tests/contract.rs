//! What the log hands the HTTP layer follows `protocol/v1/openapi.yaml` as it stands:
//! envelopes, receipts, rejections, lookups, resnapshot bodies and cursors.

use super::*;
use jsonschema::{OpenApi, Registry, Validator};
use serde_json::Map;
use std::sync::OnceLock;
use yaml_rust2::{Yaml, YamlLoader};

const URI: &str = "urn:superbot:protocol:v1:openapi";

fn yaml_to_json(y: &Yaml) -> Value {
    match y {
        Yaml::Null => Value::Null,
        Yaml::Boolean(b) => Value::Bool(*b),
        Yaml::Integer(i) => json!(i),
        Yaml::Real(r) => json!(r.parse::<f64>().unwrap()),
        Yaml::String(s) => Value::String(s.clone()),
        Yaml::Array(a) => Value::Array(a.iter().map(yaml_to_json).collect()),
        Yaml::Hash(h) => Value::Object(h.iter().map(|(k, v)| (k.as_str().unwrap().to_string(), yaml_to_json(v))).collect::<Map<_, _>>()),
        Yaml::Alias(_) | Yaml::BadValue => panic!("unexpected YAML"),
    }
}

fn spec() -> &'static Value {
    static SPEC: OnceLock<Value> = OnceLock::new();
    SPEC.get_or_init(|| {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../protocol/v1/openapi.yaml");
        let docs = YamlLoader::load_from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        yaml_to_json(&docs[0])
    })
}

fn registry() -> &'static Registry<'static> {
    static REGISTRY: OnceLock<Registry<'static>> = OnceLock::new();
    REGISTRY.get_or_init(|| Registry::new().add(URI, OpenApi::document(spec())).unwrap().prepare().unwrap())
}

fn discriminators(schema: &str) -> Vec<&'static str> {
    let mut keys: Vec<&str> = spec()["components"]["schemas"][schema]["discriminator"]["mapping"].as_object().unwrap().keys().map(String::as_str).collect();
    keys.sort();
    keys
}

fn sorted<'a>(v: &[&'a str]) -> Vec<&'a str> {
    let mut v = v.to_vec();
    v.sort();
    v
}

fn validator(name: &str) -> Validator {
    jsonschema::options().offline().with_registry(registry()).build_at(URI, &format!("/components/schemas/{name}")).unwrap()
}

#[track_caller]
fn conforms(name: &str, v: &Value) {
    let errors: Vec<String> = validator(name).iter_errors(v).map(|e| format!("{e} at {}", e.instance_path())).collect();
    assert!(errors.is_empty(), "{name}: {v}\n{errors:?}");
}

#[test]
fn everything_the_log_returns_follows_the_contract() {
    let (_, c) = fresh("contract");
    let s = alice();
    let saved = submit_save(&c, &s, &save("cmd_ios_draft_0001", "th_2", 0, "Book"));
    conforms("Receipt", &saved.body);
    conforms("Receipt", &lookup(&c, &s, "cmd_ios_draft_0001").unwrap().unwrap());

    let body = send("cmd_alice_send_01", "th_2", 1, "Book");
    let sent = submit(&c, &s, &body, AT, |ctx| message_send(ctx, &body, "msg_1", &[bob()])).unwrap();
    for x in &sent.committed {
        conforms("Envelope", &x.event.envelope());
        conforms("Cursor", &json!(x.event.cursor));
        conforms("Id", &json!(x.event.epoch));
        conforms("SseRecord", &json!({"event": "commit", "id": x.event.cursor, "data": x.event.envelope()}));
    }

    let rejected = submit_save(&c, &s, &save("cmd_ios_draft_0002", "th_2", 0, "stale"));
    conforms("CommandRejection", &rejected.body);
    conforms("Receipt", &lookup(&c, &s, "cmd_ios_draft_0002").unwrap().unwrap());
    let reused = submit_save(&c, &s, &save("cmd_ios_draft_0002", "th_2", 0, "other"));
    conforms("CommandRejection", &reused.body);

    let pending_body = send("cmd_win_send_0001", "th_9", 0, "Hi");
    let pending = submit(&c, &s, &pending_body, AT, |_| Ok(Decision::Pending)).unwrap();
    conforms("Receipt", &pending.body);

    let read_body = read("cmd_web_read_0001", "th_2", "msg_1", 2);
    conforms("Receipt", &submit(&c, &s, &read_body, AT, |ctx| read_advance(ctx, &read_body)).unwrap().body);
    let late = read("cmd_ios_read_0001", "th_2", "msg_1", 1);
    let noop = submit(&c, &s, &late, AT, |ctx| read_advance(ctx, &late)).unwrap();
    assert_eq!(noop.body["noop"], true);
    conforms("Receipt", &noop.body);

    conforms("BasicError", &submit(&c, &s, &json!({"kind": "draft.save"}), AT, |_| panic!()).unwrap().body);
    for r in [Resnapshot::CursorExpired, Resnapshot::CursorInvalid, Resnapshot::ForeignCursor, Resnapshot::EpochChanged, Resnapshot::AccessChanged] {
        conforms("ResnapshotRequired", &r.body());
        conforms("ResetRecord", &json!({"event": "reset", "data": r.body()}));
    }
    let h = head(&c, &s, AT).unwrap();
    conforms("CaughtUp", &json!({"epoch": h.epoch, "seq": h.seq.to_string()}));
}

#[test]
fn the_log_knows_exactly_the_kinds_and_codes_the_contract_names() {
    assert_eq!(sorted(&CHANGE_KINDS), discriminators("Change"));
    assert_eq!(sorted(&COMMAND_KINDS), discriminators("Command"));
    let mut stored = sorted(&STORED_REJECTIONS);
    stored.push("command_id_reused");
    assert_eq!(sorted(&stored), discriminators("CommandRejection"));
}
