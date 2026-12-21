//! Protocol v1 (`protocol/v1/`, Phase 1 slice R1): the OpenAPI 3.1 contract parses and holds
//! together, and every canonical fixture trace (M1 to M5, Q20, Q21) follows it request by
//! request and record by record. Beyond the schemas, the traces must keep the One Brain rules:
//! one contiguous log per Server and Account, idempotent command IDs, Draft revisions,
//! forward-only Read Markers, the first valid decision wins, consistent reply deltas, private
//! partitions and the exact version gate. A reference mirror replays each window and must end
//! where the trace says. Each trace under `fixtures/invalid/` must fail the check it names.

use jsonschema::{OpenApi, Registry, Validator};
use serde_json::{Map, Value, json};
use sha2::{Digest as _, Sha256};
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use yaml_rust2::{Yaml, YamlLoader};

const PROTOCOL_VERSION: &str = "1.0";
const OPENAPI_URI: &str = "urn:superbot:protocol:v1:openapi";
const VERSION_HEADER: &str = "SuperBot-Protocol-Version";

fn protocol_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../protocol/v1")
}

fn yaml_to_json(y: &Yaml) -> Value {
    match y {
        Yaml::Null => Value::Null,
        Yaml::Boolean(b) => Value::Bool(*b),
        Yaml::Integer(i) => json!(i),
        Yaml::Real(r) => json!(r.parse::<f64>().unwrap_or_else(|_| panic!("bad YAML float {r}"))),
        Yaml::String(s) => Value::String(s.clone()),
        Yaml::Array(a) => Value::Array(a.iter().map(yaml_to_json).collect()),
        Yaml::Hash(h) => {
            let mut m = Map::new();
            for (k, v) in h {
                let Yaml::String(k) = k else { panic!("openapi.yaml has a non-string key: {k:?}") };
                assert!(m.insert(k.clone(), yaml_to_json(v)).is_none(), "duplicate key {k}");
            }
            Value::Object(m)
        }
        Yaml::Alias(_) | Yaml::BadValue => panic!("openapi.yaml uses an alias or a bad value"),
    }
}

fn load_openapi() -> Value {
    let text = fs::read_to_string(protocol_dir().join("openapi.yaml")).expect("protocol/v1/openapi.yaml");
    let docs = YamlLoader::load_from_str(&text).expect("openapi.yaml parses as YAML");
    assert_eq!(docs.len(), 1, "openapi.yaml holds one document");
    yaml_to_json(&docs[0])
}

/// JSON Pointer escaping of one reference token.
fn esc(token: &str) -> String {
    token.replace('~', "~0").replace('/', "~1")
}

struct Contract {
    doc: &'static Value,
    registry: &'static Registry<'static>,
    validators: RefCell<HashMap<String, &'static Validator>>,
    fixture: Validator,
}

impl Contract {
    fn load() -> Contract {
        let doc: &'static Value = Box::leak(Box::new(load_openapi()));
        let registry = Registry::new()
            .add(OPENAPI_URI, OpenApi::document(doc))
            .expect("openapi.yaml registers")
            .prepare()
            .expect("openapi.yaml's references resolve");
        let fixture_schema: Value =
            serde_json::from_str(&fs::read_to_string(protocol_dir().join("fixtures/fixture.schema.json")).unwrap()).unwrap();
        let fixture = jsonschema::options().offline().build(&fixture_schema).expect("fixture.schema.json compiles");
        Contract { doc, registry: Box::leak(Box::new(registry)), validators: RefCell::default(), fixture }
    }

    fn validator(&self, pointer: &str) -> &'static Validator {
        if let Some(v) = self.validators.borrow().get(pointer) {
            return v;
        }
        let v: &'static Validator = Box::leak(Box::new(
            jsonschema::options()
                .offline()
                .with_registry(self.registry)
                .build_at(OPENAPI_URI, pointer)
                .unwrap_or_else(|e| panic!("schema at {pointer} compiles: {e}")),
        ));
        self.validators.borrow_mut().insert(pointer.to_string(), v);
        v
    }

    fn check(&self, pointer: &str, instance: &Value, what: &str) -> Res<()> {
        let errors: Vec<String> =
            self.validator(pointer).iter_errors(instance).map(|e| format!("{} at {}", e, e.instance_path())).collect();
        if errors.is_empty() { Ok(()) } else { fail("schema", format!("{what}: {}", errors.join("; "))) }
    }

    fn at(&self, pointer: &str) -> &'static Value {
        self.doc.pointer(pointer).unwrap_or_else(|| panic!("openapi.yaml has {pointer}"))
    }

    /// Follows a `$ref` to `#/components/...` once, giving the target's pointer.
    fn deref(&self, pointer: &str) -> String {
        match self.at(pointer).get("$ref").and_then(Value::as_str) {
            Some(r) => r.strip_prefix('#').expect("local reference").to_string(),
            None => pointer.to_string(),
        }
    }

    /// The OpenAPI path template and pointer of the operation serving `method path`.
    fn operation(&self, method: &str, path: &str) -> Option<String> {
        let path = path.split('?').next().unwrap();
        let segs: Vec<&str> = path.split('/').collect();
        let paths = self.doc["paths"].as_object().unwrap();
        for (template, item) in paths {
            let t: Vec<&str> = template.split('/').collect();
            let matches = t.len() == segs.len()
                && t.iter().zip(&segs).all(|(a, b)| (a.starts_with('{') && !b.is_empty()) || a == b);
            let m = method.to_ascii_lowercase();
            if matches && item.get(&m).is_some() {
                return Some(format!("/paths/{}/{m}", esc(template)));
            }
        }
        None
    }
}

#[derive(Debug)]
struct Violation {
    check: &'static str,
    msg: String,
}

type Res<T> = Result<T, Violation>;

fn fail<T>(check: &'static str, msg: impl Into<String>) -> Res<T> {
    Err(Violation { check, msg: msg.into() })
}

fn ensure(ok: bool, check: &'static str, msg: impl FnOnce() -> String) -> Res<()> {
    if ok { Ok(()) } else { fail(check, msg()) }
}

fn s<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or_default()
}

fn counter(v: &Value) -> u64 {
    v.as_str().and_then(|c| c.parse().ok()).unwrap_or_else(|| panic!("not a counter: {v}"))
}

fn c(v: &Value, key: &str) -> u64 {
    counter(&v[key])
}

fn version_tuple(v: &str) -> (u32, u32) {
    let (a, b) = v.split_once('.').expect("major.minor");
    (a.parse().unwrap(), b.parse().unwrap())
}

/// RFC 8785 canonical JSON for the shapes cards use: objects, arrays, strings and integers.
fn canonical(v: &Value) -> String {
    match v {
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            let parts: Vec<String> =
                keys.iter().map(|k| format!("{}:{}", serde_json::to_string(k).unwrap(), canonical(&m[k.as_str()]))).collect();
            format!("{{{}}}", parts.join(","))
        }
        Value::Array(a) => format!("[{}]", a.iter().map(canonical).collect::<Vec<_>>().join(",")),
        Value::Number(n) => {
            assert!(n.is_i64() || n.is_u64(), "cards hold integers only");
            n.to_string()
        }
        other => serde_json::to_string(other).unwrap(),
    }
}

fn card_digest(card: &Value) -> String {
    let input = json!({
        "card": card["id"], "kind": card["kind"], "options": card["options"],
        "rev": card["rev"], "terms": card["terms"], "title": card["title"],
    });
    let hash = Sha256::digest(canonical(&input).as_bytes());
    format!("sha256:{}", hash.iter().map(|b| format!("{b:02x}")).collect::<String>())
}

type Scope = (String, String);

#[derive(Clone)]
struct Window {
    scope: Scope,
    version: Option<String>,
}

#[derive(Clone, Debug)]
struct Msg {
    id: String,
    seq: u64,
    rev: u64,
    text: String,
}

#[derive(Clone)]
struct Preview {
    generation: u64,
    text: String,
    broken: bool,
}

/// One window's Session Mirror, kept the way the protocol tells a client to keep it.
#[derive(Default, Clone)]
struct Mirror {
    seq: Option<u64>,
    epoch: Option<String>,
    stale: bool,
    update_required: bool,
    connected: bool,
    /// `caught_up` arrived on the open stream: live actions such as decisions are enabled.
    live: bool,
    locked: bool,
    signed_out: bool,
    messages: BTreeMap<String, Vec<Msg>>,
    deleted: BTreeMap<String, u64>,
    previews: BTreeMap<String, Preview>,
    fenced: HashSet<String>,
    drafts: BTreeMap<String, (u64, String)>,
    markers: BTreeMap<String, u64>,
    unread: u64,
    cards: BTreeMap<String, (String, u64, Option<String>)>,
    runs: BTreeMap<String, (u64, String)>,
    steps: BTreeMap<String, (u64, String)>,
    workflows: Option<(u64, BTreeMap<String, bool>)>,
}

fn newer<T>(map: &BTreeMap<String, (u64, T)>, id: &str, rev: u64) -> bool {
    map.get(id).is_none_or(|(have, _)| rev > *have)
}

impl Mirror {
    fn from_snapshot(snap: &Value) -> Mirror {
        let mut m = Mirror { seq: Some(c(snap, "head")), epoch: Some(s(snap, "epoch").into()), ..Mirror::default() };
        for msg in snap["messages"].as_array().unwrap() {
            m.upsert_message(msg);
        }
        for r in snap["replies"].as_array().unwrap() {
            if s(r, "state") == "streaming" {
                let p = Preview { generation: r["generation"].as_u64().unwrap(), text: s(r, "text").into(), broken: false };
                m.previews.insert(s(r, "id").into(), p);
            }
        }
        for d in snap["drafts"].as_array().unwrap() {
            m.drafts.insert(s(d, "threadId").into(), (c(d, "rev"), s(d, "text").into()));
        }
        for r in snap["readMarkers"].as_array().unwrap() {
            m.markers.insert(s(r, "threadId").into(), c(r, "seq"));
        }
        m.unread = snap["unread"]["total"].as_u64().unwrap();
        for card in snap["cards"].as_array().unwrap() {
            m.cards.insert(s(card, "id").into(), (s(card, "state").into(), c(card, "rev"), None));
        }
        for r in snap["runs"].as_array().unwrap() {
            m.runs.insert(s(r, "id").into(), (c(r, "rev"), s(r, "state").into()));
        }
        for st in snap["steps"].as_array().unwrap() {
            m.steps.insert(s(st, "id").into(), (c(st, "rev"), s(st, "state").into()));
        }
        m.set_capabilities(&snap["capabilities"]);
        m
    }

    fn set_capabilities(&mut self, caps: &Value) {
        let rev = c(caps, "revision");
        if self.workflows.as_ref().is_some_and(|(have, _)| *have >= rev) {
            return;
        }
        let flags = caps["workflows"].as_array().unwrap().iter().map(|w| (s(w, "id").to_string(), w["enabled"] == true));
        self.workflows = Some((rev, flags.collect()));
    }

    fn upsert_message(&mut self, msg: &Value) {
        let (id, rev) = (s(msg, "id"), c(msg, "rev"));
        if self.deleted.get(id).is_some_and(|gone| *gone >= rev) {
            return;
        }
        let list = self.messages.entry(s(msg, "threadId").into()).or_default();
        if let Some(at) = list.iter().position(|m| m.id == id) {
            if rev <= list[at].rev {
                return;
            }
            list.remove(at);
        }
        list.push(Msg { id: id.into(), seq: c(msg, "seq"), rev, text: s(msg, "text").into() });
        list.sort_by_key(|m| m.seq);
    }

    /// Applies one `commit` record, or marks the mirror stale when it can't.
    fn commit(&mut self, env: &Value) {
        if self.stale {
            return;
        }
        let (Some(applied), Some(epoch)) = (self.seq, self.epoch.as_deref()) else {
            self.stale = true;
            return;
        };
        if s(env, "epoch") != epoch {
            self.stale = true;
            return;
        }
        let seq = c(env, "seq");
        if seq <= applied {
            return;
        }
        if c(env, "prev") != applied {
            self.stale = true;
            return;
        }
        for ch in env["changes"].as_array().unwrap() {
            self.apply(ch);
        }
        self.seq = Some(seq);
    }

    fn apply(&mut self, ch: &Value) {
        match s(ch, "kind") {
            "thread.upserted" => {
                self.messages.entry(s(&ch["thread"], "id").into()).or_default();
            }
            "message.created" | "message.updated" => self.upsert_message(&ch["message"]),
            "message.deleted" => {
                if let Some(list) = self.messages.get_mut(s(ch, "threadId")) {
                    list.retain(|m| m.id != s(ch, "id") || m.rev >= c(ch, "rev"));
                }
                let gone = self.deleted.entry(s(ch, "id").into()).or_default();
                *gone = (*gone).max(c(ch, "rev"));
            }
            "run.updated" => {
                let r = &ch["run"];
                if newer(&self.runs, s(r, "id"), c(r, "rev")) {
                    self.runs.insert(s(r, "id").into(), (c(r, "rev"), s(r, "state").into()));
                }
            }
            "step.updated" => {
                let st = &ch["step"];
                if newer(&self.steps, s(st, "id"), c(st, "rev")) {
                    self.steps.insert(s(st, "id").into(), (c(st, "rev"), s(st, "state").into()));
                }
            }
            "reply.opened" => {
                let id = s(ch, "replyId");
                if !self.fenced.contains(id) {
                    let p = Preview { generation: ch["generation"].as_u64().unwrap(), text: String::new(), broken: false };
                    self.previews.insert(id.into(), p);
                }
            }
            "reply.closed" => {
                self.previews.remove(s(ch, "replyId"));
                self.fenced.insert(s(ch, "replyId").into());
            }
            "draft.updated" => {
                let d = &ch["draft"];
                if newer(&self.drafts, s(d, "threadId"), c(d, "rev")) {
                    self.drafts.insert(s(d, "threadId").into(), (c(d, "rev"), s(d, "text").into()));
                }
            }
            "read.advanced" => {
                let mk = &ch["marker"];
                let at = self.markers.entry(s(mk, "threadId").into()).or_default();
                *at = (*at).max(c(mk, "seq"));
            }
            "unread.updated" => self.unread = ch["unread"]["total"].as_u64().unwrap(),
            "card.upserted" => {
                let card = &ch["card"];
                if self.cards.get(s(card, "id")).is_none_or(|have| c(card, "rev") > have.1) {
                    self.cards.insert(s(card, "id").into(), (s(card, "state").into(), c(card, "rev"), None));
                }
            }
            "card.closed" => {
                let id = s(ch, "cardId");
                if self.cards.get(id).is_none_or(|have| c(ch, "rev") > have.1) {
                    let outcome = s(&ch["resolution"], "outcome").to_string();
                    self.cards.insert(id.into(), ("closed".into(), c(ch, "rev"), Some(outcome)));
                }
            }
            "capabilities.changed" => self.set_capabilities(&ch["capabilities"]),
            _ => {}
        }
    }

    fn delta(&mut self, d: &Value) {
        if self.stale {
            return;
        }
        let Some(p) = self.previews.get_mut(s(d, "replyId")) else { return };
        if p.broken || d["generation"].as_u64() != Some(p.generation) {
            return;
        }
        let (offset, text) = (d["offset"].as_u64().unwrap() as usize, s(d, "text"));
        if offset == p.text.len() {
            p.text.push_str(text);
        } else if offset + text.len() <= p.text.len() && &p.text.as_bytes()[offset..offset + text.len()] == text.as_bytes() {
            // An exact repeat.
        } else {
            p.broken = true;
        }
    }

    fn reply(&mut self, r: &Value) {
        let id = s(r, "id");
        if s(r, "state") == "streaming" && !self.fenced.contains(id) {
            let p = Preview { generation: r["generation"].as_u64().unwrap(), text: s(r, "text").into(), broken: false };
            self.previews.insert(id.into(), p);
        } else {
            self.previews.remove(id);
        }
    }

    fn view(&self, keys: &Map<String, Value>) -> Map<String, Value> {
        let mut v = Map::new();
        for key in keys.keys() {
            let value = match key.as_str() {
                "seq" => self.seq.map_or(Value::Null, |q| json!(q.to_string())),
                "epoch" => json!(self.epoch),
                "stale" => json!(self.stale),
                "updateRequired" => json!(self.update_required),
                "messages" => json!(
                    self.messages
                        .iter()
                        .filter(|(_, l)| !l.is_empty())
                        .map(|(t, l)| (t.clone(), l.iter().map(|m| json!({"id": m.id, "text": m.text})).collect()))
                        .collect::<BTreeMap<String, Vec<Value>>>()
                ),
                "previews" => json!(self.previews.iter().map(|(k, p)| (k.clone(), p.text.clone())).collect::<BTreeMap<_, _>>()),
                "drafts" => json!(
                    self.drafts
                        .iter()
                        .map(|(t, (rev, text))| (t.clone(), json!({"rev": rev.to_string(), "text": text})))
                        .collect::<BTreeMap<_, _>>()
                ),
                "readMarkers" => json!(self.markers.iter().map(|(t, q)| (t.clone(), q.to_string())).collect::<BTreeMap<_, _>>()),
                "unreadTotal" => json!(self.unread),
                "cards" => json!(
                    self.cards
                        .iter()
                        .map(|(id, (state, rev, outcome))| {
                            let mut card = json!({"state": state, "rev": rev.to_string()});
                            if let Some(o) = outcome {
                                card["outcome"] = json!(o);
                            }
                            (id.clone(), card)
                        })
                        .collect::<BTreeMap<_, _>>()
                ),
                "runs" => json!(self.runs.iter().map(|(k, (_, st))| (k.clone(), st.clone())).collect::<BTreeMap<_, _>>()),
                "steps" => json!(self.steps.iter().map(|(k, (_, st))| (k.clone(), st.clone())).collect::<BTreeMap<_, _>>()),
                "workflows" => json!(self.workflows.as_ref().map(|(_, w)| w.clone()).unwrap_or_default()),
                other => panic!("unknown mirror key {other}"),
            };
            v.insert(key.clone(), value);
        }
        v
    }

    fn can_act(&self) -> bool {
        self.live && self.connected && !self.stale && !self.locked && !self.signed_out
    }
}

#[derive(Clone)]
struct Command {
    body: Value,
    status: u64,
    response: Value,
}

/// A review challenge botd issued to one window's session.
struct Issued {
    window: String,
    card: String,
    rev: String,
    digest: String,
    used: bool,
}

/// What botd has committed, as far as the trace shows it so far.
#[derive(Default)]
struct World {
    active: HashMap<String, String>,
    log: HashMap<(Scope, String, u64), Value>,
    cursors: HashMap<String, (Scope, String, u64)>,
    positions: HashMap<(Scope, String, u64), String>,
    commands: HashMap<(Scope, String), Command>,
    senders: HashMap<String, HashSet<Scope>>,
    receipts: Vec<(Scope, String, u64, Value)>,
    challenges: HashMap<String, Issued>,
    history: HashMap<String, (Scope, String, u64)>,
    digests: HashMap<(String, String, u64), String>,
    card_rev: HashMap<(Scope, String), u64>,
    resolutions: HashMap<(Scope, String), Value>,
    winners: HashMap<(Scope, String), String>,
    markers: HashMap<(Scope, String), u64>,
    marker_log: HashMap<(Scope, String), u64>,
    drafts: HashMap<(Scope, String), u64>,
    draft_log: HashMap<(Scope, String), u64>,
    messages: HashMap<(Scope, String), (String, u64)>,
    reply_bytes: HashMap<(String, String, u64), Vec<Option<u8>>>,
    reply_len: HashMap<(String, String, u64), usize>,
    reply_gen: HashMap<(String, String), u64>,
}

impl World {
    fn position(&mut self, scope: &Scope, epoch: &str, seq: u64, cursor: &str) -> Res<()> {
        let at = (scope.clone(), epoch.to_string(), seq);
        if let Some(have) = self.cursors.get(cursor) {
            ensure(*have == at, "one_log", || format!("cursor {cursor} names {have:?} and {at:?}"))?;
        }
        if let Some(have) = self.positions.get(&at) {
            ensure(have == cursor, "one_log", || format!("{at:?} has cursors {have} and {cursor}"))?;
        }
        self.cursors.insert(cursor.into(), at.clone());
        self.positions.insert(at, cursor.into());
        Ok(())
    }

    fn observe_card(&mut self, scope: &Scope, card: &Value) -> Res<()> {
        let digest = card_digest(card);
        ensure(s(card, "digest") == digest, "card_digest", || {
            format!("card {} rev {} has digest {}, expected {digest}", s(card, "id"), s(card, "rev"), s(card, "digest"))
        })?;
        self.digests.insert((scope.0.clone(), s(card, "id").into(), c(card, "rev")), digest);
        let rev = self.card_rev.entry((scope.clone(), s(card, "id").into())).or_default();
        *rev = (*rev).max(c(card, "rev"));
        Ok(())
    }

    fn observe_message(&mut self, scope: &Scope, msg: &Value) -> Res<()> {
        self.messages.insert((scope.clone(), s(msg, "id").into()), (s(msg, "threadId").into(), c(msg, "seq")));
        Ok(())
    }

    fn write_reply(&mut self, server: &str, reply: &str, generation: u64, offset: usize, text: &str) -> Res<()> {
        let key = (server.to_string(), reply.to_string(), generation);
        let bytes = self.reply_bytes.entry(key.clone()).or_default();
        let end = offset + text.len();
        if bytes.len() < end {
            bytes.resize(end, None);
        }
        for (i, b) in text.bytes().enumerate() {
            match bytes[offset + i] {
                Some(have) if have != b => {
                    return fail("delta_consistency", format!("reply {reply} disagrees with itself at byte {}", offset + i));
                }
                _ => bytes[offset + i] = Some(b),
            }
        }
        if let Some(len) = self.reply_len.get(&key) {
            ensure(bytes.len() <= *len, "delta_consistency", || format!("reply {reply} streamed past its final text"))?;
        }
        Ok(())
    }

    fn finish_reply(&mut self, server: &str, reply: &str, generation: u64, text: &str) -> Res<()> {
        self.write_reply(server, reply, generation, 0, text)?;
        self.reply_len.insert((server.to_string(), reply.to_string(), generation), text.len());
        let bytes = &self.reply_bytes[&(server.to_string(), reply.to_string(), generation)];
        ensure(bytes.len() == text.len(), "delta_consistency", || format!("reply {reply} streamed past its final text"))
    }

    /// The first sighting of an envelope: what it says about botd's state.
    fn first_sighting(&mut self, scope: &Scope, env: &Value) -> Res<()> {
        let changes = env["changes"].as_array().unwrap();
        for ch in changes {
            match s(ch, "kind") {
                "message.created" | "message.updated" => self.observe_message(scope, &ch["message"])?,
                "draft.updated" => {
                    let d = &ch["draft"];
                    let key = (scope.clone(), s(d, "threadId").to_string());
                    let rev = c(d, "rev");
                    if let Some(have) = self.draft_log.get(&key) {
                        ensure(rev > *have, "draft_revisions", || format!("Draft of {} went from rev {have} to {rev}", key.1))?;
                    }
                    self.draft_log.insert(key.clone(), rev);
                    let now = self.drafts.entry(key).or_default();
                    *now = (*now).max(rev);
                }
                "read.advanced" => {
                    let mk = &ch["marker"];
                    let key = (scope.clone(), s(mk, "threadId").to_string());
                    let seq = c(mk, "seq");
                    if let Some(have) = self.marker_log.get(&key) {
                        ensure(seq > *have, "read_forward_only", || format!("Read Marker of {} went from {have} to {seq}", key.1))?;
                    }
                    self.marker_log.insert(key.clone(), seq);
                    if let Some((thread, mseq)) = self.messages.get(&(scope.clone(), s(mk, "messageId").into())) {
                        ensure(thread == s(mk, "threadId") && *mseq == seq, "read_target", || {
                            format!("marker names {} at {seq}, a message of {thread} at {mseq}", s(mk, "messageId"))
                        })?;
                    }
                    let now = self.markers.entry(key).or_default();
                    *now = (*now).max(seq);
                }
                "card.upserted" => self.observe_card(scope, &ch["card"])?,
                "card.closed" => {
                    let key = (scope.clone(), s(ch, "cardId").to_string());
                    ensure(!self.resolutions.contains_key(&key), "first_decision_wins", || format!("card {} closed twice", key.1))?;
                    let rev = self.card_rev.get(&key).copied().unwrap_or(0);
                    ensure(c(ch, "rev") > rev, "first_decision_wins", || format!("card {} closed at an old revision", key.1))?;
                    self.card_rev.insert(key.clone(), c(ch, "rev"));
                    self.resolutions.insert(key, ch["resolution"].clone());
                }
                "reply.opened" => {
                    self.reply_gen.insert((scope.0.clone(), s(ch, "replyId").into()), ch["generation"].as_u64().unwrap());
                }
                _ => {}
            }
        }
        for ch in changes.iter().filter(|ch| s(ch, "kind") == "reply.closed" && s(ch, "outcome") == "final") {
            let msg = changes
                .iter()
                .find(|m| s(m, "kind") == "message.created" && s(&m["message"], "id") == s(ch, "messageId"))
                .map(|m| s(&m["message"], "text").to_string());
            let Some(text) = msg else { return fail("delta_consistency", "a final reply.closed without its message") };
            self.finish_reply(&scope.0, s(ch, "replyId"), ch["generation"].as_u64().unwrap(), &text)?;
        }
        Ok(())
    }
}

struct Run<'a> {
    contract: &'a Contract,
    fixture: &'a Value,
    windows: HashMap<String, Window>,
    mirrors: HashMap<String, Mirror>,
    /// Challenges each window holds and hasn't discarded.
    held: HashMap<String, HashSet<String>>,
    world: World,
}

impl<'a> Run<'a> {
    fn new(contract: &'a Contract, fixture: &'a Value) -> Run<'a> {
        let windows = fixture["windows"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(name, w)| {
                let scope = (s(w, "server").to_string(), s(w, "account").to_string());
                (name.clone(), Window { scope, version: w["protocolVersion"].as_str().map(String::from) })
            })
            .collect::<HashMap<_, _>>();
        let mirrors = windows.keys().map(|k| (k.clone(), Mirror::default())).collect();
        Run { contract, fixture, windows, mirrors, held: HashMap::new(), world: World::default() }
    }

    fn active(&self, server: &str) -> String {
        self.world.active.get(server).cloned().unwrap_or_else(|| s(self.fixture, "protocolVersion").to_string())
    }

    fn run(mut self) -> Res<()> {
        if let Err(e) = self.contract.fixture.validate(self.fixture) {
            return fail("schema", format!("fixture.schema.json: {e} at {}", e.instance_path()));
        }
        ensure(s(self.fixture, "protocolVersion") == PROTOCOL_VERSION, "version_gate", || "fixture targets another version".into())?;
        for (i, step) in self.fixture["steps"].as_array().unwrap().iter().enumerate() {
            let name = s(step, "window");
            let window = self.windows.get(name).cloned().ok_or_else(|| Violation { check: "window", msg: format!("no window {name}") })?;
            let res = if step.get("request").is_some() {
                self.http(name, &window, &step["request"], &step["response"])
            } else if let Some(records) = step["sse"].as_array() {
                records.iter().try_for_each(|r| self.record(name, &window, r))
            } else {
                self.local(name, s(step, "local"));
                Ok(())
            };
            res.map_err(|v| Violation { check: v.check, msg: format!("step {i} ({}): {}", s(step, "note"), v.msg) })?;
        }
        for (scope, epoch, seq, cmd) in &self.world.receipts {
            let id = s(cmd, "commandId");
            let env = self.world.log.get(&(scope.clone(), epoch.clone(), *seq));
            let Some(env) = env.filter(|e| s(e, "commandId") == id) else {
                return fail("receipt_without_commit", format!("command {id} names seq {seq}, but the log there doesn't carry it"));
            };
            if s(cmd, "kind") == "message.send" {
                send_effects(env, cmd)?;
            }
        }
        for (name, expect) in self.fixture["expect"].as_object().unwrap() {
            let mirror = self.mirrors.get(name).ok_or_else(|| Violation { check: "window", msg: format!("no window {name}") })?;
            let want = expect.as_object().unwrap();
            let got = mirror.view(want);
            ensure(&got == want, "mirror", || format!("{name} ends as {}, not {}", Value::Object(got.clone()), expect))?;
        }
        Ok(())
    }

    fn local(&mut self, name: &str, what: &str) {
        let m = self.mirrors.get_mut(name).unwrap();
        match what {
            "close" | "offline" => {
                m.connected = false;
                m.live = false;
            }
            "lock" => {
                m.locked = true;
                self.held.remove(name);
            }
            "unlock" => m.locked = false,
            "sign_out" => {
                *m = Mirror { signed_out: true, ..Mirror::default() };
                self.held.remove(name);
            }
            _ => {}
        }
    }

    fn header<'v>(&self, req: &'v Value, name: &str) -> Option<&'v str> {
        req["headers"].as_object()?.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).and_then(|(_, v)| v.as_str())
    }

    fn http(&mut self, name: &str, w: &Window, req: &Value, resp: &Value) -> Res<()> {
        let (method, path) = (s(req, "method"), s(req, "path"));
        let status = resp["status"].as_u64().unwrap();
        let body = resp.get("body").cloned().unwrap_or(Value::Null);
        let what = format!("{method} {path} -> {status}");
        if self.mirrors[name].signed_out {
            return ensure(status == 401, "signed_out", || format!("{what}: a signed-out window got an answer"));
        }
        let sent = self.header(req, VERSION_HEADER);
        ensure(sent == w.version.as_deref(), "version_gate", || {
            format!("{what}: sends version {sent:?}, but the build implements {:?}", w.version)
        })?;
        if let Some(v) = sent {
            self.contract.check("/components/schemas/ProtocolVersion", &json!(v), &format!("{what} version header"))?;
        }

        let op = self.contract.operation(method, path).ok_or_else(|| Violation { check: "route", msg: format!("{what}: no such operation") })?;
        if self.contract.at(&op).get("requestBody").is_some() {
            ensure(req.get("body").is_some(), "schema", || format!("{what}: no request body"))?;
            let p = format!("{op}/requestBody/content/application~1json/schema");
            self.contract.check(&p, &req["body"], &format!("{what} request"))?;
        } else {
            ensure(req.get("body").is_none(), "schema", || format!("{what}: a body the operation doesn't take"))?;
        }
        let declared = format!("{op}/responses/{status}");
        ensure(self.contract.doc.pointer(&declared).is_some(), "schema", || format!("{what}: status not declared"))?;
        let declared = self.contract.deref(&declared);
        if self.contract.doc.pointer(&format!("{declared}/content/application~1json")).is_some() {
            self.contract.check(&format!("{declared}/content/application~1json/schema"), &body, &format!("{what} response"))?;
        } else {
            ensure(resp.get("body").is_none(), "schema", || format!("{what}: a body the response doesn't have"))?;
        }

        let active = self.active(&w.scope.0);
        if path == "/api/protocol" {
            ensure(s(&body, "protocolVersion") == active, "version_gate", || format!("{what}: reports {}", s(&body, "protocolVersion")))?;
            return match sent {
                None => ensure(body.get("compatibility").is_none(), "version_gate", || format!("{what}: compatibility without a version")),
                Some(v) => {
                    let (m, action) = gate(v, &active);
                    let cmp = &body["compatibility"];
                    ensure(s(cmp, "clientVersion") == v && s(cmp, "match") == m && cmp.get("action").and_then(Value::as_str) == action, "version_gate", || {
                        format!("{what}: compatibility {cmp} for {v} against {active}")
                    })
                }
            };
        }
        if sent != Some(active.as_str()) {
            ensure(status == 426, "version_gate", || format!("{what}: version {sent:?} against {active} must be refused with 426"))?;
            let (m, action) = sent.map_or(("missing", Some("update_client")), |v| gate(v, &active));
            ensure(
                s(&body, "serverVersion") == active
                    && body.get("clientVersion").and_then(Value::as_str) == sent
                    && s(&body, "direction") == m
                    && Some(s(&body, "action")) == action,
                "version_gate",
                || format!("{what}: {body}"),
            )?;
            let mirror = self.mirrors.get_mut(name).unwrap();
            mirror.update_required = true;
            mirror.connected = false;
            return Ok(());
        }
        ensure(status != 426, "version_gate", || format!("{what}: matching version refused"))?;
        if let Some(v) = req["body"].get("protocolVersion") {
            ensure(v.as_str() == sent, "version_gate", || format!("{what}: body version {v} differs from the header"))?;
        }

        let template = op.split('/').nth(2).unwrap().replace("~1", "/");
        match (method, template.as_str()) {
            ("GET", "/api/v1/snapshot") if status == 200 => self.snapshot(name, w, &body),
            ("GET", "/api/v1/events") => self.events(name, w, req, status, &body),
            ("GET", "/api/v1/replies/{replyId}") if status == 200 => {
                let generation = body["generation"].as_u64().unwrap();
                self.world.write_reply(&w.scope.0, s(&body, "id"), generation, 0, s(&body, "text"))?;
                ensure(body["nextOffset"].as_u64() == Some(s(&body, "text").len() as u64), "delta_consistency", || {
                    format!("{what}: nextOffset isn't the prefix's UTF-8 length")
                })?;
                self.mirrors.get_mut(name).unwrap().reply(&body);
                Ok(())
            }
            ("GET", "/api/v1/capabilities") if status == 200 => {
                self.mirrors.get_mut(name).unwrap().set_capabilities(&body);
                Ok(())
            }
            ("GET", "/api/v1/history") if status == 200 => self.history(name, w, path, &body, &what),
            ("POST", "/api/v1/commands") => self.command(name, w, &req["body"], status, &body, &what),
            ("GET", "/api/v1/commands/{commandId}") => self.lookup(w, path, status, &body, &what),
            ("POST", "/api/v1/cards/{cardId}/challenges") => self.challenge(name, w, path, &req["body"], status, &body, &what),
            _ => Ok(()),
        }
    }

    fn snapshot(&mut self, name: &str, w: &Window, snap: &Value) -> Res<()> {
        let scope = &snap["scope"];
        ensure(s(scope, "serverId") == w.scope.0 && s(scope, "accountId") == w.scope.1, "isolation", || {
            format!("{name} of {:?} got a snapshot of {scope}", w.scope)
        })?;
        ensure(s(snap, "protocolVersion") == self.active(&w.scope.0), "version_gate", || "snapshot of another version".into())?;
        self.world.position(&w.scope, s(snap, "epoch"), c(snap, "head"), s(snap, "cursor"))?;
        for card in snap["cards"].as_array().unwrap() {
            self.world.observe_card(&w.scope, card)?;
        }
        for msg in snap["messages"].as_array().unwrap() {
            self.world.observe_message(&w.scope, msg)?;
            ensure(c(msg, "seq") <= c(snap, "head"), "one_log", || format!("message {} is past the snapshot's head", s(msg, "id")))?;
        }
        for d in snap["drafts"].as_array().unwrap() {
            let key = (w.scope.clone(), s(d, "threadId").to_string());
            let have = self.world.drafts.get(&key).copied().unwrap_or(0);
            ensure(c(d, "rev") >= have, "draft_revisions", || format!("snapshot Draft of {} is older than rev {have}", key.1))?;
            self.world.drafts.insert(key, c(d, "rev"));
        }
        for mk in snap["readMarkers"].as_array().unwrap() {
            let key = (w.scope.clone(), s(mk, "threadId").to_string());
            let have = self.world.markers.get(&key).copied().unwrap_or(0);
            ensure(c(mk, "seq") >= have, "read_forward_only", || format!("snapshot Read Marker of {} is behind {have}", key.1))?;
            self.world.markers.insert(key, c(mk, "seq"));
        }
        for r in snap["replies"].as_array().unwrap() {
            let generation = r["generation"].as_u64().unwrap();
            self.world.write_reply(&w.scope.0, s(r, "id"), generation, 0, s(r, "text"))?;
            self.world.reply_gen.insert((w.scope.0.clone(), s(r, "id").into()), generation);
        }
        for h in snap["history"].as_array().unwrap() {
            self.world.history.insert(s(h, "token").into(), (w.scope.clone(), s(h, "threadId").into(), c(snap, "head")));
        }
        let locked = self.mirrors[name].locked;
        self.mirrors.insert(name.into(), Mirror { locked, ..Mirror::from_snapshot(snap) });
        Ok(())
    }

    /// A page of older messages, bound to the snapshot cut that issued its token.
    fn history(&mut self, name: &str, w: &Window, path: &str, page: &Value, what: &str) -> Res<()> {
        let token = path.split_once("token=").map(|(_, t)| t.split('&').next().unwrap()).unwrap_or_default();
        let Some((scope, thread, cut)) = self.world.history.get(token).cloned() else {
            return fail("history", format!("{what}: a page for a token nobody issued"));
        };
        ensure(scope == w.scope, "isolation", || format!("{what}: {name} paged another partition's history"))?;
        ensure(s(page, "threadId") == thread, "history", || format!("{what}: a page of {} for a token of {thread}", s(page, "threadId")))?;
        let mirror = self.mirrors.get_mut(name).unwrap();
        for msg in page["messages"].as_array().unwrap() {
            ensure(s(msg, "threadId") == thread && c(msg, "seq") <= cut, "history", || {
                format!("{what}: message {} at {} of {} is outside the cut at {cut} of {thread}", s(msg, "id"), s(msg, "seq"), s(msg, "threadId"))
            })?;
            self.world.observe_message(&w.scope, msg)?;
            mirror.upsert_message(msg);
        }
        if let Some(next) = page.get("next").and_then(Value::as_str) {
            self.world.history.insert(next.into(), (scope, thread, cut));
        }
        Ok(())
    }

    fn events(&mut self, name: &str, w: &Window, req: &Value, status: u64, body: &Value) -> Res<()> {
        let query = s(req, "path").split_once("cursor=").map(|(_, q)| q.split('&').next().unwrap().to_string());
        let cursor = self.header(req, "Last-Event-ID").map(String::from).or(query);
        let known = cursor.as_ref().and_then(|c| self.world.cursors.get(c)).cloned();
        let mirror = self.mirrors.get_mut(name).unwrap();
        mirror.live = false;
        if status == 410 {
            mirror.stale = true;
            mirror.connected = false;
        }
        if let Some((scope, _, _)) = &known
            && *scope != w.scope
        {
            return ensure(status == 410 && s(body, "reason") == "foreign_cursor", "isolation", || {
                format!("{name} resumed another partition's cursor and got {status}")
            });
        }
        if status == 410 {
            return Ok(());
        }
        if status != 200 {
            return Ok(());
        }
        let Some((_, epoch, seq)) = known else { return fail("cursor", format!("{name} resumed an unknown cursor {cursor:?}")) };
        ensure(!mirror.stale && mirror.seq == Some(seq) && mirror.epoch.as_deref() == Some(epoch.as_str()), "cursor", || {
            format!("{name} resumed at {epoch}/{seq}, not at what it applied ({:?}/{:?}, stale {})", mirror.epoch, mirror.seq, mirror.stale)
        })?;
        mirror.connected = true;
        Ok(())
    }

    fn record(&mut self, name: &str, w: &Window, record: &Value) -> Res<()> {
        ensure(!self.mirrors[name].signed_out, "signed_out", || format!("{name} got a record after signing out"))?;
        ensure(self.mirrors[name].connected, "stream", || format!("{name} got a record without an open stream"))?;
        let mut wire = record.clone();
        wire.as_object_mut().unwrap().remove("delivery");
        self.contract.check("/components/schemas/SseRecord", &wire, &format!("{} record", s(record, "event")))?;
        let data = &record["data"];
        match s(record, "event") {
            "commit" => {
                let (epoch, seq) = (s(data, "epoch"), c(data, "seq"));
                ensure(c(data, "prev") + 1 == seq, "one_log", || format!("seq {seq} follows {}", s(data, "prev")))?;
                self.world.position(&w.scope, epoch, seq, s(record, "id"))?;
                if let Some(id) = data.get("commandId").and_then(Value::as_str) {
                    let senders = self.world.senders.get(id).cloned().unwrap_or_default();
                    ensure(senders.is_empty() || senders.contains(&w.scope), "isolation", || {
                        format!("{name} of {:?} sees another Account's command {id}", w.scope)
                    })?;
                }
                let at = (w.scope.clone(), epoch.to_string(), seq);
                match self.world.log.get(&at) {
                    Some(have) => ensure(have == data, "one_log", || format!("two different envelopes at {at:?}"))?,
                    None => {
                        self.world.first_sighting(&w.scope, data)?;
                        self.world.log.insert(at, data.clone());
                    }
                }
                self.mirrors.get_mut(name).unwrap().commit(data);
            }
            "delta" => {
                let generation = data["generation"].as_u64().unwrap();
                let offset = data["offset"].as_u64().unwrap() as usize;
                self.world.write_reply(&w.scope.0, s(data, "replyId"), generation, offset, s(data, "text"))?;
                self.mirrors.get_mut(name).unwrap().delta(data);
            }
            "caught_up" => {
                let m = self.mirrors.get_mut(name).unwrap();
                ensure(m.stale || (m.seq == Some(c(data, "seq")) && m.epoch.as_deref() == Some(s(data, "epoch"))), "caught_up", || {
                    format!("{name} caught up at {} but applied {:?}", s(data, "seq"), m.seq)
                })?;
                m.live = !m.stale;
            }
            "reset" => {
                let m = self.mirrors.get_mut(name).unwrap();
                m.stale = true;
                m.connected = false;
                m.live = false;
            }
            "update_required" => {
                let sent = w.version.as_deref();
                ensure(data.get("clientVersion").and_then(Value::as_str) == sent, "version_gate", || format!("{name}: {data}"))?;
                if let Some(v) = sent {
                    let (m, action) = gate(v, s(data, "serverVersion"));
                    ensure(s(data, "direction") == m && Some(s(data, "action")) == action, "version_gate", || format!("{name}: {data}"))?;
                }
                self.world.active.insert(w.scope.0.clone(), s(data, "serverVersion").into());
                let m = self.mirrors.get_mut(name).unwrap();
                m.update_required = true;
                m.stale = true;
                m.connected = false;
                m.live = false;
            }
            other => return fail("schema", format!("unknown record {other}")),
        }
        Ok(())
    }

    fn command(&mut self, name: &str, w: &Window, cmd: &Value, status: u64, body: &Value, what: &str) -> Res<()> {
        let id = s(cmd, "commandId").to_string();
        let key = (w.scope.clone(), id.clone());
        if s(cmd, "kind") == "card.decide" {
            self.may_decide(name, cmd, what)?;
        }
        if let Some(first) = self.world.commands.get(&key) {
            if first.body != *cmd {
                return ensure(status == 409 && s(body, "code") == "command_id_reused", "commands", || {
                    format!("{what}: {id} reused for a different request")
                });
            }
            let same = first.status == status && first.response == *body;
            let settled = first.status == 202 && (status == 200 || status == 409);
            ensure(same || settled, "commands", || format!("{what}: retry of {id} got a different answer than {}", first.response))?;
            if settled {
                self.receipt(w, cmd, status, body, what)?;
                self.world.commands.insert(key, Command { body: cmd.clone(), status, response: body.clone() });
            }
            return Ok(());
        }
        ensure(s(body, "code") != "command_id_reused", "commands", || format!("{what}: {id} is new"))?;
        self.world.senders.entry(id.clone()).or_default().insert(w.scope.clone());
        self.receipt(w, cmd, status, body, what)?;
        let kind = s(cmd, "kind").to_string();
        let res = match kind.as_str() {
            "draft.save" | "message.send" => self.draft_command(w, cmd, status, body, what),
            "read.advance" => self.read_command(w, cmd, status, body, what),
            "card.decide" => self.decide_command(name, w, cmd, status, body, what),
            _ => Ok(()),
        };
        // Refusals before the mutation boundary (400, 403, 422) leave no record.
        if matches!(status, 200 | 202 | 409) {
            self.world.commands.insert(key, Command { body: cmd.clone(), status, response: body.clone() });
        }
        res
    }

    /// Checks one answer to a command and remembers the commit a committed receipt names.
    fn receipt(&mut self, w: &Window, cmd: &Value, status: u64, body: &Value, what: &str) -> Res<()> {
        if let Some(echo) = body.get("commandId") {
            ensure(echo == &cmd["commandId"], "receipt", || format!("{what}: answers command {echo}"))?;
        }
        if status == 200 || status == 202 {
            ensure(s(body, "kind") == s(cmd, "kind"), "receipt", || format!("{what}: receipt of another kind"))?;
            let state = if status == 200 { "committed" } else { "pending" };
            ensure(s(body, "state") == state, "receipt", || format!("{what}: {status} must be {state}"))?;
            if status == 200 {
                ensure(body.get("seq").is_some() && body.get("epoch").is_some(), "receipt", || format!("{what}: no position"))?;
                if body["noop"] != true {
                    self.world.receipts.push((w.scope.clone(), s(body, "epoch").into(), c(body, "seq"), cmd.clone()));
                }
            }
        }
        Ok(())
    }

    /// What a client must hold before it sends a decision (Q8).
    fn may_decide(&self, name: &str, cmd: &Value, what: &str) -> Res<()> {
        let m = &self.mirrors[name];
        ensure(m.can_act(), "live_actions", || {
            format!("{what}: {name} decided while not live (caught up {}, stream {}, stale {}, locked {})", m.live, m.connected, m.stale, m.locked)
        })?;
        let chal = s(cmd, "challenge");
        ensure(self.held.get(name).is_some_and(|h| h.contains(chal)), "challenge", || {
            format!("{what}: {name} sent challenge {chal}, which it doesn't hold")
        })
    }

    fn draft_command(&mut self, w: &Window, cmd: &Value, status: u64, body: &Value, what: &str) -> Res<()> {
        let key = (w.scope.clone(), s(cmd, "threadId").to_string());
        let base = if s(cmd, "kind") == "draft.save" { c(cmd, "baseRev") } else { c(cmd, "draftRev") };
        let Some(current) = self.world.drafts.get(&key).copied() else { return Ok(()) };
        match status {
            200 => {
                ensure(base == current, "draft_revisions", || format!("{what}: accepted over rev {base}, but the Draft is at {current}"))?;
                if s(cmd, "kind") == "draft.save" {
                    let rev = c(&body["entity"], "rev");
                    ensure(rev > current, "draft_revisions", || format!("{what}: saved as rev {rev}, not after {current}"))?;
                    self.world.drafts.insert(key, rev);
                }
                Ok(())
            }
            409 => ensure(
                base != current && s(body, "code") == "revision_conflict" && c(&body["draft"], "rev") == current,
                "draft_revisions",
                || format!("{what}: rejected over rev {base} with the Draft at {current}: {body}"),
            ),
            _ => Ok(()),
        }
    }

    fn read_command(&mut self, w: &Window, cmd: &Value, status: u64, body: &Value, what: &str) -> Res<()> {
        if let Some((thread, seq)) = self.world.messages.get(&(w.scope.clone(), s(cmd, "messageId").into()))
            && (thread != s(cmd, "threadId") || *seq != c(cmd, "seq"))
        {
            return ensure(status == 422, "read_target", || format!("{what}: a mismatched target was accepted"));
        }
        if status == 200 {
            let marker = self.world.markers.get(&(w.scope.clone(), s(cmd, "threadId").into())).copied().unwrap_or(0);
            let behind = c(cmd, "seq") <= marker;
            ensure(behind == (body["noop"] == true), "read_forward_only", || {
                format!("{what}: reading through {} with the marker at {marker} (noop {})", s(cmd, "seq"), body["noop"])
            })?;
        }
        Ok(())
    }

    fn decide_command(&mut self, name: &str, w: &Window, cmd: &Value, status: u64, body: &Value, what: &str) -> Res<()> {
        let card = s(cmd, "cardId").to_string();
        let key = (w.scope.clone(), card.clone());
        let latest = self.world.card_rev.get(&key).copied();
        let shown = self.world.digests.get(&(w.scope.0.clone(), card.clone(), c(cmd, "rev"))).cloned();
        let decided = self.world.winners.contains_key(&key) || self.world.resolutions.contains_key(&key);
        let chal = s(cmd, "challenge");
        let valid = self.world.challenges.get(chal).is_some_and(|i| {
            i.window == name && i.card == card && i.rev == s(cmd, "rev") && i.digest == s(cmd, "digest") && !i.used
        });
        match status {
            200 => {
                ensure(shown.as_deref() == Some(s(cmd, "digest")), "card_digest", || format!("{what}: approved a digest nobody was shown"))?;
                ensure(Some(c(cmd, "rev")) == latest, "first_decision_wins", || format!("{what}: decided rev {} of {latest:?}", s(cmd, "rev")))?;
                ensure(!decided, "first_decision_wins", || format!("{what}: a second decision on {card} committed"))?;
                ensure(valid, "challenge", || format!("{what}: accepted challenge {chal}, which wasn't issued to {name} for this review or was used"))?;
                ensure(body.get("decisionId").is_some(), "receipt", || format!("{what}: no decisionId"))?;
                self.world.challenges.get_mut(chal).unwrap().used = true;
                self.world.winners.insert(key, s(cmd, "commandId").into());
            }
            409 if s(body, "code") == "challenge_invalid" => {
                ensure(!valid, "challenge", || format!("{what}: refused challenge {chal}, which is valid"))?;
            }
            409 if s(body, "code") == "already_resolved" => {
                ensure(decided, "first_decision_wins", || format!("{what}: {card} isn't resolved yet"))?;
                if let Some(r) = self.world.resolutions.get(&key) {
                    ensure(*r == body["resolution"], "first_decision_wins", || format!("{what}: reports {} not {r}", body["resolution"]))?;
                }
            }
            409 if s(body, "code") == "stale_review" => {
                let current = latest.map(|r| (r, self.world.digests.get(&(w.scope.0.clone(), card.clone(), r)).cloned()));
                ensure(latest != Some(c(cmd, "rev")) || shown.as_deref() != Some(s(cmd, "digest")), "first_decision_wins", || {
                    format!("{what}: a current review called stale")
                })?;
                ensure(current == Some((c(body, "rev"), Some(s(body, "digest").to_string()))), "card_digest", || {
                    format!("{what}: stale_review doesn't name the current revision and digest")
                })?;
            }
            _ => {}
        }
        Ok(())
    }

    fn lookup(&mut self, w: &Window, path: &str, status: u64, body: &Value, what: &str) -> Res<()> {
        let id = path.rsplit('/').next().unwrap();
        let key = (w.scope.clone(), id.to_string());
        let stored = self.world.commands.get(&key).cloned();
        match (status, stored) {
            (404, None) => Ok(()),
            (404, Some(_)) => fail("command_lookup", format!("{what}: a sent command is unknown")),
            (200, None) => fail("command_lookup", format!("{what}: another partition's command was disclosed")),
            (200, Some(cmd)) => {
                let ok = match cmd.status {
                    200 => *body == cmd.response,
                    202 => s(body, "commandId") == id && s(body, "kind") == s(&cmd.body, "kind"),
                    _ => s(body, "state") == "rejected" && body["rejection"] == cmd.response,
                };
                ensure(ok, "command_lookup", || format!("{what}: {body} differs from the original {}", cmd.response))?;
                let settled = match (cmd.status, s(body, "state")) {
                    (202, "committed") => Some((200, body.clone())),
                    (202, "rejected") => Some((409, body["rejection"].clone())),
                    _ => None,
                };
                if let Some((status, response)) = settled {
                    self.receipt(w, &cmd.body, status, body, what)?;
                    self.world.commands.insert(key, Command { body: cmd.body, status, response });
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn challenge(&mut self, name: &str, w: &Window, path: &str, req: &Value, status: u64, body: &Value, what: &str) -> Res<()> {
        let card = path.split('/').nth(4).unwrap().to_string();
        let key = (w.scope.clone(), card.clone());
        let latest = self.world.card_rev.get(&key).copied();
        let m = &self.mirrors[name];
        ensure(m.can_act(), "live_actions", || format!("{what}: {name} asked for a challenge while not live or locked"))?;
        if status == 201 {
            let digest = self.world.digests.get(&(w.scope.0.clone(), card.clone(), c(req, "rev")));
            ensure(Some(c(req, "rev")) == latest && digest.map(String::as_str) == Some(s(req, "digest")), "card_digest", || {
                format!("{what}: a challenge for a revision or digest that isn't current")
            })?;
            ensure(s(body, "digest") == s(req, "digest") && s(body, "rev") == s(req, "rev") && s(body, "cardId") == card, "card_digest", || {
                format!("{what}: the challenge names something else")
            })?;
            let chal = s(body, "challenge").to_string();
            ensure(!self.world.challenges.contains_key(&chal), "challenge", || format!("{what}: challenge {chal} issued twice"))?;
            let issued = Issued { window: name.into(), card, rev: s(body, "rev").into(), digest: s(body, "digest").into(), used: false };
            self.world.challenges.insert(chal.clone(), issued);
            self.held.entry(name.into()).or_default().insert(chal);
        }
        Ok(())
    }
}

/// A committed send creates the user's message with its exact text and consumes the Draft
/// revision it names: a newer empty revision whose tombstone names that revision and message.
fn send_effects(env: &Value, cmd: &Value) -> Res<()> {
    let (id, thread, text) = (s(cmd, "commandId"), s(cmd, "threadId"), s(cmd, "text"));
    let changes = env["changes"].as_array().unwrap();
    let created = changes.iter().find(|ch| {
        let m = &ch["message"];
        s(ch, "kind") == "message.created" && s(m, "threadId") == thread && s(m, "role") == "user" && s(m, "text") == text
    });
    let Some(created) = created else {
        return fail("send_consumes_draft", format!("send {id} commits no message of {thread} with its text"));
    };
    let message = s(&created["message"], "id");
    let consumed = changes.iter().any(|ch| {
        let d = &ch["draft"];
        s(ch, "kind") == "draft.updated"
            && s(d, "threadId") == thread
            && s(d, "text").is_empty()
            && c(d, "rev") > c(cmd, "draftRev")
            && d["sent"]["rev"] == cmd["draftRev"]
            && s(&d["sent"], "messageId") == message
    });
    ensure(consumed, "send_consumes_draft", || {
        format!("send {id} doesn't consume Draft rev {} of {thread} with a newer empty revision naming {message}", s(cmd, "draftRev"))
    })
}

/// How a client version compares to the Server's, and what the client should do.
fn gate(client: &str, server: &str) -> (&'static str, Option<&'static str>) {
    if client == server {
        return ("exact", None);
    }
    match version_tuple(client).cmp(&version_tuple(server)) {
        std::cmp::Ordering::Less => ("client_older", Some("update_client")),
        std::cmp::Ordering::Greater => ("client_newer", Some("contact_server_admin")),
        // ProtocolVersion forbids leading zeros, so equal numbers are equal strings.
        std::cmp::Ordering::Equal => unreachable!("{client} and {server} spell one version two ways"),
    }
}

fn fixtures(dir: &Path) -> Vec<(PathBuf, Value)> {
    let mut files: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "json") && !p.ends_with("fixture.schema.json"))
        .collect();
    files.sort();
    files
        .into_iter()
        .map(|p| {
            let v = serde_json::from_str(&fs::read_to_string(&p).unwrap()).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
            (p, v)
        })
        .collect()
}

/// protocol/v1/conformance.json (ADR 0368): the fixtures every runtime must cover.
fn manifest() -> Value {
    serde_json::from_str(&fs::read_to_string(protocol_dir().join("conformance.json")).expect("protocol/v1/conformance.json"))
        .expect("conformance.json parses")
}

fn names(files: &[(PathBuf, Value)]) -> Vec<String> {
    files.iter().map(|(p, _)| p.file_name().unwrap().to_string_lossy().into_owned()).collect()
}

/// Notes that this runtime covered a fixture, for the cross-runtime parity check in
/// `protocol_contracts.rs`. Only when `SUPERBOT_CONFORMANCE_DIR` is set, as `protocol/v1/check.sh`
/// and CI do.
fn report(kind: &str, name: &str, outcome: &str) {
    let Some(root) = std::env::var_os("SUPERBOT_CONFORMANCE_DIR").filter(|r| !r.is_empty()) else { return };
    let dir = Path::new(&root).join("rust").join(kind);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join(name), outcome).unwrap();
}

fn refs(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::Object(m) => {
            if let Some(r) = m.get("$ref").and_then(Value::as_str) {
                out.push(r.to_string());
            }
            m.values().for_each(|x| refs(x, out));
        }
        Value::Array(a) => a.iter().for_each(|x| refs(x, out)),
        _ => {}
    }
}

#[test]
fn openapi_is_a_consistent_openapi_3_1_contract() {
    let contract = Contract::load();
    let doc = contract.doc;
    assert!(s(doc, "openapi").starts_with("3.1."), "OpenAPI 3.1");
    assert_eq!(s(&doc["info"], "version"), PROTOCOL_VERSION, "info.version is the Protocol Version");

    let mut all = Vec::new();
    refs(doc, &mut all);
    for r in &all {
        let pointer = r.strip_prefix('#').unwrap_or_else(|| panic!("{r}: only local references, for the Swift generator"));
        assert!(doc.pointer(pointer).is_some(), "{r} resolves");
    }

    let mut ids = HashSet::new();
    for (path, item) in doc["paths"].as_object().unwrap() {
        assert!(path == "/api/protocol" || path.starts_with("/api/v1/"), "{path}: v1 lives under /api/v1/");
        for (method, op) in item.as_object().unwrap() {
            let id = s(op, "operationId");
            assert!(!id.is_empty() && ids.insert(id.to_string()), "{method} {path}: unique operationId");
            let params: Vec<&str> = op["parameters"].as_array().into_iter().flatten().filter_map(|p| p["$ref"].as_str()).collect();
            if path == "/api/protocol" {
                assert_eq!(op["security"], json!([]), "discovery is public");
                continue;
            }
            assert!(params.contains(&"#/components/parameters/ClientProtocolVersion"), "{method} {path}: requires the version header");
            assert_eq!(op["responses"]["426"]["$ref"], "#/components/responses/UpdateRequired", "{method} {path}: 426");
            assert_eq!(op["responses"]["401"]["$ref"], "#/components/responses/Unauthorized", "{method} {path}: 401");
        }
    }

    for (name, schema) in doc["components"]["schemas"].as_object().unwrap() {
        contract.validator(&format!("/components/schemas/{name}"));
        // Generators key variants on the discriminator; keep each mapping exact.
        if let Some(d) = schema.get("discriminator") {
            let prop = s(d, "propertyName");
            let variants: Vec<&str> = schema["oneOf"].as_array().unwrap().iter().map(|v| v["$ref"].as_str().unwrap()).collect();
            let mapping = d["mapping"].as_object().unwrap();
            assert_eq!(mapping.len(), variants.len(), "{name}: one mapping per variant");
            for (value, target) in mapping {
                let target = target.as_str().unwrap();
                assert!(variants.contains(&target), "{name}: {target} is a variant");
                let variant = &doc["components"]["schemas"][target.rsplit('/').next().unwrap()];
                assert!(variant["required"].as_array().unwrap().iter().any(|r| r == prop), "{target} requires {prop}");
                assert_eq!(variant["properties"][prop]["enum"], json!([value]), "{target}.{prop} is exactly {value}");
            }
        }
    }

    let v = contract.validator("/components/schemas/Counter");
    assert!(v.is_valid(&json!("42")) && !v.is_valid(&json!(42)) && !v.is_valid(&json!("042")) && !v.is_valid(&json!("-1")));
    let v = contract.validator("/components/schemas/Cursor");
    assert!(!v.is_valid(&json!("a\nb")), "a cursor can't break an SSE id line");
    let v = contract.validator("/components/schemas/ProtocolVersion");
    for ok in ["1.0", "0.9", "10.12"] {
        assert!(v.is_valid(&json!(ok)), "{ok} is a Protocol Version");
    }
    for bad in ["01.0", "1.00", "1", "1.0.0", "v1.0"] {
        assert!(!v.is_valid(&json!(bad)), "{bad} is not one canonical spelling");
    }
    let pattern = &doc["components"]["schemas"]["ProtocolVersion"]["pattern"];
    let fixture: Value = serde_json::from_str(&fs::read_to_string(protocol_dir().join("fixtures/fixture.schema.json")).unwrap()).unwrap();
    assert_eq!(&fixture["properties"]["protocolVersion"]["pattern"], pattern, "fixtures spell versions like the contract");
    assert_eq!(&fixture["$defs"]["window"]["properties"]["protocolVersion"]["pattern"], pattern, "windows spell versions like the contract");
}

#[test]
fn every_scenario_has_a_canonical_trace_that_follows_the_contract() {
    let contract = Contract::load();
    let canonical = fixtures(&protocol_dir().join("fixtures"));
    let listed: Vec<String> = manifest()["canonical"].as_object().unwrap().keys().cloned().collect();
    assert_eq!(names(&canonical), listed, "conformance.json lists every canonical fixture, and no others");
    let mut scenarios = HashSet::new();
    for (path, fixture) in canonical {
        let name = path.file_name().unwrap().to_string_lossy();
        assert!(fixture.get("violates").is_none(), "{name}: negative traces go under fixtures/invalid/");
        if let Err(v) = Run::new(&contract, &fixture).run() {
            panic!("{name} fails {}: {}", v.check, v.msg);
        }
        scenarios.insert(s(&fixture, "scenario").to_string());
        report("canonical", &name, "replayed");
    }
    for want in ["M1", "M2", "M3", "M4", "M5", "Q20", "Q21"] {
        assert!(scenarios.contains(want), "a trace for {want}");
    }
}

#[test]
fn every_invalid_trace_fails_the_check_it_names() {
    let contract = Contract::load();
    let invalid = fixtures(&protocol_dir().join("fixtures/invalid"));
    assert!(invalid.len() >= 10, "negative traces cover the main checks");
    let manifest = manifest();
    let listed: Vec<String> = manifest["invalid"].as_object().unwrap().keys().cloned().collect();
    assert_eq!(names(&invalid), listed, "conformance.json lists every negative fixture, and no others");
    let mut checks = HashSet::new();
    for (path, fixture) in invalid {
        let name = path.file_name().unwrap().to_string_lossy();
        let want = s(&fixture, "violates");
        assert!(!want.is_empty(), "{name}: says which check it violates");
        assert_eq!(manifest["invalid"][&*name]["rust"]["refuses"], want, "{name}: conformance.json has Rust refuse it with {want}");
        let mut valid = fixture.clone();
        valid.as_object_mut().unwrap().remove("violates");
        match Run::new(&contract, &valid).run() {
            Ok(()) => panic!("{name}: passed, but should fail {want}"),
            Err(v) => {
                assert_eq!(v.check, want, "{name}: failed {} ({}), not {want}", v.check, v.msg);
                println!("{name}: {want}: {}", v.msg);
                report("invalid", &name, "refused");
            }
        }
        checks.insert(want.to_string());
    }
    for want in ["schema", "one_log", "commands", "draft_revisions", "read_forward_only", "first_decision_wins", "card_digest", "version_gate", "isolation", "delta_consistency", "mirror", "receipt_without_commit", "send_consumes_draft", "live_actions", "challenge", "history"] {
        assert!(checks.contains(want), "a negative trace for {want}");
    }
}

#[test]
fn card_digests_are_canonical_json() {
    let card = json!({
        "id": "card_x", "kind": "approval", "rev": "1", "title": "T",
        "terms": [{"value": "b", "label": "a"}], "options": [{"id": "approve", "label": "Approve", "effect": "approve"}],
    });
    let expected = r#"{"card":"card_x","kind":"approval","options":[{"effect":"approve","id":"approve","label":"Approve"}],"rev":"1","terms":[{"label":"a","value":"b"}],"title":"T"}"#;
    let input = json!({"card": card["id"], "kind": card["kind"], "options": card["options"], "rev": card["rev"], "terms": card["terms"], "title": card["title"]});
    assert_eq!(canonical(&input), expected);
    assert_eq!(canonical(&json!({"é": 1, "z": "\u{1f}\"/"})), "{\"z\":\"\\u001f\\\"/\",\"é\":1}");
    assert!(card_digest(&card).starts_with("sha256:"));
}
