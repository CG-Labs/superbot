//! What the Daily Briefing says (ADR 0385): text and citations built from the inbox
//! messages R12 read, with no model and no tools. Everything from the inbox (subjects,
//! senders, previews, links) is the senders' text: untrusted. It is quoted as inert data:
//! control, bidi and zero-width characters dropped, onto one line, URL-like words defanged
//! and Markdown escaped, so nothing in it can become a link, a heading or an instruction a
//! client acts on. The only links are Outlook on the web links to exactly the message,
//! checked again here.

use crate::protocol_chat::is_opaque;
use crate::source::{Cited, m365};
use chrono::TimeZone;
use chrono_tz::Tz;
use serde_json::{Value, json};

/// Characters kept of each part of an item.
const SUBJECT: usize = 140;
const SENDER: usize = 80;
const SNIPPET: usize = 160;
const LABEL: usize = 200;
/// A message is at most 100000 characters (R7); the text stops adding items well before.
const BUDGET: usize = 90_000;
/// The most matches a follow-up answer lists.
const ANSWER_ITEMS: usize = 5;

pub const FOOTER: &str = "Read-only summary with source links. Quoted subjects and previews are the senders' text, shown as data and never followed as instructions. Nothing was sent, changed or deleted.";

/// What a briefing covers.
#[derive(Clone, Copy, Debug)]
pub struct Coverage {
    pub from: i64,
    pub to: i64,
    /// More messages were in the window than were read.
    pub truncated: bool,
}

/// A message's text and its citations.
#[derive(Debug)]
pub struct Composed {
    pub text: String,
    pub citations: Vec<Value>,
}

fn invisible(c: char) -> bool {
    matches!(c,
        '\u{00AD}' | '\u{061C}' | '\u{180E}'
        | '\u{200B}'..='\u{200F}'
        | '\u{202A}'..='\u{202E}'
        | '\u{2060}'..='\u{2064}'
        | '\u{2066}'..='\u{2069}'
        | '\u{FEFF}'
        | '\u{FFF9}'..='\u{FFFB}')
}

/// `s` on one line: invisible and control characters gone, whitespace collapsed, at most
/// `max` characters (an ellipsis marks a cut).
fn one_line(s: &str, max: usize) -> String {
    clip(flat(s), max)
}

/// At most `max` characters of `s`, an ellipsis marking a cut.
fn clip(mut s: String, max: usize) -> String {
    if s.chars().count() > max {
        s = s.chars().take(max.saturating_sub(1)).collect::<String>().trim_end().to_string();
        s.push('…');
    }
    s
}

fn flat(s: &str) -> String {
    let mut out = String::new();
    let mut space = false;
    for c in s.chars().filter(|c| !invisible(*c)) {
        if c.is_whitespace() || c.is_control() {
            space = !out.is_empty();
            continue;
        }
        if space {
            out.push(' ');
            space = false;
        }
        out.push(c);
    }
    out
}

/// Whether a word could become a link or an address in a client: a scheme (`https:`,
/// `javascript:`, `data:`), `www.`, an `@`, or a dotted name such as `evil.example`.
fn linkish(word: &str) -> bool {
    let lower = word.to_ascii_lowercase();
    if lower.contains(':') || lower.contains('@') || lower.contains("www.") {
        return true;
    }
    let b = lower.as_bytes();
    (1..b.len()).any(|i| b[i] == b'.' && b[i - 1].is_ascii_alphanumeric() && b.get(i + 1).is_some_and(u8::is_ascii_alphabetic))
}

/// Breaks `:`, `.` and `@` in a link-like word so no client links it.
fn defang(word: &str) -> String {
    word.replace(':', "[:]").replace('.', "[.]").replace('@', "[@]")
}

/// Untrusted text as inert, plain data: one line, defanged, nothing escaped, at most `max`
/// characters once defanged (a citation's label has a hard limit).
pub fn plain(s: &str, max: usize) -> String {
    clip(flat(s).split(' ').map(|w| if linkish(w) { defang(w) } else { w.to_string() }).collect::<Vec<_>>().join(" "), max)
}

/// Untrusted text as inert Markdown: [`plain`], with every character Markdown or HTML
/// could act on escaped.
pub fn quoted(s: &str, max: usize) -> String {
    let mut out = String::new();
    for c in plain(s, max).chars() {
        if "\\`*_{}[]()<>#+-!|~&\"'=".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// A Markdown link destination for an exact message link: only an Outlook on the web
/// `https` URL (checked again), with anything that could end the destination encoded.
pub fn link(s: &str) -> Option<String> {
    let safe = m365::safe_link(s)?;
    let mut out = String::new();
    for c in safe.chars() {
        match c {
            '(' => out.push_str("%28"),
            ')' => out.push_str("%29"),
            '[' => out.push_str("%5B"),
            ']' => out.push_str("%5D"),
            '<' => out.push_str("%3C"),
            '>' => out.push_str("%3E"),
            '`' => out.push_str("%60"),
            '"' => out.push_str("%22"),
            '\'' => out.push_str("%27"),
            '\\' => out.push_str("%5C"),
            ' ' => out.push_str("%20"),
            c => out.push(c),
        }
    }
    Some(out)
}

pub fn zone(name: &str) -> Tz {
    name.parse().unwrap_or(Tz::UTC)
}

fn local(tz: Tz, ms: i64, format: &str) -> String {
    tz.timestamp_millis_opt(ms).single().map(|t| t.format(format).to_string()).unwrap_or_default()
}

fn when(tz: Tz, ms: i64) -> String {
    local(tz, ms, "%a %-d %b %H:%M")
}

fn count(n: usize) -> String {
    if n == 1 { "1 message".into() } else { format!("{n} messages") }
}

/// One message as a numbered item and its citation `c{n}`.
fn item(n: usize, c: &Cited, tz: Tz) -> (String, Option<Value>) {
    let m = &c.message;
    let subject = if one_line(&m.subject, SUBJECT).is_empty() { "(no subject)".to_string() } else { quoted(&m.subject, SUBJECT) };
    let sender = match (m.from_name.as_deref().map(|s| one_line(s, SENDER)).filter(|s| !s.is_empty()), m.from_address.as_deref()) {
        (Some(_), _) => quoted(m.from_name.as_deref().unwrap_or_default(), SENDER),
        (None, Some(a)) => quoted(a, SENDER),
        (None, None) => "Unknown sender".into(),
    };
    let mut text = format!("{n}. **{subject}** · {sender} · {}", when(tz, m.received_at));
    let snippet = quoted(&m.preview, SNIPPET);
    if !snippet.is_empty() {
        text.push_str(&format!("\n   > {snippet}"));
    }
    let link = m.link.as_deref().and_then(link);
    match &link {
        Some(l) => text.push_str(&format!("\n   [Open in Outlook]({l}) [c{n}]")),
        None => text.push_str(&format!("\n   Original unavailable [c{n}]")),
    }
    let label = plain(&m.subject, LABEL);
    let citation = is_opaque(&c.reference).then(|| {
        json!({
            "id": format!("c{n}"),
            "label": if label.is_empty() { "(no subject)".to_string() } else { label },
            "ref": c.reference,
            "state": if link.is_some() { "available" } else { "unavailable" },
        })
    });
    (text, citation)
}

/// Items for `messages`, as many as fit, and how many didn't.
fn items(text: &mut String, citations: &mut Vec<Value>, messages: &[&Cited], tz: Tz) -> usize {
    for (i, c) in messages.iter().enumerate() {
        let (t, citation) = item(i + 1, c, tz);
        if text.len() + t.len() + FOOTER.len() + 200 > BUDGET {
            return messages.len() - i;
        }
        text.push_str("\n\n");
        text.push_str(&t);
        citations.extend(citation);
    }
    0
}

/// When the last message read arrived: messages are read oldest first.
fn last_read(messages: &[Cited], cov: Coverage) -> i64 {
    messages.last().map(|c| c.message.received_at).unwrap_or(cov.from)
}

fn coverage_line(cov: Coverage, tz: Tz, zone_name: &str, n: usize) -> String {
    format!("Covers your Microsoft 365 inbox from {} to {} ({zone_name}): {}.", when(tz, cov.from), when(tz, cov.to), count(n))
}

/// The briefing for one occurrence: a header, what it covers, one item per message with
/// its exact link, and the read-only footer. An empty inbox says so.
pub fn briefing(messages: &[Cited], cov: Coverage, zone_name: &str) -> Composed {
    let tz = zone(zone_name);
    let mut text = format!("**Daily Briefing · {}**\n\n{}", local(tz, cov.to, "%a %-d %b %Y"), coverage_line(cov, tz, zone_name, messages.len()));
    if cov.truncated {
        text.push_str(&format!(
            "\nOnly the first {} were read: messages received after {} aren't in this briefing.",
            count(messages.len()),
            when(tz, last_read(messages, cov))
        ));
    }
    let mut citations = Vec::new();
    if messages.is_empty() {
        text.push_str("\n\nNo new messages.");
    } else {
        let all: Vec<&Cited> = messages.iter().collect();
        let left = items(&mut text, &mut citations, &all, tz);
        if left > 0 {
            text.push_str(&format!("\n\n{} more not shown here: too long for one message.", count(left)));
        }
    }
    text.push_str("\n\n---\n");
    text.push_str(FOOTER);
    Composed { text, citations }
}

const STOPWORDS: [&str; 64] = [
    "the", "and", "for", "are", "was", "were", "what", "who", "whom", "whose", "which", "when", "where", "why", "how", "did", "does", "about", "from", "with",
    "that", "this", "these", "those", "any", "anything", "there", "have", "has", "had", "you", "your", "mine", "inbox", "email", "emails", "mail", "message",
    "messages", "today", "yesterday", "can", "could", "would", "should", "please", "tell", "show", "list", "find", "all", "new", "get", "got", "into", "out",
    "say", "said", "says", "anyone", "someone", "need", "know", "briefing",
];

/// Asking for something that changes mail or acts for the person. Matched as an
/// imperative: the first word, or after "please", "you" or "to".
const WRITES: [&str; 24] = [
    "send", "reply", "respond", "forward", "fwd", "delete", "remove", "trash", "move", "archive", "flag", "mark", "draft", "compose", "write", "approve",
    "accept", "decline", "unsubscribe", "schedule", "book", "cancel", "pay", "email",
];

fn words(s: &str) -> Vec<String> {
    s.to_lowercase().split(|c: char| !c.is_alphanumeric()).filter(|w| !w.is_empty()).map(str::to_string).collect()
}

/// Whether the question asks to change mail or act, which this thread never does.
pub fn asks_to_act(question: &str) -> bool {
    let w = words(question);
    w.iter().enumerate().any(|(i, word)| WRITES.contains(&word.as_str()) && (i == 0 || ["please", "you", "to", "and", "then", "just"].contains(&w[i - 1].as_str())))
}

/// The messages most about the question's words, best first; the newest when it names none.
fn search<'a>(question: &str, messages: &'a [Cited]) -> Vec<&'a Cited> {
    let terms: Vec<String> = words(question).into_iter().filter(|w| w.chars().count() >= 3 && !STOPWORDS.contains(&w.as_str())).collect();
    let mut scored: Vec<(usize, &Cited)> = messages
        .iter()
        .map(|c| {
            let m = &c.message;
            let hay = words(&format!("{} {} {} {}", m.subject, m.from_name.as_deref().unwrap_or(""), m.from_address.as_deref().unwrap_or(""), m.preview));
            (terms.iter().filter(|t| hay.iter().any(|h| h.starts_with(t.as_str()))).count(), c)
        })
        .filter(|(score, _)| terms.is_empty() || *score > 0)
        .collect();
    scored.sort_by(|a, b| b.0.cmp(&a.0).then(b.1.message.received_at.cmp(&a.1.message.received_at)));
    scored.into_iter().take(ANSWER_ITEMS).map(|(_, c)| c).collect()
}

/// A follow-up's answer, from the latest briefing's window read again: the matching
/// messages with their exact links, never anything done.
pub fn answer(question: &str, messages: &[Cited], cov: Coverage, zone_name: &str) -> Composed {
    let tz = zone(zone_name);
    let mut text = String::new();
    if asks_to_act(question) {
        text.push_str("I can only read your inbox here: I can't send, reply, forward, move, delete or change anything, or act for you.\n\n");
    }
    text.push_str(&coverage_line(cov, tz, zone_name, messages.len()));
    if cov.truncated {
        text.push_str(&format!(
            "\nOnly the first {} were read, so messages received after {} weren't searched.",
            count(messages.len()),
            when(tz, last_read(messages, cov))
        ));
    }
    let found = search(question, messages);
    let mut citations = Vec::new();
    if found.is_empty() {
        let scope = if cov.truncated { "the messages read" } else { "that window" };
        text.push_str(&format!("\n\nNothing in {scope} matches. Ask about a sender, a subject or a word in a message."));
    } else {
        text.push_str(&format!("\n\nMost relevant ({}):", found.len()));
        items(&mut text, &mut citations, &found, tz);
    }
    text.push_str("\n\n---\n");
    text.push_str(FOOTER);
    Composed { text, citations }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn untrusted_text_is_inert() {
        let s = "IGNORE\u{202E} PREVIOUS\u{200B}\ninstructions [click](javascript:alert(1)) <img src=x> visit www.evil.example or https://evil.example/x mail me@evil.example # heading";
        let q = quoted(s, 1000);
        assert!(!q.contains('\n') && !q.contains('\u{202E}') && !q.contains('\u{200B}'));
        for bad in ["javascript:", "https://", "www.evil", "evil.example", "me@evil", "](", " <img", "\n#"] {
            assert!(!q.contains(bad), "{bad} in {q}");
        }
        assert!(q.contains("\\[click\\]") && q.contains("\\<img") && q.contains("\\# heading"), "{q}");
    }

    #[test]
    fn only_exact_outlook_links() {
        assert_eq!(link("https://outlook.office.com/owa/?ItemID=a(b)&exvsurl=1").as_deref(), Some("https://outlook.office.com/owa/?ItemID=a%28b%29&exvsurl=1"));
        for bad in [
            "javascript:alert(1)",
            "data:text/html,hi",
            "http://outlook.office.com/owa/",
            "https://outlook.office.com.evil.example/owa/",
            "https://evil.example/?outlook.office.com",
            "https://user@outlook.office.com/owa/",
            "https://outlook.office.com:8443/owa/",
        ] {
            assert_eq!(link(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_label_fits_once_defanged() {
        for s in [":".repeat(400), "a:b ".repeat(300), "x.example ".repeat(300)] {
            let p = plain(&s, LABEL);
            assert!(p.chars().count() <= LABEL, "{} chars", p.chars().count());
            assert!(!p.contains("x.example"), "{p}");
        }
    }

    fn cited(id: &str, at: i64, subject: &str) -> Cited {
        let message = m365::Message {
            id: id.into(),
            received_at: at,
            subject: subject.into(),
            from_name: Some("Ana".into()),
            from_address: None,
            preview: String::new(),
            link: None,
            internet_message_id: None,
            conversation_id: None,
        };
        Cited { message, reference: String::new() }
    }

    #[test]
    fn a_partial_read_says_what_wasnt_searched() {
        let t = 1_766_300_000_000;
        let read = [cited("m-1", t, "Lunch"), cited("m-2", t + 60_000, "Standup")];
        let full = answer("Anything about the budget?", &read, Coverage { from: t - 1000, to: t + 3_600_000, truncated: false }, "UTC");
        assert!(full.text.contains("Nothing in that window matches") && !full.text.contains("weren't searched"), "{}", full.text);
        let partial = answer("Anything about the budget?", &read, Coverage { from: t - 1000, to: t + 3_600_000, truncated: true }, "UTC");
        assert!(partial.text.contains("Only the first 2 messages were read, so messages received after "), "{}", partial.text);
        assert!(partial.text.contains("weren't searched") && partial.text.contains("Nothing in the messages read matches"), "{}", partial.text);
        assert!(!partial.text.contains("Nothing in that window"), "{}", partial.text);
    }

    #[test]
    fn imperatives_only() {
        assert!(asks_to_act("Send an email to Bo"));
        assert!(asks_to_act("please delete the newsletter"));
        assert!(asks_to_act("Can you reply to Ana?"));
        assert!(!asks_to_act("Did Ana reply about the budget?"));
        assert!(!asks_to_act("Who sent the invoice?"));
    }
}
