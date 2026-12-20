//! Cursors: `1.<scope tag>.<epoch>.<seq>`. Opaque to clients, which never parse them. The
//! scope tag is a hash of the Server and Account, so a cursor from another Account or
//! Server is refused as foreign before the log is read; the epoch's owner is still checked
//! against the database, so a cursor edited to carry this scope's tag gains nothing.

use super::Scope;
use super::canonical::hex;
use sha2::{Digest, Sha256};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cursor {
    pub tag: String,
    pub epoch: String,
    pub seq: u64,
}

pub fn tag(scope: &Scope) -> String {
    let mut h = Sha256::new();
    h.update(b"superbot protocol log v1\0");
    h.update(scope.server_id.as_bytes());
    h.update(b"\0");
    h.update(scope.account_id.as_bytes());
    hex(&h.finalize()[..8])
}

pub fn encode(scope: &Scope, epoch: &str, seq: u64) -> String {
    format!("1.{}.{epoch}.{seq}", tag(scope))
}

/// Epochs are minted here as `ep_` and lowercase hex, so they never hold a `.`.
pub fn is_epoch(s: &str) -> bool {
    s.len() > 3 && s.len() <= 64 && s.starts_with("ep_") && s[3..].bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

pub fn decode(s: &str) -> Option<Cursor> {
    let mut parts = s.split('.');
    let (version, tag, epoch, seq) = (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() || version != "1" {
        return None;
    }
    if tag.len() != 16 || !tag.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) || !is_epoch(epoch) {
        return None;
    }
    if seq.is_empty() || seq.len() > 19 || !seq.bytes().all(|b| b.is_ascii_digit()) || (seq.len() > 1 && seq.starts_with('0')) {
        return None;
    }
    let seq: u64 = seq.parse().ok()?;
    if seq > i64::MAX as u64 {
        return None;
    }
    Some(Cursor { tag: tag.to_string(), epoch: epoch.to_string(), seq })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope(server: &str, account: &str) -> Scope {
        Scope::new(server, account).unwrap()
    }

    #[test]
    fn round_trips_and_fits_the_contract_pattern() {
        let s = scope("srv_alpha", "acct_alice");
        let c = encode(&s, "ep_0a1b", 42);
        assert!(c.len() <= 512 && c.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.~-".contains(&b)), "{c}");
        assert_eq!(decode(&c), Some(Cursor { tag: tag(&s), epoch: "ep_0a1b".into(), seq: 42 }));
    }

    #[test]
    fn tags_differ_per_server_and_account() {
        let a = tag(&scope("srv_alpha", "acct_alice"));
        assert_ne!(a, tag(&scope("srv_alpha", "acct_bob")));
        assert_ne!(a, tag(&scope("srv_beta", "acct_alice")));
        // The separator keeps ("ab", "c") and ("a", "bc") apart.
        assert_ne!(tag(&scope("ab", "c")), tag(&scope("a", "bc")));
    }

    #[test]
    fn malformed_cursors_are_refused() {
        let good = encode(&scope("s", "a"), "ep_1", 7);
        assert!(decode(&good).is_some());
        for bad in [
            "",
            "cur_1_40",
            &good.replacen("1.", "2.", 1),
            &format!("{good}.1"),
            &good.replace(".7", ".07"),
            &good.replace(".7", ".-7"),
            &good.replace(".7", ".99999999999999999999"),
            &good.replace(".7", ".9223372036854775808"),
            &good.replace("ep_1", "EP_1"),
            &good.replace("ep_1", "ep_"),
        ] {
            assert_eq!(decode(bad), None, "{bad}");
        }
    }
}
