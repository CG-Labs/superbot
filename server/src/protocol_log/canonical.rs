//! The digest a command's body is remembered by, so a retry is recognised however its JSON
//! was spaced or its keys ordered: `sha256:` and the hex SHA-256 of the body's RFC 8785
//! canonical JSON. Commands hold only objects, arrays, strings, booleans, null and
//! integers; any other number is refused rather than canonicalised approximately.

use serde_json::Value;
use sha2::{Digest, Sha256};

/// RFC 8785 canonical JSON, or None for a non-integer number.
pub fn canonical(v: &Value) -> Option<String> {
    let mut out = String::new();
    write(v, &mut out)?;
    Some(out)
}

fn write(v: &Value, out: &mut String) -> Option<()> {
    match v {
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k).ok()?);
                out.push(':');
                write(&m[k.as_str()], out)?;
            }
            out.push('}');
        }
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write(x, out)?;
            }
            out.push(']');
        }
        Value::Number(n) if n.is_i64() || n.is_u64() => out.push_str(&n.to_string()),
        Value::Number(_) => return None,
        other => out.push_str(&serde_json::to_string(other).ok()?),
    }
    Some(())
}

pub fn digest(v: &Value) -> Option<String> {
    let hash = Sha256::digest(canonical(v)?.as_bytes());
    Some(format!("sha256:{}", hex(&hash)))
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn key_order_and_spacing_do_not_matter() {
        let a: Value = serde_json::from_str(r#"{"b": 1, "a": {"y": [1, "x"], "x": null}}"#).unwrap();
        let b: Value = serde_json::from_str(r#"{"a":{"x":null,"y":[1,"x"]},"b":1}"#).unwrap();
        assert_eq!(canonical(&a).unwrap(), r#"{"a":{"x":null,"y":[1,"x"]},"b":1}"#);
        assert_eq!(digest(&a), digest(&b));
    }

    #[test]
    fn keys_sort_by_utf16_and_strings_escape_like_rfc_8785() {
        // U+E000 sorts before U+1F600 in UTF-8 but after it in UTF-16.
        let v = json!({"\u{1F600}": 1, "\u{E000}": 2, "a\nb": "\u{0007}é/"});
        assert_eq!(canonical(&v).unwrap(), "{\"a\\nb\":\"\\u0007é/\",\"\u{1F600}\":1,\"\u{E000}\":2}");
    }

    #[test]
    fn fractions_are_refused() {
        assert_eq!(canonical(&json!({"a": 1.5})), None);
        assert_eq!(digest(&json!([0.1])), None);
    }
}
