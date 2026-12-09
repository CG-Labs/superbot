//! People's API keys (ADR 0353): long-lived keys that act as their owner, for botctl and
//! scripts. Kept only as their SHA-256 and last four characters.

use super::{now, Db};
use rusqlite::{params, Connection, OptionalExtension, Row};

#[derive(Clone, Debug, PartialEq)]
pub struct ApiKey {
    pub id: String,
    pub user_id: String,
    pub label: String,
    pub last4: String,
    pub read_only: bool,
    pub created_at: i64,
    /// None: never expires (admins only, when API_KEY_MAX_DAYS allows).
    pub expires_at: Option<i64>,
    pub last_used_at: Option<i64>,
    pub last_used_ip: Option<String>,
    pub revoked_at: Option<i64>,
    /// Set when rotated: it keeps working until then.
    pub ends_at: Option<i64>,
}

impl ApiKey {
    pub fn live(&self, at: i64) -> bool {
        self.revoked_at.is_none() && self.expires_at.is_none_or(|e| e > at) && self.ends_at.is_none_or(|e| e > at)
    }
}

pub(super) fn migrate(c: &Connection) -> rusqlite::Result<()> {
    c.execute_batch(
        "CREATE TABLE IF NOT EXISTS api_keys (
            id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            label TEXT NOT NULL,
            key_hash TEXT NOT NULL UNIQUE,
            last4 TEXT NOT NULL,
            read_only INTEGER NOT NULL DEFAULT 0,
            created_at INTEGER NOT NULL,
            expires_at INTEGER,
            last_used_at INTEGER,
            last_used_ip TEXT,
            revoked_at INTEGER,
            ends_at INTEGER
        );
        CREATE INDEX IF NOT EXISTS api_keys_user ON api_keys(user_id, created_at);",
    )
}

const COLS: &str = "id, user_id, label, last4, read_only, created_at, expires_at, last_used_at, last_used_ip, revoked_at, ends_at";

fn row(r: &Row) -> rusqlite::Result<ApiKey> {
    Ok(ApiKey {
        id: r.get(0)?,
        user_id: r.get(1)?,
        label: r.get(2)?,
        last4: r.get(3)?,
        read_only: r.get(4)?,
        created_at: r.get(5)?,
        expires_at: r.get(6)?,
        last_used_at: r.get(7)?,
        last_used_ip: r.get(8)?,
        revoked_at: r.get(9)?,
        ends_at: r.get(10)?,
    })
}

/// A key to save: what's kept of it.
pub struct NewApiKey<'a> {
    pub user_id: &'a str,
    pub label: &'a str,
    pub key_hash: &'a str,
    pub last4: &'a str,
    pub read_only: bool,
    pub created_at: i64,
    pub expires_at: Option<i64>,
}

fn insert(c: &Connection, k: &NewApiKey) -> rusqlite::Result<String> {
    let id = format!("ak{}", crate::short_id());
    c.execute(
        "INSERT INTO api_keys (id, user_id, label, key_hash, last4, read_only, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        params![id, k.user_id, k.label, k.key_hash, k.last4, k.read_only, k.created_at, k.expires_at],
    )?;
    Ok(id)
}

impl Db {
    pub fn create_api_key(&self, k: &NewApiKey) -> Option<ApiKey> {
        let id = insert(&self.c(), k).ok()?;
        self.api_key(&id)
    }

    pub fn api_key(&self, id: &str) -> Option<ApiKey> {
        self.c().query_row(&format!("SELECT {COLS} FROM api_keys WHERE id = ?"), [id], row).optional().ok().flatten()
    }

    pub fn api_key_by_hash(&self, key_hash: &str) -> Option<ApiKey> {
        self.c().query_row(&format!("SELECT {COLS} FROM api_keys WHERE key_hash = ?"), [key_hash], row).optional().ok().flatten()
    }

    /// The account's keys that still work, newest first.
    pub fn live_api_keys(&self, user_id: &str, at: i64) -> Vec<ApiKey> {
        let c = self.c();
        let Ok(mut s) = c.prepare(&format!("SELECT {COLS} FROM api_keys WHERE user_id = ? ORDER BY created_at DESC, id DESC")) else { return Vec::new() };
        s.query_map([user_id], row).map(|rows| rows.filter_map(Result::ok).filter(|k| k.live(at)).collect()).unwrap_or_default()
    }

    /// Makes the new key and ends `old` at `ends_at` (now: at once), together. None when
    /// `old` was revoked, expired or rotated meanwhile.
    pub fn rotate_api_key(&self, old: &str, new: &NewApiKey, ends_at: i64) -> Option<ApiKey> {
        let at = new.created_at;
        let id = {
            let c = self.c();
            let tx = c.unchecked_transaction().ok()?;
            let n = tx
                .execute(
                    "UPDATE api_keys SET ends_at = ?1 WHERE id = ?2 AND revoked_at IS NULL AND ends_at IS NULL AND (expires_at IS NULL OR expires_at > ?3)",
                    params![ends_at, old, at],
                )
                .ok()?;
            if n == 0 {
                return None;
            }
            let id = insert(&tx, new).ok()?;
            tx.commit().ok()?;
            id
        };
        self.api_key(&id)
    }

    pub fn revoke_api_key(&self, id: &str) -> bool {
        self.c().execute("UPDATE api_keys SET revoked_at = ?1 WHERE id = ?2 AND revoked_at IS NULL", params![now(), id]).is_ok_and(|n| n > 0)
    }

    /// Notes a key's use, at most once a minute.
    pub fn touch_api_key(&self, id: &str, at: i64, ip: Option<&str>) {
        let _ = self.c().execute(
            "UPDATE api_keys SET last_used_at = ?1, last_used_ip = ?2 WHERE id = ?3 AND (last_used_at IS NULL OR last_used_at < ?1 - 60000)",
            params![at, ip, id],
        );
    }

    /// Drops every key of the account: for erasure (ADR 0102).
    pub fn forget_api_keys(&self, user_id: &str) {
        let _ = self.c().execute("DELETE FROM api_keys WHERE user_id = ?", [user_id]);
    }

    #[cfg(test)]
    pub fn set_api_key_times(&self, id: &str, expires_at: Option<i64>, ends_at: Option<i64>, last_used_at: Option<i64>) {
        self.c().execute("UPDATE api_keys SET expires_at = ?1, ends_at = ?2, last_used_at = ?3 WHERE id = ?4", params![expires_at, ends_at, last_used_at, id]).unwrap();
    }
}
