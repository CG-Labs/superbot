//! People's own passwords and the one-time email links around them (ADR 0353): an
//! Argon2id hash per account, whether a self-made account still has to verify its email
//! or wait for an admin, and verify and reset tokens kept only as their SHA-256.

use super::{now, user_row, Db, User, UserError};
use crate::rbac::Role;
use rusqlite::{params, Connection, OptionalExtension};

/// What botd keeps about an account's own sign-in, apart from the `users` row.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PasswordAccount {
    /// A PHC string (`$argon2id$...`). None: no password, only codes or SSO.
    pub hash: Option<String>,
    pub set_at: Option<i64>,
    /// Made by sign-up and its email not verified yet: it can't sign in.
    pub unverified: bool,
    pub verified_at: Option<i64>,
    /// Made by sign-up and waiting for an admin: the user row is `disabled` until then.
    pub pending: bool,
}

/// What confirming an email did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Confirmed {
    /// Nothing left to do: the account is on, or an admin decides as before.
    Done,
    /// No seat was free: it waits for an admin.
    Waiting,
}

/// What a verify or reset token is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenPurpose {
    Verify,
    Reset,
}

impl TokenPurpose {
    pub fn as_str(self) -> &'static str {
        match self {
            TokenPurpose::Verify => "verify",
            TokenPurpose::Reset => "reset",
        }
    }
}

pub(super) fn migrate(c: &Connection) -> rusqlite::Result<()> {
    c.execute_batch(
        "CREATE TABLE IF NOT EXISTS user_passwords (
            user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
            hash TEXT,
            set_at INTEGER,
            unverified INTEGER NOT NULL DEFAULT 0,
            verified_at INTEGER,
            pending INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS account_tokens (
            token_hash TEXT PRIMARY KEY,
            user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            purpose TEXT NOT NULL CHECK (purpose IN ('verify', 'reset')),
            email TEXT,
            created_by TEXT,
            created_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS account_tokens_user ON account_tokens(user_id, purpose);",
    )
}

impl Db {
    pub fn password_account(&self, user_id: &str) -> PasswordAccount {
        self.c()
            .query_row("SELECT hash, set_at, unverified, verified_at, pending FROM user_passwords WHERE user_id = ?", [user_id], |r| {
                Ok(PasswordAccount { hash: r.get(0)?, set_at: r.get(1)?, unverified: r.get(2)?, verified_at: r.get(3)?, pending: r.get(4)? })
            })
            .optional()
            .ok()
            .flatten()
            .unwrap_or_default()
    }

    /// Replaces the hash only if it is still `old`: false if the password changed meanwhile.
    pub fn replace_password(&self, user_id: &str, old: &str, hash: &str) -> bool {
        self.c().execute("UPDATE user_passwords SET hash = ?3, set_at = ?4 WHERE user_id = ?1 AND hash = ?2", params![user_id, old, hash, now()]).is_ok_and(|n| n == 1)
    }

    /// Sets a first password only if the account still has none: false if one came meanwhile.
    pub fn add_first_password(&self, user_id: &str, hash: &str) -> bool {
        self.c()
            .execute(
                "INSERT INTO user_passwords (user_id, hash, set_at)
                 SELECT ?1, ?2, ?3 WHERE EXISTS (SELECT 1 FROM users WHERE id = ?1 AND erased_at IS NULL)
                 ON CONFLICT(user_id) DO UPDATE SET hash = ?2, set_at = ?3 WHERE user_passwords.hash IS NULL",
                params![user_id, hash, now()],
            )
            .is_ok_and(|n| n == 1)
    }

    /// A self-made account: the user row, its password and what it still has to do, in one
    /// go. A `pending` or `unverified` one is off and takes no seat until an admin turns it
    /// on or its email is confirmed, so addresses nobody owns can't fill the seats.
    pub fn create_signup(&self, email: &str, name: &str, role: Role, hash: Option<&str>, unverified: bool, pending: bool) -> Result<User, UserError> {
        let id = format!("u{}", crate::short_id());
        let cap = if pending || unverified { None } else { self.seat_cap() };
        let c = self.c();
        let tx = c.unchecked_transaction().map_err(|e| UserError::Db(e.to_string()))?;
        if !Self::seat_free(&tx, cap) {
            return Err(UserError::NoSeat);
        }
        Self::insert_user(&tx, &id, Some(email), name, role).map_err(|e| if super::constraint(&e) { UserError::EmailTaken } else { UserError::Db(e.to_string()) })?;
        let at = now();
        let res = (|| {
            if pending || unverified {
                tx.execute("UPDATE users SET status = 'disabled' WHERE id = ?", [&id])?;
            }
            tx.execute(
                "INSERT INTO user_passwords (user_id, hash, set_at, unverified, pending) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![id, hash, hash.map(|_| at), unverified, pending],
            )?;
            tx.commit()
        })();
        res.map_err(|e| UserError::Db(e.to_string()))?;
        drop(c);
        self.user(&id).ok_or_else(|| UserError::Db("user not saved".into()))
    }

    /// SSO sign-up under ACCOUNT_SIGNUP (ADR 0353): a user and their first identity. `pending`
    /// accounts wait off for an admin, without taking a seat until then.
    pub fn create_sso_signup(&self, email: Option<&str>, name: &str, role: Role, i: &super::NewIdentity, pending: bool) -> Result<User, super::JitError> {
        use super::JitError;
        let id = format!("u{}", crate::short_id());
        let cap = if pending { None } else { self.seat_cap() };
        {
            let c = self.c();
            let tx = c.unchecked_transaction().map_err(|_| JitError::Database)?;
            if !Self::seat_free(&tx, cap) {
                return Err(JitError::NoSeat);
            }
            Self::insert_user(&tx, &id, email, name, role).map_err(|e| if super::constraint(&e) { JitError::EmailTaken } else { JitError::Database })?;
            Self::insert_identity(&tx, &id, i).map_err(|e| if super::constraint(&e) { JitError::IdentityTaken } else { JitError::Database })?;
            let res = (|| {
                if pending {
                    tx.execute("UPDATE users SET status = 'disabled' WHERE id = ?", [&id])?;
                    tx.execute("INSERT INTO user_passwords (user_id, hash, set_at, unverified, pending) VALUES (?1, NULL, NULL, 0, 1)", params![id])?;
                }
                tx.commit()
            })();
            res.map_err(|_| JitError::Database)?;
        }
        self.user(&id).ok_or(JitError::Database)
    }

    /// The account's email is proven. One still unverified turns on if a seat is free, else
    /// waits for an admin.
    pub fn confirm_email(&self, user_id: &str) -> Confirmed {
        let cap = self.seat_cap();
        let c = self.c();
        let Ok(tx) = c.unchecked_transaction() else { return Confirmed::Done };
        let waits: bool = tx.query_row("SELECT unverified = 1 AND pending = 0 FROM user_passwords WHERE user_id = ?", [user_id], |r| r.get(0)).unwrap_or(false);
        let at = now();
        let _ = tx.execute("UPDATE user_passwords SET unverified = 0, verified_at = ? WHERE user_id = ?", params![at, user_id]);
        let out = if !waits {
            Confirmed::Done
        } else if Self::seat_free(&tx, cap) {
            let _ = tx.execute("UPDATE users SET status = 'active', updated_at = ? WHERE id = ? AND status = 'disabled' AND erased_at IS NULL", params![at, user_id]);
            Confirmed::Done
        } else {
            let _ = tx.execute("UPDATE user_passwords SET pending = 1 WHERE user_id = ?", [user_id]);
            Confirmed::Waiting
        };
        if tx.commit().is_err() {
            return Confirmed::Done;
        }
        out
    }

    /// An admin turned the account on: it no longer waits.
    pub fn clear_pending(&self, user_id: &str) {
        let _ = self.c().execute("UPDATE user_passwords SET pending = 0 WHERE user_id = ?", [user_id]);
    }

    /// The account was turned off on purpose: it no longer waits for its email or for an
    /// admin, so a verify link opened later can't turn it back on.
    pub(super) fn disabled_in(c: &Connection, user_id: &str) -> rusqlite::Result<()> {
        c.execute("UPDATE user_passwords SET unverified = 0, pending = 0 WHERE user_id = ?", [user_id])?;
        c.execute("DELETE FROM account_tokens WHERE user_id = ? AND purpose = 'verify'", [user_id])?;
        Ok(())
    }

    /// Saves a new token for `user_id`, ending any earlier one for the same purpose.
    pub fn add_account_token(&self, token_hash: &str, user_id: &str, purpose: TokenPurpose, email: Option<&str>, created_by: Option<&str>, ttl_ms: i64) -> i64 {
        let at = now();
        let expires = at + ttl_ms;
        let c = self.c();
        let _ = c.execute("DELETE FROM account_tokens WHERE user_id = ? AND purpose = ?", params![user_id, purpose.as_str()]);
        let _ = c.execute(
            "INSERT INTO account_tokens (token_hash, user_id, purpose, email, created_by, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            params![token_hash, user_id, purpose.as_str(), email, created_by, at, expires],
        );
        expires
    }

    /// Takes a live token: it is gone after this, used or not. The user it was for, and the
    /// email it was sent to.
    pub fn take_account_token(&self, token_hash: &str, purpose: TokenPurpose, at: i64) -> Option<(User, Option<String>)> {
        self.account_token(token_hash, purpose, at, true)
    }

    /// Like `take_account_token`, but leaves the token in place.
    pub fn peek_account_token(&self, token_hash: &str, purpose: TokenPurpose, at: i64) -> Option<(User, Option<String>)> {
        self.account_token(token_hash, purpose, at, false)
    }

    fn account_token(&self, token_hash: &str, purpose: TokenPurpose, at: i64, take: bool) -> Option<(User, Option<String>)> {
        let c = self.c();
        let sql = if take {
            "DELETE FROM account_tokens WHERE token_hash = ? AND purpose = ? RETURNING user_id, email, expires_at"
        } else {
            "SELECT user_id, email, expires_at FROM account_tokens WHERE token_hash = ? AND purpose = ?"
        };
        let row: Option<(String, Option<String>, i64)> =
            c.query_row(sql, params![token_hash, purpose.as_str()], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).optional().ok().flatten();
        let (user_id, email, _) = row.filter(|(_, _, e)| *e > at)?;
        let u = c.query_row("SELECT * FROM users WHERE id = ?", [&user_id], user_row).optional().ok().flatten()?;
        (!u.service && u.erased_at.is_none()).then_some((u, email))
    }

    /// Uses a live reset token of `user_id` and sets `hash`, in one go, ending the account's
    /// other tokens: false if the token was used, replaced or expired meanwhile.
    pub fn use_reset_token(&self, token_hash: &str, user_id: &str, hash: &str, at: i64) -> bool {
        let c = self.c();
        let Ok(tx) = c.unchecked_transaction() else { return false };
        let used = tx
            .execute("DELETE FROM account_tokens WHERE token_hash = ? AND purpose = 'reset' AND user_id = ? AND expires_at > ?", params![token_hash, user_id, at])
            .is_ok_and(|n| n == 1);
        if !used {
            return false;
        }
        let res = (|| {
            tx.execute(
                "INSERT INTO user_passwords (user_id, hash, set_at) VALUES (?1, ?2, ?3)
                 ON CONFLICT(user_id) DO UPDATE SET hash = ?2, set_at = ?3",
                params![user_id, hash, now()],
            )?;
            tx.execute("DELETE FROM account_tokens WHERE user_id = ?", [user_id])?;
            tx.commit()
        })();
        res.is_ok()
    }

    /// Drops the account's tokens for `purpose`: once its password changes.
    pub fn forget_account_tokens_for(&self, user_id: &str, purpose: TokenPurpose) {
        let _ = self.c().execute("DELETE FROM account_tokens WHERE user_id = ? AND purpose = ?", params![user_id, purpose.as_str()]);
    }

    /// Ends the account's password, tokens and sign-up state: for erasure (ADR 0102).
    pub fn forget_password_account(&self, user_id: &str) {
        let c = self.c();
        let _ = c.execute("DELETE FROM account_tokens WHERE user_id = ?", [user_id]);
        let _ = c.execute("DELETE FROM user_passwords WHERE user_id = ?", [user_id]);
    }

    /// Accounts made by sign-up that wait for an admin to turn them on.
    pub fn pending_accounts(&self) -> Vec<String> {
        let c = self.c();
        let Ok(mut s) = c.prepare("SELECT p.user_id FROM user_passwords p JOIN users u ON u.id = p.user_id WHERE p.pending = 1 AND u.erased_at IS NULL") else {
            return Vec::new();
        };
        s.query_map([], |r| r.get::<_, String>(0)).map(|rows| rows.filter_map(Result::ok).collect()).unwrap_or_default()
    }

    /// Active admins with an email, for "an account is waiting" notices.
    pub fn admin_emails(&self) -> Vec<String> {
        let c = self.c();
        let Ok(mut s) = c.prepare("SELECT email FROM users WHERE role = 'admin' AND status = 'active' AND kind = 'person' AND email IS NOT NULL AND erased_at IS NULL") else {
            return Vec::new();
        };
        s.query_map([], |r| r.get::<_, String>(0)).map(|rows| rows.filter_map(Result::ok).collect()).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::super::{temp_path, UserPatch};
    use super::*;

    fn db(tag: &str) -> Db {
        Db::open(&temp_path(tag).join("app.sqlite")).unwrap()
    }

    #[test]
    fn password_writes_lose_to_a_change_made_meanwhile() {
        let db = db("pw-cas");
        let u = db.create_user(None, Some("ada@example.com"), "Ada", Role::Member).unwrap();
        assert!(db.add_first_password(&u.id, "h1"));
        assert!(!db.add_first_password(&u.id, "h2"), "a first password only goes where there is none");
        assert!(db.replace_password(&u.id, "h1", "h3"));
        assert!(!db.replace_password(&u.id, "h1", "h4"), "a change checked against the old hash loses");
        assert_eq!(db.password_account(&u.id).hash.as_deref(), Some("h3"));
    }

    #[test]
    fn a_reset_token_is_spent_only_with_the_new_password_and_once() {
        let db = db("pw-reset");
        let u = db.create_user(None, Some("ada@example.com"), "Ada", Role::Member).unwrap();
        db.add_account_token("t", &u.id, TokenPurpose::Reset, None, None, 60_000);
        let at = now();
        assert!(db.peek_account_token("t", TokenPurpose::Reset, at).is_some());
        assert!(db.peek_account_token("t", TokenPurpose::Reset, at).is_some(), "looking doesn't spend it");
        assert!(!db.use_reset_token("t", "someone-else", "h0", at));
        assert!(db.use_reset_token("t", &u.id, "h1", at));
        assert!(!db.use_reset_token("t", &u.id, "h2", at), "once");
        assert!(db.peek_account_token("t", TokenPurpose::Reset, at).is_none());
        assert_eq!(db.password_account(&u.id).hash.as_deref(), Some("h1"));
        db.add_account_token("late", &u.id, TokenPurpose::Reset, None, None, 60_000);
        assert!(!db.use_reset_token("late", &u.id, "h3", at + 120_000), "expired");
    }

    #[test]
    fn a_disabled_signup_stays_off_when_its_email_is_confirmed() {
        let db = db("pw-disabled");
        let u = db.create_signup("ada@example.com", "Ada", Role::Member, Some("h"), true, false).unwrap();
        db.add_account_token("v", &u.id, TokenPurpose::Verify, Some("ada@example.com"), None, 60_000);
        db.update_user(&u.id, UserPatch { status: Some("disabled"), ..Default::default() }).unwrap();
        assert!(db.take_account_token("v", TokenPurpose::Verify, now()).is_none(), "its verify link ends");
        assert_eq!(db.confirm_email(&u.id), Confirmed::Done);
        assert!(!db.user(&u.id).unwrap().active());
        let p = db.password_account(&u.id);
        assert!(!p.unverified && !p.pending, "neither unverified nor pending");
    }
}
