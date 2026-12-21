//! The ordered log's tables, versioned on their own in `protocol_log_meta` rather than in
//! botd's `PRAGMA user_version`, so the log can sit in botd's database or a region's store
//! without taking a place in either one's migration list (ADR 0363).
//!
//! The rules the log promises are also checked by SQLite itself, so no code path, present
//! or future, can break them: a commit must take exactly the next sequence of its epoch
//! (`prev` linking to the one before), commits are never rewritten, a committed receipt
//! needs its commit in the same partition, a commit naming a command needs that command's
//! committed receipt at the same epoch and sequence by the end of the transaction, the head
//! moves only one committed step at a time, and only a pending receipt may change, once.

use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior};

const V1: &str = "
CREATE TABLE protocol_epochs (
  epoch TEXT PRIMARY KEY,
  server_id TEXT NOT NULL,
  account_id TEXT NOT NULL,
  started_at INTEGER NOT NULL,
  ended_at INTEGER,
  ended_reason TEXT CHECK (ended_reason IN ('access_changed', 'epoch_changed')),
  final_head INTEGER CHECK (final_head >= 0),
  CHECK ((ended_at IS NULL) = (ended_reason IS NULL)),
  CHECK ((ended_at IS NULL) = (final_head IS NULL))
) WITHOUT ROWID;
CREATE UNIQUE INDEX protocol_epochs_live ON protocol_epochs(server_id, account_id) WHERE ended_at IS NULL;

CREATE TABLE protocol_partitions (
  server_id TEXT NOT NULL,
  account_id TEXT NOT NULL,
  epoch TEXT NOT NULL REFERENCES protocol_epochs(epoch),
  head INTEGER NOT NULL CHECK (head >= 0),
  floor INTEGER NOT NULL CHECK (floor >= 0 AND floor <= head),
  PRIMARY KEY (server_id, account_id)
) WITHOUT ROWID;

CREATE TABLE protocol_receipts (
  server_id TEXT NOT NULL,
  account_id TEXT NOT NULL,
  command_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  digest TEXT NOT NULL,
  status INTEGER NOT NULL CHECK (status IN (200, 202, 409)),
  epoch TEXT,
  seq INTEGER,
  noop INTEGER NOT NULL DEFAULT 0 CHECK (noop IN (0, 1)),
  body TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  settled_at INTEGER,
  CHECK ((status = 200) = (seq IS NOT NULL)),
  CHECK ((epoch IS NULL) = (seq IS NULL)),
  CHECK (noop = 0 OR status = 200),
  PRIMARY KEY (server_id, account_id, command_id)
) WITHOUT ROWID;
CREATE UNIQUE INDEX protocol_receipts_commit ON protocol_receipts(server_id, account_id, command_id, epoch, seq);

CREATE TABLE protocol_events (
  epoch TEXT NOT NULL,
  seq INTEGER NOT NULL CHECK (seq >= 1),
  prev INTEGER NOT NULL,
  server_id TEXT NOT NULL,
  account_id TEXT NOT NULL,
  at INTEGER NOT NULL,
  command_id TEXT,
  changes TEXT NOT NULL,
  CHECK (prev = seq - 1),
  PRIMARY KEY (epoch, seq),
  FOREIGN KEY (server_id, account_id, command_id, epoch, seq)
    REFERENCES protocol_receipts(server_id, account_id, command_id, epoch, seq) DEFERRABLE INITIALLY DEFERRED
) WITHOUT ROWID;
CREATE UNIQUE INDEX protocol_events_command ON protocol_events(server_id, account_id, command_id) WHERE command_id IS NOT NULL;
CREATE INDEX protocol_events_scope ON protocol_events(server_id, account_id, epoch, seq);

CREATE TRIGGER protocol_events_next BEFORE INSERT ON protocol_events
WHEN NOT EXISTS (
  SELECT 1 FROM protocol_partitions p
  WHERE p.server_id = NEW.server_id AND p.account_id = NEW.account_id
    AND p.epoch = NEW.epoch AND p.head + 1 = NEW.seq
)
BEGIN SELECT RAISE(ABORT, 'protocol log: not the next sequence of the live epoch'); END;

CREATE TRIGGER protocol_events_settled BEFORE INSERT ON protocol_events
WHEN NEW.command_id IS NOT NULL AND EXISTS (
  SELECT 1 FROM protocol_receipts r
  WHERE r.server_id = NEW.server_id AND r.account_id = NEW.account_id AND r.command_id = NEW.command_id
    AND r.status <> 202
)
BEGIN SELECT RAISE(ABORT, 'protocol log: a decided command gets no new commit'); END;

CREATE TRIGGER protocol_events_final BEFORE UPDATE ON protocol_events
BEGIN SELECT RAISE(ABORT, 'protocol log: commits are never rewritten'); END;

CREATE TRIGGER protocol_partitions_start BEFORE INSERT ON protocol_partitions
WHEN NEW.head <> 0 OR NEW.floor <> 0 OR NOT EXISTS (
  SELECT 1 FROM protocol_epochs ep
  WHERE ep.epoch = NEW.epoch AND ep.server_id = NEW.server_id AND ep.account_id = NEW.account_id
    AND ep.ended_at IS NULL
)
BEGIN SELECT RAISE(ABORT, 'protocol log: a partition starts at 0 in its own live epoch'); END;

CREATE TRIGGER protocol_partitions_step BEFORE UPDATE ON protocol_partitions
WHEN NEW.server_id <> OLD.server_id OR NEW.account_id <> OLD.account_id
  OR (NEW.epoch = OLD.epoch AND (NEW.floor < OLD.floor OR (NEW.head <> OLD.head AND NOT (
    NEW.head = OLD.head + 1 AND EXISTS (
      SELECT 1 FROM protocol_events e
      WHERE e.epoch = NEW.epoch AND e.seq = NEW.head
        AND e.server_id = NEW.server_id AND e.account_id = NEW.account_id
    )
  ))))
  OR (NEW.epoch <> OLD.epoch AND (NEW.head <> 0 OR NEW.floor <> 0 OR NOT EXISTS (
    SELECT 1 FROM protocol_epochs ep
    WHERE ep.epoch = NEW.epoch AND ep.server_id = NEW.server_id AND ep.account_id = NEW.account_id
      AND ep.ended_at IS NULL
  )))
BEGIN SELECT RAISE(ABORT, 'protocol log: the head moves one committed step at a time'); END;

CREATE TRIGGER protocol_receipts_commit_insert AFTER INSERT ON protocol_receipts
WHEN NEW.status = 200 AND NEW.noop = 0 AND NOT EXISTS (
  SELECT 1 FROM protocol_events e
  WHERE e.epoch = NEW.epoch AND e.seq = NEW.seq AND e.command_id = NEW.command_id
    AND e.server_id = NEW.server_id AND e.account_id = NEW.account_id
)
BEGIN SELECT RAISE(ABORT, 'protocol log: receipt without its commit'); END;

CREATE TRIGGER protocol_receipts_commit_update AFTER UPDATE ON protocol_receipts
WHEN NEW.status = 200 AND NEW.noop = 0 AND NOT EXISTS (
  SELECT 1 FROM protocol_events e
  WHERE e.epoch = NEW.epoch AND e.seq = NEW.seq AND e.command_id = NEW.command_id
    AND e.server_id = NEW.server_id AND e.account_id = NEW.account_id
)
BEGIN SELECT RAISE(ABORT, 'protocol log: receipt without its commit'); END;

CREATE TRIGGER protocol_receipts_noop_insert AFTER INSERT ON protocol_receipts
WHEN NEW.noop = 1 AND EXISTS (
  SELECT 1 FROM protocol_events e
  WHERE e.server_id = NEW.server_id AND e.account_id = NEW.account_id AND e.command_id = NEW.command_id
)
BEGIN SELECT RAISE(ABORT, 'protocol log: a no-op command has no commit of its own'); END;

CREATE TRIGGER protocol_receipts_noop_update AFTER UPDATE ON protocol_receipts
WHEN NEW.noop = 1 AND EXISTS (
  SELECT 1 FROM protocol_events e
  WHERE e.server_id = NEW.server_id AND e.account_id = NEW.account_id AND e.command_id = NEW.command_id
)
BEGIN SELECT RAISE(ABORT, 'protocol log: a no-op command has no commit of its own'); END;

CREATE TRIGGER protocol_receipts_settle BEFORE UPDATE ON protocol_receipts
WHEN OLD.status <> 202 OR NEW.status = 202 OR NEW.digest <> OLD.digest OR NEW.kind <> OLD.kind
  OR NEW.command_id <> OLD.command_id OR NEW.server_id <> OLD.server_id OR NEW.account_id <> OLD.account_id
BEGIN SELECT RAISE(ABORT, 'protocol log: only a pending receipt settles, once'); END;
";

/// Cards and their review challenges (slice R10, ADR 0378). A card is the one place an
/// Approval is decided (Q8): it closes once, and its resolution never changes after.
const V2: &str = "
CREATE TABLE protocol_cards (
  server_id TEXT NOT NULL,
  account_id TEXT NOT NULL,
  card_id TEXT NOT NULL,
  approval_id TEXT NOT NULL UNIQUE,
  kind TEXT NOT NULL CHECK (kind IN ('approval', 'choice', 'handoff')),
  thread_id TEXT NOT NULL,
  bot_id TEXT NOT NULL,
  run_id TEXT,
  rev INTEGER NOT NULL CHECK (rev >= 1),
  state TEXT NOT NULL CHECK (state IN ('open', 'closed')),
  title TEXT NOT NULL,
  terms TEXT NOT NULL,
  options TEXT NOT NULL,
  digest TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  resolution TEXT,
  CHECK ((state = 'closed') = (resolution IS NOT NULL)),
  PRIMARY KEY (server_id, account_id, card_id)
) WITHOUT ROWID;
CREATE INDEX protocol_cards_open ON protocol_cards(server_id, account_id, state, created_at);

CREATE TRIGGER protocol_cards_closed BEFORE UPDATE ON protocol_cards
WHEN OLD.state = 'closed'
BEGIN SELECT RAISE(ABORT, 'protocol cards: a closed card never changes'); END;

CREATE TRIGGER protocol_cards_step BEFORE UPDATE ON protocol_cards
WHEN NEW.server_id <> OLD.server_id OR NEW.account_id <> OLD.account_id OR NEW.card_id <> OLD.card_id
  OR NEW.approval_id <> OLD.approval_id OR NEW.rev <> OLD.rev + 1
BEGIN SELECT RAISE(ABORT, 'protocol cards: a card keeps its identity and steps one revision'); END;

CREATE TABLE protocol_challenges (
  hash TEXT PRIMARY KEY,
  server_id TEXT NOT NULL,
  account_id TEXT NOT NULL,
  card_id TEXT NOT NULL,
  rev INTEGER NOT NULL,
  digest TEXT NOT NULL,
  holder TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  used_at INTEGER
) WITHOUT ROWID;
CREATE INDEX protocol_challenges_card ON protocol_challenges(server_id, account_id, card_id);

CREATE TRIGGER protocol_challenges_once BEFORE UPDATE ON protocol_challenges
WHEN OLD.used_at IS NOT NULL OR NEW.hash <> OLD.hash OR NEW.holder <> OLD.holder OR NEW.rev <> OLD.rev OR NEW.digest <> OLD.digest
BEGIN SELECT RAISE(ABORT, 'protocol cards: a challenge is used once'); END;
";

/// Each entry brings the schema from its index to the next version.
const MIGRATIONS: [&str; 2] = [V1, V2];

pub const VERSION: i64 = MIGRATIONS.len() as i64;

/// Creates or upgrades the log's tables. Safe to call on every start and from several
/// connections at once: the check and the upgrade run under one write lock.
pub fn install(c: &Connection) -> rusqlite::Result<()> {
    c.execute_batch("PRAGMA foreign_keys = ON;")?;
    let tx = Transaction::new_unchecked(c, TransactionBehavior::Immediate)?;
    tx.execute_batch("CREATE TABLE IF NOT EXISTS protocol_log_meta (key TEXT PRIMARY KEY, value INTEGER NOT NULL) WITHOUT ROWID;")?;
    let have: i64 = tx.query_row("SELECT value FROM protocol_log_meta WHERE key = 'schema'", [], |r| r.get(0)).optional()?.unwrap_or(0);
    if have > VERSION {
        return Err(rusqlite::Error::InvalidParameterName(format!("protocol log schema {have} is newer than this botd's {VERSION}")));
    }
    for step in MIGRATIONS.iter().skip(have as usize) {
        tx.execute_batch(step)?;
    }
    tx.execute("INSERT INTO protocol_log_meta (key, value) VALUES ('schema', ?1) ON CONFLICT (key) DO UPDATE SET value = excluded.value", [VERSION])?;
    tx.commit()
}

/// The installed schema version, or 0.
pub fn version(c: &Connection) -> rusqlite::Result<i64> {
    let has: bool = c.query_row("SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'protocol_log_meta')", [], |r| r.get(0))?;
    if !has {
        return Ok(0);
    }
    Ok(c.query_row("SELECT value FROM protocol_log_meta WHERE key = 'schema'", [], |r| r.get(0)).optional()?.unwrap_or(0))
}
