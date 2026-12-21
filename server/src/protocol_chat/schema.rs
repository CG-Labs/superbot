//! Chat's tables, versioned under `chat` in the ordered log's `protocol_log_meta` (ADR 0363),
//! so they install beside the log without a place in botd's migration list.
//!
//! SQLite holds the rules a reply's text depends on, whatever code path writes it: a chunk
//! lands only on a streaming reply of its own generation, exactly at the reply's UTF-8 byte
//! length, a closed reply never streams again, and a committed message never changes thread,
//! role or author. A Draft belongs to a member of its thread and only moves to newer
//! revisions, so a stale save can never bring back a revision a send consumed.

use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior};

const V1: &str = "
CREATE TABLE protocol_chat_threads (
  id TEXT PRIMARY KEY,
  bot_id TEXT NOT NULL,
  title TEXT NOT NULL,
  rev INTEGER NOT NULL CHECK (rev >= 1),
  shared INTEGER NOT NULL CHECK (shared IN (0, 1)),
  created_at INTEGER NOT NULL
) WITHOUT ROWID;

CREATE TABLE protocol_chat_members (
  thread_id TEXT NOT NULL REFERENCES protocol_chat_threads(id),
  account_id TEXT NOT NULL,
  PRIMARY KEY (thread_id, account_id)
) WITHOUT ROWID;
CREATE INDEX protocol_chat_members_account ON protocol_chat_members(account_id, thread_id);

CREATE TABLE protocol_chat_messages (
  id TEXT PRIMARY KEY,
  thread_id TEXT NOT NULL REFERENCES protocol_chat_threads(id),
  bot_id TEXT NOT NULL,
  rev INTEGER NOT NULL CHECK (rev >= 1),
  role TEXT NOT NULL CHECK (role IN ('user', 'bot')),
  author_id TEXT,
  state TEXT NOT NULL CHECK (state IN ('final', 'cancelled', 'failed', 'interrupted')),
  text TEXT NOT NULL,
  run_id TEXT,
  reply_id TEXT,
  created_at INTEGER NOT NULL,
  CHECK ((role = 'user') = (author_id IS NOT NULL))
) WITHOUT ROWID;
CREATE INDEX protocol_chat_messages_thread ON protocol_chat_messages(thread_id);

CREATE TABLE protocol_chat_message_seqs (
  account_id TEXT NOT NULL,
  message_id TEXT NOT NULL REFERENCES protocol_chat_messages(id),
  epoch TEXT NOT NULL,
  seq INTEGER NOT NULL CHECK (seq >= 1),
  -- The message's change in that commit, which orders messages of one commit.
  pos INTEGER NOT NULL CHECK (pos >= 0),
  PRIMARY KEY (account_id, message_id)
) WITHOUT ROWID;

CREATE TABLE protocol_chat_drafts (
  account_id TEXT NOT NULL,
  thread_id TEXT NOT NULL REFERENCES protocol_chat_threads(id),
  rev INTEGER NOT NULL CHECK (rev >= 1),
  text TEXT NOT NULL,
  sent_rev INTEGER,
  sent_message_id TEXT,
  updated_at INTEGER NOT NULL,
  CHECK ((sent_rev IS NULL) = (sent_message_id IS NULL)),
  CHECK (sent_rev IS NULL OR sent_rev < rev),
  PRIMARY KEY (account_id, thread_id)
) WITHOUT ROWID;

CREATE TABLE protocol_chat_runs (
  id TEXT PRIMARY KEY,
  job_id TEXT NOT NULL,
  thread_id TEXT NOT NULL REFERENCES protocol_chat_threads(id),
  bot_id TEXT NOT NULL,
  attempt INTEGER NOT NULL CHECK (attempt >= 1),
  rev INTEGER NOT NULL CHECK (rev >= 1),
  state TEXT NOT NULL CHECK (state IN ('queued', 'running', 'waiting', 'succeeded', 'failed', 'cancelled', 'interrupted')),
  waiting_reason TEXT,
  started_at INTEGER,
  ended_at INTEGER,
  created_at INTEGER NOT NULL
);
CREATE INDEX protocol_chat_runs_thread ON protocol_chat_runs(thread_id);

CREATE TABLE protocol_chat_steps (
  id TEXT PRIMARY KEY,
  run_id TEXT NOT NULL REFERENCES protocol_chat_runs(id),
  parent_id TEXT,
  tool TEXT NOT NULL,
  title TEXT NOT NULL,
  rev INTEGER NOT NULL CHECK (rev >= 1),
  state TEXT NOT NULL CHECK (state IN ('running', 'waiting', 'succeeded', 'failed', 'cancelled')),
  detail TEXT
);
CREATE INDEX protocol_chat_steps_run ON protocol_chat_steps(run_id);

CREATE TABLE protocol_chat_replies (
  id TEXT PRIMARY KEY,
  run_id TEXT NOT NULL REFERENCES protocol_chat_runs(id),
  thread_id TEXT NOT NULL REFERENCES protocol_chat_threads(id),
  generation INTEGER NOT NULL CHECK (generation >= 1),
  state TEXT NOT NULL CHECK (state IN ('streaming', 'closed')),
  text TEXT NOT NULL,
  outcome TEXT CHECK (outcome IN ('final', 'cancelled', 'failed', 'interrupted')),
  message_id TEXT,
  CHECK ((state = 'closed') = (outcome IS NOT NULL)),
  CHECK (state = 'streaming' OR text = '')
);
CREATE INDEX protocol_chat_replies_thread ON protocol_chat_replies(thread_id, state);

CREATE TABLE protocol_chat_chunks (
  reply_id TEXT NOT NULL REFERENCES protocol_chat_replies(id),
  generation INTEGER NOT NULL,
  pos INTEGER NOT NULL CHECK (pos >= 0),
  text TEXT NOT NULL CHECK (length(CAST(text AS BLOB)) >= 1),
  PRIMARY KEY (reply_id, generation, pos)
) WITHOUT ROWID;

CREATE TRIGGER protocol_chat_chunks_append BEFORE INSERT ON protocol_chat_chunks
WHEN NOT EXISTS (
  SELECT 1 FROM protocol_chat_replies r
  WHERE r.id = NEW.reply_id AND r.state = 'streaming' AND r.generation = NEW.generation
    AND length(CAST(r.text AS BLOB)) = NEW.pos
)
BEGIN SELECT RAISE(ABORT, 'protocol chat: a chunk lands at the end of a streaming reply'); END;

CREATE TRIGGER protocol_chat_chunks_final BEFORE UPDATE ON protocol_chat_chunks
BEGIN SELECT RAISE(ABORT, 'protocol chat: chunks are never rewritten'); END;

CREATE TRIGGER protocol_chat_replies_closed BEFORE UPDATE ON protocol_chat_replies
WHEN OLD.state = 'closed' OR NEW.generation <> OLD.generation OR NEW.run_id <> OLD.run_id OR NEW.thread_id <> OLD.thread_id
BEGIN SELECT RAISE(ABORT, 'protocol chat: a closed reply stays closed'); END;

CREATE TRIGGER protocol_chat_messages_identity BEFORE UPDATE ON protocol_chat_messages
WHEN NEW.thread_id <> OLD.thread_id OR NEW.role <> OLD.role OR NEW.author_id IS NOT OLD.author_id OR NEW.rev <= OLD.rev
BEGIN SELECT RAISE(ABORT, 'protocol chat: a message keeps its identity and only moves to newer revisions'); END;
";

/// Drafts (ADR 0381): the commit that set each revision, so an unchanged save can name it,
/// and the rules a Draft keeps whatever code path writes it.
const V2: &str = "
ALTER TABLE protocol_chat_drafts ADD COLUMN epoch TEXT;
ALTER TABLE protocol_chat_drafts ADD COLUMN at_seq INTEGER;

CREATE TRIGGER protocol_chat_drafts_member BEFORE INSERT ON protocol_chat_drafts
WHEN NOT EXISTS (
  SELECT 1 FROM protocol_chat_members m WHERE m.thread_id = NEW.thread_id AND m.account_id = NEW.account_id
)
BEGIN SELECT RAISE(ABORT, 'protocol chat: a Draft is a thread member''s own'); END;

CREATE TRIGGER protocol_chat_drafts_forward BEFORE UPDATE ON protocol_chat_drafts
WHEN NEW.rev <= OLD.rev OR NEW.account_id <> OLD.account_id OR NEW.thread_id <> OLD.thread_id
BEGIN SELECT RAISE(ABORT, 'protocol chat: a Draft only moves to newer revisions'); END;
";

/// Citations (ADR 0385): a message's links to exact source messages, the contract's
/// `Citation`s as a JSON array, or NULL for none. And the message a Run answers, so a Bot
/// that reads it later reads exactly that one.
const V3: &str = "
ALTER TABLE protocol_chat_messages ADD COLUMN citations TEXT;
ALTER TABLE protocol_chat_runs ADD COLUMN message_id TEXT;
";

const MIGRATIONS: [&str; 3] = [V1, V2, V3];

pub const VERSION: i64 = MIGRATIONS.len() as i64;

/// Creates or upgrades chat's tables, under one write lock.
pub fn install(c: &Connection) -> rusqlite::Result<()> {
    let tx = Transaction::new_unchecked(c, TransactionBehavior::Immediate)?;
    tx.execute_batch("CREATE TABLE IF NOT EXISTS protocol_log_meta (key TEXT PRIMARY KEY, value INTEGER NOT NULL) WITHOUT ROWID;")?;
    let have: i64 = tx
        .query_row(
            "SELECT value FROM protocol_log_meta WHERE key = 'chat'",
            [],
            |r| r.get(0),
        )
        .optional()?
        .unwrap_or(0);
    if have > VERSION {
        return Err(rusqlite::Error::InvalidParameterName(format!(
            "protocol chat schema {have} is newer than this botd's {VERSION}"
        )));
    }
    for step in MIGRATIONS.iter().skip(have as usize) {
        tx.execute_batch(step)?;
    }
    tx.execute("INSERT INTO protocol_log_meta (key, value) VALUES ('chat', ?1) ON CONFLICT (key) DO UPDATE SET value = excluded.value", [VERSION])?;
    tx.commit()
}
