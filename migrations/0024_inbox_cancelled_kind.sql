-- Issue #136: a cancelled child is recorded with its own inbox kind so the parent wake
-- rule can distinguish it from a failure (RFC 0006 section 2.1 row 2 names failure only).
-- SQLite cannot alter a CHECK constraint in place, so the table is rebuilt and the
-- existing rows are carried over unchanged.
CREATE TABLE agent_inbox_wide (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    parent_task_id     TEXT NOT NULL REFERENCES tasks(id),
    key                TEXT NOT NULL CHECK (length(trim(key)) > 0),
    child_task_id      TEXT NOT NULL REFERENCES tasks(id),
    kind               TEXT NOT NULL CHECK (kind IN ('completed', 'failed', 'cancelled', 'needs_human_check', 'notice')),
    seq                INTEGER NOT NULL,
    consumed_at_millis INTEGER,
    created_at_millis  INTEGER NOT NULL,
    UNIQUE (parent_task_id, key)
);

INSERT INTO agent_inbox_wide
    (id, parent_task_id, key, child_task_id, kind, seq, consumed_at_millis, created_at_millis)
SELECT id, parent_task_id, key, child_task_id, kind, seq, consumed_at_millis, created_at_millis
FROM agent_inbox;

DROP TABLE agent_inbox;
ALTER TABLE agent_inbox_wide RENAME TO agent_inbox;

CREATE INDEX idx_agent_inbox_unconsumed ON agent_inbox(parent_task_id, consumed_at_millis, seq);
