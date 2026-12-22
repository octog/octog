-- Phase 23-A governed tool-call identity (RFC 0006 section 2.5 item 4).
--
-- Operations started from the governed tool path record the Session that issued the call, in
-- addition to the existing Task/Attempt/tool/args_hash identity columns. Legacy rows keep the
-- empty default and no existing constraint changes.
ALTER TABLE operations ADD COLUMN session_id TEXT NOT NULL DEFAULT '';
