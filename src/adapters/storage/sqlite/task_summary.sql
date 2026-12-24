-- Copyright (c) 2026 octog Authors.
-- SPDX-License-Identifier: Apache-2.0

-- Counts and both identities must come from the same SQLite snapshot.
-- In (created_at, id) order the last running task wins. Among failures tied
-- on the latest update, the first task wins.
WITH totals AS (
    SELECT status, COUNT(*) AS n, MAX(updated_at) AS latest,
           MIN(typeof(id) = 'text' AND length(CAST(id AS BLOB)) <= 255
               AND typeof(created_at) = 'integer' AND created_at >= 0
               AND typeof(updated_at) = 'integer' AND updated_at >= 0) AS valid
    FROM tasks GROUP BY status LIMIT ?1
)
SELECT status, n, latest, valid,
    CASE status
        WHEN 'running' THEN (SELECT id FROM tasks WHERE status = 'running'
                             ORDER BY created_at DESC, id DESC LIMIT 1)
        WHEN 'failed' THEN (SELECT id FROM tasks WHERE status = 'failed'
                            AND updated_at = totals.latest ORDER BY created_at, id LIMIT 1)
    END
FROM totals;
