-- Copyright (c) 2026 octog Authors.
-- SPDX-License-Identifier: Apache-2.0

-- Committed transitions shrink this range. Resume by key to avoid skipping
-- rows with tied timestamps as an OFFSET would.
SELECT id, status, created_at, updated_at FROM tasks
WHERE status = 'running' AND (updated_at, created_at, id) > (?1, ?2, ?3)
  AND updated_at <= ?4
ORDER BY updated_at, created_at, id LIMIT ?5;
