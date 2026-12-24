-- Copyright (c) 2026 octog Authors.
-- SPDX-License-Identifier: Apache-2.0

-- Each committed Running -> Failed transition removes its row from this
-- range before the next page is read. Resume strictly after the last original
-- key so rows tied on timestamps are neither repeated nor skipped.
SELECT id, status, created_at, updated_at FROM tasks
WHERE status = 'running' AND (updated_at, created_at, id) > (?1, ?2, ?3)
  AND updated_at <= ?4
ORDER BY updated_at, created_at, id LIMIT ?5;
