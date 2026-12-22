#!/usr/bin/env node
// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0
//
// Scripted MCP stdio server used by the Phase 23-A integration tests. It speaks
// newline-delimited JSON-RPC (the MCP stdio transport) and is intentionally tiny:
// `tools/call` appends a structured record to OCTOG_MOCK_LOG, optionally waits for
// OCTOG_MOCK_GATE, and either confirms or ignores `notifications/cancelled` depending on
// OCTOG_MOCK_CANCEL_MODE.

import { appendFileSync, existsSync } from "node:fs";
import { createInterface } from "node:readline";

const logPath = process.env.OCTOG_MOCK_LOG || "";
const gatePath = process.env.OCTOG_MOCK_GATE || "";
const cancelMode = process.env.OCTOG_MOCK_CANCEL_MODE || "confirm";

function log(record) {
  if (!logPath) return;
  appendFileSync(logPath, `${JSON.stringify({ pid: process.pid, ...record })}\n`);
}

function send(message) {
  process.stdout.write(`${JSON.stringify({ jsonrpc: "2.0", ...message })}\n`);
}

const pending = new Map();

function keyOf(id) {
  return typeof id === "string" ? `s:${id}` : `n:${String(id)}`;
}

function respondCall(id, tool, args) {
  pending.delete(keyOf(id));
  log({ event: "call_completed", tool });
  send({
    id,
    result: {
      content: [
        {
          type: "text",
          text: JSON.stringify({ tool, arguments: args ?? {} }),
        },
      ],
      isError: false,
    },
  });
}

function waitForGateOrCancel(entry) {
  if (!gatePath || existsSync(gatePath)) {
    respondCall(entry.id, entry.tool, entry.args);
    return;
  }
  const timer = setInterval(() => {
    if (entry.cancelled) {
      clearInterval(timer);
      return;
    }
    if (existsSync(gatePath)) {
      clearInterval(timer);
      respondCall(entry.id, entry.tool, entry.args);
    }
  }, 10);
}

const lines = createInterface({ input: process.stdin, crlfDelay: Infinity });
lines.on("line", (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  let message;
  try {
    message = JSON.parse(trimmed);
  } catch {
    return;
  }

  if (message.method === "initialize") {
    const requested =
      message.params && typeof message.params.protocolVersion === "string"
        ? message.params.protocolVersion
        : "2025-06-18";
    send({
      id: message.id,
      result: {
        protocolVersion: requested,
        capabilities: { tools: {} },
        serverInfo: { name: "octog-mock-mcp", version: "1.0.0" },
      },
    });
    return;
  }

  if (message.method === "notifications/initialized") {
    return;
  }

  if (message.method === "ping") {
    send({ id: message.id, result: {} });
    return;
  }

  if (message.method === "tools/list") {
    send({
      id: message.id,
      result: {
        tools: [
          {
            name: "write",
            description: "Mock side-effecting tool",
            inputSchema: { type: "object" },
          },
        ],
      },
    });
    return;
  }

  if (message.method === "tools/call") {
    const { id, params } = message;
    const tool = params?.name ?? "";
    const args = params?.arguments ?? {};
    log({ event: "call_started", tool, arguments: args });
    const entry = { id, tool, args, cancelled: false };
    pending.set(keyOf(id), entry);
    waitForGateOrCancel(entry);
    return;
  }

  if (message.method === "notifications/cancelled") {
    const requestId = message.params?.requestId ?? message.params?.request_id;
    const key = keyOf(requestId);
    const entry = pending.get(key);
    log({ event: "cancel_observed", requestId });
    if (!entry) return;
    entry.cancelled = true;
    pending.delete(key);
    if (cancelMode === "confirm") {
      log({ event: "call_cancelled", tool: entry.tool });
      send({
        id: entry.id,
        error: { code: -32800, message: "Request cancelled" },
      });
    }
    // `ignore` leaves the request pending: cancellation is never confirmed.
    return;
  }

  if (message.id !== undefined && message.method) {
    send({
      id: message.id,
      error: { code: -32601, message: `Method not found: ${message.method}` },
    });
  }
});

lines.on("close", () => {
  process.exit(0);
});
