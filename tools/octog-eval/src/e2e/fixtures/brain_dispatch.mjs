// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0
//
// Scripted ACP brain of the `child-provider-binding` case (octog/octog#156 E-01 / E-02).
// This is NOT a real bridge: it speaks the same ACP subset as the fake ACP executable the
// other cases use (handshake, manifest, brain tool mount relay), and on the first
// `session/prompt` it dispatches exactly one child through octog's brain tool relay
// (`tools/call sys_session_send`) and ends the turn. The child it dispatches runs on the
// REAL pinned Codex bridge, which is the subject of the case.
//
// It is written in Node because the real bridge is launched through the real `npx` router,
// and the router starts the brain from the same Node runtime; the fixture is started with
// `--control <dir>` like the fake ACP executable and writes the same control files
// (`wire.log`, `relay.log`, `pids/<pid>`, `brain.log`). It never reads or writes a credential:
// `brain.log` holds the relay answer of the dispatch (child task id, engine id, quota) and no
// environment value.
import { spawn } from "node:child_process";
import { appendFileSync, readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { createInterface } from "node:readline";

const args = process.argv.slice(2);
const ci = args.indexOf("--control");
const control = ci >= 0 ? args[ci + 1] : null;
if (!control) { process.stderr.write("brain: --control required\n"); process.exit(2); }
mkdirSync(`${control}/pids`, { recursive: true });
writeFileSync(`${control}/pids/${process.pid}`, "");
const artifactDigest = (() => { try { return readFileSync(`${control}/artifact_digest`, "utf8").trim(); } catch { return ""; } })();
// A token the case generated and the shim was started with; it is embedded in the child
// prompt so the shim can prove the prompt reached it. Never logged here.
const canary = (() => { try { return readFileSync(`${control}/canary`, "utf8").trim(); } catch { return ""; } })();
const wire = (line) => appendFileSync(`${control}/wire.log`, line + "\n");
const relayLog = (line) => appendFileSync(`${control}/relay.log`, line + "\n");
const brainLog = (line) => appendFileSync(`${control}/brain.log`, JSON.stringify({ ts: Date.now(), ...line }) + "\n");

let launchDigest = "";
let sessionId = "";
let relay = null; // { stdin, callId, pending: Map<id, fn>, nextId }
let prompted = false;

function send(msg) { process.stdout.write(JSON.stringify(msg) + "\n"); }
function reply(id, result) { send({ jsonrpc: "2.0", id, result }); }
function manifest() {
  const empty = { complete: [] };
  return { version: "1", bridge_id: "acp:claude-code", bridge_version: "0.117.1", artifact_digest: artifactDigest, launch_digest: launchDigest,
    sources: { native: { complete: [{ name: "fake-bridge-tool", effect: "process" }] }, lazy: empty, mcp: empty, plugin: empty, delegation: empty } };
}

async function startRelay(servers) {
  for (const server of servers ?? []) {
    if (typeof server.command !== "string") { relayLog(`${server.name}: not a stdio server entry`); continue; }
    const env = Object.fromEntries((server.env ?? []).map((p) => [p.name, p.value ?? ""]));
    const child = spawn(server.command, server.args ?? [], { env, stdio: ["pipe", "pipe", "ignore"] });
    writeFileSync(`${control}/pids/${child.pid}`, "");
    const rl = createInterface({ input: child.stdout });
    const pending = new Map();
    let nextId = 1;
    const call = (method, params) => new Promise((resolve) => {
      const id = nextId++;
      pending.set(id, resolve);
      child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
    });
    rl.on("line", (line) => {
      let msg; try { msg = JSON.parse(line); } catch { return; }
      if (pending.has(msg.id)) { const r = pending.get(msg.id); pending.delete(msg.id); r(msg); }
    });
    const init = await call("initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "octog-e2e-brain", version: "0" } });
    if (!init?.result) { relayLog(`${server.name}: initialize refused: ${JSON.stringify(init).slice(0, 200)}`); continue; }
    const listed = await call("tools/list", {});
    const tools = (listed?.result?.tools ?? []).map((t) => t.name).join(",");
    relayLog(`${server.name}: tools/list answered [${tools}]`);
    relay = { name: server.name, call };
  }
}

async function onPrompt(id, params) {
  if (prompted) { reply(id, { stopReason: "end_turn" }); return; }
  prompted = true;
  if (!relay) {
    brainLog({ event: "no_relay" });
    send({ jsonrpc: "2.0", method: "session/update", params: { sessionId: params.sessionId, update: { sessionUpdate: "agent_message_chunk", content: { type: "text", text: "no relay" } } } });
    reply(id, { stopReason: "end_turn" });
    return;
  }
  // One child dispatch, purpose `explore`: the request is covered by the `implement`
  // standing authorization the case declares (a read-only grant denies the write-class tool).
  const message = canary ? `Reply with the single word OK. ${canary}` : "Reply with the single word OK.";
  const result = await relay.call("tools/call", { name: "sys_session_send", arguments: { agent: "worker", title: "child-provider-binding", message, purpose: "explore" } });
  brainLog({ event: "sys_session_send_result", ok: Boolean(result?.result), error: result?.error ? JSON.stringify(result.error).slice(0, 300) : null, isError: result?.result?.isError ?? null, content_types: (result?.result?.content ?? []).map((c) => c.type), content_preview: (result?.result?.content ?? []).map((c) => (c.text ?? "").slice(0, 200)) });
  send({ jsonrpc: "2.0", method: "session/update", params: { sessionId: params.sessionId, update: { sessionUpdate: "agent_message_chunk", content: { type: "text", text: "dispatched" } } } });
  reply(id, { stopReason: "end_turn" });
}

const stdin = createInterface({ input: process.stdin });
stdin.on("line", (line) => {
  wire(line);
  let msg; try { msg = JSON.parse(line); } catch { return; }
  if (msg.id === undefined) return; // notifications
  switch (msg.method) {
    case "initialize":
      reply(msg.id, { protocolVersion: 1, agentCapabilities: { loadSession: false, promptCapabilities: {}, mcpCapabilities: {}, sessionCapabilities: {}, auth: { status: {} } }, authMethods: [{ id: "api-key", name: "Synthetic test key", description: "Accepts any value." }] });
      break;
    case "authenticate": reply(msg.id, {}); break;
    case "auth/status": reply(msg.id, { state: "authenticated" }); break;
    case "session/new": {
      sessionId = `fake-session-${Date.now()}`;
      launchDigest = msg.params?._meta?.octog?.launchDigest ?? "";
      startRelay(msg.params?.mcpServers).then(() => reply(msg.id, { sessionId }));
      break;
    }
    case "session/set_mode": reply(msg.id, { _meta: { octog: manifest() } }); break;
    case "session/prompt": onPrompt(msg.id, msg.params ?? {}); break;
    default: send({ jsonrpc: "2.0", id: msg.id, error: { code: -32601, message: `method not found: ${msg.method}` } });
  }
});
