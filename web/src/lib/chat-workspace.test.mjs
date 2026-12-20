import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  draftStorageKey,
  filterChatConversations,
  formatConversationJson,
  formatConversationMarkdown,
  matchSlashCommands,
  safeExportFilename,
} from "./chat-workspace.ts";

const sampleConvs = [
  { id: 1, title: "API Auth Review", agent_key: "auto", running: true },
  { id: 2, title: "Subdomain Recon", agent_key: "recon", running: false },
  { id: 3, title: "", agent_key: "auto", running: false },
];

describe("filterChatConversations", () => {
  it("filters by agent, query, and running state", () => {
    assert.deepEqual(
      filterChatConversations(sampleConvs, { agentFilter: null, query: "", runningOnly: false }).map((c) => c.id),
      [1, 2, 3],
    );
    assert.deepEqual(
      filterChatConversations(sampleConvs, { agentFilter: "auto", query: "" }).map((c) => c.id),
      [1, 3],
    );
    assert.deepEqual(
      filterChatConversations(sampleConvs, { agentFilter: null, query: "recon" }).map((c) => c.id),
      [2],
    );
    assert.deepEqual(
      filterChatConversations(sampleConvs, { agentFilter: null, query: "#3" }).map((c) => c.id),
      [3],
    );
    assert.deepEqual(
      filterChatConversations(sampleConvs, { agentFilter: null, query: "", runningOnly: true }).map((c) => c.id),
      [1],
    );
  });
});

describe("matchSlashCommands", () => {
  it("matches leading slash prefixes and hides after space", () => {
    assert.ok(matchSlashCommands("/").length >= 5);
    assert.deepEqual(
      matchSlashCommands("/ex").map((c) => c.name),
      ["/export", "/export-json"],
    );
    assert.deepEqual(matchSlashCommands("/btw hello"), []);
    assert.deepEqual(matchSlashCommands("hello"), []);
  });

  it("restricts commands while running", () => {
    const runningNames = matchSlashCommands("/", true).map((c) => c.name);
    assert.ok(runningNames.includes("/btw"));
    assert.ok(runningNames.includes("/export"));
    assert.ok(!runningNames.includes("/scope"));
  });
});

describe("draftStorageKey", () => {
  it("returns distinct keys for draft vs existing conversation", () => {
    assert.equal(draftStorageKey(null), "apex.chat.draft:new");
    assert.equal(draftStorageKey(42), "apex.chat.draft:42");
  });
});

describe("conversation exports", () => {
  it("formats markdown and json with safe filenames", () => {
    const conv = { id: 7, title: "API Auth / Test!", agent_key: "auto", running: false };
    const msgs = [{ seq: 1, worker: "mainagent", ts: "2026-12-20T11:00:00Z", kind: "user", summary: "Check /login" }];
    const md = formatConversationMarkdown(conv, "Auto Agent", msgs);
    assert.ok(md.includes("# API Auth / Test!"));
    assert.ok(md.includes("Check /login"));
    const parsed = JSON.parse(formatConversationJson(conv, "Auto Agent", msgs));
    assert.equal(parsed.conversation.id, 7);
    assert.equal(parsed.conversation.agent_name, "Auto Agent");
    assert.equal(parsed.messages.length, 1);
    assert.equal(safeExportFilename(conv, "md"), "apex-chat-api-auth-test-7.md");
  });
});
