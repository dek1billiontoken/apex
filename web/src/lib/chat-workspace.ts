import type { Activity, Conversation } from "./types";

export interface ChatSlashCommand {
  name: string;
  label: string;
  description: string;
  /** Text placed into the composer when selected, or null if handled as an immediate action. */
  template: string | null;
  action?: "export-md" | "export-json";
  /** Whether the command can run while an agent turn is currently streaming. */
  allowWhileRunning?: boolean;
}

export const CHAT_SLASH_COMMANDS: ChatSlashCommand[] = [
  {
    name: "/btw",
    label: "/btw",
    description: "Ask a side question without interrupting the active run",
    template: "/btw ",
    allowWhileRunning: true,
  },
  {
    name: "/scope",
    label: "/scope",
    description: "Review active target scope and authorization boundaries",
    template: "Summarize the current target scope, allowed hosts, and any out-of-scope boundaries.",
  },
  {
    name: "/finding",
    label: "/finding",
    description: "Draft a structured security finding summary from this chat",
    template:
      "Summarize confirmed findings from this conversation with severity, affected endpoint, evidence, and remediation.",
  },
  {
    name: "/summarize",
    label: "/summarize",
    description: "Recap key observations, evidence, and next steps",
    template: "Summarize the key observations, verified evidence, and recommended next steps so far.",
  },
  {
    name: "/export",
    label: "/export",
    description: "Download this conversation transcript as Markdown",
    template: null,
    action: "export-md",
    allowWhileRunning: true,
  },
  {
    name: "/export-json",
    label: "/export-json",
    description: "Download this conversation transcript as JSON",
    template: null,
    action: "export-json",
    allowWhileRunning: true,
  },
];

export function matchSlashCommands(input: string, running = false): ChatSlashCommand[] {
  if (!input.startsWith("/")) return [];
  // Stop showing the picker once the user starts typing arguments after a space.
  if (input.includes(" ") || input.includes("\n")) return [];
  const prefix = input.toLowerCase();
  return CHAT_SLASH_COMMANDS.filter((cmd) => {
    if (running && !cmd.allowWhileRunning) return false;
    return cmd.name.startsWith(prefix);
  });
}

export function filterChatConversations(
  conversations: Conversation[],
  options: {
    agentFilter: string | null;
    query: string;
    runningOnly?: boolean;
  },
): Conversation[] {
  const q = options.query.trim().toLowerCase();
  return conversations.filter((c) => {
    if (options.agentFilter !== null && c.agent_key !== options.agentFilter) return false;
    if (options.runningOnly && !c.running) return false;
    if (!q) return true;
    const title = (c.title || "").toLowerCase();
    const agentKey = (c.agent_key || "").toLowerCase();
    const idStr = `#${c.id}`;
    return title.includes(q) || agentKey.includes(q) || idStr.includes(q) || String(c.id) === q;
  });
}

export function draftStorageKey(conversationId: number | null): string {
  return conversationId === null ? "apex.chat.draft:new" : `apex.chat.draft:${conversationId}`;
}

function activityRoleLabel(a: Activity): string {
  const raw = (a.kind || a.worker || "event").toString();
  return raw.charAt(0).toUpperCase() + raw.slice(1);
}

function activityText(a: Activity): string {
  const parts: string[] = [];
  if (a.summary?.trim()) parts.push(a.summary.trim());
  if (a.detail?.trim() && a.detail.trim() !== a.summary?.trim()) parts.push(a.detail.trim());
  return parts.join("\n\n");
}

export function formatConversationMarkdown(
  conv: Conversation,
  agentName: string,
  messages: Activity[],
): string {
  const title = conv.title?.trim() || `Conversation #${conv.id}`;
  const lines: string[] = [
    `# ${title}`,
    "",
    `- **ID**: \`#${conv.id}\``,
    `- **Agent**: ${agentName} (\`${conv.agent_key}\`)`,
    `- **Exported**: ${new Date().toISOString()}`,
    `- **Messages**: ${messages.length}`,
    "",
    "---",
    "",
  ];

  for (const m of messages) {
    const label = activityRoleLabel(m);
    const body = activityText(m);
    const tsPart = m.ts ? ` _(${m.ts})_` : "";
    lines.push(`### ${label}${tsPart}`);
    if (body) {
      lines.push("", body);
    } else if (m.kind) {
      lines.push("", `\`[${m.kind}]\``);
    }
    lines.push("");
  }
  return lines.join("\n");
}

export function formatConversationJson(
  conv: Conversation,
  agentName: string,
  messages: Activity[],
): string {
  return JSON.stringify(
    {
      exported_at: new Date().toISOString(),
      conversation: {
        id: conv.id,
        title: conv.title,
        agent_key: conv.agent_key,
        agent_name: agentName,
        running: conv.running,
      },
      messages,
    },
    null,
    2,
  );
}

export function safeExportFilename(conv: Conversation, ext: "md" | "json"): string {
  const base = (conv.title || `conversation-${conv.id}`)
    .toLowerCase()
    .replace(/[^a-z0-9-_]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 48);
  return `apex-chat-${base || conv.id}-${conv.id}.${ext}`;
}
