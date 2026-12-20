"use client";

import { t } from "@/i18n";
import type { ChatSlashCommand } from "@/lib/chat-workspace";
import { cn } from "@/lib/utils";

export function SlashCommandMenu({
  commands,
  activeIndex,
  onSelect,
}: {
  commands: ChatSlashCommand[];
  activeIndex: number;
  onSelect: (cmd: ChatSlashCommand) => void;
}) {
  if (commands.length === 0) return null;

  return (
    <div
      role="listbox"
      className="bg-popover text-popover-foreground absolute right-3 bottom-full left-3 z-20 mb-1.5 overflow-hidden rounded-md border shadow-md"
    >
      <div className="max-h-56 overflow-y-auto p-1">
        {commands.map((cmd, idx) => (
          <button
            key={cmd.name}
            type="button"
            role="option"
            aria-selected={idx === activeIndex}
            className={cn(
              "flex w-full items-center justify-between gap-3 rounded-sm px-2.5 py-1.5 text-left text-xs transition-colors",
              idx === activeIndex ? "bg-accent text-accent-foreground" : "hover:bg-accent/60",
            )}
            onMouseDown={(e) => {
              // Keep textarea focus when picking a command with the mouse.
              e.preventDefault();
              onSelect(cmd);
            }}
          >
            <span className="font-mono font-medium">{cmd.label}</span>
            <span className="text-muted-foreground min-w-0 flex-1 truncate text-[11px]">{t(cmd.description)}</span>
          </button>
        ))}
      </div>
    </div>
  );
}
