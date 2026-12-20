"use client";

import Link from "next/link";
import { DownloadIcon, ExternalLinkIcon, FileJsonIcon, FileTextIcon, ZapIcon } from "lucide-react";

import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { t } from "@/i18n";

export function ChatExportMenu({
  onExportMarkdown,
  onExportJson,
  disabled,
}: {
  onExportMarkdown: () => void;
  onExportJson: () => void;
  disabled?: boolean;
}) {
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button size="sm" variant="ghost" className="h-7 gap-1 px-2 text-xs" disabled={disabled}>
          <DownloadIcon className="size-3.5" />
          <span className="hidden sm:inline">{t("Export")}</span>
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="w-52">
        <DropdownMenuItem onClick={onExportMarkdown}>
          <FileTextIcon className="size-4" />
          {t("Export Markdown (.md)")}
        </DropdownMenuItem>
        <DropdownMenuItem onClick={onExportJson}>
          <FileJsonIcon className="size-4" />
          {t("Export JSON (.json)")}
        </DropdownMenuItem>
        <DropdownMenuSeparator />
        <DropdownMenuItem asChild>
          <Link href="/lite">
            <ZapIcon className="size-4" />
            {t("Open APEX Lite")}
          </Link>
        </DropdownMenuItem>
        <DropdownMenuItem asChild>
          <Link href="/function/findings">
            <ExternalLinkIcon className="size-4" />
            {t("View findings")}
          </Link>
        </DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
  );
}
