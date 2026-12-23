"use client";

import Link from "next/link";

import { GitPullRequestArrow, KeyRound, ListChecks } from "lucide-react";
import { useTranslations } from "next-intl";

import { Badge } from "@/components/ui/badge";
import { cn } from "@/lib/utils";

const SEVERITY_CLASS: Record<string, string> = {
  critical: "bg-red-600 text-white",
  high: "bg-red-500/15 text-red-700 dark:text-red-300",
  medium: "bg-amber-500/15 text-amber-700 dark:text-amber-300",
  low: "bg-sky-500/15 text-sky-700 dark:text-sky-300",
};

export function SeverityLabel({ severity }: { severity: string }) {
  const t = useTranslations("extension.severity");
  return (
    <Badge variant="secondary" className={cn(SEVERITY_CLASS[severity])}>
      {t.has(severity) ? t(severity) : severity || "-"}
    </Badge>
  );
}

const SHORTCUTS = [
  { id: "remediation", icon: ListChecks },
  { id: "ci-gate", icon: GitPullRequestArrow },
  { id: "api-tokens", icon: KeyRound },
];

// 작업 목록 아래 빈 공간에 놓는 확장 메뉴 바로가기.
export function ExtensionShortcuts() {
  const t = useTranslations("extension.shortcut");
  const nav = useTranslations("nav.item");
  return (
    <div className="mt-4 grid gap-4 md:grid-cols-3">
      {SHORTCUTS.map(({ id, icon: Icon }) => (
        <Link
          key={id}
          prefetch={false}
          href={`/extension/${id}`}
          className="flex items-start gap-3 rounded-xl border bg-card p-4 transition-colors hover:bg-accent"
        >
          <Icon className="mt-0.5 size-5 shrink-0 text-muted-foreground" />
          <span className="min-w-0">
            <span className="block font-medium text-sm">{nav(id)}</span>
            <span className="mt-1 block text-muted-foreground text-xs">{t(id)}</span>
          </span>
        </Link>
      ))}
    </div>
  );
}
