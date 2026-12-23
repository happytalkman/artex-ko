"use client";

import * as React from "react";

import Link from "next/link";

import {
  Bug,
  CalendarClock,
  ClipboardCheck,
  Coins,
  FileUp,
  GitCompareArrows,
  GitPullRequestArrow,
  Grid3x3,
  KeyRound,
  LibraryBig,
  ListChecks,
  type LucideIcon,
  PackageSearch,
  Radar,
  Replace,
} from "lucide-react";
import { useTranslations } from "next-intl";

import { Badge } from "@/components/ui/badge";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { api } from "@/lib/api";
import type { Task } from "@/lib/types";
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

export function PageTitle({ icon: Icon, title, desc }: { icon: LucideIcon; title: string; desc: string }) {
  return (
    <div>
      <h1 className="flex items-center gap-2 font-semibold text-xl tracking-tight">
        <Icon className="size-5 text-muted-foreground" />
        {title}
      </h1>
      <p className="mt-1 text-muted-foreground text-sm">{desc}</p>
    </div>
  );
}

export function useTasks() {
  const [tasks, setTasks] = React.useState<Task[]>([]);
  React.useEffect(() => {
    api
      .tasks()
      .then((r) => setTasks(r.tasks))
      .catch(() => setTasks([]));
  }, []);
  return tasks;
}

// none 은 작업을 고르지 않는 선택지의 이름이며, 그 값은 빈 문자열이다.
export function TaskSelect({
  id,
  tasks,
  value,
  onChange,
  none,
  label,
}: {
  id?: string;
  tasks: Task[];
  value: string;
  onChange: (v: string) => void;
  none?: string;
  label: string;
}) {
  return (
    <Select value={value || (none ? "none" : "")} onValueChange={(v) => onChange(v === "none" ? "" : v)}>
      <SelectTrigger id={id} size="sm" className="w-64 max-w-full" aria-label={label}>
        <SelectValue placeholder={label} />
      </SelectTrigger>
      <SelectContent>
        {none && <SelectItem value="none">{none}</SelectItem>}
        {tasks.map((it) => (
          <SelectItem key={it.id} value={String(it.id)}>
            #{it.id} {it.name || it.description}
          </SelectItem>
        ))}
      </SelectContent>
    </Select>
  );
}

const SHORTCUTS = [
  { id: "remediation", icon: ListChecks },
  { id: "ci-gate", icon: GitPullRequestArrow },
  { id: "sla", icon: CalendarClock },
  { id: "scan-import", icon: FileUp },
  { id: "scan-compare", icon: GitCompareArrows },
  { id: "cve-intel", icon: Bug },
  { id: "standards", icon: Grid3x3 },
  { id: "guidance", icon: LibraryBig },
  { id: "sbom", icon: PackageSearch },
  { id: "kev-watch", icon: Radar },
  { id: "asset-changes", icon: Replace },
  { id: "wstg", icon: ClipboardCheck },
  { id: "llm-cost", icon: Coins },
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
