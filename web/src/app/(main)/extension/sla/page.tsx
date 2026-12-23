"use client";

import * as React from "react";

import Link from "next/link";

import { CalendarClock, Loader2Icon } from "lucide-react";
import { useTranslations } from "next-intl";
import { toast } from "sonner";

import { PageTitle, SeverityLabel } from "@/components/extension-ui";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { extensionApi, type RemediationItem, type SlaDays } from "@/lib/extension-api";
import { cn } from "@/lib/utils";

const SEVERITIES = ["critical", "high", "medium", "low"] as const;
const DAY = 86_400_000;
const SOON_DAYS = 7;

// 날짜는 하루 단위로만 비교한다(로컬 자정 기준).
const startOfDay = (d: Date) => new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime();

// 보드에 적은 기한이 우선이고, 없으면 미해결 취약점 가운데 가장 이른 기한이다.
function dueAt(it: RemediationItem, days: SlaDays): number | null {
  if (it.due_on) {
    const [y, m, d] = it.due_on.split("-").map(Number);
    return new Date(y, m - 1, d).getTime();
  }
  const dates = it.members
    .filter((m) => m.open && m.severity in days)
    .map((m) => {
      const d = new Date(m.created_at);
      return new Date(d.getFullYear(), d.getMonth(), d.getDate() + days[m.severity as keyof SlaDays]).getTime();
    });
  return dates.length ? Math.min(...dates) : null;
}

export default function SlaPage() {
  const t = useTranslations("extension.sla");
  const sev = useTranslations("extension.severity");
  const [items, setItems] = React.useState<RemediationItem[] | null>(null);
  const [days, setDays] = React.useState<SlaDays | null>(null);
  const [draft, setDraft] = React.useState<SlaDays | null>(null);
  const [error, setError] = React.useState("");
  const [saving, setSaving] = React.useState(false);

  React.useEffect(() => {
    Promise.all([extensionApi.remediations(), extensionApi.sla()])
      .then(([r, d]) => {
        setItems(r);
        setDays(d);
        setDraft(d);
      })
      .catch((e: Error) => setError(e.message));
  }, []);

  async function save(v: SlaDays) {
    setSaving(true);
    try {
      setDays(await extensionApi.saveSla(v));
      toast.success(t("saved"));
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setSaving(false);
    }
  }

  const now = startOfDay(new Date());
  const rows = (days ? (items ?? []) : [])
    .filter((it) => it.open_count > 0)
    .flatMap((it) => {
      const due = days && dueAt(it, days);
      return due == null ? [] : [{ it, due: new Date(due), left: Math.round((due - now) / DAY) }];
    })
    .sort((a, b) => a.left - b.left);
  const cards = {
    overdue: rows.filter((r) => r.left < 0).length,
    soon: rows.filter((r) => r.left >= 0 && r.left <= SOON_DAYS).length,
    ontrack: rows.filter((r) => r.left > SOON_DAYS).length,
  };

  return (
    <div className="flex flex-col gap-4">
      <PageTitle icon={CalendarClock} title={t("title")} desc={t("desc")} />
      {draft && (
        <Card className="p-4">
          <form
            className="flex flex-wrap items-end gap-4"
            onSubmit={(e) => {
              e.preventDefault();
              void save(draft);
            }}
          >
            {SEVERITIES.map((s) => (
              <div key={s} className="grid gap-2">
                <Label htmlFor={`sla-${s}`}>{t("daysFor", { severity: sev(s) })}</Label>
                <Input
                  id={`sla-${s}`}
                  className="w-28"
                  type="number"
                  required
                  min={1}
                  max={3650}
                  value={draft[s] || ""}
                  onChange={(e) => setDraft({ ...draft, [s]: Number(e.target.value) })}
                />
              </div>
            ))}
            <Button type="submit" disabled={saving}>
              {t("save")}
            </Button>
          </form>
        </Card>
      )}
      <div className="grid grid-cols-3 gap-3">
        {(["overdue", "soon", "ontrack"] as const).map((k) => (
          <Card key={k} className="gap-1 p-4">
            <span className="text-muted-foreground text-xs">{t(k)}</span>
            <span
              className={cn(
                "font-semibold text-2xl tabular-nums",
                k === "overdue" && cards.overdue > 0 && "text-red-600 dark:text-red-400",
              )}
            >
              {cards[k]}
            </span>
          </Card>
        ))}
      </div>
      <Card className="overflow-x-auto py-0">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t("due")}</TableHead>
              <TableHead>{t("fix")}</TableHead>
              <TableHead>{t("severity")}</TableHead>
              <TableHead>{t("assignee")}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {rows.length === 0 ? (
              <TableRow>
                <TableCell colSpan={4} className="py-12 text-center text-muted-foreground text-sm">
                  {error || (items ? t("empty") : <Loader2Icon className="mx-auto size-5 animate-spin" />)}
                </TableCell>
              </TableRow>
            ) : (
              rows.map(({ it, due, left }) => (
                <TableRow key={it.key}>
                  <TableCell className={cn("tabular-nums", left < 0 && "text-red-600 dark:text-red-400")}>
                    {left < 0 ? t("late", { count: -left }) : t("left", { count: left })}
                    <span className="block text-muted-foreground text-xs">
                      {due.toLocaleDateString("sv-SE")} · {t(it.due_on ? "manual" : "policy")}
                    </span>
                  </TableCell>
                  <TableCell className="max-w-96">
                    <Link
                      prefetch={false}
                      href="/extension/remediation"
                      className="block truncate font-medium hover:underline"
                    >
                      {it.title}
                    </Link>
                    <span className="block truncate text-muted-foreground text-xs">{it.target || it.vulnclass}</span>
                  </TableCell>
                  <TableCell>
                    <SeverityLabel severity={it.severity} />
                  </TableCell>
                  <TableCell>{it.assignee || "-"}</TableCell>
                </TableRow>
              ))
            )}
          </TableBody>
        </Table>
      </Card>
      <p className="text-muted-foreground text-xs">{t("note")}</p>
    </div>
  );
}
