"use client";

import * as React from "react";

import { ListChecks, Loader2Icon } from "lucide-react";
import { useTranslations } from "next-intl";
import { toast } from "sonner";

import { CopyButton } from "@/components/copy-button";
import { SeverityLabel } from "@/components/extension-ui";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Sheet, SheetContent, SheetDescription, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import {
  extensionApi,
  type GuidanceNote,
  type RemediationItem,
  type RemediationState,
  type Tier,
} from "@/lib/extension-api";
import type { Task } from "@/lib/types";
import { cn } from "@/lib/utils";

const STATES: RemediationState[] = ["todo", "doing", "verify", "done"];
const TIERS: Tier[] = ["T1", "T2", "T3", "T4"];
const FACTORS = ["confidence", "likelihood", "impact", "reach"] as const;
const TIER_CLASS: Record<Tier, string> = {
  T1: "bg-red-600 text-white",
  T2: "bg-amber-500/20 text-amber-700 dark:text-amber-300",
  T3: "bg-sky-500/15 text-sky-700 dark:text-sky-300",
  T4: "",
};

function today() {
  const d = new Date();
  return new Date(d.getTime() - d.getTimezoneOffset() * 60_000).toISOString().slice(0, 10);
}

export default function RemediationPage() {
  const t = useTranslations("extension");
  const [items, setItems] = React.useState<RemediationItem[] | null>(null);
  const [error, setError] = React.useState("");
  const [tasks, setTasks] = React.useState<Task[]>([]);
  const [task, setTask] = React.useState("all");
  const [showClosed, setShowClosed] = React.useState(false);
  const [draft, setDraft] = React.useState<RemediationItem | null>(null);
  const [saving, setSaving] = React.useState(false);
  const [notes, setNotes] = React.useState<GuidanceNote[]>([]);

  React.useEffect(() => {
    api
      .tasks()
      .then((r) => setTasks(r.tasks))
      .catch(() => setTasks([]));
    extensionApi
      .guidance()
      .then(setNotes)
      .catch(() => setNotes([]));
  }, []);

  React.useEffect(() => {
    let alive = true;
    extensionApi
      .remediations(task === "all" ? undefined : task)
      .then((r) => {
        if (!alive) return;
        setItems(r);
        setError("");
      })
      .catch((e: Error) => alive && setError(e.message));
    return () => {
      alive = false;
    };
  }, [task]);

  const isClosed = (it: RemediationItem) => it.open_count === 0;
  const visible = (items ?? []).filter((it) => showClosed || !isClosed(it));

  const guidance = (it: RemediationItem) => t(`guidance.${it.category}`);
  const teamNotes = (it: RemediationItem) => {
    const text = `${it.vulnclass} ${it.members.map((m) => m.name).join(" ")}`.toLowerCase();
    return notes.filter((n) => text.includes(n.keyword));
  };

  const asMarkdown = (it: RemediationItem) =>
    [
      `# ${it.title}`,
      "",
      `- ${t("board.priority")}: ${t(`tier.${it.tier}`)} (${it.score})`,
      `- ${t("board.target")}: ${it.target || "-"}`,
      `- ${t("board.assignee")}: ${it.assignee || "-"}`,
      `- ${t("board.due")}: ${it.due_on || "-"}`,
      "",
      `## ${t("board.howToFix")}`,
      guidance(it),
      ...teamNotes(it).flatMap((n) => ["", `### ${n.title}`, n.body]),
      "",
      `## ${t("board.findings")}`,
      ...it.members.map((m) => `- #${m.id} ${m.name} (${m.severity})`),
    ].join("\n");

  async function save() {
    if (!draft) return;
    setSaving(true);
    try {
      const { key, state, assignee, due_on, note } = draft;
      await extensionApi.saveRemediation({ key, state, assignee, due_on, note });
      setItems((list) => (list ?? []).map((it) => (it.key === key ? draft : it)));
      setDraft(null);
      toast.success(t("board.saved"));
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="flex flex-col gap-4">
      <div>
        <h1 className="flex items-center gap-2 font-semibold text-xl tracking-tight">
          <ListChecks className="size-5 text-muted-foreground" />
          {t("board.title")}
        </h1>
        <p className="mt-1 text-muted-foreground text-sm">{t("board.desc")}</p>
      </div>

      <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
        {TIERS.map((tier) => (
          <Card key={tier} className="gap-1 p-4">
            <span className="text-muted-foreground text-xs">{t(`tier.${tier}`)}</span>
            <span className="font-semibold text-2xl tabular-nums">
              {(items ?? []).filter((it) => it.tier === tier && !isClosed(it)).length}
            </span>
          </Card>
        ))}
      </div>

      <div className="flex flex-wrap items-center gap-4">
        <Select value={task} onValueChange={setTask}>
          <SelectTrigger size="sm" className="w-64" aria-label={t("board.task")}>
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">{t("board.allTasks")}</SelectItem>
            {tasks.map((it) => (
              <SelectItem key={it.id} value={String(it.id)}>
                #{it.id} {it.name || it.description}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Label className="flex items-center gap-2 font-normal text-sm">
          <Switch checked={showClosed} onCheckedChange={setShowClosed} />
          {t("board.showClosed")}
        </Label>
      </div>

      <Card className="overflow-x-auto py-0">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t("board.priority")}</TableHead>
              <TableHead>{t("board.fix")}</TableHead>
              <TableHead>{t("board.severity")}</TableHead>
              <TableHead className="text-right">{t("board.open")}</TableHead>
              <TableHead>{t("board.state")}</TableHead>
              <TableHead>{t("board.assignee")}</TableHead>
              <TableHead>{t("board.due")}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {visible.length === 0 ? (
              <TableRow>
                <TableCell colSpan={7} className="py-12 text-center text-muted-foreground text-sm">
                  {error || (items ? t("board.empty") : <Loader2Icon className="mx-auto size-5 animate-spin" />)}
                </TableCell>
              </TableRow>
            ) : (
              visible.map((it) => (
                <TableRow key={it.key}>
                  <TableCell>
                    <Badge variant="secondary" className={cn(TIER_CLASS[it.tier])}>
                      {t(`tier.${it.tier}`)}
                    </Badge>
                    <span className="ml-2 text-muted-foreground text-xs tabular-nums">{it.score}</span>
                  </TableCell>
                  <TableCell className="max-w-96">
                    <button
                      type="button"
                      className="block max-w-full truncate text-left font-medium hover:underline"
                      onClick={() => setDraft(it)}
                    >
                      {it.title}
                    </button>
                    <span className="block truncate text-muted-foreground text-xs">{it.target || it.vulnclass}</span>
                  </TableCell>
                  <TableCell>
                    <SeverityLabel severity={it.severity} />
                  </TableCell>
                  <TableCell className="text-right tabular-nums">
                    {it.open_count}/{it.members.length}
                  </TableCell>
                  <TableCell>
                    {t(`state.${it.state}`)}
                    {it.state === "done" && !isClosed(it) && (
                      <span className="block text-amber-700 text-xs dark:text-amber-300">{t("board.stillOpen")}</span>
                    )}
                  </TableCell>
                  <TableCell>{it.assignee || "-"}</TableCell>
                  <TableCell
                    className={cn(
                      "tabular-nums",
                      it.due_on && it.due_on < today() && it.state !== "done" && "text-red-600 dark:text-red-400",
                    )}
                  >
                    {it.due_on || "-"}
                  </TableCell>
                </TableRow>
              ))
            )}
          </TableBody>
        </Table>
      </Card>

      <Sheet open={draft !== null} onOpenChange={(open) => !open && setDraft(null)}>
        <SheetContent className="w-full overflow-y-auto sm:max-w-xl">
          {draft && (
            <>
              <SheetHeader>
                <SheetTitle>{draft.title}</SheetTitle>
                <SheetDescription>{draft.target || draft.vulnclass}</SheetDescription>
              </SheetHeader>
              <div className="flex flex-col gap-5 px-4">
                <section>
                  <h2 className="font-medium text-sm">{t("board.whyRank")}</h2>
                  {draft.kev && <p className="mt-1 text-red-700 text-sm dark:text-red-300">{t("board.kev")}</p>}
                  <dl className="mt-2 grid grid-cols-2 gap-2 sm:grid-cols-4">
                    {FACTORS.map((k) => (
                      <div key={k} className="rounded-md border p-2">
                        <dt className="text-muted-foreground text-xs">{t(`factor.${k}`)}</dt>
                        <dd className="font-medium tabular-nums">{Math.round(draft.factors[k] * 100)}%</dd>
                      </div>
                    ))}
                  </dl>
                </section>
                <section>
                  <h2 className="font-medium text-sm">{t("board.howToFix")}</h2>
                  <p className="mt-1 text-sm">{guidance(draft)}</p>
                  {teamNotes(draft).map((n) => (
                    <div key={n.id} className="mt-3 rounded-md border p-3">
                      <h3 className="font-medium text-sm">{n.title}</h3>
                      <p className="mt-1 whitespace-pre-wrap break-words text-sm">{n.body}</p>
                    </div>
                  ))}
                </section>
                <section>
                  <h2 className="font-medium text-sm">{t("board.findings")}</h2>
                  <ul className="mt-2 flex flex-col gap-1.5">
                    {draft.members.map((m) => (
                      <li key={m.id} className={cn("flex items-center gap-2 text-sm", !m.open && "opacity-60")}>
                        <span className="text-muted-foreground tabular-nums">#{m.id}</span>
                        <span className="min-w-0 flex-1 truncate">{m.name}</span>
                        <SeverityLabel severity={m.severity} />
                        <span className="text-muted-foreground text-xs">
                          {m.open ? t("board.isOpen") : t("board.isClosed")}
                        </span>
                      </li>
                    ))}
                  </ul>
                  <p className="mt-2 text-muted-foreground text-xs">{t("board.closeHint")}</p>
                </section>
                <section className="grid gap-4 sm:grid-cols-2">
                  <div className="grid gap-2">
                    <Label htmlFor="rem-state">{t("board.state")}</Label>
                    <Select
                      value={draft.state}
                      onValueChange={(v) => setDraft({ ...draft, state: v as RemediationState })}
                    >
                      <SelectTrigger id="rem-state" className="w-full">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        {STATES.map((s) => (
                          <SelectItem key={s} value={s}>
                            {t(`state.${s}`)}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>
                  <div className="grid gap-2">
                    <Label htmlFor="rem-due">{t("board.due")}</Label>
                    <Input
                      id="rem-due"
                      type="date"
                      value={draft.due_on}
                      onChange={(e) => setDraft({ ...draft, due_on: e.target.value })}
                    />
                  </div>
                  <div className="grid gap-2 sm:col-span-2">
                    <Label htmlFor="rem-assignee">{t("board.assignee")}</Label>
                    <Input
                      id="rem-assignee"
                      maxLength={100}
                      value={draft.assignee}
                      onChange={(e) => setDraft({ ...draft, assignee: e.target.value })}
                    />
                  </div>
                  <div className="grid gap-2 sm:col-span-2">
                    <Label htmlFor="rem-note">{t("board.note")}</Label>
                    <Textarea
                      id="rem-note"
                      maxLength={2000}
                      value={draft.note}
                      onChange={(e) => setDraft({ ...draft, note: e.target.value })}
                    />
                  </div>
                </section>
              </div>
              <SheetFooter className="flex-row justify-end gap-2">
                <CopyButton text={asMarkdown(draft)} label={t("board.copy")} size="default" />
                <Button onClick={() => void save()} disabled={saving}>
                  {t("board.save")}
                </Button>
              </SheetFooter>
            </>
          )}
        </SheetContent>
      </Sheet>
    </div>
  );
}
