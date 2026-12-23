"use client";

import * as React from "react";

import { Bot, ClipboardCheck, Loader2Icon } from "lucide-react";
import { useTranslations } from "next-intl";
import { toast } from "sonner";

import { CopyButton } from "@/components/copy-button";
import { PageTitle, TaskSelect, useTasks } from "@/components/extension-ui";
import { Card } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { extensionApi, type WstgItem, type WstgStatus } from "@/lib/extension-api";
import { cn } from "@/lib/utils";

const STATUSES: WstgStatus[] = ["", "pass", "fail", "na"];
const STATUS_CLASS: Record<WstgStatus, string> = {
  "": "",
  pass: "text-emerald-700 dark:text-emerald-300",
  fail: "text-red-700 dark:text-red-300",
  na: "text-muted-foreground",
};
const group = (id: string) => id.split("-")[1];

export default function WstgPage() {
  const t = useTranslations("extension.wstg");
  const tasks = useTasks();
  const [picked, setPicked] = React.useState("");
  const [items, setItems] = React.useState<WstgItem[] | null>(null);
  const [error, setError] = React.useState("");
  const [onlyOpen, setOnlyOpen] = React.useState(false);
  const task = picked || (tasks[0] ? String(tasks[0].id) : "");

  React.useEffect(() => {
    setItems(null);
    setError("");
    if (!task) return;
    let alive = true;
    extensionApi
      .wstg(task)
      .then((r) => alive && setItems(r))
      .catch((e: Error) => alive && setError(e.message));
    return () => {
      alive = false;
    };
  }, [task]);

  async function save(it: WstgItem, patch: Partial<WstgItem>) {
    const next = { ...it, ...patch };
    const put = (v: WstgItem) => setItems((list) => (list ?? []).map((o) => (o.id === it.id ? v : o)));
    put(next);
    try {
      await extensionApi.saveWstg({ task, id: it.id, status: next.status, note: next.note });
    } catch (e) {
      put(it);
      toast.error((e as Error).message);
    }
  }

  const label = (s: WstgStatus) => t(`status.${s || "open"}`);
  const all = items ?? [];
  const groups = [...new Set(all.map((it) => group(it.id)))];
  const done = all.filter((it) => it.status !== "").length;
  const markdown = [
    `# OWASP WSTG · #${task}`,
    "",
    ...all.map((it) => `- ${it.id} ${it.title}: ${label(it.status)}${it.note ? ` (${it.note})` : ""}`),
  ].join("\n");

  return (
    <div className="flex flex-col gap-4">
      <PageTitle icon={ClipboardCheck} title={t("title")} desc={t("desc")} />
      <div className="flex flex-wrap items-center gap-4">
        <TaskSelect id="wstg-task" tasks={tasks} value={task} onChange={setPicked} label={t("task")} />
        <Label className="flex items-center gap-2 font-normal text-sm">
          <Switch checked={onlyOpen} onCheckedChange={setOnlyOpen} />
          {t("onlyOpen")}
        </Label>
        {items && <CopyButton text={markdown} label={t("copy")} />}
      </div>
      {error && <p className="text-red-700 text-sm dark:text-red-300">{error}</p>}
      {task && !items && !error && <Loader2Icon className="mx-auto my-12 size-5 animate-spin" />}
      {!task && <p className="text-muted-foreground text-sm">{t("noTasks")}</p>}
      {items && (
        <>
          <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
            {STATUSES.map((s) => (
              <Card key={s || "open"} className="gap-1 p-4">
                <span className="text-muted-foreground text-xs">{label(s)}</span>
                <span className={cn("font-semibold text-2xl tabular-nums", STATUS_CLASS[s])}>
                  {all.filter((it) => it.status === s).length}
                </span>
              </Card>
            ))}
          </div>
          <p className="text-muted-foreground text-xs">
            {t("progress", { done, total: all.length })} {t("agentHint")}
          </p>
          {groups.map((g) => {
            const rows = all.filter((it) => group(it.id) === g && (!onlyOpen || it.status === ""));
            if (rows.length === 0) return null;
            return (
              <Card key={g} className="gap-2 p-4">
                <h2 className="font-medium text-sm">{t(`group.${g}`)}</h2>
                <ul className="divide-y">
                  {rows.map((it) => (
                    <li key={it.id} className="flex flex-wrap items-center gap-3 py-2 text-sm">
                      <span className="min-w-60 flex-1">
                        <span className="flex items-center gap-1.5 text-muted-foreground text-xs tabular-nums">
                          {it.id}
                          {it.agent_used && (
                            <span className="inline-flex items-center gap-1">
                              <Bot className="size-3.5" />
                              {t("agent")}
                            </span>
                          )}
                        </span>
                        {it.title}
                      </span>
                      <Input
                        key={`${task}-${it.id}`}
                        className="h-8 w-56 max-w-full"
                        aria-label={`${it.id} ${t("note")}`}
                        placeholder={t("note")}
                        maxLength={2000}
                        defaultValue={it.note}
                        onBlur={(e) =>
                          e.target.value.trim() !== it.note && void save(it, { note: e.target.value.trim() })
                        }
                      />
                      <Select
                        value={it.status || "open"}
                        onValueChange={(v) => void save(it, { status: (v === "open" ? "" : v) as WstgStatus })}
                      >
                        <SelectTrigger
                          size="sm"
                          className={cn("w-32", STATUS_CLASS[it.status])}
                          aria-label={`${it.id} ${t("result")}`}
                        >
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          {STATUSES.map((s) => (
                            <SelectItem key={s || "open"} value={s || "open"}>
                              {label(s)}
                            </SelectItem>
                          ))}
                        </SelectContent>
                      </Select>
                    </li>
                  ))}
                </ul>
              </Card>
            );
          })}
          <p className="text-muted-foreground text-xs">{t("source")}</p>
        </>
      )}
    </div>
  );
}
