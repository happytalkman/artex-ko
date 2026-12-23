"use client";

import * as React from "react";

import Link from "next/link";

import { Loader2Icon, type LucideIcon } from "lucide-react";
import { useTranslations } from "next-intl";
import { toast } from "sonner";

import { PageTitle, SeverityLabel, TaskSelect, useTasks } from "@/components/extension-ui";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import type { ImportResult } from "@/lib/extension-api";

const MAX_BYTES = 20 * 1024 * 1024;

type Send = (v: { task: string; content: string; dry_run: boolean }) => Promise<ImportResult>;

// 파일을 미리 본 뒤 취약점으로 등록하는 화면. external 이면 미리 보기가 외부 조회이므로
// 파일을 골라도 바로 보내지 않고 버튼을 기다린다.
export function ImportPanel({
  namespace,
  icon,
  accept,
  external,
  send,
}: {
  namespace: "import" | "sbom";
  icon: LucideIcon;
  accept: string;
  external?: boolean;
  send: Send;
}) {
  const t = useTranslations(`extension.${namespace}`);
  const tasks = useTasks();
  const [task, setTask] = React.useState("");
  const [content, setContent] = React.useState("");
  const [preview, setPreview] = React.useState<ImportResult | null>(null);
  const [done, setDone] = React.useState<ImportResult | null>(null);
  const [busy, setBusy] = React.useState(false);

  async function run(nextTask: string, nextContent: string, dryRun: boolean) {
    setBusy(true);
    setPreview(null);
    setDone(null);
    try {
      const r = await send({ task: nextTask, content: nextContent, dry_run: dryRun });
      if (dryRun) setPreview(r);
      else setDone(r);
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function pick(file: File | undefined) {
    setPreview(null);
    setDone(null);
    setContent("");
    if (!file) return;
    if (file.size > MAX_BYTES) {
      toast.error(t("tooLarge"));
      return;
    }
    const text = await file.text();
    setContent(text);
    if (!external) await run(task, text, true);
  }

  const result = done ?? preview;
  return (
    <div className="flex flex-col gap-4">
      <PageTitle icon={icon} title={t("title")} desc={t("desc")} />
      <Card className="gap-4 p-4">
        <div className="grid gap-4 md:grid-cols-2">
          <div className="grid gap-2">
            <Label htmlFor="import-task">{t("task")}</Label>
            <TaskSelect
              id="import-task"
              tasks={tasks}
              value={task}
              none={t("noTask")}
              label={t("task")}
              onChange={(v) => {
                setTask(v);
                if (content && !external) void run(v, content, true);
                else setPreview(null);
              }}
            />
          </div>
          <div className="grid gap-2">
            <Label htmlFor="import-file">{t("file")}</Label>
            <Input
              id="import-file"
              type="file"
              accept={accept}
              disabled={busy}
              onChange={(e) => void pick(e.target.files?.[0])}
            />
          </div>
        </div>
        <p className="text-muted-foreground text-xs">{t("hint")}</p>
        {external && (
          <div>
            <Button disabled={busy || !content} onClick={() => void run(task, content, true)}>
              {busy && <Loader2Icon className="animate-spin" />}
              {t("check")}
            </Button>
          </div>
        )}
      </Card>
      {result && (
        <Card className="gap-3 overflow-x-auto p-4">
          <p className="text-sm">
            {t(done ? "done" : "found", {
              tool: result.tool.toUpperCase(),
              added: result.added,
              duplicate: result.duplicate,
              info: result.info,
              packages: result.packages,
              skipped: result.skipped,
            })}
          </p>
          {result.preview.length > 0 && (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t("severity")}</TableHead>
                  <TableHead>{t("name")}</TableHead>
                  <TableHead>{t("class")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {result.preview.map((it, i) => (
                  <TableRow key={`${i}-${it.name}`}>
                    <TableCell>
                      <SeverityLabel severity={it.severity} />
                    </TableCell>
                    <TableCell className="max-w-96 truncate">{it.name}</TableCell>
                    <TableCell className="max-w-64 truncate text-muted-foreground">{it.vulnclass}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
          {result.added > result.preview.length && (
            <p className="text-muted-foreground text-xs">
              {t("more", { count: result.added - result.preview.length })}
            </p>
          )}
          <div>
            {done ? (
              <Button variant="outline" asChild>
                <Link prefetch={false} href="/extension/remediation">
                  {t("openBoard")}
                </Link>
              </Button>
            ) : (
              <Button disabled={busy || result.added === 0} onClick={() => void run(task, content, false)}>
                {t("submit", { count: result.added })}
              </Button>
            )}
          </div>
        </Card>
      )}
    </div>
  );
}
