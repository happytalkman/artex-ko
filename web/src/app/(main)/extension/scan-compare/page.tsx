"use client";

import * as React from "react";

import { ArrowRight, GitCompareArrows } from "lucide-react";
import { useTranslations } from "next-intl";

import { PageTitle, SeverityLabel, TaskSelect, useTasks } from "@/components/extension-ui";
import { Badge } from "@/components/ui/badge";
import { Card } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { type ChangeKind, type Comparison, extensionApi } from "@/lib/extension-api";

const KINDS: ChangeKind[] = ["new", "gone", "same"];
const KIND_CLASS: Record<ChangeKind, string> = {
  new: "bg-red-500/15 text-red-700 dark:text-red-300",
  gone: "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300",
  same: "",
};

export default function ScanComparePage() {
  const t = useTranslations("extension.compare");
  const tasks = useTasks();
  const [base, setBase] = React.useState("");
  const [head, setHead] = React.useState("");
  const [data, setData] = React.useState<Comparison | null>(null);
  const [error, setError] = React.useState("");

  React.useEffect(() => {
    setData(null);
    setError("");
    if (!base || !head) return;
    let alive = true;
    extensionApi
      .compare(base, head)
      .then((r) => alive && setData(r))
      .catch((e: Error) => alive && setError(e.message));
    return () => {
      alive = false;
    };
  }, [base, head]);

  const items = KINDS.flatMap((k) => (data?.items ?? []).filter((it) => it.change === k));
  return (
    <div className="flex flex-col gap-4">
      <PageTitle icon={GitCompareArrows} title={t("title")} desc={t("desc")} />
      <div className="flex flex-wrap items-center gap-2">
        <TaskSelect id="cmp-base" tasks={tasks} value={base} onChange={setBase} label={t("base")} />
        <ArrowRight className="size-4 text-muted-foreground" />
        <TaskSelect id="cmp-head" tasks={tasks} value={head} onChange={setHead} label={t("head")} />
      </div>
      {error && <p className="text-red-700 text-sm dark:text-red-300">{error}</p>}
      {!data && !error && <p className="text-muted-foreground text-sm">{t("choose")}</p>}
      {data && (
        <>
          {(data.base_status !== "done" || data.head_status !== "done") && (
            <p className="text-amber-700 text-sm dark:text-amber-300">{t("unfinished")}</p>
          )}
          <div className="grid grid-cols-3 gap-3">
            {KINDS.map((k) => (
              <Card key={k} className="gap-1 p-4">
                <span className="text-muted-foreground text-xs">{t(`kind.${k}`)}</span>
                <span className="font-semibold text-2xl tabular-nums">
                  {items.filter((it) => it.change === k).length}
                </span>
              </Card>
            ))}
          </div>
          <Card className="overflow-x-auto py-0">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t("change")}</TableHead>
                  <TableHead>{t("name")}</TableHead>
                  <TableHead>{t("severity")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {items.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={3} className="py-12 text-center text-muted-foreground text-sm">
                      {t("empty")}
                    </TableCell>
                  </TableRow>
                ) : (
                  items.map((it) => (
                    <TableRow key={`${it.change}-${it.key}`}>
                      <TableCell>
                        <Badge variant="secondary" className={KIND_CLASS[it.change]}>
                          {t(`kind.${it.change}`)}
                        </Badge>
                      </TableCell>
                      <TableCell className="max-w-96">
                        <span className="block truncate font-medium">{it.name}</span>
                        <span className="block truncate text-muted-foreground text-xs">{it.target || "-"}</span>
                      </TableCell>
                      <TableCell>
                        <SeverityLabel severity={it.severity} />
                      </TableCell>
                    </TableRow>
                  ))
                )}
              </TableBody>
            </Table>
          </Card>
          <p className="text-muted-foreground text-xs">{t("note")}</p>
        </>
      )}
    </div>
  );
}
