"use client";

import * as React from "react";

import Link from "next/link";

import { CircleCheck, CircleX, GitPullRequestArrow, Hourglass } from "lucide-react";
import { useTranslations } from "next-intl";

import { CopyButton } from "@/components/copy-button";
import { SeverityLabel } from "@/components/extension-ui";
import { Card } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api } from "@/lib/api";
import { extensionApi, type GatePolicy, type GateResult, gateQuery } from "@/lib/extension-api";
import type { Task } from "@/lib/types";
import { cn } from "@/lib/utils";

const SEVERITIES = ["critical", "high", "medium", "low"];
const VERDICT = {
  pass: { icon: CircleCheck, className: "text-emerald-700 dark:text-emerald-300" },
  fail: { icon: CircleX, className: "text-red-700 dark:text-red-300" },
  incomplete: { icon: Hourglass, className: "text-amber-700 dark:text-amber-300" },
};

function shellSnippet(origin: string, p: GatePolicy) {
  return `curl -sS --fail-with-body \\
  -H "Authorization: Bearer $ARTEX_TOKEN" \\
  "${origin}/api/ci/gate?${gateQuery(p)}&strict=1"`;
}

function workflowSnippet(origin: string, p: GatePolicy) {
  return `name: artex-gate
on: pull_request
permissions:
  contents: read
jobs:
  artex:
    runs-on: self-hosted
    env:
      ARTEX_TOKEN: \${{ secrets.ARTEX_TOKEN }}
    steps:
      - name: ARTEX gate
        run: |
          curl -sS --fail-with-body \\
            -H "Authorization: Bearer $ARTEX_TOKEN" \\
            "${origin}/api/ci/gate?${gateQuery(p)}&strict=1"
      - name: Download SARIF
        if: always()
        run: |
          curl -sS --fail -o artex.sarif \\
            -H "Authorization: Bearer $ARTEX_TOKEN" \\
            "${origin}/api/tasks/${p.task}/sarif"
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: artex-sarif
          path: artex.sarif
`;
}

export default function CiGatePage() {
  const t = useTranslations("extension");
  const [tasks, setTasks] = React.useState<Task[] | null>(null);
  const [policy, setPolicy] = React.useState<GatePolicy>({ task: "", failOn: "high", max: 0, verifiedOnly: false });
  const [result, setResult] = React.useState<GateResult | null>(null);
  const [error, setError] = React.useState("");
  const [origin, setOrigin] = React.useState("");

  React.useEffect(() => {
    setOrigin(window.location.origin);
    api
      .tasks()
      .then((r) => {
        setTasks(r.tasks);
        const first = r.tasks.find((it) => it.status === "done") ?? r.tasks[0];
        if (first) setPolicy((p) => ({ ...p, task: String(first.id) }));
      })
      .catch((e: Error) => {
        setTasks([]);
        setError(e.message);
      });
  }, []);

  React.useEffect(() => {
    if (!policy.task) return;
    let alive = true;
    extensionApi
      .gate(policy)
      .then((r) => {
        if (!alive) return;
        setResult(r);
        setError("");
      })
      .catch((e: Error) => {
        if (!alive) return;
        setResult(null);
        setError(e.message);
      });
    return () => {
      alive = false;
    };
  }, [policy]);

  const verdict = result && VERDICT[result.verdict];
  const snippets = [
    { id: "github", code: workflowSnippet(origin, policy) },
    { id: "shell", code: shellSnippet(origin, policy) },
  ];

  return (
    <div className="flex flex-col gap-4">
      <div>
        <h1 className="flex items-center gap-2 font-semibold text-xl tracking-tight">
          <GitPullRequestArrow className="size-5 text-muted-foreground" />
          {t("gate.title")}
        </h1>
        <p className="mt-1 text-muted-foreground text-sm">{t("gate.desc")}</p>
      </div>

      {tasks?.length === 0 ? (
        <Card className="p-8 text-center text-muted-foreground text-sm">{error || t("gate.noTasks")}</Card>
      ) : (
        <div className="grid items-start gap-4 lg:grid-cols-2">
          <Card className="gap-4 p-4">
            <h2 className="font-medium text-sm">{t("gate.policy")}</h2>
            <div className="grid gap-2">
              <Label htmlFor="gate-task">{t("gate.task")}</Label>
              <Select value={policy.task} onValueChange={(task) => setPolicy({ ...policy, task })}>
                <SelectTrigger id="gate-task" className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {(tasks ?? []).map((it) => (
                    <SelectItem key={it.id} value={String(it.id)}>
                      #{it.id} {it.name || it.description}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="grid gap-4 sm:grid-cols-2">
              <div className="grid gap-2">
                <Label htmlFor="gate-severity">{t("gate.failOn")}</Label>
                <Select value={policy.failOn} onValueChange={(failOn) => setPolicy({ ...policy, failOn })}>
                  <SelectTrigger id="gate-severity" className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {SEVERITIES.map((s) => (
                      <SelectItem key={s} value={s}>
                        {t(`severity.${s}`)}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <div className="grid gap-2">
                <Label htmlFor="gate-max">{t("gate.max")}</Label>
                <Input
                  id="gate-max"
                  type="number"
                  min={0}
                  value={policy.max}
                  onChange={(e) => setPolicy({ ...policy, max: Math.max(0, Math.trunc(Number(e.target.value) || 0)) })}
                />
              </div>
            </div>
            <Label className="flex items-center gap-2 font-normal text-sm">
              <Switch
                checked={policy.verifiedOnly}
                onCheckedChange={(verifiedOnly) => setPolicy({ ...policy, verifiedOnly })}
              />
              {t("gate.verifiedOnly")}
            </Label>
          </Card>

          <Card className="gap-4 p-4" aria-live="polite">
            <h2 className="font-medium text-sm">{t("gate.result")}</h2>
            {error && <p className="text-red-700 text-sm dark:text-red-300">{error}</p>}
            {result && verdict && (
              <>
                <p className={cn("flex items-center gap-2 font-semibold text-lg", verdict.className)}>
                  <verdict.icon className="size-5" />
                  {t(`gate.verdict.${result.verdict}`)}
                </p>
                <p className="text-muted-foreground text-sm">{t(`gate.verdictDesc.${result.verdict}`)}</p>
                <div className="flex flex-wrap gap-3">
                  {SEVERITIES.map((s) => (
                    <span key={s} className="flex items-center gap-1.5 text-sm tabular-nums">
                      <SeverityLabel severity={s} /> {result.counts[s] ?? 0}
                    </span>
                  ))}
                </div>
                {result.blocking.length > 0 && (
                  <ul className="flex flex-col gap-1.5">
                    {result.blocking.slice(0, 10).map((m) => (
                      <li key={m.id} className="flex items-center gap-2 text-sm">
                        <span className="text-muted-foreground tabular-nums">#{m.id}</span>
                        <span className="min-w-0 flex-1 truncate">{m.name}</span>
                        <SeverityLabel severity={m.severity} />
                      </li>
                    ))}
                    {result.blocking.length > 10 && (
                      <li className="text-muted-foreground text-xs">
                        {t("gate.more", { count: result.blocking.length - 10 })}
                      </li>
                    )}
                  </ul>
                )}
              </>
            )}
          </Card>
        </div>
      )}

      {policy.task && (
        <Card className="gap-3 p-4">
          <h2 className="font-medium text-sm">{t("gate.connect")}</h2>
          <ol className="list-decimal space-y-1 pl-5 text-muted-foreground text-sm">
            <li>
              {t("gate.stepToken")}{" "}
              <Link href="/extension/api-tokens" className="text-foreground underline underline-offset-2">
                {t("gate.openTokens")}
              </Link>
            </li>
            <li>{t("gate.stepRunner")}</li>
            <li>{t("gate.stepTask")}</li>
          </ol>
          <Tabs defaultValue="github">
            <TabsList>
              <TabsTrigger value="github">GitHub Actions</TabsTrigger>
              <TabsTrigger value="shell">curl</TabsTrigger>
            </TabsList>
            {snippets.map(({ id, code }) => (
              <TabsContent key={id} value={id} className="flex flex-col items-start gap-2">
                <pre className="w-full overflow-x-auto rounded-md border bg-muted p-3 font-mono text-xs">{code}</pre>
                <CopyButton text={code} label={t("gate.copy")} />
              </TabsContent>
            ))}
          </Tabs>
        </Card>
      )}
    </div>
  );
}
