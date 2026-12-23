"use client";

import * as React from "react";

import { Download, Grid3x3 } from "lucide-react";
import { useTranslations } from "next-intl";

import { PageTitle, SeverityLabel, TaskSelect, useTasks } from "@/components/extension-ui";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { extensionApi, type StandardCount, type Standards } from "@/lib/extension-api";
import { cn } from "@/lib/utils";

// 표준의 공식 영문 이름이므로 번역하지 않는다.
const OWASP: [string, string][] = [
  ["A01", "Broken Access Control"],
  ["A02", "Security Misconfiguration"],
  ["A03", "Software Supply Chain Failures"],
  ["A04", "Cryptographic Failures"],
  ["A05", "Injection"],
  ["A06", "Insecure Design"],
  ["A07", "Authentication Failures"],
  ["A08", "Software or Data Integrity Failures"],
  ["A09", "Security Logging and Alerting Failures"],
  ["A10", "Mishandling of Exceptional Conditions"],
];
const ATTACK: Record<string, string> = {
  "T1059.007": "Command and Scripting Interpreter: JavaScript",
  T1068: "Exploitation for Privilege Escalation",
  T1078: "Valid Accounts",
  T1190: "Exploit Public-Facing Application",
  "T1505.003": "Server Software Component: Web Shell",
  "T1548.001": "Abuse Elevation Control Mechanism: Setuid and Setgid",
};

function Row({ id, name, count }: { id: string; name: string; count?: StandardCount }) {
  return (
    <li className={cn("flex items-center gap-3 py-2 text-sm", !count && "text-muted-foreground")}>
      <span className="w-20 shrink-0 font-medium tabular-nums">{id}</span>
      <span className="min-w-0 flex-1">
        {name}
        {count && (
          <span className="block truncate text-muted-foreground text-xs">
            {count.findings.map((f) => `#${f}`).join(", ")}
          </span>
        )}
      </span>
      {count && <SeverityLabel severity={count.worst} />}
      <span className="w-8 text-right tabular-nums">{count?.findings.length ?? 0}</span>
    </li>
  );
}

export default function StandardsPage() {
  const t = useTranslations("extension.standards");
  const tasks = useTasks();
  const [task, setTask] = React.useState("");
  const [data, setData] = React.useState<Standards | null>(null);
  const [error, setError] = React.useState("");

  React.useEffect(() => {
    let alive = true;
    extensionApi
      .standards(task || undefined)
      .then((r) => {
        if (!alive) return;
        setData(r);
        setError("");
      })
      .catch((e: Error) => alive && setError(e.message));
    return () => {
      alive = false;
    };
  }, [task]);

  function download() {
    if (!data) return;
    const url = URL.createObjectURL(new Blob([JSON.stringify(data.layer, null, 2)], { type: "application/json" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = task ? `artex-attack-layer-${task}.json` : "artex-attack-layer.json";
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  return (
    <div className="flex flex-col gap-4">
      <PageTitle icon={Grid3x3} title={t("title")} desc={t("desc")} />
      <div className="flex flex-wrap items-center gap-2">
        <TaskSelect tasks={tasks} value={task} onChange={setTask} none={t("allTasks")} label={t("task")} />
        <Button variant="outline" size="sm" disabled={!data?.attack.length} onClick={download}>
          <Download />
          {t("download")}
        </Button>
      </div>
      {error && <p className="text-red-700 text-sm dark:text-red-300">{error}</p>}
      {data && (
        <>
          <div className="grid items-start gap-4 lg:grid-cols-2">
            <Card className="gap-2 p-4">
              <h2 className="font-medium text-sm">OWASP Top 10:2025</h2>
              <ul className="divide-y">
                {OWASP.map(([id, name]) => (
                  <Row key={id} id={id} name={name} count={data.owasp.find((c) => c.id === id)} />
                ))}
              </ul>
            </Card>
            <Card className="gap-2 p-4">
              <h2 className="font-medium text-sm">MITRE ATT&CK</h2>
              {data.attack.length === 0 ? (
                <p className="text-muted-foreground text-sm">{t("noAttack")}</p>
              ) : (
                <ul className="divide-y">
                  {data.attack.map((c) => (
                    <Row key={c.id} id={c.id} name={ATTACK[c.id] ?? ""} count={c} />
                  ))}
                </ul>
              )}
            </Card>
          </div>
          <p className="text-muted-foreground text-xs">
            {t("note")}
            {data.unmapped.length > 0 && ` ${t("unmapped", { ids: data.unmapped.map((id) => `#${id}`).join(", ") })}`}
          </p>
        </>
      )}
    </div>
  );
}
