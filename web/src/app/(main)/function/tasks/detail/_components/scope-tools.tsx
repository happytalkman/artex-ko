"use client";

import * as React from "react";

import { useLocale, useTranslations } from "next-intl";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { api } from "@/lib/api";
import type { ScopeCheckResult, ScopeWindow } from "@/lib/types";

// datetime-local 입력은 브라우저 시간대의 "YYYY-MM-DDTHH:MM" 을 쓴다.
function toLocalInput(iso?: string): string {
  if (!iso) return "";
  const d = new Date(iso);
  return new Date(d.getTime() - d.getTimezoneOffset() * 60_000).toISOString().slice(0, 16);
}

const fromLocalInput = (value: string) => (value ? new Date(value).toISOString() : undefined);

export function ScopeWindowEditor({
  taskId,
  value,
  enforced,
  onSaved,
}: {
  taskId: string;
  value: ScopeWindow;
  enforced: boolean;
  onSaved: (next: ScopeWindow) => void;
}) {
  const t = useTranslations("taskDetail.overviewTab");
  const locale = useLocale();
  const id = React.useId();
  const [from, setFrom] = React.useState(() => toLocalInput(value.from));
  const [until, setUntil] = React.useState(() => toLocalInput(value.until));
  const [start, setStart] = React.useState(value.start ?? "");
  const [end, setEnd] = React.useState(value.end ?? "");
  const [days, setDays] = React.useState<string[]>(() => (value.days ?? []).map(String));
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState("");
  // 저장된 시간대가 있으면 그 기준을 지킨다. 다른 지역에서 열어 저장해도 뜻이 바뀌지 않는다.
  const tz = value.tz ?? Intl.DateTimeFormat().resolvedOptions().timeZone;
  const limited = [value.from, value.until, value.start, value.days?.length].some(Boolean);
  const weekday = React.useMemo(() => new Intl.DateTimeFormat(locale, { weekday: "short", timeZone: "UTC" }), [locale]);

  const save = async (next: ScopeWindow) => {
    setBusy(true);
    setError("");
    try {
      onSaved((await api.setTaskScopeWindow(taskId, next)).window);
    } catch (e) {
      setError(e instanceof Error ? e.message : t("addFailed"));
    } finally {
      setBusy(false);
    }
  };

  const fields = [
    { key: "from", type: "datetime-local", value: from, set: setFrom },
    { key: "until", type: "datetime-local", value: until, set: setUntil },
    { key: "start", type: "time", value: start, set: setStart },
    { key: "end", type: "time", value: end, set: setEnd },
  ] as const;

  return (
    <div className="flex flex-col gap-2 border-t pt-3">
      <div>
        <div className="text-sm font-medium">{t("scope.window.label")}</div>
        <p className="text-muted-foreground text-xs">{t("scope.window.desc")}</p>
        {limited && !enforced && <p className="mt-1 text-xs text-amber-600">{t("scope.window.inactive")}</p>}
      </div>
      <div className="flex flex-wrap items-end gap-2">
        {fields.map((f) => (
          <div key={f.key} className="flex flex-col gap-1">
            <Label htmlFor={`${id}-${f.key}`} className="text-muted-foreground text-xs">
              {t(`scope.window.${f.key}`)}
            </Label>
            <Input
              id={`${id}-${f.key}`}
              type={f.type}
              className="h-7 w-auto text-sm"
              value={f.value}
              onChange={(e) => f.set(e.target.value)}
              disabled={busy}
            />
          </div>
        ))}
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <ToggleGroup
          type="multiple"
          size="sm"
          variant="outline"
          aria-label={t("scope.window.days")}
          value={days}
          onValueChange={setDays}
          disabled={busy}
        >
          {[1, 2, 3, 4, 5, 6, 0].map((d) => (
            <ToggleGroupItem key={d} value={String(d)}>
              {/* 2023-01-01 은 일요일이다. */}
              {weekday.format(new Date(Date.UTC(2023, 0, 1 + d)))}
            </ToggleGroupItem>
          ))}
        </ToggleGroup>
        <span className="text-muted-foreground text-xs">{t("scope.window.timezone", { tz })}</span>
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <Button
          size="sm"
          variant="outline"
          disabled={busy}
          onClick={() =>
            void save({
              from: fromLocalInput(from),
              until: fromLocalInput(until),
              start: start || undefined,
              end: end || undefined,
              days: days.map(Number),
              tz,
            })
          }
        >
          {t("scope.window.save")}
        </Button>
        {limited && (
          <Button size="sm" variant="ghost" disabled={busy} onClick={() => void save({})}>
            {t("scope.window.clear")}
          </Button>
        )}
        {error && <span className="text-xs text-red-500">{error}</span>}
      </div>
    </div>
  );
}

const verdictVariant = {
  allowed: "secondary",
  ignored: "outline",
  denied: "destructive",
  excluded: "destructive",
} as const;

export function ScopeChecker({ taskId }: { taskId: string }) {
  const t = useTranslations("taskDetail.overviewTab");
  const [input, setInput] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState("");
  const [result, setResult] = React.useState<ScopeCheckResult | null>(null);

  const run = async () => {
    if (busy || !input.trim()) return;
    setBusy(true);
    setError("");
    setResult(null);
    try {
      setResult(await api.checkTaskScope(taskId, input));
    } catch (e) {
      setError(e instanceof Error ? e.message : t("scope.check.failed"));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex flex-col gap-2 border-t pt-3">
      <div>
        <div className="text-sm font-medium">{t("scope.check.label")}</div>
        <p className="text-muted-foreground text-xs">{t("scope.check.desc")}</p>
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <Input
          className="h-7 min-w-56 flex-1 font-mono text-xs"
          aria-label={t("scope.check.label")}
          placeholder={t("scope.check.placeholder")}
          value={input}
          onChange={(e) => setInput(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter") void run();
          }}
        />
        <Button size="sm" variant="outline" disabled={busy || !input.trim()} onClick={() => void run()}>
          {t("scope.check.run")}
        </Button>
      </div>
      {error && <span className="text-xs text-red-500">{error}</span>}
      {result && (
        <div className="flex flex-col gap-1.5" role="status">
          {result.results.map((r) => (
            <div key={r.target} className="flex items-center gap-2 rounded-md border px-2.5 py-1.5 text-sm">
              <span className="min-w-0 flex-1 truncate font-mono text-xs">{r.target}</span>
              <Badge variant={verdictVariant[r.verdict]}>{t(`scope.check.${r.verdict}`)}</Badge>
            </div>
          ))}
          {!result.enforced && <p className="text-xs text-amber-600">{t("scope.check.notEnforced")}</p>}
          {!result.window_open && <p className="text-xs text-amber-600">{t("scope.check.windowClosed")}</p>}
        </div>
      )}
    </div>
  );
}
