"use client";

import * as React from "react";

import Link from "next/link";

import { useTranslations } from "next-intl";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { extensionApi, formatUsd, type TaskCost } from "@/lib/extension-api";

const REFRESH_MS = 15_000;
const text = (v: number) => (v > 0 ? String(v) : "");

export function TaskBudgetEditor({ taskId }: { taskId: string }) {
  const t = useTranslations("extension.budget");
  const id = React.useId();
  const [cost, setCost] = React.useState<TaskCost | null>(null);
  const [usd, setUsd] = React.useState("");
  const [tokens, setTokens] = React.useState("");
  const [busy, setBusy] = React.useState(false);

  React.useEffect(() => {
    let live = true;
    let first = true;
    const load = () =>
      extensionApi
        .taskCost(taskId)
        .then((c) => {
          if (!live) return;
          setCost(c);
          // 입력 중인 값은 주기적 갱신이 덮어쓰지 않는다.
          if (first) {
            setUsd(text(c.budget.usd));
            setTokens(text(c.budget.tokens));
            first = false;
          }
        })
        .catch(() => undefined);
    void load();
    const timer = window.setInterval(load, REFRESH_MS);
    return () => {
      live = false;
      window.clearInterval(timer);
    };
  }, [taskId]);

  async function save(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      setCost(await extensionApi.saveBudget(taskId, { usd: Number(usd), tokens: Number(tokens) }));
      toast.success(t("saved"));
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  if (!cost) return null;
  return (
    <form className="flex flex-col gap-2 border-t pt-3" onSubmit={(e) => void save(e)}>
      <div>
        <div className="font-medium text-sm">
          {t("label")}{" "}
          <span className="font-normal text-muted-foreground text-xs tabular-nums">
            {t("cost", { cost: formatUsd(cost.cost_usd) })}
          </span>
        </div>
        <p className="text-muted-foreground text-xs">{t("desc")}</p>
        {cost.unpriced.length > 0 && (
          <p className="mt-1 text-amber-600 text-xs">
            {t("unpriced", { models: cost.unpriced.join(", ") })}{" "}
            <Link prefetch={false} href="/extension/llm-cost" className="underline underline-offset-2">
              {t("setPrices")}
            </Link>
          </p>
        )}
        {cost.exceeded && (
          <p role="status" className="mt-1 text-red-600 text-xs dark:text-red-400">
            {t("exceeded")}
          </p>
        )}
      </div>
      <div className="flex flex-wrap items-end gap-2">
        <div className="flex flex-col gap-1">
          <Label htmlFor={`${id}-usd`} className="text-muted-foreground text-xs">
            {t("usd")}
          </Label>
          <Input
            id={`${id}-usd`}
            type="number"
            min={0}
            step="any"
            className="h-7 w-32 text-sm"
            value={usd}
            onChange={(e) => setUsd(e.target.value)}
          />
        </div>
        <div className="flex flex-col gap-1">
          <Label htmlFor={`${id}-tokens`} className="text-muted-foreground text-xs">
            {t("tokens")}
          </Label>
          <Input
            id={`${id}-tokens`}
            type="number"
            min={0}
            step={1}
            className="h-7 w-40 text-sm"
            value={tokens}
            onChange={(e) => setTokens(e.target.value)}
          />
        </div>
        <Button type="submit" size="sm" variant="outline" className="h-7" disabled={busy}>
          {t("save")}
        </Button>
      </div>
    </form>
  );
}
