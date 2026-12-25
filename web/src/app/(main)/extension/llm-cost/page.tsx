"use client";

import * as React from "react";

import Link from "next/link";

import { Coins, Loader2Icon } from "lucide-react";
import { useTranslations } from "next-intl";
import { toast } from "sonner";

import { PageTitle } from "@/components/extension-ui";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { extensionApi, formatUsd, type LlmCost, type ModelPrice } from "@/lib/extension-api";
import { cn } from "@/lib/utils";

const FIELDS = ["input", "output", "cache_read", "cache_write"] as const;

type Draft = Record<string, Partial<Record<(typeof FIELDS)[number], string>>>;

function toDraft(prices: LlmCost["prices"]): Draft {
  return Object.fromEntries(
    Object.entries(prices).map(([model, p]) => [
      model,
      Object.fromEntries(FIELDS.flatMap((f) => (p[f] == null ? [] : [[f, String(p[f])]]))),
    ]),
  );
}

// 입력·출력 단가가 모두 있는 모델만 단가가 정해진 것으로 저장한다.
function toPrices(draft: Draft): Record<string, ModelPrice> {
  const out: Record<string, ModelPrice> = {};
  for (const [model, d] of Object.entries(draft)) {
    if (!d.input || !d.output) continue;
    out[model] = {
      input: Number(d.input),
      output: Number(d.output),
      ...(d.cache_read ? { cache_read: Number(d.cache_read) } : {}),
      ...(d.cache_write ? { cache_write: Number(d.cache_write) } : {}),
    };
  }
  return out;
}

export default function LlmCostPage() {
  const t = useTranslations("extension.cost");
  const [data, setData] = React.useState<LlmCost | null>(null);
  const [draft, setDraft] = React.useState<Draft>({});
  const [error, setError] = React.useState("");
  const [saving, setSaving] = React.useState(false);

  React.useEffect(() => {
    extensionApi
      .llmCost()
      .then((d) => {
        setData(d);
        setDraft(toDraft(d.prices));
      })
      .catch((e: Error) => setError(e.message));
  }, []);

  async function save(e: React.FormEvent) {
    e.preventDefault();
    setSaving(true);
    try {
      const d = await extensionApi.savePrices(toPrices(draft));
      setData(d);
      setDraft(toDraft(d.prices));
      toast.success(t("saved"));
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setSaving(false);
    }
  }

  const items = [...(data?.items ?? [])].sort((a, b) => b.cost_usd - a.cost_usd || b.tokens - a.tokens);
  const models = [
    ...new Set([...items.flatMap((it) => it.models.map((m) => m.model)), ...Object.keys(data?.prices ?? {})]),
  ].sort();
  const over = items.filter((it) => it.exceeded).length;
  const cards = [
    { key: "total", value: formatUsd(items.reduce((n, it) => n + it.cost_usd, 0)) },
    { key: "tokens", value: items.reduce((n, it) => n + it.tokens, 0).toLocaleString() },
    { key: "over", value: String(over) },
  ] as const;

  return (
    <div className="flex flex-col gap-4">
      <PageTitle icon={Coins} title={t("title")} desc={t("desc")} />
      <div className="grid gap-3 sm:grid-cols-3">
        {cards.map((c) => (
          <Card key={c.key} className="gap-1 p-4">
            <span className="text-muted-foreground text-xs">{t(c.key)}</span>
            <span
              className={cn(
                "font-semibold text-2xl tabular-nums",
                c.key === "over" && over > 0 && "text-red-600 dark:text-red-400",
              )}
            >
              {data ? c.value : "-"}
            </span>
          </Card>
        ))}
      </div>

      <Card className="gap-3 p-4">
        <div>
          <h2 className="font-medium text-sm">{t("prices")}</h2>
          <p className="text-muted-foreground text-xs">{t("pricesDesc")}</p>
        </div>
        {models.length === 0 ? (
          <p className="text-muted-foreground text-sm">{error || (data ? t("noModels") : "")}</p>
        ) : (
          <form className="flex flex-col gap-3" onSubmit={(e) => void save(e)}>
            <div className="overflow-x-auto">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t("model")}</TableHead>
                    {FIELDS.map((f) => (
                      <TableHead key={f}>{t(f)}</TableHead>
                    ))}
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {models.map((m) => (
                    <TableRow key={m}>
                      <TableCell className="font-mono text-xs">{m}</TableCell>
                      {FIELDS.map((f) => (
                        <TableCell key={f}>
                          <Input
                            aria-label={`${m} ${t(f)}`}
                            type="number"
                            min={0}
                            max={10000}
                            step="any"
                            className="h-8 w-28"
                            // 한쪽만 적으면 단가로 쓸 수 없으므로 나머지도 적게 한다.
                            required={
                              (f === "input" || f === "output") && FIELDS.some((other) => Boolean(draft[m]?.[other]))
                            }
                            value={draft[m]?.[f] ?? ""}
                            onChange={(e) => setDraft({ ...draft, [m]: { ...draft[m], [f]: e.target.value } })}
                          />
                        </TableCell>
                      ))}
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
            <Button type="submit" className="self-start" disabled={saving}>
              {t("save")}
            </Button>
          </form>
        )}
      </Card>

      <Card className="overflow-x-auto py-0">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t("task")}</TableHead>
              <TableHead className="text-right">{t("tokensCol")}</TableHead>
              <TableHead className="text-right">{t("cost")}</TableHead>
              <TableHead className="text-right">{t("budget")}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {items.length === 0 ? (
              <TableRow>
                <TableCell colSpan={4} className="py-12 text-center text-muted-foreground text-sm">
                  {error || (data ? t("empty") : <Loader2Icon className="mx-auto size-5 animate-spin" />)}
                </TableCell>
              </TableRow>
            ) : (
              items.map((it) => {
                const limits = [
                  it.budget.usd > 0 && formatUsd(it.budget.usd),
                  it.budget.tokens > 0 && t("tokensN", { count: it.budget.tokens.toLocaleString() }),
                ].filter(Boolean);
                return (
                  <TableRow key={`${it.task_id}-${it.status}`}>
                    <TableCell className="max-w-96">
                      {it.status ? (
                        <Link
                          prefetch={false}
                          href={`/function/tasks/detail?id=${it.task_id}`}
                          className="block truncate font-medium hover:underline"
                        >
                          #{it.task_id} {it.name}
                        </Link>
                      ) : (
                        <span className="text-muted-foreground">
                          {t("other")}
                          {it.task_id && ` #${it.task_id}`}
                        </span>
                      )}
                      {it.unpriced.length > 0 && (
                        <span className="block truncate text-amber-600 text-xs">
                          {t("unpriced", { models: it.unpriced.join(", ") })}
                        </span>
                      )}
                    </TableCell>
                    <TableCell className="text-right tabular-nums">{it.tokens.toLocaleString()}</TableCell>
                    <TableCell className="text-right tabular-nums">{formatUsd(it.cost_usd)}</TableCell>
                    <TableCell
                      className={cn("text-right tabular-nums", it.exceeded && "text-red-600 dark:text-red-400")}
                    >
                      {limits.length > 0 ? limits.join(" / ") : t("none")}
                      {it.exceeded && ` · ${t("over")}`}
                    </TableCell>
                  </TableRow>
                );
              })
            )}
          </TableBody>
        </Table>
      </Card>
      <p className="text-muted-foreground text-xs">{t("note")}</p>
    </div>
  );
}
