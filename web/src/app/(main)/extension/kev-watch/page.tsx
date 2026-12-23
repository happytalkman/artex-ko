"use client";

import * as React from "react";

import { Loader2Icon, Radar, X } from "lucide-react";
import { useFormatter, useTranslations } from "next-intl";
import { toast } from "sonner";

import { PageTitle } from "@/components/extension-ui";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { extensionApi, type KevWatch } from "@/lib/extension-api";

const RECENT_MS = 30 * 86_400_000;

export default function KevWatchPage() {
  const t = useTranslations("extension.kevWatch");
  const format = useFormatter();
  const [data, setData] = React.useState<KevWatch | null>(null);
  const [error, setError] = React.useState("");
  const [word, setWord] = React.useState("");
  const [busy, setBusy] = React.useState(false);

  React.useEffect(() => {
    extensionApi
      .kevWatch()
      .then(setData)
      .catch((e: Error) => setError(e.message));
  }, []);

  async function run(action: Promise<KevWatch>, message?: string) {
    setBusy(true);
    try {
      setData(await action);
      setError("");
      if (message) toast.success(message);
      return true;
    } catch (e) {
      toast.error((e as Error).message);
      return false;
    } finally {
      setBusy(false);
    }
  }

  const keywords = data?.keywords ?? [];
  const items = data?.items ?? [];
  const isRecent = (day: string) => Date.now() - new Date(day).getTime() < RECENT_MS;
  const empty = !data?.total ? t("notLoaded") : keywords.length === 0 ? t("noKeywords") : t("noMatch");
  return (
    <div className="flex flex-col gap-4">
      <PageTitle icon={Radar} title={t("title")} desc={t("desc")} />
      <Card className="gap-3 p-4">
        <form
          className="flex flex-wrap gap-2"
          onSubmit={async (e) => {
            e.preventDefault();
            if (await run(extensionApi.saveKevWatch([...keywords, word]))) setWord("");
          }}
        >
          <Input
            className="w-64"
            aria-label={t("product")}
            placeholder={t("placeholder")}
            maxLength={100}
            value={word}
            onChange={(e) => setWord(e.target.value)}
          />
          <Button type="submit" variant="outline" disabled={busy || !data || word.trim().length < 2}>
            {t("add")}
          </Button>
          <Button type="button" disabled={busy} onClick={() => void run(extensionApi.refreshKevWatch(), t("updated"))}>
            {busy && <Loader2Icon className="animate-spin" />}
            {t("refresh")}
          </Button>
        </form>
        {keywords.length > 0 && (
          <ul className="flex flex-wrap gap-2">
            {keywords.map((k) => (
              <li key={k}>
                <Badge variant="secondary" className="max-w-60 gap-1">
                  <span className="truncate">{k}</span>
                  <button
                    type="button"
                    aria-label={t("remove", { name: k })}
                    disabled={busy}
                    onClick={() => void run(extensionApi.saveKevWatch(keywords.filter((o) => o !== k)))}
                  >
                    <X className="size-3" />
                  </button>
                </Badge>
              </li>
            ))}
          </ul>
        )}
        <p className="text-muted-foreground text-xs">
          {t("privacy")}
          {data?.checked_at &&
            ` ${t("checked", {
              time: format.dateTime(new Date(data.checked_at), { dateStyle: "short", timeStyle: "short" }),
              total: data.total,
            })}`}
        </p>
      </Card>
      <Card className="overflow-x-auto py-0">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t("addedOn")}</TableHead>
              <TableHead>{t("vulnerability")}</TableHead>
              <TableHead>{t("product")}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {items.length === 0 ? (
              <TableRow>
                <TableCell colSpan={3} className="py-12 text-center text-muted-foreground text-sm">
                  {error || (data ? empty : <Loader2Icon className="mx-auto size-5 animate-spin" />)}
                </TableCell>
              </TableRow>
            ) : (
              items.map((it) => (
                <TableRow key={it.cve}>
                  <TableCell className="tabular-nums">
                    {it.added_on}
                    {isRecent(it.added_on) && <Badge className="ml-2 bg-red-600 text-white">{t("recent")}</Badge>}
                  </TableCell>
                  <TableCell className="max-w-96">
                    <a
                      className="font-medium hover:underline"
                      href={`https://nvd.nist.gov/vuln/detail/${it.cve}`}
                      target="_blank"
                      rel="noreferrer"
                    >
                      {it.cve}
                    </a>
                    {it.ransomware && (
                      <Badge variant="secondary" className="ml-2">
                        {t("ransomware")}
                      </Badge>
                    )}
                    <span className="block truncate text-muted-foreground text-xs">{it.name}</span>
                  </TableCell>
                  <TableCell className="max-w-64">
                    <span className="block truncate">
                      {it.vendor} {it.product}
                    </span>
                    <span className="block truncate text-muted-foreground text-xs">{it.keyword}</span>
                  </TableCell>
                </TableRow>
              ))
            )}
          </TableBody>
        </Table>
      </Card>
    </div>
  );
}
