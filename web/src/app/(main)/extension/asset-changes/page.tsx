"use client";

import * as React from "react";

import { Loader2Icon, Replace } from "lucide-react";
import { useFormatter, useTranslations } from "next-intl";

import { PageTitle } from "@/components/extension-ui";
import { Badge } from "@/components/ui/badge";
import { Card } from "@/components/ui/card";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { type AssetChange, type AssetChanges, extensionApi } from "@/lib/extension-api";

const PERIODS = ["1", "7", "30", "90"];

export default function AssetChangesPage() {
  const t = useTranslations("extension.assetChanges");
  const format = useFormatter();
  const [days, setDays] = React.useState("7");
  const [data, setData] = React.useState<AssetChanges | null>(null);
  const [error, setError] = React.useState("");

  React.useEffect(() => {
    let alive = true;
    extensionApi
      .assetChanges(days)
      .then((r) => {
        if (!alive) return;
        setData(r);
        setError("");
      })
      .catch((e: Error) => alive && setError(e.message));
    return () => {
      alive = false;
    };
  }, [days]);

  const list = (kind: "new" | "stale", rows: AssetChange[], total: number) => (
    <Card className="gap-2 overflow-x-auto p-4">
      <h2 className="font-medium text-sm">
        {t(kind)} <span className="text-muted-foreground tabular-nums">{total}</span>
      </h2>
      {rows.length === 0 ? (
        <p className="py-6 text-center text-muted-foreground text-sm">{t("empty")}</p>
      ) : (
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t("asset")}</TableHead>
              <TableHead>{t(kind === "new" ? "found" : "lastSeen")}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {rows.map((a) => (
              <TableRow key={a.id}>
                <TableCell className="max-w-72">
                  <span className="block truncate font-medium">{a.label}</span>
                  <Badge variant="secondary" className="mt-1">
                    {t(`type.${a.type}`)}
                  </Badge>
                </TableCell>
                <TableCell className="text-muted-foreground tabular-nums">
                  {format.dateTime(new Date(kind === "new" ? a.created_at : a.last_seen), {
                    dateStyle: "short",
                    timeStyle: "short",
                  })}
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
      {total > rows.length && (
        <p className="text-muted-foreground text-xs">{t("more", { count: total - rows.length })}</p>
      )}
    </Card>
  );

  return (
    <div className="flex flex-col gap-4">
      <PageTitle icon={Replace} title={t("title")} desc={t("desc")} />
      <Select value={days} onValueChange={setDays}>
        <SelectTrigger id="asset-days" size="sm" className="w-40" aria-label={t("period")}>
          <SelectValue />
        </SelectTrigger>
        <SelectContent>
          {PERIODS.map((d) => (
            <SelectItem key={d} value={d}>
              {t("days", { count: Number(d) })}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
      {error && <p className="text-red-700 text-sm dark:text-red-300">{error}</p>}
      {!data && !error && <Loader2Icon className="mx-auto my-12 size-5 animate-spin" />}
      {data && (
        <div className="grid items-start gap-4 lg:grid-cols-2">
          {list("new", data.new, data.new_total)}
          {list("stale", data.stale, data.stale_total)}
        </div>
      )}
      <p className="text-muted-foreground text-xs">{t("note")}</p>
    </div>
  );
}
