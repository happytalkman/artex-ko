"use client";

import * as React from "react";

import { KeyRound, Loader2Icon } from "lucide-react";
import { useTranslations } from "next-intl";
import { toast } from "sonner";

import { CopyButton } from "@/components/copy-button";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { type ApiToken, extensionApi } from "@/lib/extension-api";

const DAYS = [7, 30, 90, 365];
const SCOPES = ["ci", "report", "mcp", "metrics"];

const fmt = (v: string | null) => (v ? new Date(v).toLocaleString() : "-");

function tokenState(it: ApiToken) {
  if (it.revoked_at) return "revoked";
  return new Date(it.expires_at) <= new Date() ? "expired" : "active";
}

export default function ApiTokensPage() {
  const t = useTranslations("extension.token");
  const [items, setItems] = React.useState<ApiToken[] | null>(null);
  const [error, setError] = React.useState("");
  const [name, setName] = React.useState("");
  const [scope, setScope] = React.useState("ci");
  const [days, setDays] = React.useState("30");
  const [busy, setBusy] = React.useState(false);
  const [secret, setSecret] = React.useState("");
  const [origin, setOrigin] = React.useState("http://127.0.0.1:8787");

  const load = React.useCallback(async () => {
    try {
      setItems(await extensionApi.tokens());
      setError("");
    } catch (e) {
      setError((e as Error).message);
    }
  }, []);
  React.useEffect(() => void load(), [load]);
  React.useEffect(() => setOrigin(window.location.origin), []);

  async function create(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      const r = await extensionApi.createToken({ name: name.trim(), scope, days: Number(days) });
      setSecret(r.token);
      setName("");
      await load();
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function revoke(id: number) {
    try {
      await extensionApi.revokeToken(id);
      toast.success(t("revoked"));
    } catch (err) {
      toast.error((err as Error).message);
    }
    await load();
  }

  const snippets = [
    {
      id: "mcp",
      code: `claude mcp add --transport http artex ${origin}/api/mcp-server --header "Authorization: Bearer artex_pat_..."`,
    },
    {
      id: "metrics",
      code: `scrape_configs:
  - job_name: artex
    scheme: ${origin.startsWith("https") ? "https" : "http"}
    metrics_path: /api/metrics
    authorization:
      credentials: artex_pat_...
    static_configs:
      - targets: ["${origin.replace(/^https?:\/\//, "")}"]`,
    },
  ] as const;

  return (
    <div className="flex flex-col gap-4">
      <div>
        <h1 className="flex items-center gap-2 font-semibold text-xl tracking-tight">
          <KeyRound className="size-5 text-muted-foreground" />
          {t("title")}
        </h1>
        <p className="mt-1 text-muted-foreground text-sm">{t("desc")}</p>
      </div>

      <Card className="p-4">
        <form className="flex flex-wrap items-end gap-4" onSubmit={(e) => void create(e)}>
          <div className="grid min-w-56 flex-1 gap-2">
            <Label htmlFor="token-name">{t("name")}</Label>
            <Input
              id="token-name"
              maxLength={80}
              placeholder={t("namePlaceholder")}
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
          </div>
          <div className="grid gap-2">
            <Label htmlFor="token-scope">{t("scope")}</Label>
            <Select value={scope} onValueChange={setScope}>
              <SelectTrigger id="token-scope" className="w-64">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {SCOPES.map((s) => (
                  <SelectItem key={s} value={s}>
                    {t(`scopes.${s}`)}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          <div className="grid gap-2">
            <Label htmlFor="token-days">{t("expires")}</Label>
            <Select value={days} onValueChange={setDays}>
              <SelectTrigger id="token-days" className="w-32">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {DAYS.map((d) => (
                  <SelectItem key={d} value={String(d)}>
                    {t("days", { count: d })}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          <Button type="submit" disabled={busy || !name.trim()}>
            {t("create")}
          </Button>
        </form>
      </Card>

      <Card className="overflow-x-auto py-0">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t("name")}</TableHead>
              <TableHead>{t("scope")}</TableHead>
              <TableHead>{t("status")}</TableHead>
              <TableHead>{t("expires")}</TableHead>
              <TableHead>{t("lastUsed")}</TableHead>
              <TableHead className="text-right">{t("action")}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {!items?.length ? (
              <TableRow>
                <TableCell colSpan={6} className="py-12 text-center text-muted-foreground text-sm">
                  {error || (items ? t("empty") : <Loader2Icon className="mx-auto size-5 animate-spin" />)}
                </TableCell>
              </TableRow>
            ) : (
              items.map((it) => {
                const state = tokenState(it);
                return (
                  <TableRow key={it.id}>
                    <TableCell>
                      <span className="font-medium">{it.name}</span>
                      <span className="ml-2 font-mono text-muted-foreground text-xs">{it.hint}</span>
                    </TableCell>
                    <TableCell>{t(`scopes.${it.scope}`)}</TableCell>
                    <TableCell>
                      <Badge variant={state === "active" ? "secondary" : "outline"}>{t(`states.${state}`)}</Badge>
                    </TableCell>
                    <TableCell className="tabular-nums">{fmt(it.expires_at)}</TableCell>
                    <TableCell className="tabular-nums">{fmt(it.last_used_at)}</TableCell>
                    <TableCell className="text-right">
                      {state === "active" && (
                        <AlertDialog>
                          <AlertDialogTrigger asChild>
                            <Button variant="outline" size="sm">
                              {t("revoke")}
                            </Button>
                          </AlertDialogTrigger>
                          <AlertDialogContent>
                            <AlertDialogHeader>
                              <AlertDialogTitle>{t("revokeTitle", { name: it.name })}</AlertDialogTitle>
                              <AlertDialogDescription>{t("revokeDesc")}</AlertDialogDescription>
                            </AlertDialogHeader>
                            <AlertDialogFooter>
                              <AlertDialogCancel>{t("cancel")}</AlertDialogCancel>
                              <AlertDialogAction onClick={() => void revoke(it.id)}>{t("revoke")}</AlertDialogAction>
                            </AlertDialogFooter>
                          </AlertDialogContent>
                        </AlertDialog>
                      )}
                    </TableCell>
                  </TableRow>
                );
              })
            )}
          </TableBody>
        </Table>
      </Card>

      <Card className="gap-4 p-4">
        {snippets.map((s) => (
          <div key={s.id} className="grid gap-2">
            <h2 className="font-medium text-sm">{t(`connect.${s.id}.title`)}</h2>
            <p className="text-muted-foreground text-xs">{t(`connect.${s.id}.desc`)}</p>
            <div className="flex items-start gap-2">
              <pre className="min-w-0 flex-1 overflow-x-auto rounded-md border bg-muted p-3 font-mono text-xs">
                {s.code}
              </pre>
              <CopyButton text={s.code} label={t("connect.copy")} />
            </div>
          </div>
        ))}
      </Card>

      <Dialog open={secret !== ""} onOpenChange={(open) => !open && setSecret("")}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t("createdTitle")}</DialogTitle>
            <DialogDescription>{t("createdDesc")}</DialogDescription>
          </DialogHeader>
          <code className="break-all rounded-md border bg-muted p-3 font-mono text-xs">{secret}</code>
          <CopyButton text={secret} label={t("copy")} size="default" />
        </DialogContent>
      </Dialog>
    </div>
  );
}
