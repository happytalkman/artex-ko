"use client";

import * as React from "react";

import { KeyRound, Trash2 } from "lucide-react";
import { useTranslations } from "next-intl";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { extensionApi, type TestAccount } from "@/lib/extension-api";

const EMPTY = { name: "", username: "", password: "", totp: "", login_url: "", note: "" };

const FIELDS = [
  { key: "name", label: "name", type: "text", required: true },
  { key: "username", label: "username", type: "text", required: true },
  { key: "password", label: "password", type: "password", required: false },
  { key: "totp", label: "totp", type: "password", required: false },
  { key: "login_url", label: "loginUrl", type: "url", required: false },
  { key: "note", label: "note", type: "text", required: false },
] as const;

const PLACEHOLDER: Partial<Record<keyof typeof EMPTY, "namePlaceholder" | "totpPlaceholder">> = {
  name: "namePlaceholder",
  totp: "totpPlaceholder",
};

export function TestAccounts({ taskId }: { taskId: string }) {
  const t = useTranslations("extension.account");
  const id = React.useId();
  const [items, setItems] = React.useState<TestAccount[]>([]);
  const [draft, setDraft] = React.useState(EMPTY);
  const [busy, setBusy] = React.useState(false);

  React.useEffect(() => {
    extensionApi
      .testAccounts(taskId)
      .then(setItems)
      .catch((e: Error) => toast.error(e.message));
  }, [taskId]);

  async function run(work: () => Promise<unknown>) {
    setBusy(true);
    try {
      await work();
      setItems(await extensionApi.testAccounts(taskId));
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const add = (e: React.FormEvent) => {
    e.preventDefault();
    void run(async () => {
      await extensionApi.addTestAccount(taskId, draft);
      setDraft(EMPTY);
      toast.success(t("added"));
    });
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <KeyRound className="size-4 text-sky-500" /> {t("title")}
          <span className="font-normal text-muted-foreground text-xs">{t("hint")}</span>
        </CardTitle>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        <p className="text-amber-600 text-xs">{t("warn")}</p>
        {items.length === 0 ? (
          <p className="text-muted-foreground text-sm">{t("empty")}</p>
        ) : (
          <ul className="flex flex-col gap-2">
            {items.map((a) => (
              <li key={a.id} className="flex items-center justify-between gap-3 rounded-md border px-2.5 py-2">
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2 text-sm">
                    <span className="font-medium">{a.name}</span>
                    <span className="font-mono text-xs">{a.username}</span>
                    {a.has_password && <Badge variant="secondary">{t("hasPassword")}</Badge>}
                    {a.has_totp && <Badge variant="secondary">{t("hasTotp")}</Badge>}
                  </div>
                  <p className="truncate text-muted-foreground text-xs">
                    {[a.login_url, a.note].filter(Boolean).join(" · ")}
                  </p>
                </div>
                <Button
                  variant="ghost"
                  size="icon"
                  className="size-7 shrink-0"
                  disabled={busy}
                  aria-label={t("delete", { name: a.name })}
                  onClick={() => void run(() => extensionApi.deleteTestAccount(taskId, a.id))}
                >
                  <Trash2 className="size-4" />
                </Button>
              </li>
            ))}
          </ul>
        )}
        <form className="flex flex-col gap-3 border-t pt-3" autoComplete="off" onSubmit={add}>
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
            {FIELDS.map((f) => {
              const hint = PLACEHOLDER[f.key];
              return (
                <div key={f.key} className="flex flex-col gap-1">
                  <Label htmlFor={`${id}-${f.key}`} className="text-muted-foreground text-xs">
                    {t(f.label)}
                  </Label>
                  <Input
                    id={`${id}-${f.key}`}
                    type={f.type}
                    required={f.required}
                    autoComplete={f.type === "password" ? "new-password" : "off"}
                    className="h-8 text-sm"
                    placeholder={hint && t(hint)}
                    value={draft[f.key]}
                    onChange={(e) => setDraft({ ...draft, [f.key]: e.target.value })}
                  />
                </div>
              );
            })}
          </div>
          <Button type="submit" size="sm" variant="outline" className="self-start" disabled={busy}>
            {t("add")}
          </Button>
        </form>
      </CardContent>
    </Card>
  );
}
