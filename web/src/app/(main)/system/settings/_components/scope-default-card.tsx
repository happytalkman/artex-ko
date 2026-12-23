"use client";

import * as React from "react";

import { ShieldCheckIcon } from "lucide-react";
import { useTranslations } from "next-intl";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { ScopeDefault } from "@/lib/types";

const toLines = (text: string) =>
  text
    .split(/[\n,]/)
    .map((line) => line.trim())
    .filter(Boolean);

// 새 작업에 적용할 기본 범위. 불러오지 못하면 저장을 막아, 저장된 범위를 빈 값으로 덮어쓰지 않는다.
export function ScopeDefaultCard() {
  const t = useTranslations("settingsPage");
  const [enabled, setEnabled] = React.useState(false);
  const [allow, setAllow] = React.useState("");
  const [exclude, setExclude] = React.useState("");
  const [loaded, setLoaded] = React.useState(false);
  const [saving, setSaving] = React.useState(false);

  const apply = React.useCallback((s: ScopeDefault) => {
    setEnabled(s.enabled);
    setAllow(s.allow.join("\n"));
    setExclude(s.exclude.join("\n"));
  }, []);

  React.useEffect(() => {
    api
      .scopeDefault()
      .then((s) => {
        apply(s);
        setLoaded(true);
      })
      .catch((e) => toast.error(t("scopeDefault.loadFailed", { error: (e as Error).message })));
  }, [apply, t]);

  const save = () => {
    setSaving(true);
    api
      .setScopeDefault({ enabled, allow: toLines(allow), exclude: toLines(exclude) })
      .then((s) => {
        apply(s);
        toast.success(t("scopeDefault.saved"));
      })
      .catch((e) => toast.error(t("toast.saveFailed", { error: (e as Error).message })))
      .finally(() => setSaving(false));
  };

  return (
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <ShieldCheckIcon className="size-4" />
          {t("scopeDefault.title")}
        </CardTitle>
        <CardDescription>{t("scopeDefault.desc")}</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <div className="flex items-center justify-between gap-4">
          <Label htmlFor="scope-default-enabled" className="text-sm font-normal text-muted-foreground">
            {t("scopeDefault.enable")}
          </Label>
          <Switch
            id="scope-default-enabled"
            checked={enabled}
            disabled={!loaded || saving}
            onCheckedChange={setEnabled}
          />
        </div>
        <div className="flex flex-col gap-1.5">
          <Label htmlFor="scope-default-allow">{t("scopeDefault.allow")}</Label>
          <Textarea
            id="scope-default-allow"
            className="font-mono text-xs"
            rows={3}
            placeholder={"example.com\n10.0.0.0/24"}
            value={allow}
            disabled={!loaded || saving}
            onChange={(e) => setAllow(e.target.value)}
          />
          <p className="text-muted-foreground text-xs">{t("scopeDefault.allowHint")}</p>
        </div>
        <div className="flex flex-col gap-1.5">
          <Label htmlFor="scope-default-exclude">{t("scopeDefault.exclude")}</Label>
          <Textarea
            id="scope-default-exclude"
            className="font-mono text-xs"
            rows={3}
            placeholder={"pay.example.com\n10.0.0.1"}
            value={exclude}
            disabled={!loaded || saving}
            onChange={(e) => setExclude(e.target.value)}
          />
          <p className="text-muted-foreground text-xs">{t("scopeDefault.excludeHint")}</p>
        </div>
        <Button type="button" className="self-end" onClick={save} disabled={!loaded || saving}>
          {t("save")}
        </Button>
      </CardContent>
    </Card>
  );
}
