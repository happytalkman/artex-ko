"use client";

import * as React from "react";

import { LibraryBig, Plus } from "lucide-react";
import { useTranslations } from "next-intl";
import { toast } from "sonner";

import { PageTitle } from "@/components/extension-ui";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { extensionApi, type GuidanceNote } from "@/lib/extension-api";

export default function GuidancePage() {
  const t = useTranslations("extension.library");
  const [notes, setNotes] = React.useState<GuidanceNote[] | null>(null);
  const [error, setError] = React.useState("");
  const [draft, setDraft] = React.useState<GuidanceNote | null>(null);
  const [removing, setRemoving] = React.useState<GuidanceNote | null>(null);
  const [busy, setBusy] = React.useState(false);

  React.useEffect(() => {
    extensionApi
      .guidance()
      .then(setNotes)
      .catch((e: Error) => setError(e.message));
  }, []);

  async function change(action: Promise<unknown>, message: string) {
    setBusy(true);
    try {
      await action;
      setDraft(null);
      setRemoving(null);
      toast.success(message);
      setNotes(await extensionApi.guidance());
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <PageTitle icon={LibraryBig} title={t("title")} desc={t("desc")} />
        <Button onClick={() => setDraft({ id: 0, keyword: "", title: "", body: "" })}>
          <Plus />
          {t("add")}
        </Button>
      </div>
      {error && <p className="text-red-700 text-sm dark:text-red-300">{error}</p>}
      {notes?.length === 0 && <Card className="p-12 text-center text-muted-foreground text-sm">{t("empty")}</Card>}
      <div className="grid items-start gap-4 md:grid-cols-2">
        {(notes ?? []).map((n) => (
          <Card key={n.id} className="gap-2 p-4">
            <div className="flex items-start justify-between gap-2">
              <h2 className="min-w-0 break-words font-medium text-sm">{n.title}</h2>
              <Badge variant="secondary" className="max-w-40">
                <span className="truncate">{n.keyword}</span>
              </Badge>
            </div>
            <p className="line-clamp-6 whitespace-pre-wrap break-words text-muted-foreground text-sm">{n.body}</p>
            <div className="flex gap-2">
              <Button variant="outline" size="sm" onClick={() => setDraft(n)}>
                {t("edit")}
              </Button>
              <Button variant="ghost" size="sm" onClick={() => setRemoving(n)}>
                {t("remove")}
              </Button>
            </div>
          </Card>
        ))}
      </div>

      <Dialog open={draft !== null} onOpenChange={(open) => !open && setDraft(null)}>
        <DialogContent>
          {draft && (
            <form
              className="grid gap-4"
              onSubmit={(e) => {
                e.preventDefault();
                void change(extensionApi.saveGuidance(draft), t("saved"));
              }}
            >
              <DialogHeader>
                <DialogTitle>{t(draft.id ? "edit" : "add")}</DialogTitle>
                <DialogDescription>{t("keywordHint")}</DialogDescription>
              </DialogHeader>
              <div className="grid gap-2">
                <Label htmlFor="note-keyword">{t("keyword")}</Label>
                <Input
                  id="note-keyword"
                  required
                  maxLength={100}
                  placeholder="sql"
                  value={draft.keyword}
                  onChange={(e) => setDraft({ ...draft, keyword: e.target.value })}
                />
              </div>
              <div className="grid gap-2">
                <Label htmlFor="note-title">{t("name")}</Label>
                <Input
                  id="note-title"
                  required
                  maxLength={200}
                  value={draft.title}
                  onChange={(e) => setDraft({ ...draft, title: e.target.value })}
                />
              </div>
              <div className="grid gap-2">
                <Label htmlFor="note-body">{t("body")}</Label>
                <Textarea
                  id="note-body"
                  required
                  maxLength={10000}
                  className="max-h-80 min-h-40"
                  value={draft.body}
                  onChange={(e) => setDraft({ ...draft, body: e.target.value })}
                />
              </div>
              <DialogFooter>
                <Button type="submit" disabled={busy}>
                  {t("save")}
                </Button>
              </DialogFooter>
            </form>
          )}
        </DialogContent>
      </Dialog>

      <AlertDialog open={removing !== null} onOpenChange={(open) => !open && setRemoving(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t("removeTitle", { name: removing?.title ?? "" })}</AlertDialogTitle>
            <AlertDialogDescription>{t("removeDesc")}</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("cancel")}</AlertDialogCancel>
            <AlertDialogAction
              onClick={() => removing && void change(extensionApi.deleteGuidance(removing.id), t("removed"))}
            >
              {t("remove")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
