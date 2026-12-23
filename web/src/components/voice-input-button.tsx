"use client";

import * as React from "react";

import { Loader2Icon, MicIcon, Square, XIcon } from "lucide-react";
import { useLocale, useTranslations } from "next-intl";
import { toast } from "sonner";

import { CopyButton } from "@/components/copy-button";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Progress } from "@/components/ui/progress";
import { api } from "@/lib/api";
import { MOCK } from "@/lib/mock/enabled";
import type { SpeechStatus } from "@/lib/types";
import { recordingToWav } from "@/lib/wav";

const MAX_SECONDS = 120; // speech/speech.go MaxSeconds
const INSTALL_COMMAND = "brew install whisper-cpp";

const clock = (s: number) => `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
const megabytes = (n: number) => Math.round(n / 1_000_000);

type Phase = "idle" | "starting" | "recording" | "transcribing";

// VoiceInputButton 은 말한 내용을 글자로 바꿔 onText 로 넘긴다. 메시지를 보내지는 않는다.
// 도메인이나 IP 를 잘못 알아들을 수 있어 사용자가 읽고 직접 보내야 한다.
export function VoiceInputButton({ onText, disabled }: { onText: (text: string) => void; disabled?: boolean }) {
  const t = useTranslations("chat.voice");
  const locale = useLocale();
  const [phase, setPhase] = React.useState<Phase>("idle");
  const [seconds, setSeconds] = React.useState(0);
  const [setup, setSetup] = React.useState<SpeechStatus | null>(null);
  const recorder = React.useRef<MediaRecorder | null>(null);
  const alive = React.useRef(true);
  const latestOnText = React.useRef(onText);
  latestOnText.current = onText;

  // 다른 대화로 옮기면 녹음을 버리고 마이크를 끈다.
  React.useEffect(() => {
    alive.current = true;
    return () => {
      alive.current = false;
      release(recorder.current);
    };
  }, []);

  React.useEffect(() => {
    if (phase !== "recording") return;
    const started = Date.now();
    const timer = setInterval(() => {
      const elapsed = Math.floor((Date.now() - started) / 1000);
      setSeconds(elapsed);
      if (elapsed >= MAX_SECONDS && recorder.current?.state === "recording") recorder.current.stop();
    }, 250);
    return () => clearInterval(timer);
  }, [phase]);

  const downloading = setup?.downloading ?? false;
  React.useEffect(() => {
    if (!downloading) return;
    const timer = setInterval(() => {
      api
        .speechStatus()
        .then(setSetup)
        .catch(() => undefined); // 일시 오류, 다음 주기에 다시 묻는다
    }, 1000);
    return () => clearInterval(timer);
  }, [downloading]);

  const transcribe = async (recording: Blob) => {
    setPhase("transcribing");
    try {
      const { text } = await api.speechTranscribe(await recordingToWav(recording, MAX_SECONDS), locale);
      if (!alive.current) return;
      if (text) latestOnText.current(text);
      else toast.info(t("nothingHeard"));
    } catch (e) {
      if (alive.current) toast.error(t("failed", { error: (e as Error).message }));
    } finally {
      if (alive.current) setPhase("idle");
    }
  };

  const start = async () => {
    setPhase("starting");
    try {
      const status = await api.speechStatus();
      if (!alive.current) return;
      if (!status.engine || !status.model) {
        setSetup(status);
        setPhase("idle");
        return;
      }
      // 보안 연결(HTTPS 또는 localhost)이 아니면 브라우저가 마이크 기능을 아예 내주지 않는다.
      if (!navigator.mediaDevices) throw new Error(t("insecure"));
      const stream = await navigator.mediaDevices.getUserMedia({ audio: { channelCount: 1, noiseSuppression: true } });
      if (!alive.current) {
        for (const track of stream.getTracks()) track.stop();
        return;
      }
      const chunks: Blob[] = [];
      const next = new MediaRecorder(stream);
      next.ondataavailable = (e) => chunks.push(e.data);
      next.onstop = () => {
        release(next);
        void transcribe(new Blob(chunks, { type: next.mimeType }));
      };
      recorder.current = next;
      next.start();
      setSeconds(0);
      setPhase("recording");
    } catch (e) {
      if (!alive.current) return;
      setPhase("idle");
      const error = e as Error;
      if (error.name === "NotAllowedError") toast.error(t("denied"));
      else if (error.name === "NotFoundError") toast.error(t("noMicrophone"));
      else toast.error(t("failed", { error: error.message }));
    }
  };

  const cancel = () => {
    release(recorder.current);
    setPhase("idle");
  };

  if (MOCK) return null;
  return (
    <>
      {phase === "recording" ? (
        <div className="flex items-center gap-1">
          <Button size="icon" variant="ghost" onClick={cancel} title={t("cancel")} aria-label={t("cancel")}>
            <XIcon className="size-4" />
          </Button>
          <Button
            variant="destructive"
            className="tabular-nums"
            onClick={() => recorder.current?.stop()}
            title={t("stop")}
            aria-label={t("stop")}
          >
            <Square className="size-3.5 animate-pulse fill-current" />
            {clock(seconds)}
          </Button>
        </div>
      ) : (
        <Button
          size="icon"
          variant="ghost"
          onClick={() => void start()}
          disabled={disabled === true || phase !== "idle"}
          title={phase === "transcribing" ? t("transcribing") : t("start")}
          aria-label={phase === "transcribing" ? t("transcribing") : t("start")}
        >
          {phase === "idle" ? <MicIcon className="size-4" /> : <Loader2Icon className="size-4 animate-spin" />}
        </Button>
      )}
      <Dialog open={setup !== null} onOpenChange={(open) => !open && setSetup(null)}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t("setup.title")}</DialogTitle>
            <DialogDescription>{t("setup.desc")}</DialogDescription>
          </DialogHeader>
          {setup && <SetupBody status={setup} onChange={setSetup} />}
        </DialogContent>
      </Dialog>
    </>
  );
}

function SetupBody({ status, onChange }: { status: SpeechStatus; onChange: (s: SpeechStatus) => void }) {
  const t = useTranslations("chat.voice");
  const [error, setError] = React.useState("");
  const run = async (action: () => Promise<SpeechStatus>) => {
    setError("");
    try {
      onChange(await action());
    } catch (e) {
      setError((e as Error).message);
    }
  };
  const problem = error || status.error;

  if (!status.engine) {
    return (
      <>
        <p className="text-sm">{t("setup.engineMissing")}</p>
        <div className="flex items-center justify-between rounded-md bg-muted px-3 py-2">
          <code className="font-mono text-xs">{INSTALL_COMMAND}</code>
          <CopyButton text={INSTALL_COMMAND} />
        </div>
        {error && <p className="text-destructive text-sm">{error}</p>}
        <DialogFooter>
          <Button onClick={() => void run(api.speechStatus)}>{t("setup.recheck")}</Button>
        </DialogFooter>
      </>
    );
  }
  if (status.model) return <p className="text-sm">{t("setup.ready")}</p>;
  if (status.downloading) {
    return (
      <div className="flex flex-col gap-2">
        <Progress value={(status.received / status.size) * 100} aria-label={t("setup.downloading")} />
        <p className="text-muted-foreground text-sm tabular-nums">
          {t("setup.progress", { received: megabytes(status.received), size: megabytes(status.size) })}
        </p>
      </div>
    );
  }
  return (
    <>
      <p className="text-sm">{t("setup.modelMissing", { size: megabytes(status.size) })}</p>
      {problem && <p className="text-destructive text-sm">{t("setup.downloadFailed", { error: problem })}</p>}
      <DialogFooter>
        <Button onClick={() => void run(api.speechDownload)}>{t("setup.download")}</Button>
      </DialogFooter>
    </>
  );
}

// release 는 결과를 받지 않고 녹음을 끝내고 마이크를 놓는다.
function release(recorder: MediaRecorder | null) {
  if (!recorder) return;
  recorder.onstop = null;
  if (recorder.state !== "inactive") recorder.stop();
  for (const track of recorder.stream.getTracks()) track.stop();
}
