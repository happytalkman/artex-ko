"use client";

import * as React from "react";

import {
  ActivityIcon,
  ArrowRightIcon,
  BellIcon,
  CheckIcon,
  CpuIcon,
  CrosshairIcon,
  DatabaseIcon,
  DownloadIcon,
  FileTextIcon,
  GaugeIcon,
  GlobeIcon,
  LockIcon,
  NetworkIcon,
  RadarIcon,
  ShieldCheckIcon,
  TerminalIcon,
  WorkflowIcon,
} from "lucide-react";
import { useTranslations } from "next-intl";

import { LOCALE_LABELS, LOCALES, type Locale } from "@/i18n/config";
import { setActiveLocale, useActiveLocale } from "@/i18n/locale-store";

type Feature = { title: string; desc: string };
type Step = { title: string; desc: string };
type Stat = { value: string; label: string };
type Metric = { value: string; label: string };

const FEATURE_ICONS = [
  GaugeIcon,
  NetworkIcon,
  FileTextIcon,
  ActivityIcon,
  LockIcon,
  CpuIcon,
  BellIcon,
  WorkflowIcon,
] as const;

const ROW_TONES: Record<string, string> = {
  ok: "bg-emerald-500/10 text-emerald-700 dark:text-emerald-400",
  warn: "bg-amber-500/10 text-amber-700 dark:text-amber-400",
  new: "bg-sky-500/10 text-sky-700 dark:text-sky-400",
};

function SectionTitle({ eyebrow, title, desc }: { eyebrow: string; title: string; desc: string }) {
  return (
    <div className="mx-auto max-w-2xl text-center">
      <p className="text-xs font-semibold tracking-[0.18em] text-muted-foreground uppercase">{eyebrow}</p>
      <h2 className="mt-3 text-3xl font-semibold tracking-tight text-balance break-keep sm:text-4xl">{title}</h2>
      <p className="mt-4 text-base leading-relaxed text-muted-foreground text-pretty">{desc}</p>
    </div>
  );
}

export function LandingPage() {
  const t = useTranslations("landing");
  const locale = useActiveLocale();

  const stats = t.raw("stats") as Stat[];
  const features = t.raw("features.items") as Feature[];
  const steps = t.raw("install.steps") as Step[];
  const points = t.raw("console.points") as string[];
  const securityPoints = t.raw("security.points") as string[];
  const rows = t.raw("visual.rows") as { name: string; state: string; tone: string }[];
  const metrics = t.raw("visual.metrics") as Metric[];

  return (
    <div className="min-h-screen bg-background text-foreground">
      <header className="sticky top-0 z-40 border-b border-border/60 bg-background/80 backdrop-blur">
        <div className="mx-auto flex h-16 w-full max-w-6xl items-center gap-6 px-6">
          <a href="#top" className="flex items-center gap-2.5">
            {/* biome-ignore lint/performance/noImgElement: 정적 로고는 최적화가 필요 없다 */}
            <img src="/logo.svg" alt="" className="size-8 rounded-lg" />
            <span className="text-lg font-semibold tracking-tight">ARTEX</span>
          </a>
          <nav className="ml-4 hidden items-center gap-6 text-sm text-muted-foreground md:flex">
            <a className="transition-colors hover:text-foreground" href="#features">
              {t("nav.features")}
            </a>
            <a className="transition-colors hover:text-foreground" href="#console">
              {t("nav.console")}
            </a>
            <a className="transition-colors hover:text-foreground" href="#install">
              {t("nav.install")}
            </a>
            <a className="transition-colors hover:text-foreground" href="#security">
              {t("nav.security")}
            </a>
          </nav>
          <div className="ml-auto flex items-center gap-3">
            <label className="sr-only" htmlFor="landing-locale">
              {t("nav.language")}
            </label>
            <select
              id="landing-locale"
              value={locale}
              onChange={(event) => setActiveLocale(event.target.value as Locale)}
              className="h-9 rounded-md border border-border bg-background px-2 text-sm text-muted-foreground outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              {LOCALES.map((item) => (
                <option key={item} value={item}>
                  {LOCALE_LABELS[item]}
                </option>
              ))}
            </select>
            <a
              href="/login"
              className="inline-flex h-9 items-center gap-2 rounded-md bg-primary px-4 text-sm font-medium text-primary-foreground transition-opacity hover:opacity-90"
            >
              <CrosshairIcon className="size-4" />
              {t("nav.open")}
            </a>
          </div>
        </div>
      </header>

      <main id="top">
        {/* Hero */}
        <section className="relative overflow-hidden border-b border-border/60">
          <div className="pointer-events-none absolute inset-0 bg-gradient-to-b from-muted/60 via-background to-background" />
          <div className="relative mx-auto grid w-full max-w-6xl gap-14 px-6 py-20 lg:grid-cols-[1.05fr_0.95fr] lg:items-center lg:py-28">
            <div>
              <span className="inline-flex items-center gap-2 rounded-full border border-border bg-background/70 px-3 py-1 text-xs font-medium text-muted-foreground">
                <CrosshairIcon className="size-3.5" />
                {t("hero.badge")}
              </span>
              <h1 className="mt-6 text-4xl font-semibold tracking-tight text-balance break-keep sm:text-5xl lg:text-[3.4rem] lg:leading-[1.08]">
                {t("hero.title")}
              </h1>
              <p className="mt-6 max-w-xl text-base leading-relaxed text-muted-foreground text-pretty sm:text-lg">
                {t("hero.desc")}
              </p>
              <div className="mt-9 flex flex-col gap-3 sm:flex-row sm:items-center">
                <a
                  href="/login"
                  className="inline-flex h-12 items-center justify-center gap-2 rounded-lg bg-primary px-6 text-sm font-semibold text-primary-foreground transition-opacity hover:opacity-90"
                >
                  <CrosshairIcon className="size-4" />
                  {t("hero.open")}
                  <ArrowRightIcon className="size-4" />
                </a>
                <a
                  href="#install"
                  className="inline-flex h-12 items-center justify-center gap-2 rounded-lg border border-border bg-background px-6 text-sm font-medium transition-colors hover:bg-muted"
                >
                  <TerminalIcon className="size-4" />
                  {t("hero.install")}
                </a>
              </div>
              <p className="mt-4 text-xs text-muted-foreground">{t("hero.note")}</p>
            </div>

            {/* Attack progress preview */}
            <div className="relative">
              <div className="rounded-2xl border border-border bg-card p-5 shadow-xl shadow-black/5">
                <div className="flex items-center justify-between gap-4">
                  <div className="flex items-center gap-2.5">
                    <span className="flex size-8 items-center justify-center rounded-md bg-primary text-primary-foreground">
                      <RadarIcon className="size-4" />
                    </span>
                    <div>
                      <p className="text-sm font-semibold">{t("visual.title")}</p>
                      <p className="text-xs text-muted-foreground">{t("visual.subtitle")}</p>
                    </div>
                  </div>
                  <span className="rounded-full bg-emerald-500/10 px-2.5 py-1 text-[11px] font-medium text-emerald-700 dark:text-emerald-400">
                    {t("visual.status")}
                  </span>
                </div>
                <div className="mt-5 space-y-2">
                  {rows.map((row) => (
                    <div
                      key={row.name}
                      className="flex items-center gap-3 rounded-lg border border-border/70 bg-background/60 px-3 py-2"
                    >
                      <CheckIcon className="size-3.5 shrink-0 text-muted-foreground" />
                      <code className="min-w-0 flex-1 truncate font-mono text-[11px] text-muted-foreground">
                        {row.name}
                      </code>
                      <span
                        className={`shrink-0 rounded px-1.5 py-0.5 text-[10px] font-semibold ${ROW_TONES[row.tone] ?? ROW_TONES.ok}`}
                      >
                        {row.state}
                      </span>
                    </div>
                  ))}
                </div>
                <div className="mt-5 grid grid-cols-3 gap-2 border-t border-border/70 pt-4 text-center">
                  {metrics.map((metric) => (
                    <div key={metric.label}>
                      <p className="text-lg font-semibold">{metric.value}</p>
                      <p className="text-[11px] text-muted-foreground">{metric.label}</p>
                    </div>
                  ))}
                </div>
              </div>
              <div className="mt-4 flex items-center justify-between rounded-lg border border-border bg-background px-3 py-2 text-xs">
                <span className="text-muted-foreground">{t("visual.mode")}</span>
                <span className="font-medium">{t("visual.modeValue")}</span>
              </div>
            </div>
          </div>
        </section>

        {/* Stats */}
        <section className="border-b border-border/60 bg-muted/30">
          <div className="mx-auto grid w-full max-w-6xl grid-cols-2 gap-8 px-6 py-10 md:grid-cols-4">
            {stats.map((stat) => (
              <div key={stat.label}>
                <p className="text-base font-semibold tracking-tight">{stat.value}</p>
                <p className="mt-1 text-xs text-muted-foreground">{stat.label}</p>
              </div>
            ))}
          </div>
        </section>

        {/* Features */}
        <section id="features" className="scroll-mt-20 py-20">
          <div className="mx-auto w-full max-w-6xl px-6">
            <SectionTitle eyebrow={t("features.eyebrow")} title={t("features.title")} desc={t("features.desc")} />
            <div className="mt-12 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
              {features.map((feature, index) => {
                const Icon = FEATURE_ICONS[index] ?? GaugeIcon;
                return (
                  <div
                    key={feature.title}
                    className="group rounded-xl border border-border bg-card p-5 transition-colors hover:border-foreground/20"
                  >
                    <span className="flex size-9 items-center justify-center rounded-lg bg-muted text-foreground">
                      <Icon className="size-4" />
                    </span>
                    <h3 className="mt-4 text-sm font-semibold">{feature.title}</h3>
                    <p className="mt-2 text-sm leading-relaxed text-muted-foreground">{feature.desc}</p>
                  </div>
                );
              })}
            </div>
            <div className="mt-8 flex flex-wrap items-center justify-center gap-x-6 gap-y-2 text-xs text-muted-foreground">
              <span className="inline-flex items-center gap-1.5">
                <DatabaseIcon className="size-3.5" />
                PostgreSQL
              </span>
              <span className="inline-flex items-center gap-1.5">
                <TerminalIcon className="size-3.5" />
                Go · 단일 바이너리
              </span>
              <span className="inline-flex items-center gap-1.5">
                <GlobeIcon className="size-3.5" />
                한국어 · English · 中文 · Español
              </span>
              <span className="inline-flex items-center gap-1.5">
                <LockIcon className="size-3.5" />
                AGPL-3.0
              </span>
            </div>
          </div>
        </section>

        {/* Offensive console */}
        <section id="console" className="scroll-mt-20 border-y border-border/60 bg-muted/30 py-20">
          <div className="mx-auto grid w-full max-w-6xl gap-10 px-6 lg:grid-cols-[1.1fr_0.9fr] lg:items-start">
            <div>
              <p className="text-xs font-semibold tracking-[0.18em] text-muted-foreground uppercase">
                {t("console.eyebrow")}
              </p>
              <h2 className="mt-3 text-3xl font-semibold tracking-tight text-balance break-keep sm:text-4xl">
                {t("console.title")}
              </h2>
              <p className="mt-4 text-base leading-relaxed text-muted-foreground text-pretty">{t("console.desc")}</p>
              <ul className="mt-7 space-y-3">
                {points.map((point) => (
                  <li key={point} className="flex gap-3 text-sm leading-relaxed">
                    <CheckIcon className="mt-0.5 size-4 shrink-0 text-emerald-600 dark:text-emerald-400" />
                    <span className="text-muted-foreground">{point}</span>
                  </li>
                ))}
              </ul>
              <div className="mt-7 grid gap-3 sm:grid-cols-2">
                <div className="rounded-lg border border-border bg-background p-4">
                  <p className="flex items-center gap-2 text-xs font-medium text-muted-foreground">
                    <GlobeIcon className="size-3.5" />
                    {t("console.platform")}
                  </p>
                  <p className="mt-1.5 text-sm font-medium">{t("console.platformValue")}</p>
                </div>
                <div className="rounded-lg border border-border bg-background p-4">
                  <p className="flex items-center gap-2 text-xs font-medium text-muted-foreground">
                    <DatabaseIcon className="size-3.5" />
                    {t("console.storage")}
                  </p>
                  <p className="mt-1.5 text-sm font-medium">{t("console.storageValue")}</p>
                </div>
              </div>
            </div>

            <div className="rounded-2xl border border-border bg-card p-6 shadow-xl shadow-black/5 lg:sticky lg:top-24">
              <div className="flex items-center justify-between">
                <h3 className="text-lg font-semibold">{t("console.openTitle")}</h3>
                <span className="rounded-full border border-border px-2.5 py-0.5 text-[11px] text-muted-foreground">
                  v1.0.0
                </span>
              </div>
              <p className="mt-2 text-sm text-muted-foreground">{t("console.openDesc")}</p>
              <div className="mt-6 space-y-2.5">
                <a
                  href="/login"
                  className="flex w-full items-center justify-between rounded-lg bg-primary px-4 py-3 text-sm font-semibold text-primary-foreground transition-opacity hover:opacity-90"
                >
                  <span className="inline-flex items-center gap-2">
                    <CrosshairIcon className="size-4" />
                    {t("console.openConsole")}
                  </span>
                  <ArrowRightIcon className="size-4 opacity-70" />
                </a>
                <a
                  href="#install"
                  className="flex w-full items-center justify-between rounded-lg border border-border px-4 py-3 text-sm font-medium transition-colors hover:bg-muted"
                >
                  <span className="inline-flex items-center gap-2">
                    <TerminalIcon className="size-4" />
                    {t("console.installGuide")}
                  </span>
                  <span className="font-mono text-[11px] text-muted-foreground">#install</span>
                </a>
              </div>
              <dl className="mt-6 space-y-2 border-t border-border/70 pt-4 text-xs">
                <div className="flex justify-between gap-4">
                  <dt className="text-muted-foreground">{t("console.versionLabel")}</dt>
                  <dd className="font-medium">1.0.0</dd>
                </div>
                <div className="flex justify-between gap-4">
                  <dt className="text-muted-foreground">{t("console.recordsLabel")}</dt>
                  <dd className="font-medium">{t("console.recordsValue")}</dd>
                </div>
                <div className="flex justify-between gap-4">
                  <dt className="text-muted-foreground">{t("console.requirementLabel")}</dt>
                  <dd className="text-right font-medium">{t("console.requirementValue")}</dd>
                </div>
              </dl>
              <p className="mt-5 rounded-md bg-muted/60 px-3 py-2 text-[11px] leading-relaxed text-muted-foreground">
                {t("console.note")}
              </p>
            </div>
          </div>
        </section>

        {/* Install */}
        <section id="install" className="scroll-mt-20 py-20">
          <div className="mx-auto w-full max-w-6xl px-6">
            <SectionTitle eyebrow={t("install.eyebrow")} title={t("install.title")} desc={t("install.desc")} />
            <ol className="mt-12 grid gap-4 md:grid-cols-3">
              {steps.map((step, index) => (
                <li key={step.title} className="rounded-xl border border-border bg-card p-6">
                  <span className="flex size-8 items-center justify-center rounded-full border border-border bg-background text-sm font-semibold">
                    {index + 1}
                  </span>
                  <h3 className="mt-4 text-sm font-semibold">{step.title}</h3>
                  <p className="mt-2 text-sm leading-relaxed text-muted-foreground">{step.desc}</p>
                </li>
              ))}
            </ol>
          </div>
        </section>

        {/* Security */}
        <section id="security" className="scroll-mt-20 border-t border-border/60 py-20">
          <div className="mx-auto w-full max-w-4xl px-6">
            <div className="rounded-2xl border border-destructive/30 bg-destructive/5 p-7 sm:p-9">
              <div className="flex items-center gap-2.5">
                <ShieldCheckIcon className="size-5 text-destructive" />
                <h2 className="text-xl font-semibold tracking-tight">{t("security.title")}</h2>
              </div>
              <p className="mt-3 text-sm leading-relaxed text-muted-foreground text-pretty">{t("security.desc")}</p>
              <ul className="mt-5 space-y-2.5">
                {securityPoints.map((point) => (
                  <li key={point} className="flex gap-2.5 text-sm leading-relaxed">
                    <span className="mt-2 size-1.5 shrink-0 rounded-full bg-destructive/70" />
                    <span className="text-muted-foreground">{point}</span>
                  </li>
                ))}
              </ul>
              <p className="mt-6 text-xs text-muted-foreground">{t("security.license")}</p>
            </div>
          </div>
        </section>
      </main>

      <footer className="border-t border-border/60 bg-muted/30">
        <div className="mx-auto flex w-full max-w-6xl flex-col gap-4 px-6 py-10 text-sm text-muted-foreground sm:flex-row sm:items-center sm:justify-between">
          <div className="flex items-center gap-2.5">
            {/* biome-ignore lint/performance/noImgElement: 정적 로고는 최적화가 필요 없다 */}
            <img src="/logo.svg" alt="" className="size-6 rounded" />
            <div>
              <p className="font-medium text-foreground">{t("footer.project")}</p>
              <p className="text-xs">{t("footer.note")}</p>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-x-5 gap-y-2 text-xs">
            <span>{t("footer.license")}</span>
            <a
              href="https://github.com/jiwoochris/artex-ko"
              target="_blank"
              rel="noreferrer"
              className="underline-offset-4 hover:text-foreground hover:underline"
            >
              {t("footer.source")}
            </a>
            <a
              href="/downloads/README.txt"
              target="_blank"
              rel="noreferrer"
              className="underline-offset-4 hover:text-foreground hover:underline"
            >
              {t("footer.downloads")}
            </a>
          </div>
        </div>
      </footer>
    </div>
  );
}
