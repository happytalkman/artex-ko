import type { ReactNode } from "react";

import type { Metadata } from "next";

export const metadata: Metadata = {
  title: "ARTEX · 자율 모의침투 공격 콘솔",
  description:
    "LLM 멀티 에이전트가 정찰부터 취약점 검증, 보고서 작성까지 자율적으로 수행하는 모의침투 공격 콘솔입니다. Go 단일 바이너리 + PostgreSQL, 웹 콘솔에서 바로 시작합니다.",
};

export default function ExternalLayout({ children }: Readonly<{ children: ReactNode }>) {
  return children;
}
