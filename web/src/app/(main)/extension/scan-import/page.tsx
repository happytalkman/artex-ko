"use client";

import { FileUp } from "lucide-react";

import { ImportPanel } from "@/components/extension-import";
import { extensionApi } from "@/lib/extension-api";

export default function ScanImportPage() {
  return (
    <ImportPanel namespace="import" icon={FileUp} accept=".json,.jsonl,.sarif,.txt" send={extensionApi.importScan} />
  );
}
