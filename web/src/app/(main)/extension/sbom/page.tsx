"use client";

import { PackageSearch } from "lucide-react";

import { ImportPanel } from "@/components/extension-import";
import { extensionApi } from "@/lib/extension-api";

export default function SbomPage() {
  return <ImportPanel namespace="sbom" icon={PackageSearch} accept=".json" external send={extensionApi.checkSbom} />;
}
