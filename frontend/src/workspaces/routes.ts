import { ChartNoAxesCombined, FileUp, ScrollText, Waves } from "lucide-react";
import type { LucideIcon } from "lucide-react";

export interface Workspace {
  readonly path: "/ingest" | "/well-logs" | "/experiments" | "/audit";
  readonly label: string;
  readonly title: string;
  readonly description: string;
  readonly icon: LucideIcon;
}

export const defaultWorkspace = "/ingest";

export const workspaces: readonly Workspace[] = [
  {
    path: defaultWorkspace,
    label: "Upload & QA",
    title: "LAS Upload & Preflight QA Inspector",
    description: "Inspect curve provenance, borehole quality and the preflight assurance gate before training.",
    icon: FileUp,
  },
  {
    path: "/well-logs",
    label: "Well Logs",
    title: "Multi-Track Well-Log Viewer",
    description: "Inspect well curves and model predictions on synchronized vertical depth tracks.",
    icon: Waves,
  },
  {
    path: "/experiments",
    label: "CV & SHAP",
    title: "Row-CV vs Blind-Well & SHAP Comparator",
    description: "Compare within-well interpolation with blind-well generalization and inspect model explanations.",
    icon: ChartNoAxesCombined,
  },
  {
    path: "/audit",
    label: "Audit & Exports",
    title: "Audit Ledger & PDF/Script Export",
    description: "Inspect the partition audit chain and export eligible assurance artifacts.",
    icon: ScrollText,
  },
];
