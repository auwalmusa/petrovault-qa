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
    title: "LAS Upload & Red-Team QA Inspector",
    description: "Upload curve data for a well and inspect validation results before it enters an experiment.",
    icon: FileUp,
  },
  {
    path: "/well-logs",
    label: "Well logs",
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
    label: "Audit & exports",
    title: "Audit Ledger & PDF/Script Export",
    description: "Inspect the partition audit chain and export eligible assurance artifacts.",
    icon: ScrollText,
  },
];
