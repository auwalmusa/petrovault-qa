import { ChartNoAxesCombined, FileUp, ScrollText, Waves } from "lucide-react";
import type { LucideIcon } from "lucide-react";

interface WorkspaceFeature {
  readonly title: string;
  readonly description: string;
}

export interface Workspace {
  readonly path: `/${string}`;
  readonly label: string;
  readonly title: string;
  readonly description: string;
  readonly icon: LucideIcon;
  readonly features: readonly WorkspaceFeature[];
}

export const defaultWorkspace = "/ingest";

export const workspaces: readonly Workspace[] = [
  {
    path: defaultWorkspace,
    label: "Upload & QA",
    title: "LAS Upload & Red-Team QA Inspector",
    description: "Upload curve data for a well and inspect validation results before it enters an experiment.",
    icon: FileUp,
    features: [
      { title: "Curve upload", description: "Submit LAS or CSV data and track the ingest job." },
      { title: "Validation report", description: "Review depths, physical bounds, and resolved mnemonics." },
      { title: "Red-Team findings", description: "Inspect blocked columns, warnings, and assurance results." },
    ],
  },
  {
    path: "/well-logs",
    label: "Well logs",
    title: "Multi-Track Well-Log Viewer",
    description: "Inspect well curves and model predictions on synchronized vertical depth tracks.",
    icon: Waves,
    features: [
      { title: "Curve tracks", description: "Inspect GR, RHOB, NPHI, DT, and resistivity by depth." },
      { title: "TOC overlay", description: "Compare measured TOC with predicted TOC." },
      { title: "Conformal intervals", description: "Inspect the shaded 90% nominal prediction interval." },
    ],
  },
  {
    path: "/experiments",
    label: "CV & SHAP",
    title: "Row-CV vs Blind-Well & SHAP Comparator",
    description: "Compare within-well interpolation with blind-well generalization and inspect model explanations.",
    icon: ChartNoAxesCombined,
    features: [
      { title: "Protocol comparison", description: "Compare row-level and blind-well cross-validation metrics." },
      { title: "Evaluation metrics", description: "Inspect pooled out-of-fold, per-well, and holdout results." },
      { title: "SHAP explanations", description: "Review global feature importance and per-well explanations." },
    ],
  },
  {
    path: "/audit",
    label: "Audit & exports",
    title: "Audit Ledger & PDF/Script Export",
    description: "Inspect the partition audit chain and export eligible assurance artifacts.",
    icon: ScrollText,
    features: [
      { title: "Audit ledger", description: "Review entries, verify hash-chain integrity, and inspect signed checkpoints." },
      { title: "Assurance certificate", description: "Download a signed PDF for eligible experiments." },
      { title: "Script bundle", description: "Export a signed prediction-parity bundle with the required permissions." },
    ],
  },
];
