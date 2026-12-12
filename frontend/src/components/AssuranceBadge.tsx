import type { Grade } from "../workspaces/demoData";

export function AssuranceBadge({ grade, fallback = "Unavailable" }: { grade: Grade | null; fallback?: string }) {
  return <span className="badge" data-grade={grade ?? "unassessed"}>{grade ? `Grade ${grade}` : fallback}</span>;
}
