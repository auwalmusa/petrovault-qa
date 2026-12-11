import type { Grade } from "../workspaces/demoData";

export function AssuranceBadge({ grade }: { grade: Grade | null }) {
  const tone = grade === "D" ? "badge-danger" : grade === "C" ? "badge-caution" : grade ? "badge-live" : "";
  return <span className={`badge ${tone}`}>{grade ? `Grade ${grade}` : "Unavailable"}</span>;
}
