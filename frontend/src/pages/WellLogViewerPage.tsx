import { Radio } from "lucide-react";
import { useState } from "react";
import type { SubmitEvent } from "react";
import { requireData, useApiTask } from "../api/workbench";
import { ErrorBanner } from "../components/ErrorBanner";
import { LiveResourceField } from "../components/LiveResourceField";
import { WellLogTrackViewer } from "../components/WellLogTrackViewer";
import { useSession } from "../session/context";
import type { TocSample } from "../workspaces/wellLogFixture";

interface LiveOverlay {
  wellId: string;
  experimentId: string;
  set: "oof" | "holdout";
  samples: TocSample[];
}

export function WellLogViewerPage() {
  const { api, partitionId, rememberWells, selectWell, selectExperiment, toggleMode } = useSession();
  const task = useApiTask();
  const [overlay, setOverlay] = useState<LiveOverlay | null>(null);

  function loadPredictions(event: SubmitEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!partitionId) return;
    const form = new FormData(event.currentTarget);
    const wellId = form.get("wellId");
    const experimentId = form.get("experimentId");
    const set = form.get("set");
    if (typeof wellId !== "string" || !wellId || typeof experimentId !== "string" || !experimentId || (set !== "oof" && set !== "holdout")) return;

    void task.run(async (signal) => {
      const predictions = requireData((await api.GET("/api/v1/experiments/{experiment_id}/predictions", {
        params: { path: { experiment_id: experimentId }, query: { well_id: wellId, set } }, signal,
      })).data);
      const samples = predictions.predictions.filter((row) => row.well_id === wellId)
        .map((row) => ({
          depth: row.depth_m, measured: row.measured_toc, prediction: row.prediction,
          lower: row.lower_90, upper: row.upper_90,
        }))
        .sort((a, b) => a.depth - b.depth);
      if (signal.aborted) return;
      rememberWells([{ id: wellId, label: wellId }]);
      selectWell(wellId);
      selectExperiment(predictions.experiment_id);
      setOverlay({ wellId, experimentId, set, samples });
    });
  }

  return (
    <section className="workspace-panel" aria-labelledby="depth-tracks-heading">
      <div className="panel-body border-b border-line">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 id="depth-tracks-heading" className="panel-heading">
              {overlay ? overlay.wellId : "Well selection"} <span className="font-normal text-muted">/ Depth tracks</span>
            </h2>
            <p className="panel-description">
              {overlay ? `TOC · ${overlay.set === "oof" ? "Out-of-fold" : "Reserved holdout"} · ${overlay.samples.length.toLocaleString()} samples`
                : "Load a well and experiment to inspect the live TOC track."}
            </p>
            {overlay && <p className="mt-1 break-all text-xs text-muted">Experiment <code>{overlay.experimentId}</code></p>}
          </div>
          <span className={`badge ${overlay ? "badge-live" : ""}`}>
            <Radio size={15} aria-hidden="true" />
            {overlay ? "Live API · TOC" : "Live API preview"}
          </span>
        </div>
      </div>
      {overlay ? (
        overlay.samples.length > 0
          ? <WellLogTrackViewer key={`${overlay.experimentId}/${overlay.wellId}/${overlay.set}`} toc={overlay.samples} />
          : <p className="panel-body text-muted" role="status">The API returned no predictions for this well and split.</p>
      ) : null}
      <div className="panel-body border-t border-line">
        <h3 className="font-semibold">Live TOC predictions</h3>
        <p className="panel-description">
          {partitionId ? "Load measured TOC, predicted TOC and interval bounds for a well."
            : "Set a workbench session to load API predictions."}
        </p>
        <form onSubmit={loadPredictions} className="inline-form mt-4">
          <LiveResourceField kind="experiment" name="experimentId" disabled={task.busy} />
          <LiveResourceField kind="well" name="wellId" compact disabled={task.busy} />
          <label className="field compact-field">
            Evaluation set
            <select className="session-input" name="set" disabled={task.busy}>
              <option value="oof">Out-of-fold</option>
              <option value="holdout">Reserved holdout</option>
            </select>
          </label>
          <button type="submit" className="button button-primary" disabled={!partitionId || task.busy}>
            {task.busy ? "Loading…" : "Load live TOC"}
          </button>
          <button type="button" className="button button-secondary" onClick={toggleMode}>Show fixture preview</button>
        </form>
        <ErrorBanner error={task.error} />
      </div>
    </section>
  );
}
