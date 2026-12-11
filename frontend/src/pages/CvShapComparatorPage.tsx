import { Info } from "lucide-react";
import { useState } from "react";
import type { SubmitEvent } from "react";
import type { components } from "../api/schema";
import { asArray, finiteNumber, isRecord, requireData, useApiTask, WorkbenchError } from "../api/workbench";
import { ErrorBanner } from "../components/ErrorBanner";
import { LiveResourceField } from "../components/LiveResourceField";
import { ShapBeeswarm, ShapImportance } from "../components/ShapCharts";
import type { FeatureImportance } from "../components/ShapCharts";
import { useSession } from "../session/context";
import { experimentWells } from "../session/liveCatalog";

type Experiment = components["schemas"]["ExperimentResponse"];
interface ScopeMetrics {
  r2: number | null;
  r2Reason: string | null;
  rmse: number | null;
  mae: number | null;
  coverage: number | null;
}
interface Comparison { row: Experiment; blind: Experiment }
interface ShapSummary { features: FeatureImportance[]; samples: number | null }
interface Swarm { well: string; samples: number; values: Map<string, number[]> }

const metricRows: readonly { key: "r2" | "rmse" | "mae" | "coverage"; label: string }[] = [
  { key: "r2", label: "R²" },
  { key: "rmse", label: "RMSE (wt%)" },
  { key: "mae", label: "MAE (wt%)" },
  { key: "coverage", label: "Conformal coverage (90% nominal)" },
];

function readMetrics(value: unknown): ScopeMetrics | null {
  if (!isRecord(value)) return null;
  const r2 = isRecord(value.r2) ? value.r2 : null;
  const reason = r2?.reason === "constant_target" ? "Constant target"
    : r2?.reason === "insufficient_samples" ? "Insufficient samples" : null;
  return {
    r2: finiteNumber(r2?.value), r2Reason: reason, rmse: finiteNumber(value.rmse),
    mae: finiteNumber(value.mae), coverage: finiteNumber(value.coverage_90),
  };
}

function metricText(value: number | null | undefined, coverage: boolean, delta = false) {
  if (value == null) return "—";
  const sign = delta && value > 0 ? "+" : "";
  if (coverage) return `${sign}${(value * 100).toFixed(1)}${delta ? " pp" : "%"}`;
  return `${sign}${value.toFixed(3)}`;
}

function readShap(data: Record<string, unknown>): ShapSummary {
  const features = new Map<string, FeatureImportance>();
  for (const row of asArray(data.feature_importance)) {
    if (!isRecord(row) || typeof row.feature !== "string") continue;
    const meanAbs = finiteNumber(row.mean_abs_shap);
    if (meanAbs !== null && meanAbs >= 0) features.set(row.feature, { name: row.feature, meanAbs });
  }
  const summary = data.shap_values_summary;
  return {
    features: Array.from(features.values()).sort((a, b) => b.meanAbs - a.meanAbs),
    samples: isRecord(summary) ? finiteNumber(summary.total_samples) : null,
  };
}

function readSwarm(rows: unknown, well: string, features: readonly FeatureImportance[]): Swarm {
  const all = asArray(rows).filter(isRecord);
  const count = Math.min(all.length, 240);
  const selected = Array.from({ length: count }, (_, i) => all[Math.floor(i * all.length / count)]);
  const values = new Map<string, number[]>();
  for (const { name } of features) {
    const numbers = selected.flatMap((row) => {
      const number = finiteNumber(row?.[`shap_${name}`]);
      return number === null ? [] : [number];
    });
    if (numbers.length) values.set(name, numbers);
  }
  return { well, samples: count, values };
}

function RunDetails({ experiment }: { experiment: Experiment }) {
  const wells = asArray(experiment.metrics?.per_well).filter(isRecord);
  const holdout = experiment.metrics?.holdout;
  const scopes = [...wells.map((well) => ({ ...well, scope: "Development OOF" })),
    ...(isRecord(holdout) ? [{ ...holdout, scope: "Reserved holdout" }] : [])];
  if (scopes.length === 0) return null;
  return (
    <details className="run-details">
      <summary>{experiment.protocol === "A" ? "Row-CV" : "Blind-Well"} per-well and holdout results</summary>
      <div className="table-scroll mt-3">
        <table className="workbench-table">
          <thead><tr><th scope="col">Well</th><th scope="col">Scope</th>{metricRows.map(({ key, label }) => (
            <th scope="col" key={key}>{label}</th>
          ))}</tr></thead>
          <tbody>{scopes.map((scope, i) => {
            const metrics = readMetrics(scope);
            const well = "well_id" in scope && typeof scope.well_id === "string" ? scope.well_id : "—";
            return (
              <tr key={i}>
                <th scope="row">{well}</th><td>{scope.scope}</td>
                {metricRows.map(({ key }) => <td key={key} title={key === "r2" ? metrics?.r2Reason ?? undefined : undefined}>
                  {metricText(metrics?.[key], key === "coverage")}
                </td>)}
              </tr>
            );
          })}</tbody>
        </table>
      </div>
    </details>
  );
}

export function CvShapComparatorPage() {
  const { api, partitionId, rememberExperiments, rememberWells, selectExperiment, selectWell } = useSession();
  const compare = useApiTask();
  const globalShap = useApiTask();
  const wellShap = useApiTask();
  const [comparison, setComparison] = useState<Comparison | null>(null);
  const [shapRun, setShapRun] = useState<Experiment | null>(null);
  const [summary, setSummary] = useState<ShapSummary | null>(null);
  const [swarm, setSwarm] = useState<Swarm | null>(null);

  function loadGlobal(experiment: Experiment) {
    selectExperiment(experiment.id, experiment.experiment_name);
    void globalShap.run(async (signal) => {
      setShapRun(experiment);
      setSummary(null);
      setSwarm(null);
      wellShap.clearError();
      const response = requireData((await api.GET("/api/v1/experiments/{experiment_id}/shap", {
        params: { path: { experiment_id: experiment.id }, query: { scope: "global" } }, signal,
      })).data);
      if (!signal.aborted) setSummary(readShap(response));
    });
  }

  function compareRuns(event: SubmitEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!partitionId || globalShap.busy || wellShap.busy) return;
    const form = new FormData(event.currentTarget);
    const a = form.get("rowId");
    const b = form.get("blindId");
    if (typeof a !== "string" || !a || typeof b !== "string" || !b) return;

    void compare.run(async (signal) => {
      setComparison(null);
      setSummary(null);
      setSwarm(null);
      setShapRun(null);
      globalShap.clearError();
      wellShap.clearError();
      const get = async (experiment_id: string) => requireData((await api.GET("/api/v1/experiments/{experiment_id}", {
        params: { path: { experiment_id } }, signal,
      })).data);
      const [row, blind] = await Promise.all([get(a), get(b)]);
      if (signal.aborted) return;
      rememberExperiments([row, blind]);
      rememberWells([...experimentWells(row), ...experimentWells(blind)]);
      if (row.protocol !== "A" || blind.protocol !== "B") {
        throw new WorkbenchError("Enter a Protocol A experiment for Row-CV and a Protocol B experiment for Blind-Well.");
      }
      if (row.status !== "completed" || blind.status !== "completed") {
        throw new WorkbenchError("Both experiments must be completed before their CV metrics can be compared.");
      }
      setComparison({ row, blind });
      loadGlobal(blind);
    });
  }

  function loadSwarm(event: SubmitEvent<HTMLFormElement>) {
    event.preventDefault();
    const well = new FormData(event.currentTarget).get("shapWell");
    if (!shapRun || !summary || typeof well !== "string" || !well) return;
    void wellShap.run(async (signal) => {
      setSwarm(null);
      const response = requireData((await api.GET("/api/v1/experiments/{experiment_id}/shap", {
        params: { path: { experiment_id: shapRun.id }, query: { scope: "well", well_id: well } }, signal,
      })).data);
      if (signal.aborted) return;
      rememberWells([{ id: well, label: well }]);
      selectWell(well);
      setSwarm(readSwarm(response.shap_values, well, summary.features));
    });
  }

  const rowMetrics = readMetrics(comparison?.row.metrics?.pooled_oof);
  const blindMetrics = readMetrics(comparison?.blind.metrics?.pooled_oof);
  const differentSetup = comparison && (comparison.row.model_type !== comparison.blind.model_type
    || comparison.row.holdout_well_id !== comparison.blind.holdout_well_id
    || comparison.row.predictor_columns.join(",") !== comparison.blind.predictor_columns.join(","));
  const busy = compare.busy || globalShap.busy || wellShap.busy;
  const coverageNote = comparison?.blind.metrics?.coverage_note;

  return (
    <>
      <section className="workspace-panel panel-body" aria-labelledby="comparison-heading">
        <h2 id="comparison-heading" className="panel-heading">Dual-Protocol CV</h2>
        <p className="panel-description">
          {partitionId ? "Select completed experiments from the same input dataset and model configuration to compare pooled out-of-fold results."
            : "Set a workbench session to compare completed experiments."}
        </p>
        <form onSubmit={compareRuns} className="inline-form mt-4">
          <LiveResourceField kind="experiment" protocol="A" name="rowId" label="Row-CV experiment" manualLabel="Row-CV experiment ID" disabled={busy} />
          <LiveResourceField kind="experiment" protocol="B" name="blindId" label="Blind-Well experiment" manualLabel="Blind-Well experiment ID" disabled={busy} />
          <button className="button button-primary" type="submit" disabled={!partitionId || busy}>
            {compare.busy ? "Comparing…" : "Compare runs"}
          </button>
        </form>
        <ErrorBanner error={compare.error} />
        {comparison && (
          <>
            <div className="table-scroll mt-5">
              <table className="workbench-table">
                <caption className="sr-only">Pooled out-of-fold comparison</caption>
                <thead><tr>
                  <th scope="col">Pooled out-of-fold</th>
                  <th scope="col">Row-CV <small>Within-well interpolation</small><small>{comparison.row.experiment_name}</small></th>
                  <th scope="col">Blind-Well <small>Leave one well out</small><small>{comparison.blind.experiment_name}</small></th>
                  <th scope="col">Delta <small>Row-CV minus Blind-Well</small></th>
                </tr></thead>
                <tbody>{metricRows.map(({ key, label }) => {
                  const row = rowMetrics?.[key] ?? null;
                  const blind = blindMetrics?.[key] ?? null;
                  return (
                    <tr key={key}>
                      <th scope="row">{label}</th>
                      <td>{metricText(row, key === "coverage")}{key === "r2" && rowMetrics?.r2Reason && <small>{rowMetrics.r2Reason}</small>}</td>
                      <td>{metricText(blind, key === "coverage")}{key === "r2" && blindMetrics?.r2Reason && <small>{blindMetrics.r2Reason}</small>}</td>
                      <td>{metricText(row === null || blind === null ? null : row - blind, key === "coverage", true)}</td>
                    </tr>
                  );
                })}</tbody>
              </table>
            </div>
            <div className="notice mt-4">
              <Info size={19} className="mt-0.5 shrink-0" aria-hidden="true" />
              <p><strong>Potential leakage inflation.</strong> Row-CV splits by depth sample. Correlated samples from the same well
                can occur on both sides of a fold and make interpolation scores look optimistic.
                {differentSetup && " These runs differ in model, predictors, or holdout. The gap includes setup differences."}</p>
            </div>
            <p className="panel-description mt-3">
              {typeof coverageNote === "string" ? coverageNote
                : "Coverage is nominal at 90%. Depth samples within a well are correlated."}
            </p>
            <RunDetails experiment={comparison.row} />
            <RunDetails experiment={comparison.blind} />
          </>
        )}
      </section>

      <section className="workspace-panel panel-body" aria-labelledby="shap-heading">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2 id="shap-heading" className="panel-heading">TreeSHAP explanations</h2>
          {comparison && (
            <div className="flex flex-wrap gap-2" role="group" aria-label="TreeSHAP protocol">
              {[comparison.row, comparison.blind].map((experiment) => (
                <button key={experiment.id} className="button button-secondary" type="button"
                  disabled={busy} aria-pressed={shapRun?.id === experiment.id} onClick={() => { loadGlobal(experiment); }}>
                  {experiment.protocol === "A" ? "Row-CV SHAP" : "Blind-Well SHAP"}
                </button>
              ))}
            </div>
          )}
        </div>
        {!comparison && <p className="panel-description">Compare two runs to inspect feature influence.</p>}
        {globalShap.busy && <p className="panel-description" role="status">Loading global feature importance…</p>}
        <ErrorBanner error={globalShap.error} />
        {summary && (summary.features.length === 0
          ? <p className="panel-description" role="status">The API returned no feature importance for this run.</p>
          : (
            <div className="chart-grid mt-4" key={shapRun?.id}>
              <div className="chart-panel">
                <h3 className="font-semibold">Global feature importance</h3>
                {summary.samples !== null && <p className="panel-description">{summary.samples.toLocaleString()} samples</p>}
                <div className="table-scroll"><ShapImportance features={summary.features} /></div>
              </div>
              <div className="chart-panel">
                <h3 className="font-semibold">Per-well SHAP distribution</h3>
                <form className="inline-form mt-3" onSubmit={loadSwarm}>
                  <LiveResourceField kind="well" name="shapWell" label="SHAP well" manualLabel="SHAP well ID" compact disabled={busy}
                    {...(shapRun && experimentWells(shapRun).length > 0 ? { preferred: experimentWells(shapRun) } : {})} />
                  <button className="button button-secondary" type="submit" disabled={busy}>
                    {wellShap.busy ? "Loading…" : "Load well SHAP"}
                  </button>
                </form>
                <ErrorBanner error={wellShap.error} />
                {swarm && (swarm.values.size > 0
                  ? <>
                    <p className="panel-description mt-3">{swarm.well} · {swarm.samples.toLocaleString()} plotted depth samples</p>
                    <div className="table-scroll"><ShapBeeswarm features={summary.features} values={swarm.values} /></div>
                  </>
                  : <p className="panel-description" role="status">The API returned no SHAP values for this well.</p>)}
              </div>
            </div>
          ))}
      </section>
    </>
  );
}
