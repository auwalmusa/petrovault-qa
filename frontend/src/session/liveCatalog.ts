import { asArray, isRecord, requireData, wellPattern } from "../api/workbench";
import type { createApiClient } from "../api/client";
import type { Experiment } from "./context";

export function experimentWells(experiment: Experiment) {
  const ids = new Set<string>();
  if (experiment.holdout_well_id) ids.add(experiment.holdout_well_id);
  for (const row of asArray(experiment.metrics?.per_well)) {
    if (isRecord(row) && typeof row.well_id === "string") ids.add(row.well_id);
  }
  return Array.from(ids).filter((id) => new RegExp(`^${wellPattern}$`).test(id)).map((id) => ({ id, label: id }));
}

export async function discoverRecentResources(api: ReturnType<typeof createApiClient>, signal: AbortSignal) {
  async function latestEntries(resource_type: "experiment" | "ingest_job") {
    const first = requireData((await api.GET("/api/v1/audit/ledger", {
      params: { query: { limit: 25, offset: 0, resource_type } }, signal,
    })).data);
    const offset = Math.max(0, (first.pagination.total ?? first.entries.length) - 25);
    if (!offset) return first.entries;
    return requireData((await api.GET("/api/v1/audit/ledger", {
      params: { query: { limit: 25, offset, resource_type } }, signal,
    })).data).entries;
  }
  const [runEntries, ingestEntries] = await Promise.all([latestEntries("experiment"), latestEntries("ingest_job")]);
  const experimentIds = new Set<string>();
  const ingestIds = new Set<string>();
  for (const entry of runEntries) experimentIds.add(entry.resource_id);
  for (const entry of ingestEntries) ingestIds.add(entry.resource_id);
  const [runs, jobs] = await Promise.all([
    Promise.allSettled(Array.from(experimentIds, async (experiment_id) =>
      requireData((await api.GET("/api/v1/experiments/{experiment_id}", {
        params: { path: { experiment_id } }, signal,
      })).data))),
    Promise.allSettled(Array.from(ingestIds, async (job_id) =>
      requireData((await api.GET("/api/v1/ingest/jobs/{job_id}", {
        params: { path: { job_id } }, signal,
      })).data))),
  ]);
  signal.throwIfAborted();
  const experiments = runs.flatMap((result) => result.status === "fulfilled" ? [result.value] : []);
  const wellIds = new Set([
    ...experiments.flatMap(experimentWells).map(({ id }) => id),
    ...jobs.flatMap((result) => result.status === "fulfilled" ? [result.value.well_id] : []),
  ]);
  const wells = await Promise.all(Array.from(wellIds, async (id) => {
    try {
      return await lookupWell(api, id, signal);
    } catch {
      return { id, label: id };
    }
  }));
  signal.throwIfAborted();
  const skipped = [...runs, ...jobs].filter((result) => result.status === "rejected").length;
  return { wells, experiments, skipped };
}

export async function lookupWell(api: ReturnType<typeof createApiClient>, id: string, signal: AbortSignal) {
  const well = requireData((await api.GET("/api/v1/wells/{well_id}", {
    params: { path: { well_id: id } }, signal,
  })).data);
  return { id: well.well_id, label: well.well_name || well.well_id };
}
