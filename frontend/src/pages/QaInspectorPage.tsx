import { FileUp, RefreshCw, ShieldCheck } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import type { DragEvent, SubmitEvent } from "react";
import type { components } from "../api/schema";
import { newRequestId } from "../api/requestId";
import { finiteNumber, jobNotice, requestNotice, requireData, strings, useApiTask } from "../api/workbench";
import type { Notice } from "../api/workbench";
import { ErrorBanner } from "../components/ErrorBanner";
import { LiveResourceField } from "../components/LiveResourceField";
import { useSession } from "../session/context";
import { experimentWells } from "../session/liveCatalog";
import { gradeMeaning, readGrade } from "../workspaces/demoData";

const maxUploadBytes = 100 * 1024 * 1024;
type IngestAccepted = components["schemas"]["IngestAccepted"];
type IngestJob = components["schemas"]["IngestJobResponse"];
type Experiment = components["schemas"]["ExperimentResponse"];

export function QaInspectorPage() {
  const { api, partitionId, rememberWells, rememberExperiments, selectWell, selectExperiment } = useSession();
  const upload = useApiTask();
  const assuranceTask = useApiTask();
  const keyRef = useRef<string | null>(null);
  const [file, setFile] = useState<File | null>(null);
  const [dragging, setDragging] = useState(false);
  const [fileError, setFileError] = useState<Notice | null>(null);
  const [idempotencyKey, setIdempotencyKey] = useState<string | null>(null);
  const [accepted, setAccepted] = useState<IngestAccepted | null>(null);
  const [job, setJob] = useState<IngestJob | null>(null);
  const [pollError, setPollError] = useState<Notice | null>(null);
  const [pollRevision, setPollRevision] = useState(0);
  const [experiment, setExperiment] = useState<Experiment | null>(null);

  useEffect(() => {
    if (!accepted) return;
    const { job_id } = accepted;
    const controller = new AbortController();
    let timer: number | undefined;

    async function poll() {
      try {
        const result = requireData((await api.GET("/api/v1/ingest/jobs/{job_id}", {
          params: { path: { job_id } }, signal: controller.signal,
        })).data);
        if (controller.signal.aborted) return;
        setJob(result);
        if (result.status === "pending" || result.status === "running") {
          timer = window.setTimeout(() => void poll(), 1500);
        }
      } catch (cause) {
        if (!controller.signal.aborted) setPollError(requestNotice(cause));
      }
    }

    void poll();
    return () => {
      controller.abort();
      window.clearTimeout(timer);
    };
  }, [accepted, api, pollRevision]);

  function resetKey() {
    keyRef.current = null;
    setIdempotencyKey(null);
    upload.clearError();
  }

  function chooseFile(selected: File) {
    resetKey();
    if (!/\.las$/i.test(selected.name) || selected.size === 0 || selected.size > maxUploadBytes) {
      setFile(null);
      setFileError({ message: "Choose a non-empty .las file up to 100 MB." });
      return;
    }
    setFile(selected);
    setFileError(null);
  }

  function dropFile(event: DragEvent<HTMLLabelElement>) {
    event.preventDefault();
    setDragging(false);
    if (upload.busy) return;
    const [selected] = event.dataTransfer.files;
    if (selected && event.dataTransfer.files.length === 1) {
      chooseFile(selected);
    } else {
      setFile(null);
      resetKey();
      setFileError({ message: "Drop one LAS file at a time." });
    }
  }

  function submitUpload(event: SubmitEvent<HTMLFormElement>) {
    event.preventDefault();
    const wellId = new FormData(event.currentTarget).get("wellId");
    if (!partitionId || !file || typeof wellId !== "string" || !wellId) return;
    const key = keyRef.current ?? newRequestId();
    keyRef.current = key;
    setIdempotencyKey(key);
    void upload.run(async (signal) => {
      const result = requireData((await api.POST("/api/v1/wells/{well_id}/curves/ingest", {
        params: { path: { well_id: wellId }, header: { "Idempotency-Key": key } },
        body: { file, file_format: "LAS" },
        bodySerializer: (body) => {
          const form = new FormData();
          form.append("file", body.file);
          form.append("file_format", body.file_format);
          return form;
        },
        signal,
      })).data);
      if (signal.aborted) return;
      rememberWells([{ id: result.well_id, label: result.well_id }]);
      selectWell(result.well_id);
      setJob(null);
      setPollError(null);
      setAccepted(result);
    });
  }

  function loadAssurance(event: SubmitEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!partitionId) return;
    const id = new FormData(event.currentTarget).get("experimentId");
    if (typeof id !== "string" || !id) return;
    void assuranceTask.run(async (signal) => {
      setExperiment(null);
      const result = requireData((await api.GET("/api/v1/experiments/{experiment_id}", {
        params: { path: { experiment_id: id } }, signal,
      })).data);
      if (signal.aborted) return;
      rememberExperiments([result]);
      rememberWells(experimentWells(result));
      selectExperiment(result.id, result.experiment_name);
      setExperiment(result);
    });
  }

  const validation = job?.validation;
  const status = job?.status ?? accepted?.status;
  const assurance = experiment?.assurance;
  const gradeCode = readGrade(assurance?.data_grade);
  const grade = gradeCode ? gradeMeaning[gradeCode] : null;
  const gradeColor = assurance?.data_grade === "D" ? "badge-danger"
    : assurance?.data_grade === "C" ? "badge-caution" : grade ? "badge-live" : "";
  const severeWashouts = finiteNumber(assurance?.flags.severe_washout_intervals);
  const experimentBlocked = strings(assurance?.flags.blocked_columns);
  const ingestionBlocked = validation?.blocked_columns ?? [];
  const leakageDetected = job?.error?.code === "LEAKAGE_DETECTED" || ingestionBlocked.length > 0;

  return (
    <>
      <div className="workspace-grid">
        <section className="workspace-panel panel-body" aria-labelledby="upload-heading">
          <h2 id="upload-heading" className="panel-heading">Curve upload</h2>
          <p className="panel-description">Submit one LAS file for an existing well.</p>
          {!partitionId && <p className="notice mt-4">Set a workbench session to upload and inspect live results.</p>}
          <form onSubmit={submitUpload} className="mt-5 grid gap-4">
            <LiveResourceField kind="well" name="wellId" disabled={upload.busy} onChange={resetKey} />
            <label className="drop-zone" data-dragging={dragging} data-testid="las-drop-zone"
              onDragOver={(event) => { event.preventDefault(); if (!upload.busy) setDragging(true); }}
              onDragLeave={() => { setDragging(false); }} onDrop={dropFile}>
              <input className="sr-only" type="file" accept=".las" disabled={upload.busy}
                aria-label="Choose LAS file"
                onChange={(event) => {
                  const selected = event.currentTarget.files?.[0];
                  if (selected) chooseFile(selected);
                  event.currentTarget.value = "";
                }} />
              <FileUp size={24} aria-hidden="true" />
              <span className="max-w-full break-all font-semibold">{file?.name ?? "Drop a LAS file or browse"}</span>
              <span className="text-sm text-muted">
                {file ? `${file.size.toLocaleString()} bytes · Choose another file` : ".las · Up to 100 MB"}
              </span>
            </label>
            <ErrorBanner error={fileError} />
            <div className="flex flex-wrap items-center gap-3">
              <button className="button button-primary" type="submit" disabled={!partitionId || !file || upload.busy}>
                {upload.busy ? "Uploading…" : idempotencyKey ? "Retry upload" : "Upload LAS"}
              </button>
              {idempotencyKey && (
                <button type="button" className="button button-secondary" disabled={upload.busy} onClick={resetKey}>
                  Start new upload
                </button>
              )}
            </div>
            {idempotencyKey && <p className="break-all text-xs text-muted">Idempotency-Key <code>{idempotencyKey}</code></p>}
          </form>
          <ErrorBanner error={upload.error} />
        </section>

        <section className="workspace-panel panel-body" aria-labelledby="validation-heading">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <h2 id="validation-heading" className="panel-heading">Ingest validation</h2>
            {status && (
              <span role="status" className={`badge capitalize ${status === "failed" ? "badge-danger" : status === "succeeded" ? "badge-live" : ""}`}>
                {status}
              </span>
            )}
          </div>
          {!accepted && <p className="panel-description">Upload a LAS file to see resolved mnemonics, blocked proxies and washout warnings.</p>}
          {accepted && (
            <p className="panel-description break-all">{accepted.well_id} · Job <code>{accepted.job_id}</code></p>
          )}
          <ErrorBanner error={pollError} />
          {pollError && (
            <button className="button button-secondary mt-3" type="button"
              onClick={() => { setPollError(null); setPollRevision((value) => value + 1); }}>
              <RefreshCw size={15} aria-hidden="true" /> Retry job status
            </button>
          )}
          <ErrorBanner error={job?.error ? jobNotice(job.error) : null} />
          {leakageDetected && <p className="notice notice-error mt-4">Leakage firewall flagged blocked proxies.</p>}
          {validation && (
            <dl className="detail-list mt-4">
              <div><dt>Validated samples</dt><dd>{validation.row_count.toLocaleString()}</dd></div>
              <div><dt>Resolved mnemonics</dt><dd>{validation.available_mnemonics.join(", ") || "None reported"}</dd></div>
              <div><dt>Dropped mnemonics</dt><dd>{validation.dropped_columns.join(", ") || "None reported"}</dd></div>
              <div><dt>Blocked proxies</dt><dd>{ingestionBlocked.join(", ") || "None reported"}</dd></div>
              <div><dt>Washout</dt><dd>{validation.warnings.filter((warning) => /washout|caliper/i.test(warning)).join(" · ")
                || "No washout summary returned by ingest."}</dd></div>
              {validation.warnings.some((warning) => !/washout|caliper/i.test(warning)) && (
                <div><dt>Other warnings</dt><dd>{validation.warnings.filter((warning) => !/washout|caliper/i.test(warning)).join(" · ")}</dd></div>
              )}
            </dl>
          )}
        </section>
      </div>

      <section className="workspace-panel panel-body" aria-labelledby="assurance-heading">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2 id="assurance-heading" className="panel-heading flex items-center gap-2">
            <ShieldCheck size={20} className="text-accent" aria-hidden="true" /> Preflight QA assurance
          </h2>
          <span className={`badge ${gradeColor}`}>
            {assurance && grade ? `Grade ${assurance.data_grade}` : "Grade unavailable"}
          </span>
        </div>
        <p className="panel-description">Load an experiment to inspect its assurance grade and washout findings.</p>
        <form onSubmit={loadAssurance} className="inline-form mt-4">
          <LiveResourceField kind="experiment" label="Assurance experiment" manualLabel="Assurance experiment ID"
            name="experimentId" disabled={assuranceTask.busy} />
          <button className="button button-secondary" type="submit" disabled={!partitionId || assuranceTask.busy}>
            {assuranceTask.busy ? "Loading…" : "Load assurance"}
          </button>
        </form>
        <ErrorBanner error={assuranceTask.error} />
        {experiment && !assurance && <p className="notice mt-4" role="status">This experiment has no assurance result yet.</p>}
        {assurance && (
          <dl className="detail-list mt-4">
            <div><dt>Experiment</dt><dd>{experiment.experiment_name} · {grade ?? "Grade unavailable"}</dd></div>
            <div><dt>Leakage firewall</dt><dd>{assurance.flags.leakage_firewall_passed === true ? "Passed"
              : assurance.flags.leakage_firewall_passed === false ? "Failed" : "Unavailable"}</dd></div>
            <div><dt>Blocked proxies</dt><dd>{experimentBlocked.join(", ") || "None reported"}</dd></div>
            <div><dt>Severe washout intervals</dt><dd>{severeWashouts ?? "Unavailable"}</dd></div>
            {assurance.blocking_codes.length > 0 && <div><dt>Blocking codes</dt><dd>{assurance.blocking_codes.join(", ")}</dd></div>}
          </dl>
        )}
      </section>
    </>
  );
}
