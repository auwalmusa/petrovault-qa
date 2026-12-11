import { Database, FlaskConical, KeyRound, Radio, X } from "lucide-react";
import { useRef, useState } from "react";
import type { SubmitEvent } from "react";
import { useSession } from "./context";
import { requireData, useApiTask, uuidPattern, wellPattern } from "../api/workbench";
import { ErrorBanner } from "../components/ErrorBanner";
import { discoverRecentResources, experimentWells, lookupWell } from "./liveCatalog";

function ModeToggle() {
  const { mode, toggleMode } = useSession();
  return (
    <button className="mode-toggle" type="button" role="switch" aria-checked={mode === "demo"}
      onClick={toggleMode}>
      <FlaskConical size={16} aria-hidden="true" />
      <span>Interactive Demo</span>
      <span className="switch-track" aria-hidden="true" />
    </button>
  );
}

function LiveCatalogControl() {
  const { api, rememberWells, rememberExperiments, wells, experiments } = useSession();
  const task = useApiTask();
  const [message, setMessage] = useState("");
  const [kind, setKind] = useState<"well" | "experiment">("well");

  function loadRecent() {
    void task.run(async (signal) => {
      setMessage("");
      const result = await discoverRecentResources(api, signal);
      signal.throwIfAborted();
      rememberWells(result.wells);
      rememberExperiments(result.experiments);
      const wellCount = result.wells.length;
      const runCount = result.experiments.length;
      const summary = `Found ${String(wellCount)} ${wellCount === 1 ? "well" : "wells"} and ${String(runCount)} ${runCount === 1 ? "experiment" : "experiments"} in recent audit records.`;
      setMessage(result.skipped > 0 ? `${summary} ${String(result.skipped)} records could not be opened.` : summary);
    });
  }

  function addResource(event: SubmitEvent<HTMLFormElement>) {
    event.preventDefault();
    const id = new FormData(event.currentTarget).get("id");
    if (typeof id !== "string" || !id) return;
    void task.run(async (signal) => {
      setMessage("");
      if (kind === "well") {
        const well = await lookupWell(api, id, signal);
        signal.throwIfAborted();
        rememberWells([well]);
        setMessage(`Added ${well.label} to the well dropdowns.`);
      } else {
        const run = requireData((await api.GET("/api/v1/experiments/{experiment_id}", {
          params: { path: { experiment_id: id } }, signal,
        })).data);
        signal.throwIfAborted();
        rememberExperiments([run]);
        rememberWells(experimentWells(run));
        setMessage(`Added ${run.experiment_name} to the experiment dropdowns.`);
      }
    });
  }

  return (
    <section className="session-section" aria-labelledby="live-catalog-title">
      <h3 id="live-catalog-title" className="flex items-center gap-2 font-semibold"><Database size={17} aria-hidden="true" /> Live catalog</h3>
      <p className="panel-description">{wells.length} wells and {experiments.length} experiments available in the workspace dropdowns.</p>
      <button className="button button-secondary mt-3" type="button" onClick={loadRecent} disabled={task.busy}>
        {task.busy ? "Loading recent records…" : "Load recent records"}
      </button>
      <p className="panel-description">This queries recent audit records and requires administrator access.</p>
      <details className="run-details">
        <summary>Add a record by ID</summary>
        <form onSubmit={addResource} className="mt-3 grid gap-3">
          <label className="field">Record type
            <select className="session-input" value={kind} disabled={task.busy}
              onChange={(event) => { setKind(event.target.value === "experiment" ? "experiment" : "well"); }}>
              <option value="well">Well</option><option value="experiment">Experiment</option>
            </select>
          </label>
          <label className="field">{kind === "well" ? "Well ID" : "Experiment ID"}
            <input key={kind} className="session-input" name="id" pattern={kind === "well" ? wellPattern : uuidPattern}
              spellCheck={false} disabled={task.busy} required />
          </label>
          <button type="submit" className="button button-secondary justify-self-start" disabled={task.busy}>Look up and add</button>
        </form>
      </details>
      <ErrorBanner error={task.error} />
      {message && <p className="notice mt-3" role="status">{message}</p>}
    </section>
  );
}

export function SessionControl() {
  const { mode, partitionId, revision, startSession, endSession } = useSession();
  const dialogRef = useRef<HTMLDialogElement>(null);
  const formRef = useRef<HTMLFormElement>(null);
  const [error, setError] = useState<string | null>(null);

  function resetForm() {
    formRef.current?.reset();
    setError(null);
  }

  function submitSession(event: SubmitEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const token = form.get("accessToken");
    const partition = form.get("partitionId");
    if (typeof token !== "string" || typeof partition !== "string") {
      return;
    }

    const validationError = startSession({
      accessToken: token.trim(),
      partitionId: partition.trim(),
    });
    if (validationError) {
      setError(validationError);
      return;
    }
    resetForm();
    dialogRef.current?.close();
  }

  return (
    <>
      <div className="header-actions">
        <ModeToggle />
        <button
          className="button button-secondary shrink-0"
          type="button"
          aria-haspopup="dialog"
          onClick={() => dialogRef.current?.showModal()}
        >
          <KeyRound size={15} aria-hidden="true" />
          Session
        </button>
      </div>
      <dialog
        ref={dialogRef}
        className="session-dialog"
        aria-labelledby="session-title"
        aria-describedby="session-description"
        onClose={resetForm}
      >
        <div className="flex items-center justify-between gap-4">
          <h2 id="session-title" className="text-2xl font-semibold tracking-tight">Workbench session</h2>
          <button
            className="icon-button"
            type="button"
            aria-label="Close session settings"
            onClick={() => dialogRef.current?.close()}
          >
            <X size={18} aria-hidden="true" />
          </button>
        </div>
        <div className="session-section">
          <ModeToggle />
          <p id="session-description" className="panel-description">Demo Mode uses bundled fixtures. A live session stays in memory when you switch modes and clears when you refresh.</p>
        </div>
        <section className="session-section" aria-labelledby="live-session-title">
          <h3 id="live-session-title" className="flex items-center gap-2 font-semibold"><Radio size={17} aria-hidden="true" /> Live API connection</h3>
          <form key={revision} ref={formRef} className="mt-4 grid gap-4" autoComplete="off" onSubmit={submitSession}>
          <label className="grid gap-1.5 text-sm font-medium">
            Data partition ID
            <input
              className="session-input"
              name="partitionId"
              type="text"
              defaultValue={partitionId ?? ""}
              autoCapitalize="none"
              spellCheck={false}
              required
            />
            <span className="text-xs font-normal text-muted">X-Data-Partition-ID</span>
          </label>
          <label className="grid gap-1.5 text-sm font-medium">
            Access token
            <input className="session-input" name="accessToken" type="password" autoComplete="off" required />
            <span className="text-xs font-normal text-muted">RS256 Bearer token from your PetroVault issuer</span>
          </label>
          {error && <p className="text-sm text-red-700" role="alert">{error}</p>}
          <div className="mt-1 flex flex-wrap justify-end gap-2">
            {partitionId && (
              <button
                className="button button-secondary"
                type="button"
                onClick={() => {
                  endSession();
                  resetForm();
                  dialogRef.current?.close();
                }}
              >
                Clear session
              </button>
            )}
            <button className="button button-primary" type="submit">Set session</button>
          </div>
          </form>
        </section>
        {mode === "live" && partitionId && <LiveCatalogControl key={revision} />}
      </dialog>
    </>
  );
}
