import { Download, RefreshCw, ShieldCheck } from "lucide-react";
import { useEffect, useState } from "react";
import type { SubmitEvent } from "react";
import type { components } from "../api/schema";
import { finiteNumber, isRecord, requireData, useApiTask, WorkbenchError } from "../api/workbench";
import { ErrorBanner } from "../components/ErrorBanner";
import { LiveResourceField } from "../components/LiveResourceField";
import { useSession } from "../session/context";
import { downloadFile, readCertificateKey, scriptZip, verifyCertificate } from "../workspaces/auditExports";

const pageSize = 25;
type LedgerPage = components["schemas"]["LedgerPage"];
interface Verification {
  valid: boolean;
  scope: string | null;
  count: number;
  last: number | null;
  breakAt: number | null;
  reason: string | null;
  timestamp: string | null;
  tail: number | null;
  checkpoint: { sequence: number; signatureValid: boolean; matchesLedger: boolean | null } | null;
}

function readVerification(data: Record<string, unknown>): Verification {
  const count = finiteNumber(data.verified_entries);
  if (typeof data.valid !== "boolean" || count === null) {
    throw new WorkbenchError("The API did not return a verification result.");
  }
  const anchor = isRecord(data.latest_checkpoint) ? data.latest_checkpoint : null;
  const sequence = finiteNumber(anchor?.sequence);
  return {
    valid: data.valid, count,
    scope: typeof data.verification_scope === "string" ? data.verification_scope : null,
    last: finiteNumber(data.last_sequence), breakAt: finiteNumber(data.break_at_sequence),
    reason: typeof data.break_reason === "string" ? data.break_reason : null,
    timestamp: typeof data.verification_timestamp === "string" ? data.verification_timestamp : null,
    tail: isRecord(data.unanchored_tail) ? finiteNumber(data.unanchored_tail.count) : null,
    checkpoint: sequence !== null && typeof anchor?.signature_valid === "boolean" ? {
      sequence,
      signatureValid: anchor.signature_valid,
      matchesLedger: typeof anchor.matches_ledger === "boolean" ? anchor.matches_ledger : null,
    } : null,
  };
}

function ChainStatus({ result }: { result: Verification }) {
  const validLabel = result.scope === "partial" ? "Partial chain check passed"
    : result.scope === "range" ? "Range verified" : "Chain verified";
  const checkpoint = result.checkpoint;
  return (
    <div className={`notice mt-4 ${result.valid ? "notice-success" : "notice-error"}`} role="status">
      <ShieldCheck size={20} className="mt-0.5 shrink-0" aria-hidden="true" />
      <div>
        <p className="font-semibold">{result.valid ? validLabel : "Chain verification failed"}</p>
        <p>{result.count.toLocaleString()} records checked{result.last !== null && ` · Snapshot ends at #${String(result.last)}`}
          {result.breakAt !== null && ` · Break at #${String(result.breakAt)}`}{result.reason && ` · ${result.reason.replaceAll("_", " ")}`}</p>
        <p>{checkpoint
          ? `Checkpoint #${String(checkpoint.sequence)} · Signature ${checkpoint.signatureValid ? "valid" : "invalid"}${checkpoint.matchesLedger === false ? " · Ledger mismatch" : ""}`
          : "No signed checkpoint reported"}</p>
        {result.tail !== null && <p>Unanchored tail · {result.tail.toLocaleString()} {result.tail === 1 ? "record" : "records"}</p>}
        {result.timestamp && <p className="mt-1 text-xs"><time dateTime={result.timestamp}>{result.timestamp}</time></p>}
      </div>
    </div>
  );
}

export function AuditLedgerPage() {
  const { api, partitionId, auditState, setAuditState, selectExperiment } = useSession();
  const fetchLedger = useApiTask();
  const verifyChain = useApiTask();
  const exportTask = useApiTask();
  const [ledger, setLedger] = useState<LedgerPage | null>(null);
  const [verification, setVerification] = useState<Verification | null>(null);
  const [exportStatus, setExportStatus] = useState<{ message: string; valid: boolean } | null>(null);
  const offset = ledger?.pagination.offset ?? 0;
  const limit = ledger?.pagination.limit ?? pageSize;
  const total = ledger?.pagination.total ?? 0;
  useEffect(() => () => {
    setAuditState((previous) => previous === "checking" ? "unchecked" : previous);
  }, [setAuditState]);

  function loadLedger(newOffset: number) {
    if (!partitionId) return;
    void fetchLedger.run(async (signal) => {
      const page = requireData((await api.GET("/api/v1/audit/ledger", {
        params: { query: { limit: pageSize, offset: newOffset } }, signal,
      })).data);
      if (!signal.aborted) setLedger(page);
    });
  }

  function verifyLedger() {
    if (!partitionId) return;
    void verifyChain.run(async (signal) => {
      setVerification(null);
      setAuditState("checking");
      try {
        const response = requireData((await api.POST("/api/v1/audit/ledger/verify", {
          body: { from_sequence: 1, to_sequence: null }, signal,
        })).data);
        if (signal.aborted) return;
        const result = readVerification(response);
        setVerification(result);
        setAuditState(!result.valid ? "failed" : result.scope === "full" ? "verified" : "limited");
      } catch (cause) {
        if (!signal.aborted) setAuditState("failed");
        throw cause;
      }
    });
  }

  function runExport(event: SubmitEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!partitionId) return;
    const form = new FormData(event.currentTarget);
    const experimentId = form.get("experimentId");
    const key = form.get("publicKey");
    const button = event.nativeEvent.submitter;
    if (typeof experimentId !== "string" || !experimentId || !(button instanceof HTMLButtonElement)) return;
    const experiment_id = experimentId.toLowerCase();
    const path = { experiment_id };
    void exportTask.run(async (signal) => {
      setExportStatus(null);
      if (button.value === "pdf") {
        const pdf = requireData((await api.GET("/api/v1/experiments/{experiment_id}/export/certificate", {
          params: { path, query: { format: "pdf" } }, parseAs: "blob", signal,
        })).data);
        if (signal.aborted) return;
        if (pdf.type !== "application/pdf" || pdf.size === 0) {
          throw new WorkbenchError("The API did not return a PDF certificate.");
        }
        selectExperiment(experiment_id);
        downloadFile(pdf, `certificate-${experiment_id}.pdf`);
        setExportStatus({ message: "PDF certificate downloaded.", valid: true });
      } else if (button.value === "script") {
        const bundle = requireData((await api.GET("/api/v1/experiments/{experiment_id}/export/script", {
          params: { path, query: { include_real_rows: false } }, signal,
        })).data);
        if (signal.aborted) return;
        if (bundle.experiment_id !== experiment_id) throw new WorkbenchError("The bundle belongs to a different experiment.");
        downloadFile(scriptZip(bundle), `prediction-parity-${experiment_id}.zip`);
        selectExperiment(experiment_id);
        setExportStatus({ message: "Signed prediction-parity bundle downloaded.", valid: true });
      } else if (button.value === "verify") {
        if (typeof key !== "string" || !key.trim()) {
          throw new WorkbenchError("Enter the trusted Ed25519 export public key to verify the certificate.");
        }
        const publicKey = readCertificateKey(key);
        if (signal.aborted) return;
        const data = requireData((await api.GET("/api/v1/experiments/{experiment_id}/export/certificate", {
          params: { path, query: { format: "json" } }, signal,
        })).data);
        if (!isRecord(data) || !isRecord(data.certificate)) {
          throw new WorkbenchError("The API did not return certificate JSON.");
        }
        const result = verifyCertificate(data.certificate, publicKey, experiment_id);
        signal.throwIfAborted();
        if (result.valid) selectExperiment(experiment_id);
        setExportStatus({
          valid: result.valid,
          message: result.valid
            ? `Ed25519 certificate signature verified · ${result.keyId}`
            : "Ed25519 certificate signature could not be verified with the supplied key.",
        });
      }
    });
  }

  return (
    <>
      <section className="workspace-panel panel-body" aria-labelledby="ledger-heading">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h2 id="ledger-heading" className="panel-heading">Partition audit chain</h2>
            <p className="panel-description">{partitionId
              ? `${partitionId} · SHA-256 ledger and signed checkpoints · Administrator access`
              : "Set an administrator session to load and verify the partition ledger."}</p>
          </div>
          <div className="flex flex-wrap gap-2">
            <button type="button" className="button button-secondary" disabled={!partitionId || fetchLedger.busy}
              onClick={() => { loadLedger(offset); }}>
              <RefreshCw size={15} aria-hidden="true" /> {fetchLedger.busy ? "Loading…" : ledger ? "Refresh ledger" : "Load ledger"}
            </button>
            <button type="button" className="button button-primary" disabled={!partitionId || verifyChain.busy} onClick={verifyLedger}>
              <ShieldCheck size={16} aria-hidden="true" /> {verifyChain.busy ? "Verifying…" : "Verify chain"}
            </button>
          </div>
        </div>
        <ErrorBanner error={fetchLedger.error} />
        <ErrorBanner error={verifyChain.error} />
        {verification ? <ChainStatus result={verification} />
          : <p className="mt-4"><span className="badge">{
            auditState === "verified" ? "Last check verified" : auditState === "limited" ? "Last check had limited scope"
              : auditState === "checking" ? "Verifying chain" : auditState === "failed" ? "Last check failed" : "Chain unverified"
          }</span></p>}
        <div className="table-scroll mt-4">
          <table className="workbench-table ledger-table" aria-label="Hash-chained ledger">
            <thead><tr>
              <th scope="col">Sequence</th><th scope="col">Action / resource</th><th scope="col">Previous hash</th>
              <th scope="col">Record hash</th><th scope="col">Created (UTC)</th>
            </tr></thead>
            <tbody>
              {ledger?.entries.map((entry) => (
                <tr key={entry.event_id}>
                  <th scope="row">#{entry.sequence}</th>
                  <td>
                    {entry.action}<small>{entry.resource_type} · <code>{entry.resource_id}</code></small>
                    <details className="mt-2">
                      <summary className="cursor-pointer text-xs font-semibold text-muted">Record details</summary>
                      <small>Event <code>{entry.event_id}</code></small>
                      <small>Actor <code>{entry.actor_id}</code></small>
                      <small>Payload hash <code className="ledger-hash">{entry.payload_hash}</code></small>
                    </details>
                  </td>
                  <td><code className="ledger-hash">{entry.prev_hash}</code></td>
                  <td><code className="ledger-hash">{entry.record_hash}</code></td>
                  <td><time dateTime={entry.created_at}>{entry.created_at}</time></td>
                </tr>
              ))}
              {!ledger?.entries.length && <tr><td colSpan={5} className="text-muted">
                {fetchLedger.busy ? "Loading ledger entries…" : ledger ? "No ledger entries on this page." : "Load the ledger to view entries."}
              </td></tr>}
            </tbody>
          </table>
        </div>
        {ledger && (
          <div className="mt-4 flex flex-wrap items-center justify-between gap-3">
            <p className="text-sm text-muted">{ledger.entries.length > 0
              ? `${String(offset + 1)}–${String(offset + ledger.entries.length)} of ${total.toLocaleString()} entries`
              : `${total.toLocaleString()} entries`}</p>
            <div className="flex flex-wrap gap-2">
              <button className="button button-secondary" type="button" disabled={offset === 0 || fetchLedger.busy}
                onClick={() => { loadLedger(Math.max(0, offset - limit)); }}>Previous page</button>
              <button className="button button-secondary" type="button" disabled={offset + limit >= total || fetchLedger.busy}
                onClick={() => { loadLedger(offset + limit); }}>Next page</button>
            </div>
          </div>
        )}
      </section>

      <section className="workspace-panel panel-body" aria-labelledby="exports-heading">
        <h2 id="exports-heading" className="panel-heading">Experiment exports</h2>
        <p className="panel-description">Download an assurance certificate or the signed predictor bundle with its synthetic parity fixture.</p>
        <form onSubmit={runExport} className="mt-4 grid gap-4">
          <div className="max-w-lg"><LiveResourceField kind="experiment" name="experimentId" label="Export experiment" manualLabel="Export experiment ID"
            disabled={exportTask.busy} onChange={() => { setExportStatus(null); exportTask.clearError(); }} /></div>
          <div className="flex flex-wrap gap-2">
            <button type="submit" value="pdf" className="button button-primary" disabled={!partitionId || exportTask.busy}>
              <Download size={16} aria-hidden="true" /> Download PDF certificate
            </button>
            <button type="submit" value="script" className="button button-secondary" disabled={!partitionId || exportTask.busy}>
              <Download size={16} aria-hidden="true" /> Download parity script bundle
            </button>
          </div>
          <div className="border-t border-line pt-4">
            <label className="field max-w-lg">
              Trusted Ed25519 export public key
              <textarea className="session-input" name="publicKey" rows={3} spellCheck={false} disabled={exportTask.busy}
                placeholder="Paste an SPKI PEM or a raw base64 public key"
                onChange={() => { setExportStatus(null); exportTask.clearError(); }} />
            </label>
            <button type="submit" value="verify" className="button button-secondary mt-3" disabled={!partitionId || exportTask.busy}>
              <ShieldCheck size={16} aria-hidden="true" /> Verify certificate signature
            </button>
          </div>
        </form>
        <ErrorBanner error={exportTask.error} />
        {exportTask.busy && <p className="panel-description mt-3" role="status">Processing certificate or export…</p>}
        {exportStatus && <p className={`notice mt-3 ${exportStatus.valid ? "notice-success" : "notice-error"}`} role="status">{exportStatus.message}</p>}
      </section>
    </>
  );
}
