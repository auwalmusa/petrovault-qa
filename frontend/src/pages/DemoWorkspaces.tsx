import { Activity, ArrowRight, ChartNoAxesCombined, Check, ChevronDown, CircleAlert, Copy, Download, FileCheck2, GitCompareArrows, Info, LockKeyhole, ShieldCheck, Waves } from "lucide-react";
import { useMemo, useRef, useState } from "react";
import type { ReactNode } from "react";
import { Link } from "react-router";
import { AssuranceBadge } from "../components/AssuranceBadge";
import { ShapBeeswarm, ShapImportance } from "../components/ShapCharts";
import { WellLogTrackViewer } from "../components/WellLogTrackViewer";
import { useSession } from "../session/context";
import { downloadFile } from "../workspaces/auditExports";
import { checkDemoCertificate, checkDemoLedger, demoCertificates, demoLedger } from "../workspaces/demoAudit";
import { demoCurves, demoFeatures, demoLogs, demoWells, gradeMeaning, theiaCoverage } from "../workspaces/demoData";
import type { DemoMetrics, Washout } from "../workspaces/demoData";

const number = new Intl.NumberFormat("en-GB", { maximumFractionDigits: 2 });
const depth = (from: number, to: number) => `${number.format(from)}–${number.format(to)} m`;
const percent = (value: number) => `${(value * 100).toFixed(1)}%`;

function useDemoWell() {
  const { demoWellId } = useSession();
  return demoWells.find((well) => well.id === demoWellId) ?? demoWells[0];
}

export function DemoWellPicker() {
  const { demoWellId, setDemoWell } = useSession();
  return (
    <label className="field demo-picker">
      Demo well
      <select className="session-input" value={demoWellId} onChange={(event) => { setDemoWell(event.target.value); }}>
        {demoWells.map((well) => <option key={well.id} value={well.id}>{well.id}</option>)}
      </select>
    </label>
  );
}

const localCommand = "docker compose up -d";

function InlineMessage({ id, summary, children }: { id: string; summary: string; children: ReactNode }) {
  const [expanded, setExpanded] = useState(false);
  return (
    <>
      <button type="button" className="message-summary" aria-expanded={expanded} aria-controls={id}
        onClick={() => { setExpanded(!expanded); }}>
        {summary}
        <ChevronDown size={16} className="shrink-0" aria-hidden="true" />
      </button>
      <p id={id} className={expanded ? "message-body" : "message-body hidden md:block"}>{children}</p>
    </>
  );
}

function DemoUpload() {
  const command = useRef<HTMLElement>(null);
  const [copyState, setCopyState] = useState<"Copy" | "Copied" | "Copy manually">("Copy");

  async function copyCommand() {
    try {
      await navigator.clipboard.writeText(localCommand);
      setCopyState("Copied");
    } catch {
      if (command.current) window.getSelection()?.selectAllChildren(command.current);
      setCopyState("Copy manually");
    }
  }

  return (
    <section className="demo-upload" aria-labelledby="upload-status">
      <div className="preview-notice">
        <div>
          <h2 id="upload-status" className="preview-tag">
            <Info size={15} className="shrink-0" aria-hidden="true" />
            STATIC BROWSER PREVIEW — ZERO CLOUD UPLOAD
          </h2>
          <InlineMessage id="upload-policy" summary="Uploads disabled. Inspect a staged well or run locally.">
            Public uploads are disabled by design so proprietary well logs never leave your corporate firewall. Inspect the three pre-staged wells below, or run the local Docker stack to audit and train on your own <code>.las</code> files.
          </InlineMessage>
        </div>
        <div className="local-run">
          <div className="flex flex-wrap items-center justify-between gap-x-3">
            <code ref={command} className="select-all">{localCommand}</code>
            <button type="button" aria-label="Copy Docker command" onClick={() => { void copyCommand(); }}
              onBlur={() => { setCopyState("Copy"); }}>
              {copyState === "Copied" ? <Check size={15} aria-hidden="true" /> : <Copy size={15} aria-hidden="true" />}
              <span aria-live="polite">{copyState}</span>
            </button>
          </div>
          <p>Local app → top-right toggle → <strong>Live</strong></p>
        </div>
      </div>
      <label className="drop-zone demo-drop-zone" data-testid="las-drop-zone"
        onDragOver={(event) => { event.preventDefault(); event.dataTransfer.dropEffect = "none"; }}
        onDrop={(event) => { event.preventDefault(); }}>
        <input className="sr-only" type="file" accept=".las" disabled aria-label="Choose LAS file" aria-describedby="upload-policy" />
        <LockKeyhole size={18} aria-hidden="true" />
        <strong>LAS upload disabled</strong>
        <span>Read-only</span>
      </label>
    </section>
  );
}

function WashoutNotice({ washout }: { washout: Washout }) {
  return (
    <div className={`notice ${washout.severity === "severe" ? "notice-error" : "notice-caution"}`}>
      <CircleAlert size={18} className="mt-0.5 shrink-0" aria-hidden="true" />
      <div>
        <strong>{washout.severity === "severe" ? "Severe washout" : "Minor washout"}</strong>
        <p>{depth(washout.from, washout.to)} MD · Peak caliper / bit-size ratio {washout.ratio.toFixed(2)}×.</p>
      </div>
    </div>
  );
}

export function DemoQaPage() {
  const well = useDemoWell();
  const interval = depth(well.from, well.from + (well.count - 1) * well.step);
  return (
    <>
      <DemoUpload />
      <div className="demo-overview">
        <section className="workspace-panel panel-body demo-ingest" aria-labelledby="fixture-heading">
          <div className="panel-lead">
            <span className="panel-symbol"><FileCheck2 size={21} aria-hidden="true" /></span>
            <div>
              <h2 id="fixture-heading" className="panel-heading">Ingest validation</h2>
              <p className="panel-description">{well.source} · {well.role}</p>
            </div>
            <span className="badge badge-live"><Check size={13} aria-hidden="true" /> Validated fixture</span>
          </div>
          <div className="mt-4"><DemoWellPicker /></div>
          <dl className="fixture-stats">
            <div><dt>Depth samples</dt><dd>{number.format(well.count)}</dd></div>
            <div><dt>Resolved mnemonics</dt><dd>{well.mnemonics.length}</dd></div>
            <div><dt>Measured interval</dt><dd>{interval}</dd></div>
          </dl>
          <Link className="button button-primary mt-5" to="/well-logs"><Waves size={16} aria-hidden="true" /> Open well logs <ArrowRight size={15} aria-hidden="true" /></Link>
        </section>
        <section className="workspace-panel panel-body" aria-labelledby="gate-heading">
          <div className="panel-lead">
            <span className="panel-symbol"><ShieldCheck size={21} aria-hidden="true" /></span>
            <div><h2 id="gate-heading" className="panel-heading">Preflight QA assurance</h2><p className="panel-description">Preflight data gate</p></div>
            <AssuranceBadge grade={well.grade} />
          </div>
          <p className="gate-description">{gradeMeaning[well.grade]}</p>
          <ul className="gate-list">
            <li><span>Target-leakage firewall</span><strong>Passed</strong></li>
            <li><span>Blocked predictor proxies</span><strong>0</strong></li>
            <li><span>Severe washout intervals</span><strong>{well.washout?.severity === "severe" ? 1 : 0}</strong></li>
          </ul>
          {well.washout ? <WashoutNotice washout={well.washout} /> : well.id === "Theia_1"
            ? <p className="notice notice-caution">Grade C applies to the four-well Goldwyer benchmark. Caliper data is incomplete in this interval.</p>
            : <p className="notice notice-success">No washout detected in this fixture window.</p>}
        </section>
      </div>
      <section className="workspace-panel panel-body" aria-labelledby="mnemonic-heading">
        <h2 id="mnemonic-heading" className="panel-heading">Resolved mnemonics</h2>
        <p className="panel-description">Source LAS names mapped to canonical curves and units.</p>
        <div className="table-scroll mt-4">
          <table className="workbench-table" aria-labelledby="mnemonic-heading">
            <thead><tr><th scope="col">Source</th><th scope="col">Canonical curve</th><th scope="col">Unit</th><th scope="col">Role</th></tr></thead>
            <tbody>{demoCurves.map(([canonical, unit, role], i) => (
              <tr key={canonical}><td><code>{well.mnemonics[i]}</code></td><th scope="row"><code>{canonical}</code></th><td>{unit}</td><td>{role}</td></tr>
            ))}</tbody>
          </table>
        </div>
      </section>
    </>
  );
}

export function DemoLogsPage() {
  const well = useDemoWell();
  const { logs, toc, measured } = useMemo(() => demoLogs(well), [well]);
  return (
    <section className="workspace-panel" aria-labelledby="demo-logs-heading">
      <div className="demo-log-header">
        <h2 id="demo-logs-heading" className="panel-heading break-all">{well.id}</h2>
        <span>{well.source} · {number.format(well.count)} depth samples</span>
        <span className="font-semibold text-ink">{well.id === "Theia_1"
          ? <>LightGBM · {theiaCoverage.total} Rock-Eval samples</>
          : well.run ? "Blind-well TOC overlay" : "Measured TOC only"}</span>
        <span className="badge ml-auto">Fixture preview</span>
      </div>
      <div className="operational-context" data-grade={well.grade} role="status" aria-label="Operational context" aria-atomic="true">
        <strong>{well.washout ? <CircleAlert size={17} aria-hidden="true" /> : <Info size={17} aria-hidden="true" />}{well.role}</strong>
        <InlineMessage key={well.id} id="well-interpretation" summary={well.summary}>{well.interpretation}</InlineMessage>
      </div>
      {/* Open on the 92 deep assays. Reset depth restores all 109 measurements. */}
      <WellLogTrackViewer key={well.id} logs={logs} toc={toc} measured={measured} alert={well.washout}
        initialDepth={well.id === "Theia_1" ? 1470 : undefined} />
    </section>
  );
}

function CvCard({ blind, metrics }: { blind: boolean; metrics: DemoMetrics }) {
  const Icon = blind ? ShieldCheck : GitCompareArrows;
  return (
    <section className="workspace-panel panel-body protocol-card" data-blind={blind}>
      <div className="panel-lead">
        <span className="panel-symbol"><Icon size={20} aria-hidden="true" /></span>
        <div><h2 className="panel-heading">{blind ? "Blind-Well CV" : "Row-CV"}</h2>
          <p className="panel-description">{blind ? "Leave-One-Group-Out by physical well" : "Within-well interpolation"}</p></div>
        <span className="badge">Protocol {blind ? "B" : "A"}</span>
      </div>
      <p className="protocol-score">{metrics.r2.toFixed(3)} <span>Pooled OOF R²</span></p>
      <dl className="fixture-stats">
        <div><dt>RMSE</dt><dd>{metrics.rmse.toFixed(2)} wt%</dd></div>
        <div><dt>MAE</dt><dd>{metrics.mae.toFixed(2)} wt%</dd></div>
        <div><dt>90% interval coverage</dt><dd>{percent(metrics.coverage)}</dd></div>
      </dl>
    </section>
  );
}

export function DemoCvPage() {
  const well = useDemoWell();
  const [protocol, setProtocol] = useState<"row" | "blind">("blind");
  const run = well.run;
  if (!run) {
    return <section className="workspace-panel panel-body">
      <div className="panel-lead"><span className="panel-symbol"><CircleAlert size={21} aria-hidden="true" /></span>
        <div><h2 className="panel-heading">Experiment blocked at preflight</h2>
          <p className="panel-description">Severe washout triggered DATA_GRADE_BLOCKED. Choose an eligible demo well to compare CV and inspect TreeSHAP.</p></div>
        <AssuranceBadge grade={well.grade} /></div>
      <Link className="button button-secondary mt-4" to="/ingest">View QA findings <ArrowRight size={15} aria-hidden="true" /></Link>
    </section>;
  }
  const features = demoFeatures.map((name, i) => ({ name, meanAbs: run[protocol].importance[i] ?? 0 }))
    .sort((left, right) => right.meanAbs - left.meanAbs);
  const values = new Map(features.map(({ name, meanAbs }, i) => [
    name, Array.from({ length: 48 }, (_, j) => meanAbs * (Math.sin(j * 1.7 + i) + 0.45 * Math.cos(j * 0.37)) * 1.6),
  ]));
  return (
    <>
      <div className="workspace-grid">
        <CvCard blind={false} metrics={run.row} />
        <CvCard blind metrics={run.blind} />
      </div>
      <div className="notice notice-caution mt-4">
        <Info size={18} className="mt-0.5 shrink-0" aria-hidden="true" />
        {well.id === "Theia_1"
          ? <p>Both protocols pool all four Goldwyer wells. On Theia_1, the blind-well bands covered {theiaCoverage.hits} of {theiaCoverage.total} assays ({theiaCoverage.display}). SHAP charts are illustrative.</p>
          : <p><strong>+{(run.row.r2 - run.blind.r2).toFixed(3)} R² optimism gap.</strong> Row splitting can place nearby depth samples on both sides of a fold.</p>}
      </div>
      <section className="workspace-panel panel-body" aria-labelledby="demo-shap-heading">
        <div className="panel-lead">
          <span className="panel-symbol"><ChartNoAxesCombined size={20} aria-hidden="true" /></span>
          <div><h2 className="panel-heading" id="demo-shap-heading">TreeSHAP explanations</h2><p className="panel-description">Feature influence on fixture TOC predictions</p></div>
          <div className="segmented-control" role="group" aria-label="TreeSHAP protocol">
            <button className="button button-secondary" type="button" aria-pressed={protocol === "row"} onClick={() => { setProtocol("row"); }}>Row-CV</button>
            <button className="button button-secondary" type="button" aria-pressed={protocol === "blind"} onClick={() => { setProtocol("blind"); }}>Blind-Well</button>
          </div>
        </div>
        <div className="chart-grid mt-4">
          <div className="chart-panel"><h3 className="font-semibold">Global feature importance</h3><div className="table-scroll"><ShapImportance features={features} /></div></div>
          <div className="chart-panel"><h3 className="font-semibold">Per-well SHAP distribution</h3><p className="panel-description">{well.id} · 48 fixture samples</p><div className="table-scroll"><ShapBeeswarm features={features} values={values} /></div></div>
        </div>
      </section>
    </>
  );
}

function downloadJson(body: unknown, filename: string) {
  downloadFile(new Blob([JSON.stringify(body, null, 2) + "\n"], { type: "application/json" }), filename);
}

export function DemoAuditPage() {
  const well = useDemoWell();
  const certificate = demoCertificates.find(({ experiment_id }) => experiment_id === well.run?.id);
  const [verification, setVerification] = useState(() => ({ ...checkDemoLedger(), rechecked: false }));
  const validCertificate = certificate ? verification.valid && checkDemoCertificate(certificate) : false;
  return (
    <>
      <section className="workspace-panel panel-body" aria-labelledby="demo-ledger-heading">
        <div className="panel-lead">
          <span className="panel-symbol"><Activity size={20} aria-hidden="true" /></span>
          <div><h2 className="panel-heading" id="demo-ledger-heading">Partition audit chain</h2>
            <p className="panel-description">SHA-256 · {verification.count} fixture records checked</p></div>
          <button type="button" className="button button-secondary"
            onClick={() => { setVerification({ ...checkDemoLedger(), rechecked: true }); }}>Verify chain</button>
        </div>
        <p className={`notice mt-4 ${verification.valid ? "notice-success" : "notice-error"}`} role="status">
          <ShieldCheck size={18} className="mt-0.5 shrink-0" aria-hidden="true" />
          {verification.valid ? `Chain verified${verification.rechecked ? " again" : ""} locally. Payload hashes, record hashes and predecessor links match.` : "The fixture chain failed verification."}
        </p>
        <div className="table-scroll mt-4">
          <table className="workbench-table ledger-table" aria-label="Hash-chained ledger">
            <thead><tr><th scope="col">Sequence</th><th scope="col">Event / well</th><th scope="col">Previous hash</th><th scope="col">Record hash</th></tr></thead>
            <tbody>{demoLedger.map((record) => (
              <tr key={record.event_id} data-highlight={record.payload_json.well_id === well.id}>
                <th scope="row">#{record.sequence}</th><td>{record.action}<small>{record.payload_json.well_id}</small></td>
                <td><code className="ledger-hash">{record.prev_hash}</code></td>
                <td><code className="ledger-hash">{record.record_hash}</code></td>
              </tr>
            ))}</tbody>
          </table>
        </div>
        <button type="button" className="button button-secondary mt-4" onClick={() => { downloadJson(demoLedger, "demo-audit-chain.json"); }}>
          <Download size={15} aria-hidden="true" /> Download audit JSON
        </button>
      </section>
      <section className="workspace-panel panel-body" aria-labelledby="demo-cert-heading">
        <div className="panel-lead">
          <span className="panel-symbol"><FileCheck2 size={20} aria-hidden="true" /></span>
          <div><h2 id="demo-cert-heading" className="panel-heading">Ed25519 demo certificate</h2>
            <p className="panel-description">{certificate ? `Demo signing key · ${certificate.signing_key_id}` : "Grade D blocks certificate issuance for this well."}</p></div>
          <span className={`badge ${validCertificate ? "badge-live" : "badge-danger"}`}>
            {validCertificate ? "Signature verified" : certificate ? "Verification failed" : "Issuance blocked"}
          </span>
        </div>
        {certificate && (
          <button type="button" className="button button-primary mt-4" disabled={!validCertificate}
            onClick={() => { downloadJson(certificate, `demo-certificate-${well.id}.json`); }}>
            <Download size={15} aria-hidden="true" /> Download signed demo certificate
          </button>
        )}
      </section>
    </>
  );
}
