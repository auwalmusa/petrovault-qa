import { Activity, Database, FlaskConical, Radio, ShieldCheck } from "lucide-react";
import { useSession } from "../session/context";
import { checkDemoLedger } from "../workspaces/demoAudit";
import { demoPartition, demoWells } from "../workspaces/demoData";
import { AssuranceBadge } from "./AssuranceBadge";

const demoAuditState = checkDemoLedger().valid ? "verified" : "failed";
const auditLabels = {
  unchecked: "Unverified",
  checking: "Verifying",
  verified: "Verified",
  limited: "Limited scope",
  failed: "Check failed",
};

export function ContextStrip() {
  const { mode, partitionId, demoWellId, wells, activeWell, activeExperiment, auditState, grade } = useSession();
  const demo = mode === "demo";
  const fixture = demoWells.find((well) => well.id === demoWellId) ?? demoWells[0];
  const partition = demo ? demoPartition : partitionId;
  const wellLabel = demo ? fixture.id : wells.find(({ id }) => id === activeWell)?.label ?? activeWell;
  const experimentLabel = demo ? fixture.run?.name : activeExperiment?.label;
  const audit = demo ? demoAuditState : auditState;
  const ModeIcon = demo ? FlaskConical : Radio;

  return (
    <dl className="context-strip" aria-label="Context and KPIs" aria-live="polite">
      <div className="context-item">
        <dt><Database size={13} aria-hidden="true" /> Active Partition</dt>
        <dd className={demo ? "context-code whitespace-normal" : "context-code"} title={partition ?? undefined}>
          {partition ?? "No active partition"}
        </dd>
      </div>
      <div className="context-item">
        <dt><ModeIcon size={14} aria-hidden="true" /> Mode</dt>
        <dd>{demo ? "Interactive Demo" : "Live API"}</dd>
      </div>
      <div className="context-item context-resource">
        <dt><Activity size={14} aria-hidden="true" /> Active Well / Experiment</dt>
        <dd>
          <strong title={wellLabel ?? undefined}>{wellLabel ?? "No well selected"}</strong>
          <small title={experimentLabel ?? undefined}>{experimentLabel ?? "No experiment selected"}</small>
        </dd>
      </div>
      <div className="context-item">
        <dt>Assurance Grade</dt>
        <dd><AssuranceBadge grade={demo ? fixture.grade : grade} /></dd>
      </div>
      <div className="context-item">
        <dt><ShieldCheck size={14} aria-hidden="true" /> Audit Chain</dt>
        <dd className="context-audit" data-status={audit}><span aria-hidden="true" />{auditLabels[audit]}</dd>
      </div>
    </dl>
  );
}
