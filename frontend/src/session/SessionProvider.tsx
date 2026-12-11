import { useState } from "react";
import type { ReactNode } from "react";
import { createApiClient } from "../api/client";
import type { ApiSession } from "../api/client";
import { SessionContext } from "./context";
import type { AuditState, Experiment, ResourceOption } from "./context";
import { demoWells, readGrade } from "../workspaces/demoData";

export function SessionProvider({ children }: { children: ReactNode }) {
  const [session, setSession] = useState<ApiSession | null>(null);
  const [mode, setMode] = useState<"live" | "demo">("demo");
  const [demoWellId, setDemoWell] = useState(demoWells[0].id);
  const [revision, setRevision] = useState(0);
  const [wells, setWells] = useState<ResourceOption[]>([]);
  const [experiments, setExperiments] = useState<Experiment[]>([]);
  const [activeWell, selectWell] = useState<string | null>(null);
  const [activeExperiment, setActiveExperiment] = useState<ResourceOption | null>(null);
  const [auditState, setAuditState] = useState<AuditState>("unchecked");
  const [{ api, setCredentials }] = useState(() => {
    let credentials: ApiSession | null = null;
    return {
      api: createApiClient(() => credentials),
      setCredentials: (session: ApiSession | null) => {
        credentials = session;
      },
    };
  });

  function resetLiveContext() {
    setRevision((previous) => previous + 1);
    setWells([]);
    setExperiments([]);
    selectWell(null);
    setActiveExperiment(null);
    setAuditState("unchecked");
  }

  function startSession(next: ApiSession) {
    if (!/^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$/.test(next.partitionId)) {
      return "Enter a partition ID with 3–64 lowercase letters, digits, or hyphens. Start and end with a letter or digit.";
    }
    if (!/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(next.accessToken)) {
      return "Enter the JWT access token issued for PetroVault.";
    }

    setCredentials(next);
    setSession(next);
    setMode("live");
    resetLiveContext();
    return null;
  }

  function endSession() {
    setCredentials(null);
    setSession(null);
    setMode("live");
    resetLiveContext();
  }

  function toggleMode() {
    const next = mode === "demo" ? "live" : "demo";
    setCredentials(next === "live" ? session : null);
    setMode(next);
    if (auditState === "checking") setAuditState("unchecked");
  }

  function rememberWells(items: readonly ResourceOption[]) {
    setWells((previous) => {
      const options = new Map(previous.map((item) => [item.id, item]));
      for (const item of items) {
        if (item.label !== item.id || !options.has(item.id)) options.set(item.id, item);
      }
      return Array.from(options.values());
    });
  }

  function rememberExperiments(items: readonly Experiment[]) {
    setExperiments((previous) => {
      const options = new Map(previous.map((item) => [item.id, item]));
      for (const item of items) options.set(item.id, item);
      return Array.from(options.values());
    });
  }

  function selectExperiment(id: string, label = id) {
    setActiveExperiment({ id, label });
  }

  const experiment = experiments.find(({ id }) => id === activeExperiment?.id);
  const currentExperiment = experiment ? { id: experiment.id, label: experiment.experiment_name } : activeExperiment;

  return (
    <SessionContext.Provider value={{
      mode, partitionId: session?.partitionId ?? null, revision, api, demoWellId, wells, experiments,
      activeWell, activeExperiment: currentExperiment, grade: readGrade(experiment?.assurance?.data_grade), auditState,
      setDemoWell, toggleMode, startSession, endSession, rememberWells, rememberExperiments,
      selectWell, selectExperiment, setAuditState,
    }}>
      {children}
    </SessionContext.Provider>
  );
}
