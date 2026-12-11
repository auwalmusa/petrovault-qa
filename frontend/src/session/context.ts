import { createContext, useContext } from "react";
import type { Dispatch, SetStateAction } from "react";
import type { ApiSession, createApiClient } from "../api/client";
import type { components } from "../api/schema";
import type { Grade } from "../workspaces/demoData";

export interface ResourceOption { id: string; label: string }
export type Experiment = components["schemas"]["ExperimentResponse"];
export type AuditState = "unchecked" | "checking" | "verified" | "limited" | "failed";
interface SessionContextValue {
  readonly mode: "live" | "demo";
  readonly partitionId: string | null;
  readonly revision: number;
  readonly api: ReturnType<typeof createApiClient>;
  readonly demoWellId: string;
  readonly wells: readonly ResourceOption[];
  readonly experiments: readonly Experiment[];
  readonly activeWell: string | null;
  readonly activeExperiment: ResourceOption | null;
  readonly grade: Grade | null;
  readonly auditState: AuditState;
  setDemoWell: (id: string) => void;
  toggleMode: () => void;
  startSession: (session: ApiSession) => string | null;
  endSession: () => void;
  rememberWells: (options: readonly ResourceOption[]) => void;
  rememberExperiments: (items: readonly Experiment[]) => void;
  selectWell: (id: string) => void;
  selectExperiment: (id: string, label?: string) => void;
  setAuditState: Dispatch<SetStateAction<AuditState>>;
}

export const SessionContext = createContext<SessionContextValue | null>(null);

export function useSession(): SessionContextValue {
  const session = useContext(SessionContext);
  if (!session) {
    throw new Error("useSession requires a SessionProvider.");
  }
  return session;
}
