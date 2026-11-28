import { createContext, useContext } from "react";
import type { ApiSession, createApiClient } from "../api/client";

interface SessionContextValue {
  readonly partitionId: string | null;
  readonly revision: number;
  readonly api: ReturnType<typeof createApiClient>;
  startSession: (session: ApiSession) => string | null;
  endSession: () => void;
}

export const SessionContext = createContext<SessionContextValue | null>(null);

export function useSession(): SessionContextValue {
  const session = useContext(SessionContext);
  if (!session) {
    throw new Error("useSession requires a SessionProvider.");
  }
  return session;
}
