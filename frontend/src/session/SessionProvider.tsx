import { useState } from "react";
import type { ReactNode } from "react";
import { createApiClient } from "../api/client";
import type { ApiSession } from "../api/client";
import { SessionContext } from "./context";

export function SessionProvider({ children }: { children: ReactNode }) {
  const [partitionId, setPartitionId] = useState<string | null>(null);
  const [revision, setRevision] = useState(0);
  const [{ api, setCredentials }] = useState(() => {
    let credentials: ApiSession | null = null;
    return {
      api: createApiClient(() => credentials),
      setCredentials: (session: ApiSession | null) => {
        credentials = session;
      },
    };
  });

  function startSession(session: ApiSession) {
    if (!/^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$/.test(session.partitionId)) {
      return "Enter a partition ID with 3–64 lowercase letters, digits, or hyphens. Start and end with a letter or digit.";
    }
    if (!/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(session.accessToken)) {
      return "Enter the JWT access token issued for PetroVault.";
    }

    setCredentials(session);
    setPartitionId(session.partitionId);
    setRevision((previous) => previous + 1);
    return null;
  }

  function endSession() {
    setCredentials(null);
    setPartitionId(null);
    setRevision((previous) => previous + 1);
  }

  return (
    <SessionContext.Provider value={{ partitionId, revision, api, startSession, endSession }}>
      {children}
    </SessionContext.Provider>
  );
}
