import { useEffect, useRef, useState } from "react";
import { ApiError } from "./client";
import type { components } from "./schema";

export const uuidPattern = "[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}";
export const wellPattern = "[A-Za-z0-9_\\-]{1,64}";

export const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);
export const asArray = (value: unknown): readonly unknown[] => Array.isArray(value) ? value : [];
export const finiteNumber = (value: unknown): number | null =>
  typeof value === "number" && Number.isFinite(value) ? value : null;
export const strings = (value: unknown): string[] =>
  asArray(value).filter((item): item is string => typeof item === "string");

export class WorkbenchError extends Error {}

export interface Notice {
  message: string;
  code?: string;
  requestId?: string;
  details?: readonly { field: string; issue: string }[];
}

type ErrorBody = components["schemas"]["ErrorBody"];

export function jobNotice(error: ErrorBody): Notice {
  const details = (error.details ?? []).flatMap(({ field, issue }) =>
    typeof field === "string" && typeof issue === "string" ? [{ field, issue }] : [],
  );
  return { code: error.code, message: error.message, details };
}

export function requestNotice(cause: unknown): Notice {
  if (cause instanceof WorkbenchError) return { message: cause.message };
  if (cause instanceof ApiError) {
    const error = cause.envelope?.error;
    const requestId = error?.request_id;
    return {
      message: cause.status >= 500
        ? "The API could not complete the request. Try again."
        : error?.message ?? `The API request failed (HTTP ${String(cause.status)}).`,
      ...(error && /^[A-Z][A-Z0-9_]{0,63}$/.test(error.code) ? { code: error.code } : {}),
      ...(requestId && new RegExp(`^${uuidPattern}$`).test(requestId) ? { requestId } : {}),
      ...(error && cause.status < 500 ? { details: error.details } : {}),
    };
  }
  return { message: "The request could not be completed. Check the API connection and try again." };
}

export function requireData<T>(value: T | undefined): T {
  if (value === undefined) throw new WorkbenchError("The API returned no data for this request.");
  return value;
}

export function useApiTask() {
  const active = useRef<AbortController | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<Notice | null>(null);
  useEffect(() => () => active.current?.abort(), []);

  async function run(task: (signal: AbortSignal) => Promise<void>) {
    if (active.current) return;
    const controller = new AbortController();
    active.current = controller;
    setBusy(true);
    setError(null);
    try {
      await task(controller.signal);
    } catch (cause) {
      if (!controller.signal.aborted) setError(requestNotice(cause));
    } finally {
      if (!controller.signal.aborted) setBusy(false);
      active.current = null;
    }
  }

  return { run, busy, error, clearError: () => { setError(null); } };
}
