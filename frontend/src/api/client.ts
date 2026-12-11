import createClient from "openapi-fetch";
import type { ClientOptions, Middleware } from "openapi-fetch";
import type { components, paths } from "./schema";
import { newRequestId } from "./requestId";

export interface ApiSession {
  readonly accessToken: string;
  readonly partitionId: string;
}

// The session supplies the partition. Callers still own idempotency keys so a
// retry can reuse the same key for the same logical operation.
type RequestHeaders<Headers> = "Idempotency-Key" extends keyof Headers
  ? { header: Omit<Headers, "X-Data-Partition-ID"> }
  : { header?: Omit<Headers, "X-Data-Partition-ID"> };

type WithSessionHeaders<Operation> =
  Operation extends { parameters: infer Parameters }
    ? Parameters extends { header: infer Headers }
      ? Omit<Operation, "parameters"> & {
          parameters: Omit<Parameters, "header"> & RequestHeaders<Headers>;
        }
      : Operation
    : Operation;

type IngestPath = "/api/v1/wells/{well_id}/curves/ingest";
type IngestBody = components["schemas"]["Body_ingest_curves_api_v1_wells__well_id__curves_ingest_post"];

// The schema describes the binary part as a string. The browser sends it as a File.
type BrowserIngest<Operation> = Omit<Operation, "requestBody"> & {
  requestBody: { content: { "multipart/form-data": Omit<IngestBody, "file"> & { file: File } } };
};

type SessionPaths = {
  [Path in keyof paths]: {
    [Method in keyof paths[Path]]: Path extends IngestPath
      ? Method extends "post"
        ? BrowserIngest<WithSessionHeaders<paths[Path][Method]>>
        : WithSessionHeaders<paths[Path][Method]>
      : WithSessionHeaders<paths[Path][Method]>;
  };
};

type ErrorEnvelope = components["schemas"]["ErrorEnvelope"];
type ErrorDetail = components["schemas"]["ErrorDetail"];

const publicPaths: ReadonlySet<string> = new Set<keyof paths>([
  "/api/v1/healthz",
  "/api/v1/readyz",
  "/healthz",
  "/readyz",
]);

function isErrorDetail(value: unknown): value is ErrorDetail {
  return (
    typeof value === "object" &&
    value !== null &&
    "field" in value && typeof value.field === "string" &&
    "issue" in value && typeof value.issue === "string"
  );
}

function isErrorEnvelope(value: unknown): value is ErrorEnvelope {
  if (typeof value !== "object" || value === null || !("error" in value)) {
    return false;
  }

  const { error } = value;
  return (
    typeof error === "object" &&
    error !== null &&
    "code" in error && typeof error.code === "string" &&
    "message" in error && typeof error.message === "string" &&
    "request_id" in error && typeof error.request_id === "string" &&
    "timestamp" in error && typeof error.timestamp === "string" &&
    "details" in error && Array.isArray(error.details) && error.details.every(isErrorDetail)
  );
}

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly envelope: ErrorEnvelope | null,
  ) {
    super(envelope?.error.message ?? `The API request failed (HTTP ${String(status)}).`);
    this.name = "ApiError";
  }
}

export function createApiClient(
  getSession: () => ApiSession | null,
  options?: Pick<ClientOptions, "baseUrl" | "fetch">,
) {
  const client = createClient<SessionPaths>({
    ...options,
    credentials: "omit",
    redirect: "error",
    cache: "no-store",
  });

  const middleware: Middleware = {
    onRequest({ request, schemaPath }) {
      if (publicPaths.has(schemaPath)) {
        request.headers.delete("Authorization");
        request.headers.delete("X-Data-Partition-ID");
      } else {
        const session = getSession();
        if (!session) {
          throw new Error("Set an access token and data partition before making an API request.");
        }
        request.headers.set("Authorization", `Bearer ${session.accessToken}`);
        request.headers.set("X-Data-Partition-ID", session.partitionId);
      }

      if (!request.headers.has("X-Request-ID")) {
        request.headers.set("X-Request-ID", newRequestId());
      }

      const idempotencyKey = request.headers.get("Idempotency-Key");
      if (idempotencyKey !== null && !/^[A-Za-z0-9_.:-]{1,255}$/.test(idempotencyKey)) {
        throw new Error("The idempotency key must match the API header format.");
      }
    },
    async onResponse({ response }) {
      if (response.ok) {
        return;
      }

      const payload: unknown = await response.json().catch(() => undefined);
      throw new ApiError(response.status, isErrorEnvelope(payload) ? payload : null);
    },
  };

  client.use(middleware);
  return client;
}
