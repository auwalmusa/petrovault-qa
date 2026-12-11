import { ed25519 } from "@noble/curves/ed25519.js";
import { hexToBytes } from "@noble/hashes/utils.js";
import { zipSync } from "fflate";
import type { components } from "../api/schema";
import { isRecord, WorkbenchError } from "../api/workbench";

type ScriptExport = components["schemas"]["ScriptExportResponse"];

const bundleFiles = [
  "predictor_template.py", "predictor_config.json", "fitted_pipeline.joblib", "requirements.lock",
  "parity_fixture.parquet", "parity_expected.json", "bundle_manifest.json", "bundle_manifest.sig",
];

function decodeBase64(text: string): Uint8Array<ArrayBuffer> {
  const decoded = atob(text.replace(/\s/g, ""));
  const bytes = new Uint8Array(decoded.length);
  for (let i = 0; i < decoded.length; i++) bytes[i] = decoded.charCodeAt(i);
  return bytes;
}

// RFC 8785 uses ECMAScript primitive serialization and UTF-16 key order.
// Emit members directly so numerically named keys follow the same sort.
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value === "boolean") return JSON.stringify(value);
  if (typeof value === "string" && !/[\uD800-\uDFFF]/u.test(value)) return JSON.stringify(value);
  if (typeof value === "number" && Number.isFinite(value)) return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  if (isRecord(value)) {
    return `{${Object.keys(value).sort().map((key) => `${canonicalJson(key)}:${canonicalJson(value[key])}`).join(",")}}`;
  }
  throw new WorkbenchError("The certificate contains data that cannot be canonicalized.");
}

// RFC 8410 SubjectPublicKeyInfo prefix for Ed25519 with a 32-byte key and absent parameters.
const ed25519Spki = hexToBytes("302a300506032b6570032100");

export function readCertificateKey(input: string) {
  const pem = /^-----BEGIN PUBLIC KEY-----\s+([A-Za-z0-9+/=\s]+)\s+-----END PUBLIC KEY-----$/.exec(input.trim());
  try {
    const encoded = decodeBase64(pem?.[1] ?? input);
    if (pem && (encoded.length !== ed25519Spki.length + 32 || !ed25519Spki.every((byte, index) => encoded[index] === byte))) {
      throw new Error("Invalid Ed25519 SPKI encoding");
    }
    const key = pem ? encoded.subarray(ed25519Spki.length) : encoded;
    if (ed25519.Point.fromBytes(key, false).isSmallOrder()) throw new Error("Invalid Ed25519 public point");
    return key;
  } catch {
    throw new WorkbenchError("Enter a valid Ed25519 public key in SPKI PEM or raw base64 format.");
  }
}

export function verifySignedJson(signature: Uint8Array, key: Uint8Array, body: unknown) {
  return ed25519.verify(signature, new TextEncoder().encode(canonicalJson(body)), key, { zip215: false });
}

export function verifyCertificate(certificate: Record<string, unknown>, key: Uint8Array, experimentId: string) {
  const { signature, ...body } = certificate;
  if (body.signature_algorithm !== "Ed25519") {
    throw new WorkbenchError("This certificate does not provide an Ed25519 JSON signature.");
  }
  if (body.experiment_id !== experimentId.toLowerCase() || typeof body.signing_key_id !== "string" || typeof signature !== "string") {
    throw new WorkbenchError("The certificate response is incomplete or belongs to a different experiment.");
  }
  let bytes: Uint8Array<ArrayBuffer>;
  try {
    bytes = decodeBase64(signature);
  } catch {
    throw new WorkbenchError("The certificate signature has invalid encoding.");
  }
  if (bytes.length !== 64) throw new WorkbenchError("The certificate signature has an invalid length.");
  const valid = verifySignedJson(bytes, key, body);
  return { valid, keyId: body.signing_key_id };
}

export function scriptZip(bundle: ScriptExport) {
  if (bundle.verification.parity_gate_passed !== true) {
    throw new WorkbenchError("The API did not confirm a passing prediction-parity gate.");
  }
  const files: Record<string, Uint8Array> = {};
  for (const name of bundleFiles) {
    const encoded = bundle.files[name];
    if (!encoded) throw new WorkbenchError(`The parity bundle is missing ${name}.`);
    try {
      files[name] = decodeBase64(encoded);
    } catch {
      throw new WorkbenchError(`The parity bundle contains invalid content for ${name}.`);
    }
  }
  // The payload includes an already compressed Parquet file and a model artifact.
  const zip = zipSync(files, { level: 0 });
  return new Blob([new Uint8Array(zip)], { type: "application/zip" });
}

export function downloadFile(file: Blob, filename: string) {
  const url = URL.createObjectURL(file);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  document.body.append(anchor);
  anchor.click();
  anchor.remove();
  window.setTimeout(() => { URL.revokeObjectURL(url); }, 1000);
}
