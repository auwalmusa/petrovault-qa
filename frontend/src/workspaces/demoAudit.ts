import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, hexToBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { canonicalJson, verifySignedJson } from "./auditExports";
import { demoPartition } from "./demoData";
import evidence from "./demoEvidence.json" with { type: "json" };

export const demoLedger = evidence.records;
export const demoCertificates = Object.values(evidence.certificates);
const genesis = "0".repeat(64);
const digest = (value: string) => bytesToHex(sha256(utf8ToBytes(value)));
const field = (value: string) => `${String(utf8ToBytes(value).length)}:${value}`;

export function checkDemoLedger(records: readonly (typeof demoLedger)[number][] = demoLedger) {
  let previous = genesis;
  let count = 0;
  for (const record of records) {
    const fields = ["pvqa-ledger-v1", demoPartition, String(record.sequence), record.event_id, record.actor_id,
      record.action, record.resource_type, record.resource_id, record.payload_hash, record.prev_hash, record.created_at];
    if (record.sequence !== count + 1 || record.prev_hash !== previous
      || digest(canonicalJson(record.payload_json)) !== record.payload_hash
      || digest(fields.map(field).join("|")) !== record.record_hash) {
      return { valid: false, count };
    }
    previous = record.record_hash;
    count++;
  }
  const expectedHead = demoLedger.at(-1)?.record_hash;
  return { valid: count > 0 && previous === expectedHead && count === demoLedger.length, count };
}

export function checkDemoCertificate(certificate: (typeof demoCertificates)[number]) {
  const { signature, ...body } = certificate;
  const reference = demoLedger[body.ledger_reference.sequence - 1];
  if (body.partition_id !== demoPartition || body.signature_algorithm !== "Ed25519" || !body.demo_fixture
    || reference?.record_hash !== body.ledger_reference.record_hash || reference.resource_id !== body.experiment_id
    || reference.payload_json.well_id !== body.well_id || reference.payload_json.grade !== body.data_grade) return false;
  try {
    const bytes = Uint8Array.from(atob(signature), (character) => character.charCodeAt(0));
    return verifySignedJson(bytes, hexToBytes(evidence.rawKey), body);
  } catch {
    return false;
  }
}
