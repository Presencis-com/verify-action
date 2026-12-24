import { canonicalBytes, ContractError, parseCanonicalJson, readBase64url, requireContract, requireFields } from "./canonical-json.js";
import { constantTimeEqual as equal, presencisBytes, presencisHex } from "./wasm-core.js";

const STATES = ["human_declared", "ai_assisted", "unknown"];
const LIMITATIONS = [
  "A valid signature identifies a signing key. A trusted pin binds it to a publisher.",
  "Byte integrity also requires matching the manifest and every payload chunk.",
  "A custody declaration cannot prove exclusively human creation.",
];
const REFERENCE = new TextEncoder().encode("presencis/reference/v1");
const REFERENCE_PRE = new Uint8Array([0, REFERENCE.length, ...REFERENCE]);
const publisherId = value => typeof value === "string" && /^[0-9a-f]{32}$/.test(value) && /[1-9a-f]/.test(value);
const hexKey = (value, size) => typeof value === "string" && value.length === size * 2 && /^[0-9a-f]+$/.test(value);
const refusal = code => ({ type: "CustodyReportRefusal/1", code });

export function admitHumanCraftedReport(report) {
  if (report.type === "CustodyReportRefusal/1" || report.policy_eligibility.human_crafted_badge_eligible) return report;
  return refusal(report.custody_state === "reference_only" ? "REFERENCE_ONLY" : "HUMAN_REQUIRED");
}

function publisherTrust(bundle, expected, ed, ml, keyBytes, safeEd25519) {
  requireFields(bundle, ["type", "publishers"]);
  requireContract(bundle.type === "PublisherTrust/1", "VERSION");
  requireContract(Array.isArray(bundle.publishers) && bundle.publishers.length <= 64, "LENGTH");
  let previous = "";
  let trust = "unpinned";
  for (const pin of bundle.publishers) {
    requireFields(pin, ["publisher_id", "ed25519", "mldsa65"]);
    requireContract(publisherId(pin.publisher_id) && previous < pin.publisher_id);
    requireContract(hexKey(pin.ed25519, 32) && hexKey(pin.mldsa65, 1952) &&
      safeEd25519(keyBytes(pin.ed25519, 32)) && /[1-9a-f]/.test(pin.mldsa65));
    previous = pin.publisher_id;
    if (pin.publisher_id === expected) trust = pin.ed25519 === ed && pin.mldsa65 === ml ? "pinned" : "mismatch";
  }
  return trust;
}

function referenceState(core, reference, state, publisher, manifest, ed, ml) {
  if (reference === undefined) return STATES[state];
  const value = requireFields(parseCanonicalJson(reference, 8192), [
    "type", "publisher_id", "manifest_digest", "custody_state", "ed25519_signature", "mldsa65_signature",
  ]);
  const { type, publisher_id, manifest_digest, custody_state, ed25519_signature, mldsa65_signature } = value;
  requireContract(type === "ReferenceUse/1", "VERSION");
  requireContract(state === 2 && publisher_id === publisher && manifest_digest === presencisHex(manifest) &&
    custody_state === "reference_only", "CUSTODY_INVALID");
  const edSignature = readBase64url(ed25519_signature, 64, 64);
  const mlSignature = readBase64url(mldsa65_signature, 3309, 3309);
  const digest = core.digest32(canonicalBytes({ type, publisher_id, manifest_digest, custody_state }));
  const message = new Uint8Array([...REFERENCE, ...digest]);
  requireContract(core.verifyEd25519(ed, message, edSignature) &&
    core.verifyMlDsa65(ml, message, REFERENCE_PRE, mlSignature), "CUSTODY_INVALID");
  return "reference_only";
}

export function custodyReportVerifier(core, layout) {
  const {
    MAGIC, DOMAIN, CUSTODY_DOMAIN, PRE, FIXED_BYTES, CHUNK_BYTES, MAX_PAYLOAD_BYTES, MAX_HEADER_BYTES, SEAL_BYTES,
    decodeHeader, keyBytes, safeEd25519, integerIn,
  } = layout;
  return function verifyCustodyReport(input, options) {
    try {
      const view = presencisBytes(input);
      requireContract(view && view.length >= FIXED_BYTES + SEAL_BYTES, "LENGTH");
      const maximumExtent = FIXED_BYTES + MAX_HEADER_BYTES + 64 * 32 + SEAL_BYTES + MAX_PAYLOAD_BYTES;
      const bytes = new Uint8Array(view.subarray(0, maximumExtent));
      const fixed = new DataView(bytes.buffer, 0, FIXED_BYTES);
      requireContract(equal(bytes.subarray(0, 8), MAGIC), "FORMAT");
      requireContract(fixed.getUint16(8, true) === 1, "VERSION");
      const category = fixed.getUint16(10, true);
      const age = bytes[12];
      const tier = bytes[13];
      const flags = bytes[14];
      requireContract(integerIn(category, 1, 7) && age <= 2 && integerIn(tier, 1, 3) && bytes[15] === 0);
      requireContract(flags <= 1, "CUSTODY_INVALID");
      const headerLength = fixed.getUint32(16, true);
      const chunks = fixed.getUint32(20, true);
      const payloadLength = Number(fixed.getBigUint64(24, true));
      requireContract(integerIn(headerLength, 1, MAX_HEADER_BYTES) && integerIn(payloadLength, 1, MAX_PAYLOAD_BYTES) &&
        chunks === Math.ceil(payloadLength / CHUNK_BYTES), "LENGTH");
      const headerEnd = FIXED_BYTES + headerLength;
      const tableEnd = headerEnd + chunks * 32;
      const payloadStart = tableEnd + SEAL_BYTES;
      requireContract(bytes.length >= payloadStart, "LENGTH");
      const headerBytes = bytes.subarray(FIXED_BYTES, headerEnd);
      try {
        parseCanonicalJson(headerBytes, MAX_HEADER_BYTES);
      } catch (error) {
        if (!(error instanceof ContractError)) throw error;
        return refusal("CUSTODY_INVALID");
      }
      const header = decodeHeader(headerBytes, age, category);
      requireContract(header, "CUSTODY_INVALID");

      const signer = options?.signer;
      const ed = keyBytes(signer?.ed25519 ?? signer?.ed25519_pk_hex, 32);
      const ml = keyBytes(signer?.mldsa65 ?? signer?.mldsa65_pk_hex, 1952);
      requireContract(safeEd25519(ed) && ml?.some(Boolean), "KEY_UNKNOWN");
      requireFields(options, Object.hasOwn(options, "referenceUse")
        ? ["publisherId", "signer", "trustBundle", "referenceUse"] : ["publisherId", "signer", "trustBundle"]);
      requireContract(publisherId(options.publisherId));
      const trust = publisherTrust(options.trustBundle, options.publisherId, presencisHex(ed), presencisHex(ml), keyBytes, safeEd25519);

      const stored = bytes.subarray(tableEnd, tableEnd + 32);
      const edSig = bytes.subarray(tableEnd + 32, tableEnd + 96);
      const mlSig = bytes.subarray(tableEnd + 96, payloadStart);
      const message = new Uint8Array([...DOMAIN, ...stored]);
      const signature = !edSig.some(Boolean) || !mlSig.some(Boolean) ? "missing" :
        core.verifyEd25519(ed, message, edSig) && core.verifyMlDsa65(ml, message, PRE, mlSig) ? "valid" : "invalid";

      let integrity = view.length === payloadStart + payloadLength && equal(core.digest32(bytes.subarray(0, tableEnd)), stored);
      for (let i = 0; integrity && i < chunks; i++) {
        const start = payloadStart + i * CHUNK_BYTES;
        const actual = core.digest32(bytes.subarray(start, Math.min(start + CHUNK_BYTES, bytes.length)));
        integrity = equal(actual, bytes.subarray(headerEnd + i * 32, headerEnd + (i + 1) * 32));
      }

      const lineage = keyBytes(header.lineage_id, 32);
      const parent = keyBytes(header.parent_commitment, 32);
      const expected = keyBytes(header.custody_commitment, 32);
      const states = STATES.map((_, state) => equal(
        core.digest32(new Uint8Array([...CUSTODY_DOMAIN, ...lineage, state, ...parent])), expected));
      const state = states.indexOf(true);
      requireContract(state !== -1 && states.lastIndexOf(true) === state && flags === Number(state === 0), "CUSTODY_INVALID");
      const custody = referenceState(core, options.referenceUse, state, options.publisherId, stored, ed, ml);
      const verified = signature === "valid" && integrity && trust === "pinned";
      return {
        type: "CustodyReport/1",
        signature_validity: signature,
        file_integrity: integrity ? "valid" : "invalid",
        publisher_trust: trust,
        custody_state: custody,
        policy_eligibility: {
          production_export_eligible: verified && (custody === "human_declared" || custody === "ai_assisted"),
          human_crafted_badge_eligible: verified && custody === "human_declared",
        },
        limitations: [...LIMITATIONS],
      };
    } catch (error) {
      return refusal(error instanceof ContractError ? error.code : "CUSTODY_INVALID");
    }
  };
}
