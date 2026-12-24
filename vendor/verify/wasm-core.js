const WASM_SHA256 = Uint8Array.of(
  0x52, 0x3c, 0xf4, 0xee, 0x41, 0x23, 0x63, 0xed, 0x66, 0x59, 0x5c, 0x11, 0xb7, 0x8b, 0x08, 0x83,
  0x6f, 0x58, 0x50, 0x4d, 0x06, 0x9d, 0xc6, 0xfd, 0x1e, 0xeb, 0x9d, 0x21, 0xe1, 0x31, 0x4d, 0x71,
);
const WASM_BYTES = 128_499;

export function presencisBytes(value) {
  if (value instanceof ArrayBuffer) return new Uint8Array(value);
  if (value instanceof Uint8Array && value.buffer instanceof ArrayBuffer) return value;
  return undefined;
}

export function presencisHex(bytes) {
  return Array.from(bytes, byte => byte.toString(16).padStart(2, "0")).join("");
}

export function constantTimeEqual(a, b) {
  const length = a.length;
  if (length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

export async function createPresencisCore(wasm) {
  const view = presencisBytes(wasm);
  if (view?.byteLength !== WASM_BYTES) throw new Error("Presencis verifier WASM integrity check failed.");
  const bytes = new Uint8Array(view);
  let digest;
  try {
    digest = await globalThis.crypto.subtle.digest("SHA-256", bytes);
  } catch {
    throw new Error("Presencis verifier requires Web Crypto SHA-256.");
  }
  if (!constantTimeEqual(new Uint8Array(digest), WASM_SHA256)) {
    throw new Error("Presencis verifier WASM integrity check failed.");
  }

  let instance;
  try {
    const module = await WebAssembly.compile(bytes);
    if (WebAssembly.Module.imports(module).length !== 0) throw new Error("Unexpected verifier imports.");
    instance = await WebAssembly.instantiate(module, {});
  } catch {
    throw new Error("Presencis verifier WASM could not initialize.");
  }
  const {
    memory,
    presencis_verify_alloc: allocate,
    presencis_verify_free: free,
    presencis_verify_digest32: digest32,
    presencis_verify_ed25519_verify: ed25519Verify,
    presencis_verify_mldsa65_verify_ctx: mldsa65Verify,
  } = instance.exports;

  function call(inputs, outputSize, invoke) {
    const allocations = [];
    function alloc(size) {
      const ptr = allocate(size);
      if (!ptr) throw new Error("Presencis verifier workspace unavailable.");
      allocations.push([ptr, size]);
      return ptr;
    }
    try {
      const pointers = inputs.map(bytes => {
        const ptr = alloc(bytes.length);
        new Uint8Array(memory.buffer, ptr, bytes.length).set(bytes);
        return ptr;
      });
      const output = outputSize ? alloc(outputSize) : 0;
      const code = invoke(pointers, output);
      if (!outputSize) return code === 0;
      if (code !== 0) throw new Error("Presencis verifier digest failed.");
      return new Uint8Array(memory.buffer, output, outputSize).slice();
    } finally {
      for (const [ptr, size] of allocations) {
        new Uint8Array(memory.buffer, ptr, size).fill(0);
        free(ptr, size);
      }
    }
  }

  return {
    digest32(bytes) {
      return call([bytes], 32, ([input], output) => digest32(input, bytes.length, output));
    },
    verifyEd25519(key, message, signature) {
      return call([key, message, signature], 0, ([pk, msg, sig]) =>
        ed25519Verify(pk, msg, message.length, sig));
    },
    verifyMlDsa65(key, message, context, signature) {
      return call([key, message, context, signature], 0, ([pk, msg, pre, sig]) =>
        mldsa65Verify(pk, msg, message.length, pre, context.length, sig));
    },
  };
}

const SHA256_K = new Uint32Array([
  0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
  0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
  0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
  0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
  0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
  0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
  0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
  0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2,
]);
const UTF8_ENC = new TextEncoder();
const VOCAB_SALT = "presencis-vocab-v2:";
function vocabDigest16(str) {
  const src = UTF8_ENC.encode(VOCAB_SALT + str);
  const bitLen = src.length * 8;
  const paddedLen = (((src.length + 9) + 63) >> 6) << 6;
  const buf = new Uint8Array(paddedLen);
  buf.set(src);
  buf[src.length] = 0x80;
  const view = new DataView(buf.buffer);
  view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
  view.setUint32(paddedLen - 4, bitLen >>> 0, false);
  let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
  let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
  const w = new Uint32Array(64);
  for (let off = 0; off < paddedLen; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = view.getUint32(off + i * 4, false);
    for (let i = 16; i < 64; i++) {
      const s0 = ((w[i - 15] >>> 7) | (w[i - 15] << 25)) ^ ((w[i - 15] >>> 18) | (w[i - 15] << 14)) ^ (w[i - 15] >>> 3);
      const s1 = ((w[i - 2] >>> 17) | (w[i - 2] << 15)) ^ ((w[i - 2] >>> 19) | (w[i - 2] << 13)) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
  }
  return h0.toString(16).padStart(8, "0") + h1.toString(16).padStart(8, "0");
}
const DENIED_SUB_LENS = [4,5,6,7,8,9,10,11];
const DENIED_SUB_HASHES = new Set(["1038bbc4e90787d0","1718180a73bad9fd","2287c7aa721a5911","32214edeefcb7f3c","3a7c349777401542","7a4a8c19f3d28778","8794b02477104c4e","9d41064af41d947a","a02ea94c17dac07a","a5618c1891029afb","a8898262dd88c80c","b6a407c750f7d3a2","bf48be05d16ef6c9","c6b428cb02e56b0c","cc961755f0f15629","dd5542e6b539edf0"]);
const DENIED_WORD_HASHES = new Set(["089c1bf9f294d93b","0c59eea20c725c5d","13336020db9e8082","1b6d1a43f24291f9","1c361ce7fa54aa60","3448d2ffedfd0d40","37b55d064dbbeb64","3c0b021a1609ffc3","3f461da9e5c1b953","3ff2e70956e96325","42676b16eeef8991","45c8754e4863c3a7","45cdba4880905054","4ac7089408316f2c","54d5b92d5ae7a33e","87cbba1469f7f2a5","88068a53faeabb6d","88a121181616b062","92976f8923606b5b","95c644293e760feb","a3bf19f243d37b8f","b1b0b469d9d91bbe","b4160707651594be","b935424a458976d9","c099438fce77629f","c205256baa2ae067","c38161a633d7b4d0","c90a7a0379ec1446","ccde074f21c1ff9f","cd91377a6a799329","d3ab734ff55a57b9","d79aaa22d2305496","ee8ed65387fdcbd2","f722e24d7047923d","f8eb70872df21fad","fc20c6a97b42157e"]);
const DENIED_CASE_SUB_HASHES = new Set(["31b020651b1a4a0b"]);
const DENIED_CASE_WORD_HASHES = new Set(["17a39e6b108e7315","428c73d6fe1f9ea8"]);

export function hasDeniedVocabulary(text) {
  if (typeof text !== "string" || !text) return false;
  const lower = text.toLowerCase();
  for (const len of DENIED_SUB_LENS) {
    for (let i = 0; i <= lower.length - len; i++) {
      if (DENIED_SUB_HASHES.has(vocabDigest16("s:" + lower.slice(i, i + len)))) return true;
    }
  }
  const lowToks = Array.from(lower.matchAll(/[a-z0-9]+/g));
  for (let i = 0; i < lowToks.length; i++) {
    const start = lowToks[i].index;
    const maxJ = Math.min(i + 2, lowToks.length - 1);
    for (let j = i; j <= maxJ; j++) {
      const span = lower.slice(start, lowToks[j].index + lowToks[j][0].length);
      if (DENIED_WORD_HASHES.has(vocabDigest16("w:" + span))) return true;
    }
  }
  for (let i = 0; i <= text.length - 4; i++) {
    if (DENIED_CASE_SUB_HASHES.has(vocabDigest16("cs:" + text.slice(i, i + 4)))) return true;
  }
  for (const m of text.matchAll(/[A-Za-z0-9]+/g)) {
    if (DENIED_CASE_WORD_HASHES.has(vocabDigest16("cw:" + m[0]))) return true;
  }
  return false;
}

const MAGIC = new TextEncoder().encode("TFPAK001");
const DOMAIN = new TextEncoder().encode("presencis/tfpak/v1");
const CUSTODY_DOMAIN = new TextEncoder().encode("presencis/custody/v1\0");
const PRE = new Uint8Array([0, DOMAIN.length, ...DOMAIN]);
const FIXED_BYTES = 32;
const CHUNK_BYTES = 1_048_576;
const MAX_PAYLOAD_BYTES = 64 * CHUNK_BYTES;
const MAX_HEADER_BYTES = 65_536;
const SEAL_BYTES = 32 + 64 + 3309;

const HEADER_KEYS = [
  "age_rating", "asset_id", "category", "creator_id", "custody_commitment",
  "lineage_id", "parcel_id", "parent_commitment", "title", "z_floor",
];
const HEADER_VALUE = /"(?:[^"\\\u0000-\u001f]|\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4}))*"|-?(?:0|[1-9][0-9]*)/y;
const UTF8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const HEX_DIGEST = /^[0-9a-f]{64}$/;
const EMPTY_ML_PIN = new Uint8Array(1952);
const IDENTITY = new Uint8Array(32);
IDENTITY[0] = 1;
const FIELD_LIMIT = (1n << 255n) - 19n;
const GROUP_ORDER = (1n << 252n) + 27742317777372353535851937790883648493n;
const CURVE_D = 37095705934669439343138083508754565189542113879843219016388785533085940283555n;
const SQRT_MINUS_ONE = 19681161376707505956807079304988542015446066515923890162744021073123829784752n;

const refusal = (code, reason, verdicts) =>
  verdicts ? { ok: false, code, reason, verdicts } : { ok: false, code, reason };
const integerIn = (value, min, max) => Number.isInteger(value) && value >= min && value <= max;

export function uncheckedVerdicts(policy = "human_declared_only", { pinsFailed = false } = {}) {
  return {
    signature: { checked: false, state: "unchecked", ok: null, ed25519: null, mldsa65: null },
    integrity: {
      checked: false, state: "unchecked", ok: null,
      manifest: null, chunks: null, checkedChunks: 0, failedChunkIndex: null,
    },
    publisherTrust: pinsFailed
      ? { checked: true, state: "failed", ok: false, source: "untrusted", ed25519Key: null, mldsa65Key: null }
      : { checked: false, state: "unchecked", ok: null, source: "unchecked", ed25519Key: null, mldsa65Key: null },
    custody: { checked: false, state: "unchecked", ok: null, declaredHuman: null, commitmentValid: null },
    policyEligibility: {
      checked: false, state: "unchecked", ok: null, policy,
      requiredCustody: policy === "human_declared_only" ? "human_declared" : "any_declared",
    },
  };
}

function keyBytes(input, size) {
  if (typeof input === "string") {
    if (input.length !== size * 2 || /[^0-9a-f]/i.test(input)) return undefined;
    return Uint8Array.from(input.match(/../g), byte => parseInt(byte, 16));
  }
  const bytes = presencisBytes(input);
  return bytes?.length === size ? new Uint8Array(bytes) : undefined;
}

const field = value => ((value % FIELD_LIMIT) + FIELD_LIMIT) % FIELD_LIMIT;

function power(base, exponent) {
  let result = 1n;
  for (; exponent; exponent >>= 1n) {
    if (exponent & 1n) result = field(result * base);
    base = field(base * base);
  }
  return result;
}

// Complete Edwards addition in extended coordinates.
function add([x1, y1, z1, t1], [x2, y2, z2, t2]) {
  const a = field((y1 - x1) * (y2 - x2));
  const b = field((y1 + x1) * (y2 + x2));
  const c = field(2n * CURVE_D * t1 * t2);
  const d = field(2n * z1 * z2);
  return [field((b - a) * (d - c)), field((b + a) * (d + c)),
    field((d - c) * (d + c)), field((b - a) * (b + a))];
}

function safeEd25519(key) {
  if (!key) return false;
  const encoded = key.slice();
  const sign = BigInt(encoded[31] >>> 7);
  encoded[31] &= 0x7f;
  const y = BigInt("0x" + presencisHex(encoded.reverse()));
  if (y >= FIELD_LIMIT) return false;

  const y2 = field(y * y);
  const x2 = field((y2 - 1n) * power(field(CURVE_D * y2 + 1n), FIELD_LIMIT - 2n));
  let x = power(x2, (FIELD_LIMIT + 3n) / 8n);
  if (field(x * x) !== x2) x = field(x * SQRT_MINUS_ONE);
  if (field(x * x) !== x2 || x === 0n) return false;
  if ((x & 1n) !== sign) x = FIELD_LIMIT - x;
  const canonical = keyBytes(y.toString(16).padStart(64, "0"), 32).reverse();
  canonical[31] |= Number(x & 1n) << 7;
  if (!constantTimeEqual(canonical, key) || constantTimeEqual(canonical, IDENTITY)) return false;

  let multiple = [0n, 1n, 1n, 0n];
  let point = [x, y, 1n, field(x * y)];
  for (let k = GROUP_ORDER; k; k >>= 1n) {
    if (k & 1n) multiple = add(multiple, point);
    point = add(point, point);
  }
  const inverse = power(multiple[2], FIELD_LIMIT - 2n);
  const multipleY = field(multiple[1] * inverse);
  const subgroupEncoding = keyBytes(multipleY.toString(16).padStart(64, "0"), 32).reverse();
  subgroupEncoding[31] |= Number(field(multiple[0] * inverse) & 1n) << 7;
  return constantTimeEqual(subgroupEncoding, IDENTITY);
}

function decodeHeader(bytes, ageRating, category) {
  const raw = UTF8.decode(bytes);
  if (!raw.startsWith("{") || hasDeniedVocabulary(raw)) return;
  const header = {};
  let offset = 1;
  for (const [i, key] of HEADER_KEYS.entries()) {
    // Match the raw key token exactly once, in its canonical position.
    const token = (i ? "," : "") + JSON.stringify(key) + ":";
    if (!raw.startsWith(token, offset)) return;
    HEADER_VALUE.lastIndex = offset + token.length;
    const match = HEADER_VALUE.exec(raw);
    if (!match) return;
    const value = JSON.parse(match[0]);
    if (JSON.stringify(value) !== match[0]) return;
    if (typeof value === "string" && (/\p{Surrogate}/u.test(value) || hasDeniedVocabulary(value))) return;
    header[key] = value;
    offset = HEADER_VALUE.lastIndex;
  }

  if (raw.slice(offset) !== "}" || header.age_rating !== ageRating || header.category !== category ||
      !integerIn(header.parcel_id, 0, 0xffff_ffff) || !integerIn(header.z_floor, -128, 127)) return;
  for (const key of ["asset_id", "creator_id", "title"]) {
    if (typeof header[key] !== "string") return;
  }
  for (const key of ["custody_commitment", "lineage_id", "parent_commitment"]) {
    if (typeof header[key] !== "string" || header[key].length !== 64 || !HEX_DIGEST.test(header[key])) return;
  }
  return header;
}

export async function createPackVerifier({ wasm } = {}) {
  const core = await createPresencisCore(wasm);

  function inspectCustody(header, humanCrafted) {
    const stateOffset = CUSTODY_DOMAIN.length + 32;
    const preimage = new Uint8Array(stateOffset + 1 + 32);
    preimage.set(CUSTODY_DOMAIN);
    const lineage = keyBytes(header.lineage_id, 32);
    const parent = keyBytes(header.parent_commitment, 32);
    preimage.set(lineage, CUSTODY_DOMAIN.length);
    preimage.set(parent, stateOffset + 1);
    lineage.fill(0);
    parent.fill(0);
    const expected = keyBytes(header.custody_commitment, 32);
    const matches = () => {
      const digest = core.digest32(preimage);
      try { return constantTimeEqual(digest, expected); }
      finally { digest.fill(0); }
    };
    try {
      preimage[stateOffset] = 0;
      const matchHuman = matches();
      preimage[stateOffset] = 1;
      const matchAssisted = matches();
      preimage[stateOffset] = 2;
      const matchUnknown = matches();
      if (humanCrafted && matchHuman) {
        return { checked: true, ok: true, state: "human_declared", declaredHuman: true, commitmentValid: true };
      }
      if (!humanCrafted && matchAssisted) {
        return { checked: true, ok: true, state: "ai_assisted", declaredHuman: false, commitmentValid: true };
      }
      if (!humanCrafted && matchUnknown) {
        return { checked: true, ok: true, state: "unknown", declaredHuman: false, commitmentValid: true };
      }
      return { checked: true, ok: false, state: "invalid", declaredHuman: humanCrafted, commitmentValid: false };
    } finally {
      preimage.fill(0);
      expected.fill(0);
    }
  }

  function inspectSeal({ message, contextPre, ed25519Sig, mldsa65Sig, pins }) {
    const messageBytes = presencisBytes(message);
    const contextBytes = presencisBytes(contextPre);
    const edSig = presencisBytes(ed25519Sig);
    const mlSig = presencisBytes(mldsa65Sig);
    let contextOk = false;
    let msg;
    let pre;
    if (messageBytes?.length === DOMAIN.length + 32 && contextBytes?.length === PRE.length) {
      msg = new Uint8Array(messageBytes);
      pre = new Uint8Array(contextBytes);
      contextOk = constantTimeEqual(msg.subarray(0, DOMAIN.length), DOMAIN) &&
        constantTimeEqual(pre, PRE);
    }

    const pinsObject = Boolean(pins && typeof pins === "object" && !Array.isArray(pins));
    const edKey = pinsObject ? keyBytes(pins.ed25519 ?? pins.ed25519_pk_hex, 32) : undefined;
    const mlKey = pinsObject ? keyBytes(pins.mldsa65 ?? pins.mldsa65_pk_hex, 1952) : undefined;
    const edKeyOk = pinsObject ? safeEd25519(edKey) : null;
    const mlKeyOk = pinsObject ? Boolean(mlKey && !constantTimeEqual(mlKey, EMPTY_ML_PIN)) : null;
    const pinsOk = edKeyOk === true && mlKeyOk === true;

    let ed25519Ok = false;
    let mldsa65Ok = false;
    if (contextOk && pinsOk) {
      ed25519Ok = edSig?.length === 64 && core.verifyEd25519(edKey, msg, edSig);
      mldsa65Ok = mlSig?.length === 3309 && core.verifyMlDsa65(mlKey, msg, pre, mlSig);
    }
    return {
      contextOk, pinsOk, edKeyOk, mlKeyOk, ed25519Ok, mldsa65Ok,
      signatureOk: contextOk && pinsOk && ed25519Ok && mldsa65Ok,
    };
  }

  function checkSeal(input) {
    const seal = inspectSeal(input);
    if (!seal.contextOk) return refusal("context", "The seal domain or context is invalid.");
    if (!seal.pinsOk) return refusal("pins", "Two valid pinned public keys are required.");
    if (!seal.signatureOk) return refusal("signature", "The hybrid seal does not match the pinned public keys.");
    return { ok: true };
  }

  function verifyHybridSeal(input) {
    try {
      return checkSeal(input);
    } catch {
      return refusal("verification", "Presencis could not complete seal verification.");
    }
  }

  function verifyTfpak(input, { pins, requireHumanCrafted = true, track } = {}) {
    const policy = requireHumanCrafted !== false ? "human_declared_only" : "permissive";
    let bytes, digest, verdicts, payload;
    try {
      const view = presencisBytes(input);
      if (!view || view.length < FIXED_BYTES || view.length > FIXED_BYTES + MAX_HEADER_BYTES + 64 * 32 + SEAL_BYTES + MAX_PAYLOAD_BYTES) {
        return refusal("length", "The pack byte length is invalid.", uncheckedVerdicts(policy));
      }
      bytes = new Uint8Array(view);
      const fixed = new DataView(bytes.buffer, bytes.byteOffset, FIXED_BYTES);
      if (!constantTimeEqual(bytes.subarray(0, 8), MAGIC) || fixed.getUint16(8, true) !== 1) {
        return refusal("format", "The pack format or version is invalid.", uncheckedVerdicts(policy));
      }
      const category = fixed.getUint16(10, true);
      const ageRating = bytes[12];
      const licenseTier = bytes[13];
      const custody = bytes[14];
      if (!integerIn(category, 1, 7) || ageRating > 2 || !integerIn(licenseTier, 1, 3) ||
          (custody & 0xfe) !== 0 || bytes[15] !== 0) {
        return refusal("format", "The pack metadata is invalid.", uncheckedVerdicts(policy));
      }
      const headerLength = fixed.getUint32(16, true);
      const chunkCount = fixed.getUint32(20, true);
      const payloadLength = Number(fixed.getBigUint64(24, true));
      const headerEnd = FIXED_BYTES + headerLength;
      const tableEnd = headerEnd + chunkCount * 32;
      const payloadStart = tableEnd + SEAL_BYTES;
      if (!integerIn(headerLength, 1, MAX_HEADER_BYTES) || !integerIn(payloadLength, 1, MAX_PAYLOAD_BYTES) ||
          chunkCount !== Math.ceil(payloadLength / CHUNK_BYTES) || bytes.length !== payloadStart + payloadLength) {
        return refusal("length", "The pack lengths or chunk count are invalid.", uncheckedVerdicts(policy));
      }
      const humanCrafted = (custody & 1) === 1;

      let header;
      try {
        header = decodeHeader(bytes.subarray(FIXED_BYTES, headerEnd), ageRating, category);
      } catch {
        return refusal("header", "The pack header is invalid.", uncheckedVerdicts(policy));
      }
      if (!header) return refusal("header", "The pack header is invalid.", uncheckedVerdicts(policy));

      digest = core.digest32(bytes.subarray(0, tableEnd));
      const manifestOk = constantTimeEqual(digest, bytes.subarray(tableEnd, tableEnd + 32));
      const message = new Uint8Array([...DOMAIN, ...digest]);
      const seal = inspectSeal({
        message, contextPre: PRE, pins,
        ed25519Sig: bytes.subarray(tableEnd + 32, tableEnd + 96),
        mldsa65Sig: bytes.subarray(tableEnd + 96, payloadStart),
      });

      let chunksOk = true;
      let failedChunkIndex = null;
      for (let i = 0; i < chunkCount; i++) {
        const start = payloadStart + i * CHUNK_BYTES;
        const tableOffset = headerEnd + i * 32;
        const actual = core.digest32(bytes.subarray(start, Math.min(start + CHUNK_BYTES, bytes.length)));
        const matches = constantTimeEqual(actual, bytes.subarray(tableOffset, tableOffset + 32));
        actual.fill(0);
        if (!matches) {
          chunksOk = false;
          if (failedChunkIndex === null) failedChunkIndex = i;
        }
      }

      const custodyVerdict = inspectCustody(header, humanCrafted);
      const policyOk = policy === "permissive" || humanCrafted;
      const policyEligibility = {
        checked: true,
        state: policyOk ? "eligible" : "ineligible",
        ok: policyOk,
        policy,
        requiredCustody: policy === "human_declared_only" ? "human_declared" : "any_declared",
      };
      const signatureChecked = seal.contextOk && seal.pinsOk;
      verdicts = {
        signature: signatureChecked
          ? {
            checked: true,
            state: seal.signatureOk ? "valid" : "failed",
            ok: seal.signatureOk,
            ed25519: seal.ed25519Ok,
            mldsa65: seal.mldsa65Ok,
          }
          : { checked: false, state: "unchecked", ok: null, ed25519: null, mldsa65: null },
        integrity: {
          checked: true,
          state: manifestOk && chunksOk ? "valid" : "failed",
          ok: manifestOk && chunksOk,
          manifest: manifestOk,
          chunks: chunksOk,
          checkedChunks: chunkCount,
          failedChunkIndex,
        },
        publisherTrust: {
          checked: true,
          state: seal.pinsOk ? "valid" : "failed",
          ok: seal.pinsOk,
          source: seal.pinsOk ? "supplied_pins" : "untrusted",
          ed25519Key: seal.edKeyOk,
          mldsa65Key: seal.mlKeyOk,
        },
        custody: custodyVerdict,
        policyEligibility,
      };

      if (!manifestOk) return refusal("manifest", "The pack manifest digest does not match.", verdicts);
      if (!seal.pinsOk) return refusal("pins", "Two valid pinned public keys are required.", verdicts);
      if (!seal.signatureOk) return refusal("signature", "The hybrid seal does not match the pinned public keys.", verdicts);
      if (!chunksOk) return refusal("chunk", "A pack payload chunk does not match.", verdicts);
      if (!custodyVerdict.ok) return refusal("custody", "The custody commitment does not match the declared custody.", verdicts);
      if (!policyEligibility.ok) return refusal("custody", "Human-crafted custody is required by the active policy.", verdicts);

      payload = bytes.slice(payloadStart);
      if (track && !track(payload)) {
        wipe(payload);
        return refusal("verification", "Presencis could not complete pack verification.", verdicts);
      }
      return {
        ok: true, header, manifestDigestHex: presencisHex(digest),
        category, parcelId: header.parcel_id, ageRating, licenseTier,
        humanCrafted, custodyState: custodyVerdict.state, verdicts,
        // Each read yields an independent copy of the verified bytes.
        get payload() { return payload.slice(); },
      };
    } catch {
      wipe(payload);
      return refusal("verification", "Presencis could not complete pack verification.", verdicts ?? uncheckedVerdicts(policy));
    } finally {
      wipe(bytes); wipe(digest);
    }
  }

  function wipe(buf) { if (buf && !buf.buffer?.detached) try { buf.fill(0); } catch {} }

  function verifyEd25519(input) {
    try {
      const key = keyBytes(input?.publicKey, 32);
      if (!safeEd25519(key)) return refusal("pins", "A valid pinned public key is required.");
      const message = presencisBytes(input?.message);
      const signature = presencisBytes(input?.signature);
      if (!message || signature?.length !== 64 || !core.verifyEd25519(key, message, signature)) {
        return refusal("signature", "The signature does not match the pinned public key.");
      }
      return { ok: true };
    } catch {
      return refusal("verification", "Presencis could not complete signature verification.");
    }
  }

  const helpers = {
    MAGIC, DOMAIN, CUSTODY_DOMAIN, PRE, FIXED_BYTES, CHUNK_BYTES, MAX_PAYLOAD_BYTES, MAX_HEADER_BYTES, SEAL_BYTES,
    decodeHeader, keyBytes, safeEd25519, integerIn,
  };
  return Object.freeze({ verifyEd25519, verifyHybridSeal, verifyTfpak, _core: core, _helpers: helpers });
}
