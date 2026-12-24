const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const surrogate = /\p{Surrogate}/u;

export class ContractError extends Error {
  constructor(code) {
    super(code);
    this.code = code;
  }
}

export function requireContract(condition, code = "FORMAT") {
  if (!condition) throw new ContractError(code);
}

export function requireFields(value, fields) {
  requireContract(value !== null && typeof value === "object" && !Array.isArray(value));
  for (const key of Object.keys(value)) requireContract(fields.includes(key), "UNKNOWN_FIELD");
  for (const key of fields) requireContract(Object.hasOwn(value, key), "MISSING_FIELD");
  return value;
}

function encode(value, depth) {
  if (value === null || typeof value === "boolean") return JSON.stringify(value);
  if (typeof value === "number") {
    requireContract(Number.isSafeInteger(value) && !Object.is(value, -0), "INTEGER_RANGE");
    return String(value);
  }
  if (typeof value === "string") {
    requireContract(!surrogate.test(value), "UTF8");
    return JSON.stringify(value);
  }
  requireContract(depth <= 16, "LENGTH");
  requireContract(value && typeof value === "object");
  if (Array.isArray(value)) {
    const items = [];
    for (let i = 0; i < value.length; i++) items.push(encode(value[i], depth + 1));
    return "[" + items.join(",") + "]";
  }
  const prototype = Object.getPrototypeOf(value);
  requireContract(prototype === null || prototype === Object.prototype);
  return "{" + Object.keys(value).sort().map(key =>
    encode(key, depth + 1) + ":" + encode(value[key], depth + 1)).join(",") + "}";
}

export const canonicalJson = value => encode(value, 1);
export const canonicalBytes = value => encoder.encode(canonicalJson(value));

export function parseCanonicalJson(bytes, limit = 262144) {
  if (bytes instanceof ArrayBuffer) bytes = new Uint8Array(bytes);
  requireContract(bytes instanceof Uint8Array);
  requireContract(bytes.length > 0 && bytes.length <= limit, "LENGTH");
  let raw;
  try { raw = decoder.decode(bytes); }
  catch { throw new ContractError("UTF8"); }
  requireContract(raw.charCodeAt(0) !== 0xfeff, "UTF8");
  let offset = 0;
  const stringToken = /"(?:[^"\\\u0000-\u001f]|\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4}))*"/y;
  const numberToken = /-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/y;
  const spacing = /[ \t\r\n]*/y;
  function space() {
    spacing.lastIndex = offset;
    spacing.exec(raw);
    offset = spacing.lastIndex;
  }
  function take(char) {
    space();
    if (raw[offset] !== char) return false;
    offset++;
    return true;
  }
  function readString() {
    stringToken.lastIndex = offset;
    const token = stringToken.exec(raw);
    requireContract(token);
    offset = stringToken.lastIndex;
    const value = JSON.parse(token[0]);
    requireContract(!surrogate.test(value), "UTF8");
    return value;
  }
  function read(depth) {
    space();
    const char = raw[offset];
    if (char === '"') return readString();
    if (char === "{" || char === "[") {
      requireContract(depth <= 16, "LENGTH");
      offset++;
      if (char === "[") {
        const items = [];
        if (take("]")) return items;
        do { items.push(read(depth + 1)); } while (take(","));
        requireContract(take("]"));
        return items;
      }
      const entries = [];
      const keys = new Set();
      if (take("}")) return Object.create(null);
      do {
        space();
        const key = readString();
        requireContract(!keys.has(key), "DUPLICATE_KEY");
        keys.add(key);
        requireContract(take(":"));
        entries.push([key, read(depth + 1)]);
      } while (take(","));
      requireContract(take("}"));
      const result = Object.create(null);
      for (const [key, value] of entries) result[key] = value;
      return result;
    }
    for (const [token, value] of [["null", null], ["true", true], ["false", false]]) {
      if (raw.startsWith(token, offset)) {
        offset += token.length;
        return value;
      }
    }
    numberToken.lastIndex = offset;
    const token = numberToken.exec(raw);
    requireContract(token);
    offset = numberToken.lastIndex;
    const value = Number(token[0]);
    requireContract(!/[.eE]/.test(token[0]));
    requireContract(Number.isSafeInteger(value), "INTEGER_RANGE");
    requireContract(!Object.is(value, -0), "NON_CANONICAL");
    return value;
  }
  const value = read(1);
  space();
  requireContract(offset === raw.length);
  requireContract(canonicalJson(value) === raw, "NON_CANONICAL");
  return value;
}

export function base64url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

export function readBase64url(value, limit, exact) {
  requireContract(typeof value === "string" && /^[A-Za-z0-9_-]+$/.test(value), "BASE64URL");
  requireContract(value.length <= Math.ceil(limit * 4 / 3), "LENGTH");
  let bytes;
  try { bytes = Uint8Array.from(atob(value.replaceAll("-", "+").replaceAll("_", "/")), c => c.charCodeAt(0)); }
  catch { throw new ContractError("BASE64URL"); }
  requireContract(bytes.length <= limit && (exact === undefined || bytes.length === exact), "LENGTH");
  requireContract(base64url(bytes) === value, "BASE64URL");
  return bytes;
}
