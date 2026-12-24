export function decodeUtf8(bytes) {
  try {
    // Preserve the byte-order mark in the text used for the inventory hash.
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    throw new Error('Input must be UTF-8.');
  }
}

export function parseJson(text, limit) {
  if (typeof text !== 'string' || text.length > limit || Buffer.byteLength(text) > limit)
    throw new Error(`JSON input exceeds the ${limit}-byte limit.`);
  try {
    return JSON.parse(text.replace(/^\uFEFF/, ''), (key, value) => {
      if (key === '__proto__' || key === 'constructor' || key === 'prototype')
        throw new Error('Unsafe object key.');
      return value;
    });
  } catch (error) {
    if (error instanceof SyntaxError) throw new Error('Malformed JSON.');
    if (error instanceof RangeError) throw new Error('JSON nesting is too deep.');
    throw error;
  }
}
