import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { parseJson, decodeUtf8 } from './input.mjs';

export const MAX_PINS_BYTES = 16_384;
export const MAX_PACK_BYTES = 67_179_885;
const wasmFile = new URL('../vendor/verify/presencis-verify.wasm', import.meta.url);
const digest = '523cf4ee412363ed66595c11b78b08836f58504d069dc6fd1eeb9d21e1314d71';

export function checkWasmPin(bytes) {
  if (bytes.length !== 128_499 || createHash('sha256').update(bytes).digest('hex') !== digest)
    throw new Error('Verifier WASM integrity check failed.');
}

export async function checkPack(pack, pinsFile, requireHumanCrafted = true) {
  const report = { format: 'TFPAK001', errors: [], warnings: [] };
  try {
    if (!pinsFile) throw new Error('Publisher pins are required.');
    if (pinsFile.length > MAX_PINS_BYTES) throw new Error('Publisher pins exceed the byte limit.');
    if (pack.length > MAX_PACK_BYTES) throw new Error('Pack exceeds the byte limit.');
    const pins = parseJson(decodeUtf8(pinsFile), MAX_PINS_BYTES);
    if (!pins || typeof pins !== 'object' || Array.isArray(pins))
      throw new Error('Expected a publisher pins object.');
    const wasm = await readFile(wasmFile);
    checkWasmPin(wasm);
    const { createPresencisVerifier } = await import('../vendor/verify/index.js');
    const verifier = await createPresencisVerifier({ wasm });
    const result = verifier.verifyTfpak(pack, { pins, requireHumanCrafted });
    report.verdicts = result.verdicts;
    if (result.ok) report.manifestDigestHex = result.manifestDigestHex;
    else report.errors.push(result.reason);
  } catch (error) {
    report.errors.push(error.message);
  }
  return report;
}
