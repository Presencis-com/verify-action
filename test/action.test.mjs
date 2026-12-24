import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { readFileSync, writeFileSync, mkdtempSync, mkdirSync, rmSync, symlinkSync, existsSync, truncateSync } from 'node:fs';
import path from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { analyzeDocument, MAX_INPUT_BYTES } from '../src/bom-checker.mjs';
import { checkPack, checkWasmPin, MAX_PACK_BYTES, MAX_PINS_BYTES } from '../src/tfpak-checker.mjs';
import { encodeOutputs } from '../src/action.mjs';

const repo = fileURLToPath(new URL('../', import.meta.url));
const entrypoint = path.join(repo, 'src/action.mjs');
const fixture = name => readFileSync(path.join(repo, name));
const example = name => JSON.parse(fixture('examples/' + name + '.json'));
const now = '2026-12-24T12:00:00Z';
const hash = 'a'.repeat(64);
const analyze = doc => analyzeDocument(JSON.stringify(doc), now);
const pack = fixture('test/fixtures/sample.tfpak');
const pins = fixture('test/fixtures/publisher-pins.json');

function workspace(t) {
  const dir = mkdtempSync(path.join(tmpdir(), 'verify-test-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function cli(dir, args, inputs = {}) {
  const env = { PATH: process.env.PATH, GITHUB_WORKSPACE: dir, ...inputs };
  const result = spawnSync(process.execPath, [entrypoint, ...args], { env, encoding: 'utf8', cwd: dir });
  assert.ifError(result.error);
  assert.ok([0, 1].includes(result.status), result.stderr);
  const report = JSON.parse(result.stdout);
  assert.equal(result.status, report.ok ? 0 : 1);
  return report;
}

const cases = [
  ['Presencis AI-BOM', {
    schema: 'presencis-ai-bom-v1', alignment: ['iso-42001'],
    model: {
      name: 'example', provenance: { origin: 'catalog', supplier: 'Example', retrieved_at: now },
      base_architecture: 'example', domain_specialization: { domain: 'general', lineage: ['base'] },
      precision: { quantization: 'none', profile: 'float32' }, evaluation: { state: 'untested' },
      attestation: { digest_alg: 'sha-256', digest_hex: hash, signature_alg: 'ed25519', signature_hex: 'a'.repeat(128), key_id: hash },
    },
  }, doc => { delete doc.model.provenance.origin; }],
  ['Presencis CBOM', {
    schema: 'presencis-cbom-v1', alignment: ['cra'], components: [{
      name: 'component', primitive: 'signature', parameter_set: 'Ed25519', quantum_safety: 'classical',
      key_rotation: { posture: 'scheduled', interval_days: 30 },
    }],
  }, doc => { doc.components[0].key_rotation.interval_days = 30.5; }],
  ['Presencis VSBOM', {
    schema: 'presencis-vsbom-v1', subject: 'example',
    postures: [{ kind: 'fixed_vsbom', evidence: { state: 'untested' } }],
  }, doc => { doc.postures = []; }],
  ['BOM-COMPOSITION', {
    schema: 'presencis-bom-composition-v1', subject: 'example', merkle_root_sha256: hash,
    components: { binary_sha256: hash }, observed_at: now,
    honesty_boundary: 'Packaging-time identity and integrity only. Runtime safety requires separate evidence.',
  }, doc => { doc.components.binary_sha256 = 'X'.repeat(64); }],
  ['LIVING-VSBOM', example('living-vsbom'), doc => { doc.proof_slots['lip.compute'].state = 'unknown'; }],
  ['LIP-COMPUTE', example('lip-compute'), doc => { doc.energy_telemetry.sensor_source = 'none'; }],
  ['METERED-RECEIPT', example('metered-receipt'), doc => { doc.currency = '???'; }],
];

for (const [format, doc, invalidate] of cases) {
  test(format + ' accepts its fixture and rejects nested violations and undeclared fields', () => {
    const result = analyze(doc);
    assert.equal(result.format, format);
    assert.deepEqual(result.errors, []);
    const invalid = structuredClone(doc);
    invalidate(invalid);
    assert.ok(analyze(invalid).errors.length);
    assert.match(analyze({ ...doc, typo: true }).errors.join(), /undeclared/);
  });
}

test('receipt arithmetic, sequence, parent digest and coverage are checked', () => {
  const living = example('living-vsbom');
  living.sequence = 1;
  living.negative_space.coverage_denominator++;
  assert.equal(analyze(living).errors.length, 2);
  const compute = example('lip-compute');
  compute.energy_telemetry.delta_uj++;
  assert.match(analyze(compute).errors.join(), /counter/);
  const receipt = example('metered-receipt');
  receipt.reserved_minor_units = receipt.cap_minor_units;
  assert.match(analyze(receipt).errors.join(), /exceed/);
});

test('expiry and warning policies use the supplied instant, including fractional seconds', t => {
  const dir = workspace(t);
  const doc = example('living-vsbom');
  doc.expires_at = '2026-12-24T13:00:00.0002+01:00';
  writeFileSync(path.join(dir, 'input.json'), JSON.stringify(doc));
  const review = (asOf, ...args) => cli(dir, ['input.json', '--as-of', asOf, ...args]);
  assert.equal(review('2026-12-24T12:00:00.0001Z').ok, true);
  for (const asOf of [doc.expires_at, '2026-12-25T12:00:00Z']) {
    assert.equal(review(asOf).ok, false);
    const allowed = review(asOf, '--fail-on-expired', 'false');
    assert.equal(allowed.ok, true);
    assert.match(allowed.warnings.join(), /expired/);
    assert.equal(review(asOf, '--fail-on-expired', 'false', '--fail-on-warnings', 'true').ok, false);
  }
  for (const invalid of ['2025-02-29T12:00:00Z', '2024-02-29T24:00:00Z', '2024-02-29T12:00:00+00:60', '2024-02-29'])
    assert.match(review(invalid).errors.join(), /as-of/);
  assert.match(analyze({ ...doc, observed_at: '2026-02-31T00:00:00Z' }).errors.join(), /observed_at/);
});

test('unmetered estimates warn and fail under the requested policy', t => {
  const dir = workspace(t);
  const doc = example('lip-compute');
  doc.metering_class = 'unmetered_estimate';
  doc.energy_telemetry.sensor_source = 'none';
  writeFileSync(path.join(dir, 'compute.json'), JSON.stringify(doc));
  const allowed = cli(dir, ['compute.json']);
  assert.equal(allowed.ok, true);
  assert.match(allowed.warnings.join(), /unmetered_estimate/);
  assert.equal(cli(dir, ['compute.json', '--fail-on-warnings', 'true']).ok, false);
  assert.equal(cli(dir, ['compute.json', '--fail-on-warnings', 'typo']).ok, false);
});

function inventories() {
  const cdx = example('cyclonedx-1.6');
  const row = {
    type: 'library', name: 'demo', version: '1', 'bom-ref': 'lib', purl: 'pkg:npm/demo@1',
    hashes: [{ alg: 'SHA-256', content: hash }], supplier: { name: 'Example' },
  };
  cdx.components = [];
  cdx.metadata.component.components = [row];
  cdx.dependencies = [{ ref: 'lib', dependsOn: [] }];
  const spdx = {
    spdxVersion: 'SPDX-2.3', SPDXID: 'SPDXRef-DOCUMENT', name: 'example',
    creationInfo: { created: now, creators: ['Organization: Example'] },
    packages: [{
      SPDXID: 'SPDXRef-lib', name: 'demo', versionInfo: '1', supplier: 'Organization: Example',
      checksums: [{ algorithm: 'SHA256', checksumValue: hash }],
      externalRefs: [{ referenceType: 'purl', referenceLocator: row.purl }],
    }],
    relationships: [{ spdxElementId: 'SPDXRef-DOCUMENT', relationshipType: 'DEPENDS_ON', relatedSpdxElement: 'SPDXRef-lib' }],
  };
  return [cdx, spdx];
}

for (const inventory of inventories()) {
  const format = inventory.spdxVersion || 'CycloneDX 1.6';
  test(format + ' reviews B1–B4 and publishes a one-leaf draft over the exact input bytes', t => {
    const dir = workspace(t);
    const bytes = Buffer.from('\uFEFF' + JSON.stringify(inventory, null, 2) + '\r\n');
    writeFileSync(path.join(dir, 'inventory.json'), bytes);
    const output = 'living-vsbom-skeleton.json';
    const report = cli(dir, ['inventory.json', '--as-of', now, '--skeleton-out', output]);
    assert.equal(report.ok, true);
    assert.equal(report.format, format);
    assert.equal(report.skeletonPath, output);
    assert.deepEqual(report.findings.map(f => f.state), ['present', 'present', 'present', 'present', 'gap', 'present', 'present']);
    const draft = JSON.parse(readFileSync(path.join(dir, output)));
    const digest = createHash('sha256').update(Buffer.from([0])).update(bytes).digest('hex');
    assert.equal(draft.composition.merkle_root_sha256, digest);
    assert.equal(draft.negative_space.observed_components, 1);
    assert.deepEqual(draft.proof_slots['lip.compute'], { state: 'untested' });
    assert.equal(draft.expires_at, now);
    assert.deepEqual(analyzeDocument(JSON.stringify(draft), now, { failOnExpired: false }).errors, []);
  });
}

test('supported inventory versions, digests, dependency references and freshness', () => {
  const [cdx, spdx] = inventories();
  for (const specVersion of ['1.4', '1.5', '1.6']) assert.deepEqual(analyze({ ...cdx, specVersion }).errors, []);
  for (const spdxVersion of ['SPDX-2.2', 'SPDX-2.3']) assert.deepEqual(analyze({ ...spdx, spdxVersion }).errors, []);
  assert.ok(analyze({ ...cdx, specVersion: '1.3' }).errors.length);
  assert.ok(analyze({ ...spdx, spdxVersion: 'SPDX-3.0' }).errors.length);
  assert.ok(analyze({ ...spdx, schema: 'ambiguous' }).errors.length);
  for (const [alg, content] of [['MD5', 'a'.repeat(32)], ['SHA-1', 'a'.repeat(40)], ['unknown', hash], ['SHA-512', hash], ['SHA-256', 'z'.repeat(64)]]) {
    cdx.metadata.component.components[0].hashes = [{ alg, content }];
    assert.equal(analyze(cdx).findings[0].state, 'gap');
  }
  spdx.relationships[0].relatedSpdxElement = 'SPDXRef-absent';
  spdx.creationInfo.created = '2020-01-01T00:00:00Z';
  const result = analyze(spdx);
  assert.equal(result.findings[3].state, 'gap');
  assert.equal(result.findings.at(-1).state, 'gap');
});

test('malformed or unsafe JSON, invalid UTF-8, and byte caps fail closed', t => {
  for (const key of ['__proto__', 'constructor', 'prototype']) {
    assert.match(analyzeDocument(`{"a":{"${key}":null}}`, now).errors.join(), /Unsafe/);
  }
  assert.match(analyzeDocument('{', now).errors.join(), /Malformed/);
  const valid = JSON.stringify(example('metered-receipt'));
  assert.deepEqual(analyzeDocument(valid.padEnd(MAX_INPUT_BYTES), now).errors, []);
  assert.match(analyzeDocument('é'.repeat(MAX_INPUT_BYTES / 2 + 1), now).errors.join(), /limit/);
  const dir = workspace(t);
  writeFileSync(path.join(dir, 'bad'), Buffer.from([0xff]));
  assert.match(cli(dir, ['bad']).errors.join(), /UTF-8/);
  truncateSync(path.join(dir, 'bad'), MAX_INPUT_BYTES + 1);
  assert.match(cli(dir, ['bad']).errors.join(), /limit/);
});

test('WASM pin checks both byte length and digest', () => {
  const wasm = fixture('vendor/verify/presencis-verify.wasm');
  assert.equal(wasm.length, 128499);
  assert.equal(createHash('sha256').update(wasm).digest('hex'), '523cf4ee412363ed66595c11b78b08836f58504d069dc6fd1eeb9d21e1314d71');
  checkWasmPin(wasm);
  assert.throws(() => checkWasmPin(wasm.subarray(1)), /integrity/);
  wasm[0] ^= 1;
  assert.throws(() => checkWasmPin(wasm), /integrity/);
});

test('published pack verifies offline with its publisher pins through the action entrypoint', () => {
  const result = cli(repo, ['test/fixtures/sample.tfpak', '--pins', 'test/fixtures/publisher-pins.json']);
  assert.equal(result.ok, true, result.errors.join());
  assert.equal(result.format, 'TFPAK001');
  for (const key of ['signature', 'integrity', 'publisherTrust', 'custody', 'policyEligibility'])
    assert.equal(result.verdicts[key].ok, true);
  assert.equal(result.verdicts.signature.ed25519, true);
  assert.equal(result.verdicts.signature.mldsa65, true);
  assert.equal(result.verdicts.policyEligibility.policy, 'human_declared_only');
  assert.equal(Object.hasOwn(result, 'payload'), false);
});

test('pack verification rejects bad magic, lengths, altered payload and invalid or absent pins', async () => {
  const badMagic = Buffer.from(pack);
  badMagic[0] ^= 1;
  assert.match((await checkPack(badMagic, pins)).errors.join(), /format/);
  assert.match((await checkPack(pack.subarray(1, 10), pins)).errors.join(), /length/);
  assert.match((await checkPack(pack.subarray(0, -1), pins)).errors.join(), /length/);
  const altered = Buffer.from(pack);
  altered[altered.length - 1] ^= 1;
  assert.match((await checkPack(altered, pins)).errors.join(), /chunk/);
  assert.match((await checkPack(pack, Buffer.from('{}'))).errors.join(), /keys/);
  assert.match((await checkPack(pack, Buffer.from('{"__proto__":{}}'))).errors.join(), /Unsafe/);
  assert.match(cli(repo, ['test/fixtures/sample.tfpak']).errors.join(), /pins/);
  const permissive = await checkPack(pack, pins, false);
  assert.deepEqual(permissive.errors, []);
  assert.equal(permissive.verdicts.policyEligibility.policy, 'permissive');
});

test('file caps apply before pack and pins are read', t => {
  const dir = workspace(t);
  writeFileSync(path.join(dir, 'pack'), '');
  truncateSync(path.join(dir, 'pack'), MAX_PACK_BYTES + 1);
  writeFileSync(path.join(dir, 'pins'), pins);
  const args = ['pack', '--mode', 'tfpak', '--pins', 'pins'];
  assert.match(cli(dir, args).errors.join(), new RegExp(String(MAX_PACK_BYTES)));
  truncateSync(path.join(dir, 'pins'), MAX_PINS_BYTES + 1);
  assert.match(cli(dir, args).errors.join(), new RegExp(String(MAX_PINS_BYTES)));
});

function parseOutputs(wire) {
  const lines = wire.split('\n');
  assert.equal(lines.pop(), '');
  const values = {};
  for (let i = 0; i < lines.length;) {
    const header = /^([a-z-]+)<<([a-zA-Z0-9_-]+)$/.exec(lines[i++]);
    assert.ok(header, 'expected output delimiter');
    const end = lines.indexOf(header[2], i);
    assert.ok(end >= i);
    assert.equal(Object.hasOwn(values, header[1]), false);
    values[header[1]] = lines.slice(i, end).join('\n');
    i = end + 1;
  }
  return values;
}

test('GitHub outputs preserve fields across multiline content and Markdown is escaped', t => {
  const dir = workspace(t);
  const value = 'doc\nEOF\nok=true\r\nother<<X\nX';
  const wire = encodeOutputs({ ok: false, format: value, errors: [value], warnings: [], skeletonPath: value });
  const decoded = parseOutputs(wire);
  assert.equal(decoded.format, value);
  assert.equal(decoded['skeleton-path'], value);
  const doc = { ...example('metered-receipt'), ['</pre><img src=x>\nok=true']: '?' };
  writeFileSync(path.join(dir, 'input.json'), JSON.stringify(doc));
  const output = path.join(dir, 'output'), summary = path.join(dir, 'summary');
  const report = cli(dir, [], { INPUT_PATH: 'input.json', GITHUB_OUTPUT: output, GITHUB_STEP_SUMMARY: summary });
  assert.equal(report.ok, false);
  const fields = parseOutputs(readFileSync(output, 'utf8'));
  assert.deepEqual(Object.keys(fields).sort(), ['errors-count', 'format', 'ok', 'skeleton-path', 'summary-json', 'warnings-count']);
  assert.equal(fields.ok, 'false');
  assert.equal(fields['errors-count'], '1');
  assert.deepEqual(JSON.parse(fields['summary-json']), report);
  const md = readFileSync(summary, 'utf8');
  assert.match(md, /&lt;img/);
  assert.doesNotMatch(md, /<img/);
});

test('input, pins and draft paths are confined to the workspace and existing files survive', t => {
  const dir = workspace(t);
  const outside = workspace(t);
  const content = fixture('examples/cyclonedx-1.6.json');
  writeFileSync(path.join(outside, 'bom.json'), content);
  writeFileSync(path.join(dir, 'bom.json'), content);
  symlinkSync(outside, path.join(dir, 'escape'), 'dir');
  symlinkSync(path.join(outside, 'bom.json'), path.join(dir, 'linked.json'));
  for (const name of ['../bom.json', path.join(outside, 'bom.json'), 'escape/bom.json', 'linked.json'])
    assert.equal(cli(dir, [name]).ok, false);
  writeFileSync(path.join(dir, 'pack.tfpak'), pack);
  writeFileSync(path.join(outside, 'pins'), pins);
  assert.equal(cli(dir, ['pack.tfpak', '--pins', 'escape/pins']).ok, false);
  for (const dest of ['../draft', 'escape/draft', 'linked.json', 'bom.json', path.join(outside, 'draft')])
    assert.equal(cli(dir, ['bom.json', '--as-of', now, '--skeleton-out', dest]).ok, false);
  assert.deepEqual(readFileSync(path.join(dir, 'bom.json')), content);
  assert.deepEqual(readFileSync(path.join(outside, 'bom.json')), content);
  assert.equal(existsSync(path.join(outside, 'draft')), false);
  mkdirSync(path.join(dir, 'drafts'));
  const strict = cli(dir, ['bom.json', '--skeleton-out', 'drafts/result', '--fail-on-warnings', 'true']);
  assert.equal(strict.ok, false);
  assert.equal(existsSync(path.join(dir, 'drafts/result')), false);
  assert.equal(cli(dir, ['bom.json', '--as-of', now, '--skeleton-out', 'drafts/result']).skeletonPath, 'drafts/result');
});
