// Local readers use the same contracts as the published schema directory.
import ai from '../schemas/ai-bom.schema.json' with { type: 'json' };
import cbom from '../schemas/cbom.schema.json' with { type: 'json' };
import vsbom from '../schemas/vsbom.schema.json' with { type: 'json' };
import living from '../schemas/living-vsbom.schema.json' with { type: 'json' };
import composition from '../schemas/bom-composition.schema.json' with { type: 'json' };
import compute from '../schemas/lip-compute.schema.json' with { type: 'json' };
import receipt from '../schemas/metered-receipt.schema.json' with { type: 'json' };
import { createHash } from 'node:crypto';
import { parseJson } from './input.mjs';

export const MAX_INPUT_BYTES = 512 * 1024;
const schemas = new Map(
  [ai, cbom, vsbom, living, composition, compute, receipt].map((s) => [s.properties.schema.const, s]),
);
const slotNames = living.properties.proof_slots.required;
const object = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);
const nonempty = (value) => typeof value === 'string' && value.trim().length > 0;
const list = (value) => (Array.isArray(value) ? value : []);
// CycloneDX and SPDX use different algorithm identifiers for SHA-2.
const checksumHexLengths = new Map([
  ['SHA-256', 64], ['SHA256', 64], ['SHA-384', 96], ['SHA384', 96], ['SHA-512', 128], ['SHA512', 128],
  ['SHA3-256', 64], ['SHA3-384', 96], ['SHA3-512', 128],
  ['BLAKE2b-256', 64], ['BLAKE2b-384', 96], ['BLAKE2b-512', 128],
]);

export function timestamp(value) {
  if (typeof value !== 'string') return NaN;
  const match = /^(\d{4}-\d\d-\d\d)[Tt]\d\d:\d\d:\d\d(?:\.\d+)?(?:[Zz]|[+-]\d\d:\d\d)$/.exec(value);
  if (!match) return NaN;
  const day = new Date(match[1]);
  if (!Number.isFinite(day.valueOf()) || day.toISOString().slice(0, 10) !== match[1]) return NaN;
  const clock = value.slice(11, 19);
  if (clock.slice(0, 2) > '23' || clock.slice(3, 5) > '59' || clock.slice(6) > '59') return NaN;
  const offset = /[+-](\d\d):(\d\d)$/.exec(value);
  if (offset && (offset[1] > '23' || offset[2] > '59')) return NaN;
  return Date.parse(value);
}

// Date.parse keeps milliseconds. Break ties using every supplied fraction digit.
function compareTime(left, right, offset = 0) {
  const difference = timestamp(left) - timestamp(right) - offset;
  if (difference !== 0) return difference;
  const fraction = (s) => (s.match(/\.(\d+)/)?.[1] ?? '').replace(/0+$/, '');
  const a = fraction(left), b = fraction(right);
  return a === b ? 0 : a < b ? -1 : 1;
}

// Only the assertion keywords used in the seven pinned contracts are needed here.
function validate(value, rule, root, path, errors) {
  if (errors.length >= 24) return;
  if (rule.$ref) rule = root.$defs[rule.$ref.slice('#/$defs/'.length)];
  const kind = value === null ? 'null' : Array.isArray(value) ? 'array' : typeof value;
  const types = [].concat(rule.type ?? []);
  if (types.length && !types.includes(kind) && !(types.includes('integer') && Number.isSafeInteger(value))) {
    errors.push(path + ' requires ' + types.join(' or '));
    return;
  }
  if ((Object.hasOwn(rule, 'const') && value !== rule.const) || (rule.enum && !rule.enum.includes(value))) {
    errors.push(path + ' has an unsupported value');
  }
  if (rule.if) {
    const conditionErrors = [];
    validate(value, rule.if, root, path, conditionErrors);
    if (!conditionErrors.length) validate(value, rule.then, root, path, errors);
  }
  if (kind === 'object' && rule.properties) {
    for (const key of rule.required ?? []) {
      if (!Object.hasOwn(value, key)) errors.push(path + '.' + key + ' is required');
    }
    for (const [key, item] of Object.entries(value)) {
      if (Object.hasOwn(rule.properties, key))
        validate(item, rule.properties[key], root, path + '.' + key, errors);
      else if (rule.additionalProperties === false) errors.push(path + ' has an undeclared field: ' + key.slice(0, 80));
      if (errors.length >= 24) break;
    }
  } else if (kind === 'array') {
    if (value.length < rule.minItems || value.length > rule.maxItems)
      errors.push(path + ' has the wrong item count');
    if (rule.items)
      value.forEach((item, i) => validate(item, rule.items, root, path + '[' + i + ']', errors));
  } else if (kind === 'string') {
    const size = Array.from(value).length;
    if (
      size < rule.minLength ||
      size > rule.maxLength ||
      (rule.pattern && !new RegExp(rule.pattern, 'u').test(value)) ||
      (rule.format === 'date-time' && !Number.isFinite(timestamp(value)))
    )
      errors.push(path + ' has invalid text');
  } else if (kind === 'number' && (!Number.isFinite(value) || value < rule.minimum || value > rule.maximum)) {
    errors.push(path + ' is outside the allowed range');
  }
}

function checkReceipt(doc, schema, errors, warnings, asOf, failOnExpired) {
  if (schema === living) {
    const n = doc.negative_space;
    if (
      n.observed_components + n.unobserved_components !== n.total_components ||
      n.coverage_denominator !== n.total_components
    ) {
      errors.push('Coverage counts must reconcile to the stated denominator.');
    }
    if ((doc.sequence === 0) !== (doc.parent_vsbom_sha256 === null))
      errors.push('Sequence and parent digest disagree.');
    if (compareTime(doc.expires_at, doc.observed_at) < 0) errors.push('Expiry precedes observation.');
    if (compareTime(doc.expires_at, asOf) <= 0) {
      warnings.push('The declaration has expired.');
      if (failOnExpired) errors.push('Expiry policy requires a current declaration.');
    }
    if (!doc.composition.honesty_boundary.trim()) errors.push('State the scope of the composition root.');
  }
  if (schema === compute) {
    const energy = doc.energy_telemetry;
    if (doc.metering_class === 'unmetered_estimate')
      warnings.push("An unmetered_estimate is ineligible for this specification's high-assurance compliance profile.");
    if (energy.after_uj - energy.before_uj !== energy.delta_uj)
      errors.push('Energy counter difference disagrees with delta_uj.');
  }
  if (schema === receipt && doc.reserved_minor_units + doc.settled_minor_units > doc.cap_minor_units)
    errors.push('Amounts exceed the mandate cap.');
}

function inventory(doc, rawText, asOf) {
  const cdx = doc.bomFormat === 'CycloneDX';
  if (
    cdx
      ? !['1.4', '1.5', '1.6'].includes(doc.specVersion)
      : !['SPDX-2.2', 'SPDX-2.3'].includes(doc.spdxVersion)
  ) {
    throw new Error('Supported inventories are CycloneDX 1.4–1.6 and SPDX 2.2–2.3.');
  }
  const rows = [];
  const field = cdx ? 'components' : 'packages';
  const pending = [Object.hasOwn(doc, field) ? doc[field] : []];
  if (cdx && doc.metadata?.component?.components !== undefined) pending.push(doc.metadata.component.components);
  while (pending.length) {
    const group = pending.pop();
    if (!Array.isArray(group)) throw new Error('Expected an array of inventory entries.');
    for (const row of group) {
      if (!object(row)) throw new Error('Invalid inventory entry.');
      rows.push(row);
      if (cdx && Object.hasOwn(row, 'components')) pending.push(row.components);
    }
  }
  const findings = [];
  function check(label, ok) {
    findings.push({ label, state: ok ? 'present' : 'gap' });
  }
  const all = (fn) => rows.length > 0 && rows.every(fn);
  const meaningful = (s) => nonempty(s) && !['NONE', 'NOASSERTION'].includes(s.trim());
  const hasSupplier = (row) =>
    cdx
      ? nonempty(row.supplier?.name) ||
        nonempty(row.author) ||
        list(row.authors).some((a) => nonempty(a?.name))
      : meaningful(row.supplier) || meaningful(row.originator);
  function hasDigest(row) {
    return list(cdx ? row.hashes : row.checksums).some((h) => {
      const algorithm = cdx ? h?.alg : h?.algorithm;
      const hex = cdx ? h?.content : h?.checksumValue;
      const length = checksumHexLengths.get(algorithm);
      return typeof hex === 'string' && hex.length === length && /^[0-9a-f]+$/i.test(hex);
    });
  }
  const packageUrl = (value) => typeof value === 'string' && /^pkg:\S+$/.test(value);
  const identified = (row) =>
    nonempty(row.name) && meaningful(cdx ? row.version : row.versionInfo) && hasDigest(row);
  check('B1 · Component names, versions and checksums', all(identified));
  check(
    'B1 · Package URLs',
    all((row) =>
      cdx
        ? packageUrl(row.purl)
        : list(row.externalRefs).some(
            (ref) => ref?.referenceType === 'purl' && packageUrl(ref.referenceLocator),
          ),
    ),
  );
  check('B2 · Supplier or author for each entry', all(hasSupplier));
  const relationships = list(cdx ? doc.dependencies : doc.relationships);
  const identifiers = rows.map(row => cdx ? row['bom-ref'] : row.SPDXID);
  const documentId = cdx ? doc.metadata?.component?.['bom-ref'] : doc.SPDXID;
  if (nonempty(documentId)) identifiers.push(documentId);
  const ids = new Set(identifiers.filter(nonempty));
  const unspecifiedTarget = id => id === 'NONE' || id === 'NOASSERTION';
  const externalTarget = id => typeof id === 'string' && /^DocumentRef-[A-Za-z0-9.-]+:SPDXRef-[A-Za-z0-9.-]+$/.test(id);
  const definedEdges = relationships.filter((r) =>
    cdx
      ? ids.has(r?.ref) && Array.isArray(r.dependsOn) && r.dependsOn.every((id) => ids.has(id))
      : ids.has(r?.spdxElementId) && (ids.has(r.relatedSpdxElement) ||
        unspecifiedTarget(r.relatedSpdxElement) || externalTarget(r.relatedSpdxElement)),
  );
  const dependencyTypes = new Set([
    'DEPENDS_ON', 'DEPENDENCY_OF', 'BUILD_DEPENDENCY_OF', 'DEV_DEPENDENCY_OF',
    'OPTIONAL_DEPENDENCY_OF', 'PROVIDED_DEPENDENCY_OF', 'RUNTIME_DEPENDENCY_OF', 'TEST_DEPENDENCY_OF',
  ]);
  const dependencyNodes = new Set();
  for (const r of definedEdges) {
    if (cdx) {
      dependencyNodes.add(r.ref);
    } else if (!unspecifiedTarget(r.relatedSpdxElement) &&
               dependencyTypes.has(r.relationshipType)) {
      dependencyNodes.add(r.spdxElementId);
      dependencyNodes.add(r.relatedSpdxElement);
    }
  }
  check(
    'B3 · Declared dependency graph',
    ids.size === identifiers.length && definedEdges.length === relationships.length &&
      all((row) => dependencyNodes.has(cdx ? row['bom-ref'] : row.SPDXID)),
  );
  const assets = cdx ? rows.filter(row => row.type === 'cryptographic-asset') : [];
  const pqc = assets.some(
    (row) => nonempty(row.name) && /\b(?:ML-KEM|ML-DSA|SLH-DSA)\b/i.test(row.name) && object(row.cryptoProperties),
  );
  check('B4 · Declared post-quantum inventory', pqc);
  const date = cdx ? doc.metadata?.timestamp : doc.creationInfo?.created;
  const issued = timestamp(date);
  check(
    'B4 · Document creation record',
    Number.isFinite(issued) && (cdx || list(doc.creationInfo?.creators).some(nonempty)),
  );
  check('B4 · Timestamp within 90 days of review',
    Number.isFinite(issued) && compareTime(asOf, date) >= 0 && compareTime(asOf, date, 90 * 86400000) <= 0);
  const slots = Object.fromEntries(slotNames.map((k) => [k, { state: 'untested' }]));
  if (assets.length)
    slots['cbom.pqc_residency'] = {
      state: 'cannot-tell',
      limitations: 'Declared inventory lacks observed egress and residency evidence.',
    };
  const observed = rows.filter(identified).length;
  const coverage = {
    total_components: rows.length,
    observed_components: observed,
    unobserved_components: rows.length - observed,
    coverage_denominator: rows.length,
    unmeasured_surfaces: [
      ...findings.filter((f) => f.state !== 'present').map((f) => f.label),
      'Undeclared components',
      'Runtime execution',
      'Operator residency',
    ],
  };
  const name = cdx ? doc.metadata?.component?.name : doc.name;
  const subject = nonempty(name) ? name : 'Imported inventory';
  const observedAt = asOf;
  const warnings = [
    'Inventory-only review. CRA B1–B4 checks identify document gaps. Legal conformity and runtime behaviour require separate review.',
  ];
  const dated = observedAt.length <= living.properties.observed_at.maxLength;
  const subjectFits = Array.from(subject).length <= living.properties.subject.maxLength;
  if (!dated) warnings.push('Review timestamp exceeds the draft schema length limit.');
  if (!subjectFits) warnings.push('The inventory subject exceeds the draft schema length limit.');
  return {
    format: cdx ? 'CycloneDX ' + doc.specVersion : doc.spdxVersion,
    errors: [],
    warnings,
    findings,
    slots,
    coverage,
    cryptoAssets: assets.length,
    relationships: relationships.length,
    subject,
    rawText,
    observedAt,
    skeletonAvailable: dated && subjectFits,
  };
}

export function analyzeDocument(rawText, asOf = new Date().toISOString(), { failOnExpired = true } = {}) {
  try {
    if (typeof rawText !== 'string') throw new Error('Supply JSON text.');
    if (!Number.isFinite(timestamp(asOf))) throw new Error('Invalid as-of timestamp.');
    const doc = parseJson(rawText, MAX_INPUT_BYTES);
    if (!object(doc)) throw new Error('Expected a JSON object.');
    const discriminators = ['bomFormat', 'spdxVersion', 'schema'].filter(key => Object.hasOwn(doc, key));
    if (discriminators.length > 1) throw new Error('Conflicting document formats.');
    if (
      doc.bomFormat === 'CycloneDX' ||
      (typeof doc.spdxVersion === 'string' && doc.spdxVersion.startsWith('SPDX-2.'))
    )
      return inventory(doc, rawText, asOf);
    const schema = schemas.get(doc.schema);
    if (!schema) throw new Error('Unrecognized document format.');
    const errors = [],
      warnings = [];
    validate(doc, schema, schema, '$', errors);
    if (!errors.length) checkReceipt(doc, schema, errors, warnings, asOf, failOnExpired);
    return {
      format: schema.title,
      errors,
      warnings,
      slots: !errors.length && schema === living ? doc.proof_slots : null,
      honestyBoundary: !errors.length ? (doc.composition?.honesty_boundary ?? doc.honesty_boundary) : null,
      coverage: !errors.length ? doc.negative_space : null,
      root: !errors.length ? (doc.composition?.merkle_root_sha256 ?? doc.merkle_root_sha256) : null,
    };
  } catch (error) {
    return {
      format: 'Input refused',
      errors: [error instanceof SyntaxError ? 'Malformed JSON.' : error.message],
      warnings: [],
    };
  }
}

// One-leaf tree over the supplied UTF-8 inventory. No package binary is asserted.
export function buildLivingVsbomSkeleton(analysis) {
  if (!analysis?.skeletonAvailable || analysis.errors.length) return null;
  const root = createHash('sha256').update(Buffer.from([0])).update(analysis.rawText, 'utf8').digest('hex');
  return {
    schema: living.properties.schema.const,
    subject: String(analysis.subject),
    sequence: 0,
    parent_vsbom_sha256: null,
    observed_at: analysis.observedAt,
    expires_at: analysis.observedAt,
    composition: {
      merkle_root_sha256: root,
      honesty_boundary:
        'RFC 6962 single-leaf SHA-256 root of the supplied UTF-8 inventory only. No binary or runtime observation.',
    },
    negative_space: structuredClone(analysis.coverage),
    proof_slots: structuredClone(analysis.slots),
  };
}
