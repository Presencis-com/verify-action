import { appendFile, realpath } from 'node:fs/promises';
import { randomUUID } from 'node:crypto';
import { pathToFileURL } from 'node:url';
import { analyzeDocument, buildLivingVsbomSkeleton, MAX_INPUT_BYTES, timestamp } from './bom-checker.mjs';
import { MAX_PACK_BYTES, MAX_PINS_BYTES, checkPack } from './tfpak-checker.mjs';
import { decodeUtf8 } from './input.mjs';
import { readWorkspaceFile, writeSkeleton } from './workspace.mjs';

const names = ['path', 'mode', 'pins', 'require-human-crafted', 'fail-on-warnings', 'fail-on-expired', 'as-of', 'skeleton-out'];

function options(args) {
  const values = {};
  for (const key of names) {
    values[key] = process.env['INPUT_' + key.toUpperCase().replaceAll('-', '_')] ?? '';
  }
  for (let i = 0; i < args.length; i++) {
    if (i === 0 && !args[i].startsWith('--')) {
      values.path = args[i];
      continue;
    }
    const key = args[i].slice(2);
    if (!args[i].startsWith('--') || !names.includes(key) || args[i + 1] === undefined)
      throw new Error('Expected --input-name followed by its value.');
    values[key] = args[++i];
  }
  return values;
}

function boolean(value, fallback) {
  if (value === '') return fallback;
  if (value === 'true') return true;
  if (value === 'false') return false;
  throw new Error('Boolean inputs must be true or false.');
}

function diagnostic(error) {
  if (error.code === 'EEXIST') return 'Skeleton destination already exists.';
  if (error.code) return `File operation failed (${error.code}).`;
  return error.message;
}

async function run(args) {
  const root = process.env.GITHUB_WORKSPACE || process.cwd();
  let report = { format: 'Input refused', errors: [], warnings: [] };
  let skeletonPath = '';
  try {
    const values = options(args);
    if (!values.path) throw new Error('Input path is required.');
    const mode = values.mode || 'auto';
    if (!['auto', 'bom', 'tfpak'].includes(mode)) throw new Error('Unknown mode.');
    const asOf = values['as-of'] || new Date().toISOString();
    if (!Number.isFinite(timestamp(asOf))) throw new Error('Invalid as-of timestamp.');
    const failOnWarnings = boolean(values['fail-on-warnings'], false);
    const failOnExpired = boolean(values['fail-on-expired'], true);
    const human = boolean(values['require-human-crafted'], true);
    let skeleton;
    if (mode === 'tfpak' || (mode === 'auto' && /\.tfpak$/i.test(values.path))) {
      report.format = 'TFPAK001';
      if (!values.pins) throw new Error('Publisher pins are required.');
      const pins = await readWorkspaceFile(root, values.pins, MAX_PINS_BYTES);
      const pack = await readWorkspaceFile(root, values.path, MAX_PACK_BYTES);
      report = await checkPack(pack, pins, human);
    } else {
      const bytes = await readWorkspaceFile(root, values.path, MAX_INPUT_BYTES);
      const analysis = analyzeDocument(decodeUtf8(bytes), asOf, { failOnExpired });
      const { format, errors, warnings, findings, coverage, root: merkleRoot } = analysis;
      report = { format, errors, warnings, findings, merkleRoot };
      if (coverage) report.components = { observed: coverage.observed_components, total: coverage.total_components };
      if (values['skeleton-out']) skeleton = buildLivingVsbomSkeleton(analysis);
    }
    if (failOnWarnings && report.warnings.length) report.errors.push('Warning policy refused the document.');
    if (values['skeleton-out'] && !report.errors.length) {
      if (!skeleton) throw new Error('A skeleton requires a supported inventory and a valid draft subject and time.');
      skeletonPath = await writeSkeleton(root, values['skeleton-out'], skeleton);
    }
  } catch (error) {
    report.errors.push(diagnostic(error));
  }
  return { ...report, ok: report.errors.length === 0, skeletonPath };
}

export function encodeOutputs(report) {
  const outputs = {
    ok: report.ok, format: report.format, 'errors-count': report.errors.length,
    'warnings-count': report.warnings.length, 'summary-json': JSON.stringify(report), 'skeleton-path': report.skeletonPath,
  };
  return Object.entries(outputs).map(([key, value]) => {
    const text = String(value);
    let delimiter;
    do { delimiter = 'verify_' + randomUUID(); } while (text.includes(delimiter));
    return `${key}<<${delimiter}\n${text}\n${delimiter}\n`;
  }).join('');
}

function markdown(report) {
  const lines = [
    '## Presencis verification', '',
    `**${report.ok ? 'Passed' : 'Failed'}** · ${report.format} · ${report.errors.length} errors · ${report.warnings.length} warnings`,
  ];
  const messages = [...report.errors, ...report.warnings];
  if (messages.length) {
    const escaped = messages.join('\n').replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;');
    lines.push('', '<pre>' + escaped + '</pre>');
  }
  if (report.findings) {
    lines.push('', ...report.findings.map(f => `- ${f.label} — ${f.state}`));
  }
  if (report.verdicts) {
    lines.push('', ...Object.entries(report.verdicts).map(([key, verdict]) => `- ${key} — ${verdict.state}`));
  }
  return lines.join('\n') + '\n';
}

if (process.argv[1] && import.meta.url === pathToFileURL(await realpath(process.argv[1])).href) {
  try {
    const report = await run(process.argv.slice(2));
    if (process.env.GITHUB_STEP_SUMMARY) await appendFile(process.env.GITHUB_STEP_SUMMARY, markdown(report));
    if (process.env.GITHUB_OUTPUT) await appendFile(process.env.GITHUB_OUTPUT, encodeOutputs(report));
    if (process.env.GITHUB_ACTIONS === 'true') console.log(report.ok ? 'Verification passed.' : 'Verification failed.');
    else console.log(JSON.stringify(report));
    process.exitCode = report.ok ? 0 : 1;
  } catch (error) {
    console.error('Could not publish verification results. ' + diagnostic(error));
    process.exitCode = 1;
  }
}
