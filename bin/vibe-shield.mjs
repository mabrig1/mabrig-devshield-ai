#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import {
  scanVibeApp,
  shouldFailVibeApp,
  vibeAppMarkdown,
  vibeAppSarif
} from '../src/vibe-app-shield.mjs';

const args = process.argv.slice(2);
const options = new Map();
const flags = new Set();

for (let i = 0; i < args.length; i++) {
  const arg = args[i];
  if (arg === '--help' || arg === '-h') flags.add('help');
  else if (arg === '--enforce') options.set('mode', 'enforce');
  else if (arg === '--repository') continue;
  else if (arg.startsWith('--') && i + 1 < args.length) options.set(arg.slice(2), args[++i]);
  else {
    console.error('Unknown argument: ' + arg);
    process.exit(2);
  }
}

if (flags.has('help')) {
  console.log([
    'MABRIG DevShield Vibe-Coded App Shield',
    '',
    'Static checks for the gaps that most often ship in AI-assisted applications:',
    'open databases, public object storage, missing ownership checks, client-trusted',
    'pricing, uncapped AI spend, and dependencies no registry resolved.',
    '',
    'Usage:',
    '  node bin/vibe-shield.mjs [options]',
    '  npm run vibe-shield -- [options]',
    '',
    'Options:',
    '  --mode <mode>          off|advisory|enforce (default: advisory)',
    '  --enforce              Shortcut for --mode enforce',
    '  --fail-on <severity>   critical|high|medium|low|none (default: high)',
    '  --report-dir <path>    Report directory (default: .devshield)',
    '  --max-files <n>        Maximum candidate source files (default: 800)',
    '  --max-file-bytes <n>   Maximum bytes per source file (default: 1500000)',
    '  --no-dependencies      Skip lockfile reconciliation',
    '  -h, --help             Show help',
    '',
    'The shield performs static heuristic checks only. It never executes target',
    'application code and never opens a network connection. A clean result is not',
    'proof that an application is safe.'
  ].join('\n'));
  process.exit(0);
}

function normalizeMode(value) {
  const mode = String(value || 'advisory').toLowerCase();
  return ['off', 'advisory', 'enforce'].includes(mode) ? mode : 'advisory';
}

function normalizeSeverity(value) {
  const severity = String(value || 'high').toLowerCase();
  return ['critical', 'high', 'medium', 'low', 'none'].includes(severity) ? severity : 'high';
}

function clampInt(value, min, max, fallback) {
  const n = Number.parseInt(value, 10);
  return Number.isFinite(n) ? Math.max(min, Math.min(max, n)) : fallback;
}

function writeOutput(key, value) {
  const file = process.env.GITHUB_OUTPUT;
  if (!file) return;
  fs.appendFileSync(file, key + '=' + String(value).replace(/\r?\n/g, ' ') + '\n');
}

function appendSummary(markdown) {
  const file = process.env.GITHUB_STEP_SUMMARY;
  if (!file) return;
  fs.appendFileSync(file, '\n' + markdown + '\n');
}

const workspace = process.env.GITHUB_WORKSPACE || process.cwd();
const mode = normalizeMode(options.get('mode') || process.env.INPUT_VIBE_SHIELD || 'advisory');
const failOn = normalizeSeverity(options.get('fail-on') || process.env.INPUT_VIBE_SHIELD_FAIL_ON || 'high');
const reportDirRel = options.get('report-dir') || process.env.INPUT_REPORT_DIR || '.devshield';
const maxFiles = clampInt(options.get('max-files') || process.env.INPUT_MAX_FILES || '800', 1, 5000, 800);
const maxFileBytes = clampInt(options.get('max-file-bytes') || process.env.INPUT_MAX_FILE_BYTES || '1500000', 10000, 5000000, 1500000);
const dependencyResolution = !options.has('no-dependencies');

if (path.isAbsolute(reportDirRel) || path.normalize(reportDirRel).startsWith('..')) {
  console.error('Report directory must be repository-relative.');
  process.exit(2);
}

if (mode === 'off') {
  writeOutput('vibe-shield-state', 'disabled');
  writeOutput('vibe-shield-findings', 0);
  writeOutput('vibe-shield-critical', 0);
  writeOutput('vibe-shield-high', 0);
  writeOutput('vibe-shield-report-file', '');
  writeOutput('vibe-shield-sarif-file', '');
  console.log('DevShield Vibe-Coded App Shield disabled.');
  process.exit(0);
}

const report = scanVibeApp({ workspace, maxFiles, maxFileBytes, dependencyResolution });
const reportDir = path.join(workspace, reportDirRel);
fs.mkdirSync(reportDir, { recursive: true });

const dirRel = reportDirRel.replace(/\\/g, '/');
const jsonRel = path.posix.join(dirRel, 'devshield-vibe-app-shield.json');
const markdownRel = path.posix.join(dirRel, 'devshield-vibe-app-shield.md');
const sarifRel = path.posix.join(dirRel, 'devshield-vibe-app-shield.sarif');

fs.writeFileSync(path.join(workspace, jsonRel), JSON.stringify({ ...report, mode, failOn }, null, 2) + '\n');
fs.writeFileSync(path.join(workspace, markdownRel), vibeAppMarkdown(report, mode) + '\n');
fs.writeFileSync(path.join(workspace, sarifRel), JSON.stringify(vibeAppSarif(report), null, 2) + '\n');

const failed = mode === 'enforce' && shouldFailVibeApp(report, failOn);
const state = failed ? 'blocked' : report.findings.length ? 'findings' : 'clean';

writeOutput('vibe-shield-state', state);
writeOutput('vibe-shield-findings', report.findings.length);
writeOutput('vibe-shield-critical', report.counts.critical);
writeOutput('vibe-shield-high', report.counts.high);
writeOutput('vibe-shield-report-file', jsonRel);
writeOutput('vibe-shield-sarif-file', sarifRel);

appendSummary(vibeAppMarkdown(report, mode));

console.log('DevShield Vibe-Coded App Shield: ' + state);
console.log('Scanned files: ' + report.scannedFiles);
console.log('Findings: ' + report.findings.length + ' (critical ' + report.counts.critical + ', high ' + report.counts.high + ')');
console.log('Report: ' + jsonRel);
console.log('SARIF: ' + sarifRel);

if (failed) {
  console.error('Vibe-Coded App Shield blocked because findings met the ' + failOn + ' threshold.');
  process.exitCode = 1;
}
