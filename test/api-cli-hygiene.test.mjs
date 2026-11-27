import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import * as esm from '../src/index.mjs';
import { DEFAULT_NOW, basicConstraintsExtension, buildCertificate, buildChain, certificatePem, pemBlock, sanExtension } from './fixtures.mjs';

const require = createRequire(import.meta.url);
const cjs = require('../cjs/index.cjs');
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const cli = path.join(root, 'bin', 'pemcage.mjs');

const exportedNames = [
  'PEMCAGE_VERSION',
  'PEMCAGE_ERROR_CODES',
  'PEMCAGE_SEVERITY',
  'CODE',
  'PemCageError',
  'PEMCAGE_DEFAULT_POLICY',
  'PEMCAGE_POLICY_PRESETS',
  'createPemPolicy',
  'getPolicy',
  'parsePem',
  'auditPem',
  'validatePem',
  'isSafePem',
  'parseDer',
  'auditDer',
  'validateDer',
  'isSafeDer',
  'decodeOidBytes',
  'auditCertificate',
  'validateCertificate',
  'isSafeCertificate',
  'auditChain',
  'validateChain',
  'isSafeChain',
  'neutralizeTerminal',
  'neutralizeForTerminal'
];

function runCli(args, input = '') {
  return spawnSync(process.execPath, [cli, ...args], {
    cwd: root,
    input,
    encoding: 'utf8',
    timeout: 10000
  });
}

test('public ESM exports match the documented surface', () => {
  for (const name of exportedNames) assert.notEqual(esm[name], undefined, name);
});

test('public CJS exports match the documented surface', () => {
  for (const name of exportedNames) assert.notEqual(cjs[name], undefined, name);
});

test('ESM and CJS certificate audits have parity', () => {
  const pem = certificatePem();
  const esmReport = esm.auditCertificate(pem, { now: DEFAULT_NOW });
  const cjsReport = cjs.auditCertificate(pem, { now: DEFAULT_NOW });
  assert.equal(esmReport.ok, cjsReport.ok);
  assert.equal(esmReport.fingerprintSha256, cjsReport.fingerprintSha256);
  assert.deepEqual(cjsReport.findings, []);
});

test('ESM and CJS DER audits have parity', () => {
  const input = Uint8Array.from([5, 0]);
  assert.equal(esm.auditDer(input).ok, cjs.auditDer(input).ok);
  assert.equal(esm.parseDer(input).nodeCount, cjs.parseDer(input).nodeCount);
});

test('ESM and CJS PEM audits have parity', () => {
  const input = pemBlock('CERTIFICATE', Buffer.from([5, 0]));
  assert.equal(esm.auditPem(input).ok, cjs.auditPem(input).ok);
  assert.equal(esm.parsePem(input).blockCount, cjs.parsePem(input).blockCount);
});

test('typed error exposes stable fields and JSON', () => {
  const error = new esm.PemCageError(esm.CODE.INVALID_INPUT, 'detail', { field: 'input', offset: 7 });
  assert.equal(error.name, 'PemCageError');
  assert.equal(error.code, esm.CODE.INVALID_INPUT);
  assert.equal(error.detail, 'detail');
  assert.equal(error.field, 'input');
  assert.equal(error.offset, 7);
  assert.deepEqual(error.toJSON(), { name: 'PemCageError', code: esm.CODE.INVALID_INPUT, detail: 'detail', field: 'input', offset: 7 });
  assert.equal(Object.isFrozen(error), true);
});

test('typed error strips control characters from detail', () => {
  const error = new esm.PemCageError(esm.CODE.INVALID_INPUT, 'bad\u0000detail');
  assert.equal(error.detail.includes('\u0000'), false);
});

test('invalid typed error code falls back without throwing', () => {
  const error = new esm.PemCageError('WRONG', 'detail');
  assert.equal(error.code, esm.CODE.INVALID_INPUT);
});

for (const item of [
  ['escape', '\u001b[31mred', '\\u001B', '\u001b'],
  ['nul', 'a\u0000b', '\\u0000', '\u0000'],
  ['c1', 'a\u0085b', '\\u0085', '\u0085'],
  ['bidi', 'a\u202eb', '\\u202E', '\u202e'],
  ['line separator', 'a\u2028b', '\\u2028', '\u2028'],
  ['paragraph separator', 'a\u2029b', '\\u2029', '\u2029'],
  ['zero width', 'a\u200bb', '\\u200B', '\u200b']
]) {
  test('terminal neutralization escapes ' + item[0], () => {
    const output = esm.neutralizeTerminal(item[1]);
    assert.equal(output.includes(item[3]), false);
    assert.equal(output.includes(item[2]), true);
  });
}

test('neutralizeForTerminal recursively neutralizes report-like objects', () => {
  const output = esm.neutralizeForTerminal({ nested: [{ value: 'x\u001by' }] });
  assert.equal(output.nested[0].value.includes('\u001b'), false);
  assert.equal(output.nested[0].value.includes('\\u001B'), true);
});

test('input policy objects are not mutated or frozen', () => {
  const input = { maxDepth: 8 };
  const policy = esm.createPemPolicy('strict', input);
  input.maxDepth = 99;
  assert.equal(policy.maxDepth, 8);
  assert.equal(Object.isFrozen(input), false);
});

test('CLI version output is exact', () => {
  const result = runCli(['--version']);
  assert.equal(result.status, 0);
  assert.equal(result.stdout.trim(), 'pemcage 1.0.0');
});

test('CLI help exits successfully', () => {
  const result = runCli(['--help']);
  assert.equal(result.status, 0);
  assert.match(result.stdout, /audit-chain/u);
});

test('CLI missing command is usage failure', () => {
  assert.equal(runCli([]).status, 2);
});

test('CLI unknown command is usage failure', () => {
  assert.equal(runCli(['wat']).status, 2);
});

test('CLI unknown option is usage failure', () => {
  assert.equal(runCli(['audit', '--wat']).status, 2);
});

test('CLI unknown policy is input failure', () => {
  assert.equal(runCli(['audit', '--policy', 'unknown'], '').status, 2);
});

test('CLI audit safe certificate exits zero', () => {
  const result = runCli(['audit', '--now', DEFAULT_NOW], certificatePem());
  assert.equal(result.status, 0, result.stderr + result.stdout);
  assert.match(result.stdout, /ok: true/u);
});

test('CLI audit safe certificate JSON is machine readable', () => {
  const result = runCli(['audit', '--now', DEFAULT_NOW, '--json'], certificatePem());
  assert.equal(result.status, 0, result.stderr + result.stdout);
  assert.equal(JSON.parse(result.stdout).ok, true);
});

test('CLI private key input exits one and does not echo Base64', () => {
  const input = pemBlock('RSA PRIVATE KEY', Buffer.from([1, 2, 3, 4]));
  const result = runCli(['audit'], input);
  assert.equal(result.status, 1);
  assert.equal(result.stdout.includes('AQIDBA'), false);
  assert.equal(result.stderr.includes('AQIDBA'), false);
});

test('CLI audit-der accepts bounded binary stdin', () => {
  const result = runCli(['audit-der', '--json'], Buffer.from([5, 0]));
  assert.equal(result.status, 0);
  assert.equal(JSON.parse(result.stdout).nodeCount, 1);
});

test('CLI audit-der does not trim hostile trailing whitespace', () => {
  const result = runCli(['audit-der'], Buffer.from([5, 0, 10]));
  assert.equal(result.status, 1);
  assert.match(result.stdout, /DER_TRAILING_DATA/u);
});

test('CLI inspect rejects control-injected certificate names without echoing them', () => {
  const pem = certificatePem({
    subject: 'evil\u202e.example.com',
    extensions: [
      basicConstraintsExtension(false, null, false),
      sanExtension([{ type: 'dns', value: 'www.example.com' }])
    ]
  });
  const result = runCli(['inspect', '--now', DEFAULT_NOW], pem);
  assert.equal(result.status, 1, result.stderr + result.stdout);
  assert.match(result.stdout, /X509_NAME_INVALID/u);
  assert.equal(result.stdout.includes('\u202e'), false);
});

test('CLI audit-chain accepts multiple files', () => {
  const scratch = mkdtempSync(path.join(tmpdir(), 'pemcage-test-'));
  try {
    const chain = buildChain();
    const names = ['leaf.pem', 'intermediate.pem', 'root.pem'];
    const files = [chain.leafPem, chain.intermediatePem, chain.rootPem];
    const paths = names.map((name, index) => {
      const file = path.join(scratch, name);
      writeFileSync(file, files[index]);
      return file;
    });
    const result = runCli(['audit-chain', ...paths, '--now', DEFAULT_NOW]);
    assert.equal(result.status, 0, result.stderr + result.stdout);
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
});

test('CLI audit-chain accepts a concatenated PEM bundle on stdin', () => {
  const chain = buildChain();
  const result = runCli(['audit-chain', '--now', DEFAULT_NOW], chain.pemChain.join(''));
  assert.equal(result.status, 0, result.stderr + result.stdout);
});

test('CLI audit-chain incomplete chain exits one under mtls', () => {
  const chain = buildChain();
  const result = runCli(['audit-chain', '--policy', 'mtls', '--now', DEFAULT_NOW], chain.leafPem);
  assert.equal(result.status, 1);
});

for (const example of ['basic-pem.mjs', 'der.mjs', 'certificate.mjs']) {
  test('example runs successfully: ' + example, () => {
    const result = spawnSync(process.execPath, [path.join(root, 'examples', example)], { cwd: root, encoding: 'utf8', timeout: 10000 });
    assert.equal(result.status, 0, result.stderr + result.stdout);
  });
}

function walk(directory, output = []) {
  for (const entry of readdirSync(directory)) {
    if (entry === '.git' || entry === 'node_modules') continue;
    const full = path.join(directory, entry);
    const info = statSync(full);
    if (info.isDirectory()) walk(full, output);
    else if (info.isFile()) output.push(full);
  }
  return output;
}

test('repository has no em dash or en dash characters', () => {
  const emDash = String.fromCharCode(0x2014);
  const enDash = String.fromCharCode(0x2013);
  const offenders = [];
  for (const file of walk(root)) {
    const text = readFileSync(file, 'utf8');
    if (text.includes(emDash) || text.includes(enDash)) offenders.push(path.relative(root, file));
  }
  assert.deepEqual(offenders, []);
});

test('repository has no local home paths or personal mailbox fragments', () => {
  const usersMarker = '/' + 'Users' + '/';
  const mailboxes = [
    ['someone', 'gmail.com'].join('@'),
    ['handle-redacted286', 'gmail.com'].join('@')
  ];
  const offenders = [];
  for (const file of walk(root)) {
    const text = readFileSync(file, 'utf8');
    if (text.includes(usersMarker) || mailboxes.some((mailbox) => text.includes(mailbox))) offenders.push(path.relative(root, file));
  }
  assert.deepEqual(offenders, []);
});

test('repository has no co-author trailer text', () => {
  const marker = 'Co-' + 'Authored-' + 'By:';
  const offenders = [];
  for (const file of walk(root)) {
    if (readFileSync(file, 'utf8').includes(marker)) offenders.push(path.relative(root, file));
  }
  assert.deepEqual(offenders, []);
});

test('package metadata is zero dependency and correctly shaped', () => {
  const pkg = JSON.parse(readFileSync(path.join(root, 'package.json'), 'utf8'));
  assert.deepEqual(pkg.dependencies, {});
  assert.deepEqual(pkg.devDependencies, {});
  assert.equal(pkg.type, 'module');
  assert.equal(pkg.main, './cjs/index.cjs');
  assert.equal(pkg.module, './src/index.mjs');
  assert.equal(pkg.types, './types/index.d.ts');
  assert.equal(pkg.exports['.'].import, './src/index.mjs');
  assert.equal(pkg.exports['.'].require, './cjs/index.cjs');
  assert.equal(pkg.bin.pemcage, 'bin/pemcage.mjs');
  assert.equal(pkg.engines.node, '>=18.0.0');
  assert.equal(pkg.sideEffects, false);
});

test('package file allowlist excludes tests and scripts from the published tarball', () => {
  const pkg = JSON.parse(readFileSync(path.join(root, 'package.json'), 'utf8'));
  assert.equal(pkg.files.includes('test'), false);
  assert.equal(pkg.files.includes('tests'), false);
  assert.equal(pkg.files.includes('scripts'), false);
  for (const required of ['bin', 'src', 'cjs', 'types', 'examples', 'README.md', 'SECURITY.md', 'CONTRIBUTING.md', 'CHANGELOG.md', 'LICENSE']) {
    assert.equal(pkg.files.includes(required), true, required);
  }
});

test('CI workflow covers eight operating system and Node combinations', () => {
  const ci = readFileSync(path.join(root, '.github', 'workflows', 'ci.yml'), 'utf8');
  assert.match(ci, /os: \[ubuntu-24\.04, windows-latest\]/u);
  assert.match(ci, /node: \[18, 20, 22, 24\]/u);
  assert.match(ci, /npm test/u);
  assert.match(ci, /build-cjs\.mjs --check/u);
  assert.match(ci, /check-types\.mjs/u);
  assert.match(ci, /cli-smoke\.mjs/u);
  assert.match(ci, /npm pack --dry-run/u);
});

test('required repository files exist', () => {
  for (const file of [
    'README.md', 'CONTRIBUTING.md', 'SECURITY.md', 'CHANGELOG.md', 'LICENSE', 'CODE_OF_CONDUCT.md',
    'bin/pemcage.mjs', 'src/index.mjs', 'cjs/index.cjs', 'types/index.d.ts',
    'scripts/build-cjs.mjs', 'scripts/check-types.mjs', 'scripts/run-tests.mjs', 'scripts/cli-smoke.mjs'
  ]) {
    assert.equal(existsSync(path.join(root, file)), true, file);
  }
});
