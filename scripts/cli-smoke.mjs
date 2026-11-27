import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { certificatePem, buildChain, DEFAULT_NOW } from '../test/fixtures.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const cli = path.join(root, 'bin', 'pemcage.mjs');
const scratch = mkdtempSync(path.join(tmpdir(), 'pemcage-smoke-'));

function run(args, input = '') {
  return spawnSync(process.execPath, [cli, ...args], {
    cwd: root,
    input,
    encoding: 'utf8',
    timeout: 10000
  });
}

try {
  assert.equal(run(['--version']).stdout.trim(), 'pemcage 1.0.0');
  const pem = certificatePem();
  const certPath = path.join(scratch, 'certificate.pem');
  writeFileSync(certPath, pem);
  const safe = run(['audit', certPath, '--now', DEFAULT_NOW, '--json']);
  assert.equal(safe.status, 0, safe.stderr + safe.stdout);
  assert.equal(JSON.parse(safe.stdout).ok, true);

  const chain = buildChain();
  const leafPath = path.join(scratch, 'leaf.pem');
  const intermediatePath = path.join(scratch, 'intermediate.pem');
  const rootPath = path.join(scratch, 'root.pem');
  writeFileSync(leafPath, chain.leafPem);
  writeFileSync(intermediatePath, chain.intermediatePem);
  writeFileSync(rootPath, chain.rootPem);
  const chainResult = run(['audit-chain', leafPath, intermediatePath, rootPath, '--now', DEFAULT_NOW]);
  assert.equal(chainResult.status, 0, chainResult.stderr + chainResult.stdout);

  const derInput = Buffer.from([5, 0]);
  const derResult = run(['audit-der', '--json'], derInput);
  assert.equal(derResult.status, 0, derResult.stderr + derResult.stdout);
  assert.equal(JSON.parse(derResult.stdout).nodeCount, 1);

  const privateKeyInput = '-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n';
  const hostile = run(['audit'], privateKeyInput);
  assert.equal(hostile.status, 1);
  assert.equal(hostile.stdout.includes('AAAA'), false);

  const inspect = run(['inspect', certPath, '--now', DEFAULT_NOW]);
  assert.equal(inspect.status, 0, inspect.stderr + inspect.stdout);
  assert.match(inspect.stdout, /fingerprintSha256: [0-9a-f]{64}/u);

  assert.equal(run(['unknown-command']).status, 2);
  process.stdout.write('pemcage CLI smoke passed\n');
} finally {
  rmSync(scratch, { recursive: true, force: true });
}
