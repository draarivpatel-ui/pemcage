#!/usr/bin/env node

import { readFile, stat } from 'node:fs/promises';
import {
  PEMCAGE_VERSION,
  PemCageError,
  auditCertificate,
  auditChain,
  auditDer,
  getPolicy,
  neutralizeTerminal,
  neutralizeForTerminal
} from '../src/index.mjs';

function resolveCliPolicy(name) {
  return getPolicy(name);
}

function usage() {
  return [
    'pemcage ' + PEMCAGE_VERSION,
    'usage:',
    '  pemcage audit [file] [--policy strict|mtls|idp|ca] [--now time] [--json]',
    '  pemcage audit-chain [file ...] [--policy strict|mtls|idp|ca] [--now time] [--json]',
    '  pemcage inspect [file] [--policy strict|mtls|idp|ca] [--now time] [--json]',
    '  pemcage audit-der [file] [--policy strict|mtls|idp|ca] [--json]',
    'exit codes: 0 safe, 1 security findings, 2 usage or input error'
  ].join('\n');
}

class CliUsageError extends Error {}

function parseArgs(argv) {
  if (argv.length === 0) throw new CliUsageError('missing command');
  const command = argv[0];
  if (!['audit', 'audit-chain', 'inspect', 'audit-der'].includes(command)) throw new CliUsageError('unknown command');
  const files = [];
  const options = {
    json: false,
    policy: 'strict',
    now: undefined
  };
  for (let index = 1; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === '--json') {
      options.json = true;
    } else if (arg === '--policy') {
      index += 1;
      if (index >= argv.length) throw new CliUsageError('--policy requires a value');
      options.policy = argv[index];
    } else if (arg === '--now') {
      index += 1;
      if (index >= argv.length) throw new CliUsageError('--now requires a value');
      options.now = argv[index];
    } else if (arg.startsWith('-')) {
      throw new CliUsageError('unknown option ' + neutralizeTerminal(arg));
    } else {
      files.push(arg);
    }
  }
  if (command !== 'audit-chain' && files.length > 1) throw new CliUsageError(command + ' accepts at most one file');
  return { command, files, options };
}

async function readStdin(limit) {
  const chunks = [];
  let total = 0;
  for await (const chunk of process.stdin) {
    total += chunk.length;
    if (total > limit) throw new PemCageError('PEMCAGE_INPUT_TOO_LONG', 'standard input exceeds the configured byte budget');
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

async function readInput(file, limit) {
  if (file === undefined) return readStdin(limit);
  const info = await stat(file);
  if (!info.isFile()) throw new PemCageError('PEMCAGE_INPUT_OUTPUT', 'input path is not a regular file');
  if (info.size > limit) throw new PemCageError('PEMCAGE_INPUT_TOO_LONG', 'input file exceeds the configured byte budget');
  return readFile(file);
}

function printFindings(report) {
  process.stdout.write('ok: ' + (report.ok ? 'true' : 'false') + '\n');
  process.stdout.write('kind: ' + neutralizeTerminal(report.kind) + '\n');
  process.stdout.write('policy: ' + neutralizeTerminal(report.policy) + '\n');
  process.stdout.write('findings: ' + String(report.totalFindings) + '\n');
  for (const finding of report.findings) {
    const offset = finding.offset === undefined ? '' : ' offset ' + finding.offset;
    process.stdout.write('- [' + neutralizeTerminal(finding.severity) + '] ' + neutralizeTerminal(finding.code) + ' ' + neutralizeTerminal(finding.field) + offset + ' ' + neutralizeTerminal(finding.message) + '\n');
  }
}

function printInspect(report) {
  printFindings(report);
  if (report.certificate) {
    process.stdout.write('subject: ' + neutralizeTerminal(report.certificate.subject) + '\n');
    process.stdout.write('issuer: ' + neutralizeTerminal(report.certificate.issuer) + '\n');
    process.stdout.write('serialNumber: ' + neutralizeTerminal(report.certificate.serialNumber) + '\n');
    process.stdout.write('notBefore: ' + neutralizeTerminal(report.certificate.notBefore) + '\n');
    process.stdout.write('notAfter: ' + neutralizeTerminal(report.certificate.notAfter) + '\n');
    process.stdout.write('signatureAlgorithm: ' + neutralizeTerminal(report.certificate.signatureAlgorithm.name) + '\n');
    process.stdout.write('publicKeyAlgorithm: ' + neutralizeTerminal(report.certificate.publicKey.algorithm) + '\n');
    process.stdout.write('publicKeyBits: ' + neutralizeTerminal(report.certificate.publicKey.keyBits) + '\n');
    process.stdout.write('fingerprintSha256: ' + neutralizeTerminal(report.certificate.fingerprintSha256) + '\n');
  }
}

function writeReport(report, json, inspect) {
  if (json) {
    process.stdout.write(JSON.stringify(neutralizeForTerminal(report), null, 2) + '\n');
  } else if (inspect) {
    printInspect(report);
  } else {
    printFindings(report);
  }
}

async function main() {
  if (process.argv.length === 3 && process.argv[2] === '--version') {
    process.stdout.write('pemcage ' + PEMCAGE_VERSION + '\n');
    return 0;
  }
  if (process.argv.length === 3 && (process.argv[2] === '--help' || process.argv[2] === '-h')) {
    process.stdout.write(usage() + '\n');
    return 0;
  }
  const parsed = parseArgs(process.argv.slice(2));
  const policy = resolveCliPolicy(parsed.options.policy);
  const limit = policy.maxBytes + 1;
  const baseOptions = {
    policy: parsed.options.policy
  };
  if (parsed.options.now !== undefined) baseOptions.now = parsed.options.now;
  let report;
  if (parsed.command === 'audit-chain') {
    const inputs = [];
    if (parsed.files.length === 0) {
      inputs.push(await readStdin(limit));
    } else {
      for (const file of parsed.files) inputs.push(await readInput(file, limit));
    }
    report = auditChain(inputs, baseOptions);
  } else {
    const input = await readInput(parsed.files[0], limit);
    if (parsed.command === 'audit') report = auditCertificate(input, baseOptions);
    if (parsed.command === 'inspect') report = auditCertificate(input, baseOptions);
    if (parsed.command === 'audit-der') report = auditDer(input, baseOptions);
  }
  writeReport(report, parsed.options.json, parsed.command === 'inspect');
  return report.ok ? 0 : 1;
}

main().then((code) => {
  process.exitCode = code;
}).catch((error) => {
  if (error instanceof CliUsageError) {
    process.stderr.write('error: ' + neutralizeTerminal(error.message) + '\n' + usage() + '\n');
    process.exitCode = 2;
    return;
  }
  const code = error && typeof error.code === 'string' && error.code.startsWith('PEMCAGE_') ? error.code : 'PEMCAGE_INPUT_OUTPUT';
  const detail = error && typeof error.detail === 'string' ? error.detail : error && typeof error.message === 'string' ? error.message : 'input could not be processed';
  process.stderr.write('error: ' + neutralizeTerminal(code) + ' ' + neutralizeTerminal(detail) + '\n');
  process.exitCode = 2;
});
