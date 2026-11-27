import test from 'node:test';
import assert from 'node:assert/strict';
import {
  CODE,
  PemCageError,
  auditPem,
  isSafePem,
  parsePem,
  validatePem
} from '../src/index.mjs';
import { pemBlock } from './fixtures.mjs';

const simpleDer = Buffer.from([0x05, 0x00]);
const simplePem = pemBlock('CERTIFICATE', simpleDer);

function codes(report) {
  return report.findings.map((finding) => finding.code);
}

function hasCode(report, code) {
  return codes(report).includes(code);
}

function makeBlock(label, body = 'BQA=\n') {
  return '-----BEGIN ' + label + '-----\n' + body + '-----END ' + label + '-----\n';
}

test('valid PEM parses with exact block metadata', () => {
  const parsed = parsePem(simplePem);
  assert.equal(parsed.blockCount, 1);
  assert.equal(parsed.blocks[0].label, 'CERTIFICATE');
  assert.equal(parsed.blocks[0].byteLength, 2);
  assert.deepEqual(Array.from(parsed.blocks[0].bytes), [5, 0]);
  assert.equal(parsed.blocks[0].privateKey, false);
});

test('valid PEM audit is clean', () => {
  const report = auditPem(simplePem);
  assert.equal(report.ok, true);
  assert.equal(report.findings.length, 0);
  assert.equal(report.blockCount, 1);
  assert.deepEqual(report.labels, ['CERTIFICATE']);
});

test('PEM parser accepts CRLF line endings', () => {
  const crlf = simplePem.replaceAll('\n', '\r\n');
  assert.equal(auditPem(crlf).ok, true);
});

test('PEM parser accepts ordinary whitespace before and after a block', () => {
  assert.equal(auditPem(' \t\r\n' + simplePem + ' \t\r\n').ok, true);
});

test('PEM parser accepts multiple independent public blocks', () => {
  const input = simplePem + pemBlock('PUBLIC KEY', simpleDer);
  const parsed = parsePem(input);
  assert.equal(parsed.blockCount, 2);
  assert.deepEqual(parsed.blocks.map((block) => block.label), ['CERTIFICATE', 'PUBLIC KEY']);
});

test('PEM parser accepts Uint8Array input without sharing memory', () => {
  const input = new TextEncoder().encode(simplePem);
  const parsed = parsePem(input);
  input.fill(65);
  assert.deepEqual(Array.from(parsed.blocks[0].bytes), [5, 0]);
});

test('PEM parser accepts ArrayBuffer input', () => {
  const input = new TextEncoder().encode(simplePem).buffer;
  assert.equal(parsePem(input).blockCount, 1);
});

test('PEM parse result structure is frozen', () => {
  const parsed = parsePem(simplePem);
  assert.equal(Object.isFrozen(parsed), true);
  assert.equal(Object.isFrozen(parsed.blocks), true);
  assert.equal(Object.isFrozen(parsed.blocks[0]), true);
});

test('PEM audit report is deeply frozen', () => {
  const report = auditPem(simplePem);
  assert.equal(Object.isFrozen(report), true);
  assert.equal(Object.isFrozen(report.findings), true);
  assert.equal(Object.isFrozen(report.labels), true);
});

test('validatePem returns a report for safe input', () => {
  assert.equal(validatePem(simplePem).ok, true);
});

test('isSafePem is true for safe input and false for hostile input', () => {
  assert.equal(isSafePem(simplePem), true);
  assert.equal(isSafePem('junk' + simplePem), false);
});

for (const label of [
  'CERTIFICATE',
  'PUBLIC KEY',
  'X509 CERTIFICATE',
  'TRUSTED CERTIFICATE',
  'PKCS7',
  'CMS',
  'CERTIFICATE REQUEST',
  'NEW CERTIFICATE REQUEST'
]) {
  test('public PEM label accepted: ' + label, () => {
    assert.equal(parsePem(makeBlock(label)).blocks[0].label, label);
  });
}

for (const label of [
  'certificate',
  'CERTIFICATE ',
  ' CERTIFICATE',
  'CERTIFICATE--BAD',
  'CERTIFICATE__BAD',
  'CERTIFICATE/BAD',
  'CERTIFICATE\u0000BAD',
  'A'.repeat(65)
]) {
  test('invalid PEM label rejected ' + JSON.stringify(label.slice(0, 24)), () => {
    const report = auditPem(makeBlock(label));
    assert.equal(report.ok, false);
    assert.equal(hasCode(report, CODE.PEM_LABEL_INVALID), true);
  });
}

for (const label of [
  'PRIVATE KEY',
  'RSA PRIVATE KEY',
  'EC PRIVATE KEY',
  'ENCRYPTED PRIVATE KEY',
  'DSA PRIVATE KEY',
  'OPENSSH PRIVATE KEY',
  'PGP PRIVATE KEY BLOCK'
]) {
  test('private key label is blocked: ' + label, () => {
    const report = auditPem(makeBlock(label));
    assert.equal(report.ok, false);
    assert.equal(hasCode(report, CODE.PEM_PRIVATE_KEY), true);
    const finding = report.findings.find((item) => item.code === CODE.PEM_PRIVATE_KEY);
    assert.equal(finding.severity, 'critical');
  });
}

test('private key blocking never echoes key material or Base64', () => {
  const secretBase64 = 'c2VjcmV0LW1hdGVyaWFs';
  const report = auditPem(makeBlock('RSA PRIVATE KEY', secretBase64 + '\n'));
  const serialized = JSON.stringify(report);
  assert.equal(serialized.includes(secretBase64), false);
  assert.equal(serialized.includes('secret-material'), false);
  assert.throws(() => parsePem(makeBlock('RSA PRIVATE KEY', secretBase64 + '\n')), (error) => {
    assert.equal(error instanceof PemCageError, true);
    assert.equal(error.code, CODE.PEM_PRIVATE_KEY);
    assert.equal(JSON.stringify(error).includes(secretBase64), false);
    return true;
  });
});

test('private key labels can be parsed when policy explicitly permits them', () => {
  const parsed = parsePem(makeBlock('PRIVATE KEY'), { rejectPrivateKeys: false });
  assert.equal(parsed.blocks[0].privateKey, true);
  assert.equal(parsed.blocks[0].byteLength, 2);
});

for (const bad of ['!', '#', '$', '%', '&', '*', '-', '_', ':', ';', '<', '>', '?', '@', '\\']) {
  test('non-canonical Base64 character rejected: ' + bad, () => {
    const report = auditPem(makeBlock('CERTIFICATE', 'BQ' + bad + '=\n'));
    assert.equal(report.ok, false);
    assert.equal(hasCode(report, CODE.PEM_BASE64_INVALID), true);
  });
}

for (const body of [
  'BQ\n',
  'BQA\n',
  'BQA==\n',
  'BQ=A\n',
  '=BQA\n',
  'AB==\n',
  'AAB=\n',
  'AAAA====\n',
  '====\n'
]) {
  test('non-canonical Base64 padding rejected ' + JSON.stringify(body), () => {
    const report = auditPem(makeBlock('CERTIFICATE', body));
    assert.equal(report.ok, false);
    assert.equal(hasCode(report, CODE.PEM_BASE64_PADDING) || hasCode(report, CODE.PEM_BASE64_INVALID), true);
  });
}

for (const body of ['AA==\n', 'AAA=\n', 'AAAA\n', 'AAAAAAAA\n']) {
  test('canonical Base64 accepted ' + JSON.stringify(body), () => {
    assert.equal(auditPem(makeBlock('CERTIFICATE', body)).ok, true);
  });
}

test('Base64 line longer than 64 characters is rejected in strict mode', () => {
  const report = auditPem(makeBlock('CERTIFICATE', 'A'.repeat(65) + '\n'));
  assert.equal(hasCode(report, CODE.PEM_BASE64_LINE_LENGTH), true);
  assert.equal(report.ok, false);
});

test('Base64 line longer than 64 characters is a warning when strict Base64 is disabled', () => {
  const body = 'A'.repeat(65) + 'AAA\n';
  const report = auditPem(makeBlock('CERTIFICATE', body), { strictBase64: false });
  assert.equal(hasCode(report, CODE.PEM_BASE64_LINE_LENGTH), true);
  assert.equal(report.findings.find((finding) => finding.code === CODE.PEM_BASE64_LINE_LENGTH).severity, 'warning');
});

for (const whitespace of [' ', '\t', '\v', '\f']) {
  test('Base64 whitespace smuggling rejected for byte ' + JSON.stringify(whitespace), () => {
    const report = auditPem(makeBlock('CERTIFICATE', 'AA' + whitespace + 'AA\n'));
    assert.equal(hasCode(report, CODE.PEM_WHITESPACE_SMUGGLING), true);
    assert.equal(report.ok, false);
  });
}

test('Base64 whitespace can be tolerated as a warning outside strict mode', () => {
  const report = auditPem(makeBlock('CERTIFICATE', 'AA AA\n'), { strictBase64: false });
  assert.equal(hasCode(report, CODE.PEM_WHITESPACE_SMUGGLING), true);
  assert.equal(report.findings[0].severity, 'warning');
});

test('empty line inside PEM body is rejected in strict mode', () => {
  const report = auditPem(makeBlock('CERTIFICATE', 'AAAA\n\nAAAA\n'));
  assert.equal(hasCode(report, CODE.PEM_WHITESPACE_SMUGGLING), true);
});

test('short non-final Base64 line is detected', () => {
  const report = auditPem(makeBlock('CERTIFICATE', 'AQ\nBA\n'));
  assert.equal(hasCode(report, CODE.PEM_BASE64_LINE_LENGTH), true);
});

for (const header of ['Proc-Type: 4,ENCRYPTED', 'DEK-Info: AES-128-CBC,0123456789ABCDEF']) {
  test('legacy encrypted PEM header blocked: ' + header.split(':')[0], () => {
    const report = auditPem(makeBlock('CERTIFICATE', header + '\nAAAA\n'), { rejectPrivateKeys: false });
    assert.equal(hasCode(report, CODE.PEM_HEADER_LEGACY), true);
    assert.equal(report.findings.find((finding) => finding.code === CODE.PEM_HEADER_LEGACY).severity, 'critical');
  });
}

test('mismatched BEGIN and END labels are rejected', () => {
  const input = '-----BEGIN CERTIFICATE-----\nBQA=\n-----END PUBLIC KEY-----\n';
  const report = auditPem(input);
  assert.equal(hasCode(report, CODE.PEM_MISMATCHED_LABEL), true);
});

test('nested BEGIN inside a block is rejected as critical', () => {
  const input = '-----BEGIN CERTIFICATE-----\nAAAA\n-----BEGIN PUBLIC KEY-----\nAAAA\n-----END CERTIFICATE-----\n';
  const report = auditPem(input);
  assert.equal(hasCode(report, CODE.PEM_NESTED_BEGIN), true);
  assert.equal(report.findings.find((finding) => finding.code === CODE.PEM_NESTED_BEGIN).severity, 'critical');
});

test('unclosed PEM block is rejected', () => {
  const input = '-----BEGIN CERTIFICATE-----\nAAAA\n';
  assert.equal(hasCode(auditPem(input), CODE.PEM_UNCLOSED_BLOCK), true);
});

test('malformed BEGIN boundary is rejected', () => {
  const input = '-----BEGIN CERTIFICATE----x\nAAAA\n-----END CERTIFICATE-----\n';
  const report = auditPem(input);
  assert.equal(hasCode(report, CODE.PEM_BEGIN_INVALID), true);
});

test('malformed END boundary is rejected', () => {
  const input = '-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE----x\n';
  const report = auditPem(input);
  assert.equal(hasCode(report, CODE.PEM_END_INVALID), true);
});

test('BEGIN marker not at a line boundary is rejected', () => {
  const input = 'xx-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n';
  const report = auditPem(input);
  assert.equal(hasCode(report, CODE.PEM_BEGIN_INVALID), true);
});

test('END marker not at a line boundary is rejected', () => {
  const input = '-----BEGIN CERTIFICATE-----\nAAAA-----END CERTIFICATE-----\n';
  const report = auditPem(input);
  assert.equal(hasCode(report, CODE.PEM_END_INVALID), true);
});

test('printable preamble junk is rejected in strict mode', () => {
  const report = auditPem('junk\n' + simplePem);
  assert.equal(hasCode(report, CODE.PEM_PREAMBLE_DATA), true);
  assert.equal(report.ok, false);
});

test('printable trailing junk is rejected in strict mode', () => {
  const report = auditPem(simplePem + 'junk\n');
  assert.equal(hasCode(report, CODE.PEM_TRAILING_DATA), true);
  assert.equal(report.ok, false);
});

test('printable junk between blocks is rejected', () => {
  const report = auditPem(simplePem + 'junk\n' + simplePem);
  assert.equal(hasCode(report, CODE.PEM_TRAILING_DATA), true);
});

test('preamble junk is only a warning when explicitly tolerated', () => {
  const report = auditPem('junk\n' + simplePem, { rejectPemPreamble: false });
  const finding = report.findings.find((item) => item.code === CODE.PEM_PREAMBLE_DATA);
  assert.equal(finding.severity, 'warning');
});

test('trailing junk is only a warning when explicitly tolerated', () => {
  const report = auditPem(simplePem + 'junk\n', { rejectPemTrailingData: false });
  const finding = report.findings.find((item) => item.code === CODE.PEM_TRAILING_DATA);
  assert.equal(finding.severity, 'warning');
});

test('NUL byte outside PEM boundaries is rejected', () => {
  const report = auditPem('\u0000' + simplePem);
  assert.equal(hasCode(report, CODE.CONTROL_CHARACTER), true);
});

test('control byte inside PEM boundaries is rejected', () => {
  const report = auditPem(makeBlock('CERTIFICATE', 'AA\u0000AA\n'));
  assert.equal(report.ok, false);
});

test('Unicode bidi text outside PEM boundaries is rejected as non-ASCII input', () => {
  const report = auditPem('\u202e' + simplePem);
  assert.equal(hasCode(report, CODE.INVALID_ENCODING), true);
});

test('empty input has no PEM blocks', () => {
  const report = auditPem('');
  assert.equal(hasCode(report, CODE.PEM_NO_BLOCKS), true);
});

test('whitespace-only input has no PEM blocks', () => {
  const report = auditPem(' \r\n\t');
  assert.equal(hasCode(report, CODE.PEM_NO_BLOCKS), true);
});

test('non-string invalid input fails closed in auditPem', () => {
  const report = auditPem(42);
  assert.equal(report.ok, false);
  assert.equal(hasCode(report, CODE.INVALID_INPUT), true);
});

test('parsePem throws typed invalid input error for numeric input', () => {
  assert.throws(() => parsePem(42), (error) => error instanceof PemCageError && error.code === CODE.INVALID_INPUT);
});

test('maxBytes exact boundary is accepted', () => {
  assert.equal(auditPem(simplePem, { maxBytes: simplePem.length, maxBlockBytes: simplePem.length }).ok, true);
});

test('maxBytes boundary plus strict accounting rejects one extra byte', () => {
  const report = auditPem(simplePem, { maxBytes: simplePem.length - 1, maxBlockBytes: simplePem.length - 1 });
  assert.equal(hasCode(report, CODE.PEM_TOO_LARGE), true);
});

test('maxBlocks exact boundary is accepted', () => {
  const input = simplePem + simplePem;
  assert.equal(auditPem(input, { maxBlocks: 2 }).ok, true);
});

test('maxBlocks overflow is rejected', () => {
  const input = simplePem + simplePem;
  const report = auditPem(input, { maxBlocks: 1 });
  assert.equal(hasCode(report, CODE.PEM_TOO_MANY_BLOCKS), true);
});

test('maxBlockBytes exact decoded size is accepted', () => {
  assert.equal(auditPem(simplePem, { maxBlockBytes: 2 }).ok, true);
});

test('maxBlockBytes overflow is rejected', () => {
  const report = auditPem(simplePem, { maxBlockBytes: 1 });
  assert.equal(hasCode(report, CODE.PEM_BLOCK_TOO_LARGE), true);
});

test('maxFindings zero fails closed when findings exist', () => {
  const report = auditPem('junk\n' + simplePem, { maxFindings: 0 });
  assert.equal(report.ok, false);
  assert.equal(report.truncated, true);
  assert.equal(report.findings.length, 0);
});

test('finding output is capped and fail-closed', () => {
  const input = 'junk\n' + simplePem + 'junk2\n';
  const report = auditPem(input, { maxFindings: 1 });
  assert.equal(report.ok, false);
  assert.equal(report.truncated, true);
  assert.equal(report.findings.length, 1);
  assert.equal(report.findings[0].code, CODE.FINDINGS_TRUNCATED);
});

test('unknown PEM option is rejected', () => {
  assert.throws(() => auditPem(simplePem, { noSuchOption: true }), (error) => error instanceof PemCageError && error.code === CODE.INVALID_OPTIONS);
});

test('prototype pollution keys in options are rejected', () => {
  const options = JSON.parse('{"__proto__":{"polluted":true}}');
  assert.throws(() => auditPem(simplePem, options), (error) => error instanceof PemCageError && error.code === CODE.PROTOTYPE_POLLUTION);
});

test('constructor key in options is rejected as pollution', () => {
  const options = Object.create(null);
  options.constructor = {};
  assert.throws(() => auditPem(simplePem, options), (error) => error instanceof PemCageError && error.code === CODE.PROTOTYPE_POLLUTION);
});

test('non-plain options object is rejected', () => {
  assert.throws(() => auditPem(simplePem, []), (error) => error instanceof PemCageError && error.code === CODE.INVALID_OPTIONS);
});

test('validatePem throws the first security finding as a typed error', () => {
  assert.throws(() => validatePem('junk\n' + simplePem), (error) => {
    assert.equal(error instanceof PemCageError, true);
    assert.equal(error.code, CODE.PEM_PREAMBLE_DATA);
    return true;
  });
});

test('line width 1 fixture encoder remains valid canonical Base64', () => {
  const input = pemBlock('CERTIFICATE', simpleDer, 1);
  assert.equal(auditPem(input).ok, true);
});

test('large number of blocks is bounded deterministically', () => {
  const input = simplePem.repeat(6);
  const report = auditPem(input, { maxBlocks: 5 });
  assert.equal(hasCode(report, CODE.PEM_TOO_MANY_BLOCKS), true);
});

for (const ending of ['\n', '\r\n']) {
  test('final newline style accepted ' + JSON.stringify(ending), () => {
    const input = makeBlock('CERTIFICATE').replace(/\n$/u, ending);
    assert.equal(auditPem(input).ok, true);
  });
}

for (const item of [
  ['nul byte', Buffer.from([0x2d, 0x2d, 0x2d, 0x2d, 0x2d, 0x00])],
  ['unit separator', Buffer.from([0x1f, 0x2d, 0x2d])],
  ['delete byte', Buffer.from([0x7f, 0x2d, 0x2d])]
]) {
  test('raw control byte rejected with typed control finding: ' + item[0], () => {
    assert.equal(hasCode(auditPem(item[1]), CODE.CONTROL_CHARACTER), true);
  });
}

for (const encoded of ['\u202a', '\u202e', '\u2066', '\u2069', '\u200b']) {
  test('UTF-8 bidi or invisible control rejected: U+' + encoded.codePointAt(0).toString(16).toUpperCase(), () => {
    assert.equal(hasCode(auditPem(encoded + '\n'), CODE.BIDI_CONTROL), true);
  });
}
