import test from 'node:test';
import assert from 'node:assert/strict';
import { CODE, auditCertificate, auditChain, auditDer, auditPem, parsePem } from '../src/index.mjs';
import {
  DEFAULT_NOW,
  OIDS,
  aiaExtension,
  algorithmIdentifier,
  basicConstraintsExtension,
  bitString,
  buildCertificate,
  certificatePem,
  context,
  crlDpExtension,
  extension,
  integer,
  keyUsageExtension,
  nullDer,
  octetString,
  oid,
  pemBlock,
  rsaSpki,
  sanExtension,
  seq
} from './fixtures.mjs';

function codes(report) {
  return report.findings.map((finding) => finding.code);
}

function hasCode(report, code) {
  return codes(report).includes(code);
}

function makePemBody(base64) {
  return '-----BEGIN CERTIFICATE-----\n' + base64 + '\n-----END CERTIFICATE-----\n';
}

for (let value = 0; value < 256; value += 1) {
  test('exhaustive canonical Base64 byte round trip: ' + value, () => {
    const base64 = Buffer.from([value]).toString('base64');
    const parsed = parsePem(makePemBody(base64));
    assert.equal(parsed.blocks[0].byteLength, 1);
    assert.equal(parsed.blocks[0].bytes[0], value);
  });
}

for (const mutant of [
  ['spaces at quantum boundary', 'AA AA'],
  ['tab at quantum boundary', 'AA\tAA'],
  ['control byte', 'AA\u0001AA'],
  ['delete byte', 'AA\u007fAA'],
  ['padding after canonical data', 'AAAA='],
  ['single isolated padding', 'A==='],
  ['padding in first quantum', '=AAA'],
  ['nonzero one-byte pad bits', 'AB=='],
  ['nonzero two-byte pad bits', 'AAB='],
  ['three byte missing padding', 'AAA']
]) {
  test('base64 parser differential mutation rejected: ' + mutant[0], () => {
    const report = auditPem(makePemBody(mutant[1]));
    assert.equal(report.ok, false);
    assert.equal(hasCode(report, CODE.PEM_BASE64_INVALID) || hasCode(report, CODE.PEM_BASE64_PADDING) || hasCode(report, CODE.PEM_WHITESPACE_SMUGGLING), true);
  });
}

for (const value of [
  [0x00], [0x01], [0x7f], [0x00, 0x80], [0x00, 0xff], [0xff], [0x80], [0xff, 0x7f], [0xfe, 0x00]
]) {
  test('canonical INTEGER edge encoding accepted: ' + Buffer.from(value).toString('hex'), () => {
    const input = Buffer.concat([Buffer.from([0x02, value.length]), Buffer.from(value)]);
    assert.equal(auditDer(input).ok, true);
  });
}

for (const value of [
  [0x00, 0x00], [0x00, 0x01], [0x00, 0x7f], [0x00, 0x00, 0x80], [0xff, 0xff], [0xff, 0x80], [0xff, 0xff, 0x80]
]) {
  test('non-minimal INTEGER edge encoding rejected: ' + Buffer.from(value).toString('hex'), () => {
    const input = Buffer.concat([Buffer.from([0x02, value.length]), Buffer.from(value)]);
    assert.equal(hasCode(auditDer(input), CODE.DER_INTEGER_NONCANONICAL), true);
  });
}

for (const bits of [1, 2, 3, 4, 5, 6, 7]) {
  test('BIT STRING valid zero padding accepted for unused bits: ' + bits, () => {
    const last = 0xff << bits & 0xff;
    const input = Buffer.from([0x03, 0x03, bits, 0xaa & last, last]);
    assert.equal(auditDer(input).ok, true);
  });
  test('BIT STRING nonzero padding rejected for unused bits: ' + bits, () => {
    const last = (0xff << bits & 0xff) | 1;
    const input = Buffer.from([0x03, 0x03, bits, 0xaa, last]);
    assert.equal(hasCode(auditDer(input), CODE.DER_BITSTRING_INVALID), true);
  });
}

function reportWithSanIp(ipBytes) {
  return auditCertificate(certificatePem({
    extensions: [
      basicConstraintsExtension(false, null, false),
      sanExtension([{ type: 'ip', bytes: ipBytes }])
    ]
  }), { now: DEFAULT_NOW });
}

for (const ip of [
  [0, 0, 0, 0], [10, 0, 0, 0], [10, 255, 255, 255], [100, 64, 0, 0], [100, 127, 255, 255],
  [127, 0, 0, 0], [127, 255, 255, 255], [169, 254, 0, 0], [172, 16, 0, 0], [172, 31, 255, 255],
  [192, 0, 0, 1], [192, 168, 0, 0], [198, 18, 0, 1], [224, 0, 0, 1], [255, 255, 255, 255]
]) {
  test('non-public IPv4 SAN matrix rejected: ' + ip.join('.'), () => {
    const report = reportWithSanIp(ip);
    assert.equal(hasCode(report, CODE.X509_IP_SAN_DENIED) || hasCode(report, CODE.X509_METADATA_IP_SAN), true);
  });
}

for (const ip of [[8, 8, 8, 8], [1, 1, 1, 1], [9, 9, 9, 9], [100, 63, 255, 255], [172, 15, 255, 255], [172, 32, 0, 1]]) {
  test('public IPv4 SAN matrix accepted: ' + ip.join('.'), () => {
    assert.equal(reportWithSanIp(ip).ok, true);
  });
}

function ipv6(bytes) {
  return Array.from({ length: 16 }, (_, index) => bytes[index] || 0);
}

for (const item of [
  ['loopback', ipv6({ 15: 1 })],
  ['unspecified', ipv6({})],
  ['link local', ipv6({ 0: 0xfe, 1: 0x80 })],
  ['unique local fc', ipv6({ 0: 0xfc })],
  ['unique local fd', ipv6({ 0: 0xfd })],
  ['mapped loopback', ipv6({ 10: 0xff, 11: 0xff, 12: 127, 15: 1 })],
  ['mapped private', ipv6({ 10: 0xff, 11: 0xff, 12: 10, 15: 1 })],
  ['compatible private', ipv6({ 12: 10, 15: 1 })],
  ['translated private', ipv6({ 1: 0x64, 2: 0xff, 3: 0x9b, 12: 10, 15: 1 })],
  ['6to4 private', ipv6({ 0: 0x20, 1: 0x02, 2: 10, 5: 1 })],
  ['teredo private server', ipv6({ 0: 0x20, 1: 0x01, 4: 10, 7: 1 })],
  ['multicast', ipv6({ 0: 0xff, 1: 0x02 })]
]) {
  test('internal IPv6 SAN matrix rejected: ' + item[0], () => {
    const report = reportWithSanIp(item[1]);
    assert.equal(hasCode(report, CODE.X509_IP_SAN_DENIED), true);
  });
}

function reportWithAia(url) {
  return auditCertificate(certificatePem({
    extensions: [
      basicConstraintsExtension(false, null, false),
      sanExtension([{ type: 'dns', value: 'www.example.com' }]),
      aiaExtension([url])
    ]
  }), { now: DEFAULT_NOW });
}

for (const url of [
  'https://127.0.0.1/',
  'https://127.1/',
  'https://0x7f000001/',
  'https://2130706433/',
  'https://10.0.0.1/',
  'https://172.16.0.1/',
  'https://192.168.0.1/',
  'https://169.254.169.254/',
  'https://169.254.170.23/',
  'https://[::1]/',
  'https://[fe80::1]/',
  'https://[fd00::1]/',
  'https://localhost/',
  'https://service.local/',
  'https://service.internal/',
  'https://service.lan/',
  'https://service.corp/',
  'https://metadata.google.internal/',
  'https://user:pass@example.com/',
  'ftp://example.com/'
]) {
  test('AIA URL SSRF matrix rejected: ' + url, () => {
    const report = reportWithAia(url);
    assert.equal(hasCode(report, CODE.X509_AIA_SSRF), true);
  });
}

for (const url of ['https://ocsp.example.com/', 'https://ca.example.net:443/path']) {
  test('public HTTPS AIA URL matrix accepted: ' + url, () => {
    assert.equal(reportWithAia(url).ok, true);
  });
}

function reportWithCrl(url) {
  return auditCertificate(certificatePem({
    extensions: [
      basicConstraintsExtension(false, null, false),
      sanExtension([{ type: 'dns', value: 'www.example.com' }]),
      crlDpExtension([url])
    ]
  }), { now: DEFAULT_NOW });
}

for (const url of [
  'https://127.0.0.1/crl',
  'https://10.1.2.3/crl',
  'https://localhost/crl',
  'https://[::1]/crl',
  'http://crl.example.com/crl',
  'ftp://example.com/crl'
]) {
  test('CRL URL risk matrix rejected: ' + url, () => {
    const report = reportWithCrl(url);
    assert.equal(hasCode(report, CODE.X509_CRL_SSRF) || hasCode(report, CODE.X509_CLEARTEXT_URL), true);
  });
}

for (const bits of [1024, 1280, 1536, 1792, 2047]) {
  test('RSA below-policy bit matrix rejected: ' + bits, () => {
    const report = auditCertificate(certificatePem({ spki: rsaSpki(bits) }), { now: DEFAULT_NOW });
    assert.equal(hasCode(report, CODE.X509_RSA_KEY_TOO_SMALL), true);
  });
}

for (const bits of [2048, 2049, 2560, 3072, 4096]) {
  test('RSA allowed bit matrix accepted: ' + bits, () => {
    const report = auditCertificate(certificatePem({ spki: rsaSpki(bits) }), { now: DEFAULT_NOW });
    assert.equal(report.ok, true);
  });
}

for (const label of [
  'PRIVATE KEY', 'RSA PRIVATE KEY', 'EC PRIVATE KEY', 'ENCRYPTED PRIVATE KEY', 'DSA PRIVATE KEY', 'OPENSSH PRIVATE KEY', 'PGP PRIVATE KEY BLOCK'
]) {
  test('private label zero-echo matrix: ' + label, () => {
    const input = pemBlock(label, Buffer.from([1, 2, 3, 4]));
    const report = auditPem(input);
    assert.equal(hasCode(report, CODE.PEM_PRIVATE_KEY), true);
    assert.equal(JSON.stringify(report).includes('AQIDBA'), false);
  });
}


function privateKeyDerFixtures() {
  const rsa = seq(...Array.from({ length: 9 }, (_, index) => integer(index === 0 ? 0 : 0x10001 + index)));
  const pkcs8 = seq(integer(0), algorithmIdentifier(OIDS.rsaEncryption, true), octetString(Buffer.alloc(32, 7)));
  const encryptedPkcs8 = seq(algorithmIdentifier(OIDS.sha256WithRSA, true), octetString(Buffer.alloc(48, 9)));
  const sec1 = seq(integer(1), octetString(Buffer.alloc(32, 3)));
  const dsa = seq(integer(0), integer(101), integer(103), integer(107), integer(109), integer(113));
  return [
    ['PKCS#1 RSA', rsa],
    ['PKCS#8', pkcs8],
    ['encrypted PKCS#8', encryptedPkcs8],
    ['SEC1 EC', sec1],
    ['DSA', dsa]
  ];
}

for (const item of privateKeyDerFixtures()) {
  test('hidden ' + item[0] + ' private key DER is blocked under a certificate label', () => {
    const report = auditPem(pemBlock('CERTIFICATE', item[1]));
    assert.equal(hasCode(report, CODE.PEM_PRIVATE_KEY), true);
    assert.equal(report.findings.find((finding) => finding.code === CODE.PEM_PRIVATE_KEY).severity, 'critical');
  });

  test('direct ' + item[0] + ' private key DER is blocked', () => {
    const report = auditDer(item[1]);
    assert.equal(hasCode(report, CODE.DER_PRIVATE_KEY), true);
    assert.equal(report.findings.find((finding) => finding.code === CODE.DER_PRIVATE_KEY).severity, 'critical');
  });
}

test('SEC1 private key with only the public-key context field is blocked', () => {
  const sec1 = seq(
    integer(1),
    octetString(Buffer.alloc(32, 3)),
    context(1, bitString(Buffer.alloc(65, 4), 0), true)
  );
  assert.equal(hasCode(auditDer(sec1), CODE.DER_PRIVATE_KEY), true);
  assert.equal(hasCode(auditPem(pemBlock('CERTIFICATE', sec1)), CODE.PEM_PRIVATE_KEY), true);
});

test('hidden private key DER is still detected before trailing garbage', () => {
  const rsa = privateKeyDerFixtures()[0][1];
  const withGarbage = Buffer.concat([rsa, Buffer.from([0])]);
  assert.equal(hasCode(auditPem(pemBlock('CERTIFICATE', withGarbage)), CODE.PEM_PRIVATE_KEY), true);
});

test('OpenSSH private key payload magic is blocked under a certificate label', () => {
  const payload = Buffer.concat([Buffer.from('openssh-key-v1\u0000', 'ascii'), Buffer.alloc(32, 1)]);
  assert.equal(hasCode(auditPem(pemBlock('CERTIFICATE', payload)), CODE.PEM_PRIVATE_KEY), true);
  assert.equal(hasCode(auditDer(payload), CODE.DER_PRIVATE_KEY), true);
});

test('private key wording anywhere in a PEM label is blocked', () => {
  const input = pemBlock('PGP PRIVATE KEY BLOCK', Buffer.from([1, 2, 3, 4]));
  assert.equal(hasCode(auditPem(input), CODE.PEM_PRIVATE_KEY), true);
});

test('duplicate short Base64 lines are still diagnosed as non-canonical line structure', () => {
  const input = '-----BEGIN CERTIFICATE-----\nAA\nAA\n-----END CERTIFICATE-----\n';
  assert.equal(hasCode(auditPem(input), CODE.PEM_BASE64_LINE_LENGTH), true);
});

test('unknown critical certificate extension fails closed', () => {
  const unknownCritical = extension('1.2.3.4.999', true, nullDer());
  const report = auditCertificate(certificatePem({
    extensions: [
      basicConstraintsExtension(false, null, false),
      sanExtension([{ type: 'dns', value: 'www.example.com' }]),
      unknownCritical
    ]
  }), { now: DEFAULT_NOW });
  assert.equal(hasCode(report, CODE.X509_CRITICAL_EXTENSION_UNKNOWN), true);
});

test('empty subjectAltName sequence does not satisfy SAN policy', () => {
  const emptySan = extension(OIDS.subjectAltName, false, seq());
  const report = auditCertificate(certificatePem({
    extensions: [basicConstraintsExtension(false, null, false), emptySan]
  }), { now: DEFAULT_NOW });
  assert.equal(hasCode(report, CODE.X509_SAN_INVALID), true);
});

test('CA without keyCertSign key usage is rejected', () => {
  const report = auditCertificate(certificatePem({
    subject: 'Example Root CA',
    issuer: 'Example Root CA',
    extensions: [basicConstraintsExtension(true, null, true)]
  }), { now: DEFAULT_NOW, policy: 'ca' });
  assert.equal(hasCode(report, CODE.X509_KEY_USAGE_INVALID), true);
});

test('CA with only cRLSign key usage is rejected', () => {
  const report = auditCertificate(certificatePem({
    subject: 'Example Root CA',
    issuer: 'Example Root CA',
    extensions: [basicConstraintsExtension(true, null, true), keyUsageExtension(0x02, 1, true)]
  }), { now: DEFAULT_NOW, policy: 'ca' });
  assert.equal(hasCode(report, CODE.X509_KEY_USAGE_INVALID), true);
});

test('non-CA certificate cannot assert keyCertSign', () => {
  const report = auditCertificate(certificatePem({
    extensions: [
      basicConstraintsExtension(false, null, false),
      sanExtension([{ type: 'dns', value: 'www.example.com' }]),
      keyUsageExtension(0x04, 2, true)
    ]
  }), { now: DEFAULT_NOW });
  assert.equal(hasCode(report, CODE.X509_KEY_USAGE_INVALID), true);
});

for (const subject of [
  'good.com\u0000.evil.com',
  'good.com\r\nforged-log-line',
  'good.com\u001b[31m',
  'good.com\u202eexample'
]) {
  test('control-injected certificate subject rejected: ' + JSON.stringify(subject.slice(0, 20)), () => {
    const report = auditCertificate(certificatePem({
      subject,
      extensions: [
        basicConstraintsExtension(false, null, false),
        sanExtension([{ type: 'dns', value: 'www.example.com' }])
      ]
    }), { now: DEFAULT_NOW });
    assert.equal(hasCode(report, CODE.X509_NAME_INVALID), true);
  });
}

test('RSASSA-PSS strong digest hidden in an unknown parameter is rejected', () => {
  const smuggled = seq(context(3, oid(OIDS.sha256), true));
  const report = auditCertificate(certificatePem({
    signatureOid: OIDS.rsassaPss,
    signatureIncludeNull: false,
    signatureParameters: smuggled
  }), { now: DEFAULT_NOW });
  assert.equal(hasCode(report, CODE.X509_ALGORITHM_PARAMETERS_INVALID), true);
});

test('issuer loop in a chain is rejected even when individual certificates parse', () => {
  const caExtensions = [basicConstraintsExtension(true, 1, true), keyUsageExtension(0x06, 1, true)];
  const leaf = buildCertificate({
    subject: 'www.example.com',
    issuer: 'Loop CA A',
    serial: 301,
    extensions: [
      basicConstraintsExtension(false, null, false),
      sanExtension([{ type: 'dns', value: 'www.example.com' }])
    ]
  });
  const caA = buildCertificate({ subject: 'Loop CA A', issuer: 'Loop CA B', serial: 302, extensions: caExtensions });
  const caB = buildCertificate({ subject: 'Loop CA B', issuer: 'Loop CA A', serial: 303, extensions: caExtensions });
  const report = auditChain([
    pemBlock('CERTIFICATE', leaf),
    pemBlock('CERTIFICATE', caA),
    pemBlock('CERTIFICATE', caB)
  ], { now: DEFAULT_NOW });
  assert.equal(hasCode(report, CODE.X509_CHAIN_LOOP), true);
});

test('toString as an own option key is rejected as object hardening abuse', () => {
  const options = Object.create(null);
  options.toString = {};
  assert.throws(() => auditPem('-----BEGIN CERTIFICATE-----\nBQA=\n-----END CERTIFICATE-----\n', options), (error) => error.code === CODE.PROTOTYPE_POLLUTION);
});
