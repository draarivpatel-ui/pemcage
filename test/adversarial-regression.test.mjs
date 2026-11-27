import test from 'node:test';
import assert from 'node:assert/strict';
import { CODE, auditCertificate, auditDer, auditPem, parsePem } from '../src/index.mjs';
import {
  DEFAULT_NOW,
  OIDS,
  aiaExtension,
  basicConstraintsExtension,
  certificatePem,
  crlDpExtension,
  pemBlock,
  rsaSpki,
  sanExtension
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
