import test from 'node:test';
import assert from 'node:assert/strict';
import {
  CODE,
  PemCageError,
  auditCertificate,
  isSafeCertificate,
  validateCertificate
} from '../src/index.mjs';
import {
  DEFAULT_NOW,
  OIDS,
  aiaExtension,
  algorithmIdentifier,
  basicConstraintsExtension,
  booleanDer,
  buildCertificate,
  certificatePem,
  context,
  crlDpExtension,
  ecSpki,
  edwardsSpki,
  ekuExtension,
  explicitEcSpki,
  extension,
  integer,
  keyUsageExtension,
  nullDer,
  oid,
  pemBlock,
  rsaSpki,
  sanExtension,
  seq,
  dsaSpki
} from './fixtures.mjs';

function codes(report) {
  return report.findings.map((finding) => finding.code);
}

function hasCode(report, code) {
  return codes(report).includes(code);
}

function reportFor(options = {}, auditOptions = {}) {
  return auditCertificate(certificatePem(options), {
    now: DEFAULT_NOW,
    ...auditOptions
  });
}

function leafExtensions(extra = []) {
  return [
    basicConstraintsExtension(false, null, false),
    sanExtension([{ type: 'dns', value: 'www.example.com' }]),
    ...extra
  ];
}

function pssParameters(digestOid) {
  const digestAlgorithm = algorithmIdentifier(digestOid, true);
  const mgfAlgorithm = seq(oid(OIDS.mgf1), algorithmIdentifier(digestOid, true));
  return seq(
    context(0, digestAlgorithm, true),
    context(1, mgfAlgorithm, true)
  );
}

test('safe strict TLS leaf certificate passes from PEM', () => {
  const report = reportFor();
  assert.equal(report.ok, true);
  assert.equal(report.findings.length, 0);
  assert.equal(report.certificate.version, 3);
  assert.equal(report.certificate.publicKey.keyBits, 2048);
});

test('safe strict TLS leaf certificate passes from DER bytes', () => {
  const report = auditCertificate(buildCertificate(), { now: DEFAULT_NOW });
  assert.equal(report.ok, true);
  assert.equal(report.inputType, 'der');
});

test('certificate fingerprint is deterministic lowercase SHA-256 hex', () => {
  const first = reportFor().fingerprintSha256;
  const second = reportFor().fingerprintSha256;
  assert.equal(first, second);
  assert.match(first, /^[0-9a-f]{64}$/u);
});

test('certificate summary exposes safe public metadata', () => {
  const report = reportFor();
  assert.equal(report.certificate.subject, 'CN=www.example.com');
  assert.equal(report.certificate.issuer, 'CN=Example Root CA');
  assert.equal(report.certificate.signatureAlgorithm.name, 'sha256WithRSAEncryption');
  assert.equal(report.certificate.publicKey.exponent, 65537);
  assert.equal(report.certificate.isCa, false);
});

test('certificate report and summary are deeply frozen', () => {
  const report = reportFor();
  assert.equal(Object.isFrozen(report), true);
  assert.equal(Object.isFrozen(report.certificate), true);
  assert.equal(Object.isFrozen(report.certificate.extensions), true);
  assert.equal(Object.isFrozen(report.findings), true);
});

test('PEM smuggling prevents certificate acceptance', () => {
  const report = auditCertificate('junk\n' + certificatePem(), { now: DEFAULT_NOW });
  assert.equal(report.ok, false);
  assert.equal(hasCode(report, CODE.PEM_PREAMBLE_DATA), true);
  assert.equal(report.certificate, null);
});

test('multiple certificate blocks are rejected for single certificate audit', () => {
  const input = certificatePem() + certificatePem({ serial: 2 });
  const report = auditCertificate(input, { now: DEFAULT_NOW });
  assert.equal(hasCode(report, CODE.PEM_MULTIPLE_CERTIFICATES), true);
});

test('unexpected PEM label is rejected when expecting a certificate', () => {
  const input = pemBlock('PUBLIC KEY', Buffer.from([5, 0]));
  const report = auditCertificate(input, { now: DEFAULT_NOW });
  assert.equal(hasCode(report, CODE.PEM_UNEXPECTED_LABEL) || hasCode(report, CODE.PEM_CERTIFICATE_REQUIRED), true);
});

test('DER trailing garbage causes certificate rejection', () => {
  const input = Buffer.concat([buildCertificate(), Buffer.from([0])]);
  const report = auditCertificate(input, { now: DEFAULT_NOW });
  assert.equal(report.ok, false);
  assert.equal(hasCode(report, CODE.DER_TRAILING_DATA), true);
});

test('non-certificate DER fails closed', () => {
  const report = auditCertificate(Buffer.from([5, 0]), { now: DEFAULT_NOW });
  assert.equal(report.ok, false);
  assert.equal(hasCode(report, CODE.X509_STRUCTURE_INVALID), true);
});

test('invalid certificate input type fails closed', () => {
  const report = auditCertificate(42, { now: DEFAULT_NOW });
  assert.equal(report.ok, false);
  assert.equal(hasCode(report, CODE.INVALID_INPUT), true);
});

for (const insecure of [
  ['MD2 RSA', OIDS.md2WithRSA],
  ['MD5 RSA', OIDS.md5WithRSA],
  ['SHA-1 RSA', OIDS.sha1WithRSA],
  ['SHA-1 ECDSA', OIDS.ecdsaSha1],
  ['SHA-1 DSA', OIDS.dsaWithSha1]
]) {
  test('broken signature algorithm rejected: ' + insecure[0], () => {
    const report = reportFor({ signatureOid: insecure[1] });
    assert.equal(hasCode(report, CODE.X509_ALGORITHM_INSECURE), true);
    assert.equal(report.findings.find((finding) => finding.code === CODE.X509_ALGORITHM_INSECURE).severity, 'critical');
  });
}

for (const strong of [
  ['SHA-256 RSA', OIDS.sha256WithRSA, rsaSpki(), true],
  ['SHA-384 RSA', OIDS.sha384WithRSA, rsaSpki(), true],
  ['SHA-512 RSA', OIDS.sha512WithRSA, rsaSpki(), true],
  ['SHA-256 ECDSA', OIDS.ecdsaSha256, ecSpki(), false],
  ['Ed25519', OIDS.ed25519, edwardsSpki('ed25519'), false],
  ['Ed448', OIDS.ed448, edwardsSpki('ed448'), false]
]) {
  test('strong signature algorithm accepted: ' + strong[0], () => {
    const report = reportFor({
      signatureOid: strong[1],
      spki: strong[2],
      signatureIncludeNull: strong[3]
    });
    assert.equal(report.ok, true);
  });
}

test('unknown signature algorithm is rejected', () => {
  const report = reportFor({ signatureOid: '1.2.3.4' });
  assert.equal(hasCode(report, CODE.X509_ALGORITHM_UNKNOWN), true);
});

test('same signature OID with different parameters is critical parser-differential evidence', () => {
  const report = reportFor({ signatureIncludeNull: true, outerSignatureIncludeNull: false });
  assert.equal(hasCode(report, CODE.X509_SIGNATURE_ALGORITHM_MISMATCH), true);
  assert.equal(report.findings.find((finding) => finding.code === CODE.X509_SIGNATURE_ALGORITHM_MISMATCH).severity, 'critical');
});

test('inner and outer signature algorithm mismatch is critical', () => {
  const report = reportFor({ outerSignatureOid: OIDS.sha384WithRSA });
  assert.equal(hasCode(report, CODE.X509_SIGNATURE_ALGORITHM_MISMATCH), true);
  assert.equal(report.findings.find((finding) => finding.code === CODE.X509_SIGNATURE_ALGORITHM_MISMATCH).severity, 'critical');
});

test('RSASSA-PSS without parameters is rejected because the default is SHA-1', () => {
  const report = reportFor({ signatureOid: OIDS.rsassaPss, signatureIncludeNull: false });
  assert.equal(hasCode(report, CODE.X509_ALGORITHM_INSECURE), true);
});

test('RSASSA-PSS with SHA-1 parameters is rejected', () => {
  const report = reportFor({ signatureOid: OIDS.rsassaPss, signatureParameters: pssParameters(OIDS.sha1) });
  assert.equal(hasCode(report, CODE.X509_ALGORITHM_INSECURE), true);
});

test('RSASSA-PSS with SHA-256 parameters is accepted', () => {
  const report = reportFor({ signatureOid: OIDS.rsassaPss, signatureParameters: pssParameters(OIDS.sha256) });
  assert.equal(report.ok, true);
});

test('RSASSA-PSS NULL parameters do not count as strong parameters', () => {
  const report = reportFor({ signatureOid: OIDS.rsassaPss, signatureIncludeNull: true });
  assert.equal(hasCode(report, CODE.X509_ALGORITHM_PARAMETERS_INVALID), true);
});

test('RSA signature parameters of the wrong type are rejected', () => {
  const report = reportFor({ signatureParameters: integer(1) });
  assert.equal(hasCode(report, CODE.X509_ALGORITHM_PARAMETERS_INVALID), true);
});

for (const bits of [512, 1024, 1536, 2047]) {
  test('weak RSA key rejected: ' + bits + ' bits', () => {
    const report = reportFor({ spki: rsaSpki(bits) });
    assert.equal(hasCode(report, CODE.X509_RSA_KEY_TOO_SMALL), true);
  });
}

for (const bits of [2048, 3072, 4096, 8192]) {
  test('policy-sized RSA key accepted: ' + bits + ' bits', () => {
    const report = reportFor({ spki: rsaSpki(bits) });
    assert.equal(report.ok, true);
  });
}

test('oversized RSA key is rejected as a denial-of-service risk', () => {
  const report = reportFor({ spki: rsaSpki(8193) });
  assert.equal(hasCode(report, CODE.X509_RSA_KEY_TOO_LARGE), true);
});

for (const exponent of [3, 4, 17, 65536]) {
  test('weak RSA exponent rejected: ' + exponent, () => {
    const report = reportFor({ spki: rsaSpki(2048, exponent) });
    assert.equal(hasCode(report, CODE.X509_RSA_EXPONENT_WEAK), true);
  });
}

for (const exponent of [65537, 65539]) {
  test('strong RSA exponent accepted: ' + exponent, () => {
    assert.equal(reportFor({ spki: rsaSpki(2048, exponent) }).ok, true);
  });
}

test('DSA public keys are rejected', () => {
  const report = reportFor({ spki: dsaSpki() });
  assert.equal(hasCode(report, CODE.X509_DSA_KEY_DENIED), true);
});

for (const curve of [OIDS.p256, OIDS.p384, OIDS.p521]) {
  test('allowed EC curve accepted: ' + curve, () => {
    assert.equal(reportFor({ spki: ecSpki(curve), signatureOid: OIDS.ecdsaSha256, signatureIncludeNull: false }).ok, true);
  });
}

test('secp256k1 is rejected because it is outside the allowlist', () => {
  const report = reportFor({ spki: ecSpki(OIDS.secp256k1), signatureOid: OIDS.ecdsaSha256, signatureIncludeNull: false });
  assert.equal(hasCode(report, CODE.X509_EC_CURVE_DENIED), true);
});

test('explicit EC parameters are rejected', () => {
  const report = reportFor({ spki: explicitEcSpki(), signatureOid: OIDS.ecdsaSha256, signatureIncludeNull: false });
  assert.equal(hasCode(report, CODE.X509_EC_CURVE_DENIED), true);
});

test('compressed or non-canonical EC public key point is rejected', () => {
  const report = reportFor({ spki: ecSpki(OIDS.p256, 0x02), signatureOid: OIDS.ecdsaSha256, signatureIncludeNull: false });
  assert.equal(hasCode(report, CODE.X509_PUBLIC_KEY_INVALID), true);
});

test('wrong length Ed25519 public key is rejected', () => {
  const bad = seq(seq(oid(OIDS.ed25519)), context(3, Buffer.alloc(0), false));
  const report = reportFor({ spki: bad, signatureOid: OIDS.ed25519, signatureIncludeNull: false });
  assert.equal(report.ok, false);
});

test('expired certificate is rejected', () => {
  const report = reportFor({ notAfter: '250501000000Z' });
  assert.equal(hasCode(report, CODE.X509_EXPIRED), true);
});

test('not-yet-valid certificate is rejected', () => {
  const report = reportFor({ notBefore: '250701000000Z' });
  assert.equal(hasCode(report, CODE.X509_NOT_YET_VALID), true);
});

test('certificate inside clock skew is accepted', () => {
  const report = reportFor({ notBefore: '250601000100Z' });
  assert.equal(report.ok, true);
});

test('certificate outside clock skew is rejected', () => {
  const report = reportFor({ notBefore: '250601001000Z' });
  assert.equal(hasCode(report, CODE.X509_NOT_YET_VALID), true);
});

test('zero clock skew makes a near-future certificate invalid', () => {
  const report = reportFor({ notBefore: '250601000001Z' }, { clockSkewSeconds: 0 });
  assert.equal(hasCode(report, CODE.X509_NOT_YET_VALID), true);
});

test('inverted validity is rejected', () => {
  const report = reportFor({ notBefore: '250601000000Z', notAfter: '250501000000Z' });
  assert.equal(hasCode(report, CODE.X509_VALIDITY_INVERTED), true);
});

test('equal validity endpoints are inverted and invalid', () => {
  const report = reportFor({ notBefore: '250601000000Z', notAfter: '250601000000Z' });
  assert.equal(hasCode(report, CODE.X509_VALIDITY_INVERTED), true);
});

test('leaf certificate longer than 398 days is rejected', () => {
  const report = reportFor({ notBefore: '250101000000Z', notAfter: '260501000000Z' });
  assert.equal(hasCode(report, CODE.X509_VALIDITY_TOO_LONG), true);
});

test('custom leaf validity cap is enforced', () => {
  const report = reportFor({}, { maxLeafValidityDays: 30 });
  assert.equal(hasCode(report, CODE.X509_VALIDITY_TOO_LONG), true);
});

test('idp preset permits a five year self-signed signing certificate', () => {
  const report = reportFor({
    issuer: 'www.example.com',
    notBefore: '250101000000Z',
    notAfter: '291231235959Z',
    extensions: [basicConstraintsExtension(false, null, false)]
  }, { policy: 'idp' });
  assert.equal(report.ok, true);
});

test('impossible calendar time is rejected', () => {
  const report = reportFor({ notBefore: '251301000000Z' });
  assert.equal(hasCode(report, CODE.X509_TIME_INVALID) || hasCode(report, CODE.DER_VALUE_INVALID), true);
});

for (const version of [1, 2]) {
  test('X.509 v' + version + ' certificate is rejected in strict v3 policy', () => {
    const report = reportFor({ version });
    assert.equal(hasCode(report, CODE.X509_VERSION_NOT_V3), true);
  });
}

test('invalid X.509 version number is structurally rejected', () => {
  const report = reportFor({ version: 4 });
  assert.equal(hasCode(report, CODE.X509_VERSION_INVALID), true);
});

test('duplicate extension OIDs are critical parser-differential evidence', () => {
  const san = sanExtension([{ type: 'dns', value: 'www.example.com' }]);
  const report = reportFor({ extensions: [san, san] });
  assert.equal(hasCode(report, CODE.X509_DUPLICATE_EXTENSION), true);
  assert.equal(report.findings.find((finding) => finding.code === CODE.X509_DUPLICATE_EXTENSION).severity, 'critical');
});

test('malformed extension DER is rejected', () => {
  const bad = extension(OIDS.subjectAltName, false, Buffer.from([0x05]));
  const report = reportFor({ extensions: [bad] });
  assert.equal(hasCode(report, CODE.X509_EXTENSION_INVALID), true);
});

test('CA certificate used as a strict leaf is critical', () => {
  const report = reportFor({ extensions: [basicConstraintsExtension(true, null, true), sanExtension([{ type: 'dns', value: 'www.example.com' }])] });
  assert.equal(hasCode(report, CODE.X509_CA_LEAF_DENIED), true);
  assert.equal(report.findings.find((finding) => finding.code === CODE.X509_CA_LEAF_DENIED).severity, 'critical');
});

test('non-critical BasicConstraints on a CA is rejected', () => {
  const report = reportFor({ extensions: [basicConstraintsExtension(true, null, false), sanExtension([{ type: 'dns', value: 'www.example.com' }])] }, { allowCaLeaf: true });
  assert.equal(hasCode(report, CODE.X509_BASIC_CONSTRAINTS_INVALID), true);
});

test('negative pathLenConstraint is rejected', () => {
  const report = reportFor({ extensions: [basicConstraintsExtension(true, Buffer.from([0xff]), true), sanExtension([{ type: 'dns', value: 'www.example.com' }])] }, { allowCaLeaf: true });
  assert.equal(hasCode(report, CODE.X509_PATHLEN_INVALID), true);
});

test('pathLenConstraint on a non-CA certificate is rejected', () => {
  const invalidBasicConstraints = extension(OIDS.basicConstraints, false, seq(booleanDer(false), integer(0)));
  const report = reportFor({ extensions: [invalidBasicConstraints, sanExtension([{ type: 'dns', value: 'www.example.com' }])] });
  assert.equal(hasCode(report, CODE.X509_BASIC_CONSTRAINTS_INVALID), true);
});

test('explicit default false in extension critical flag is non-canonical DER', () => {
  const invalid = extension(OIDS.subjectAltName, false, seq(context(2, Buffer.from('www.example.com', 'ascii'), false)), true);
  const report = reportFor({ extensions: [invalid] });
  assert.equal(hasCode(report, CODE.X509_EXTENSION_INVALID), true);
});

test('explicit default false in BasicConstraints cA is non-canonical DER', () => {
  const invalidBasicConstraints = extension(OIDS.basicConstraints, false, seq(booleanDer(false)));
  const report = reportFor({ extensions: [invalidBasicConstraints, sanExtension([{ type: 'dns', value: 'www.example.com' }])] });
  assert.equal(hasCode(report, CODE.X509_BASIC_CONSTRAINTS_INVALID), true);
});

test('ca policy rejects a certificate without cA=TRUE', () => {
  const report = reportFor({}, { policy: 'ca' });
  assert.equal(hasCode(report, CODE.X509_CA_REQUIRED), true);
});

test('ca policy accepts a syntactically valid CA certificate', () => {
  const report = reportFor({
    subject: 'Example Root CA',
    issuer: 'Example Root CA',
    extensions: [basicConstraintsExtension(true, 0, true), keyUsageExtension(0x06, 1, true)]
  }, { policy: 'ca' });
  assert.equal(report.ok, true);
});

test('ca policy requires BasicConstraints to be present', () => {
  const report = reportFor({ extensions: null }, { policy: 'ca' });
  assert.equal(hasCode(report, CODE.X509_CA_REQUIRED), true);
  assert.equal(hasCode(report, CODE.X509_BASIC_CONSTRAINTS_INVALID), true);
});

test('strict TLS leaf without SAN is rejected', () => {
  const report = reportFor({ extensions: null });
  assert.equal(hasCode(report, CODE.X509_SAN_REQUIRED), true);
});

test('idp policy does not require SAN', () => {
  const report = reportFor({ extensions: null }, { policy: 'idp' });
  assert.equal(hasCode(report, CODE.X509_SAN_REQUIRED), false);
});

for (const domain of ['example.com', 'www.example.com', 'a-b.example.co.uk', 'x.y.z.example.com']) {
  test('valid DNS SAN accepted: ' + domain, () => {
    const report = reportFor({ extensions: leafExtensions().slice(0, 1).concat([sanExtension([{ type: 'dns', value: domain }])]) });
    assert.equal(report.ok, true);
  });
}

test('ordinary wildcard SAN is detected as a warning but does not fail strict audit', () => {
  const report = reportFor({ extensions: [basicConstraintsExtension(false, null, false), sanExtension([{ type: 'dns', value: '*.example.com' }])] });
  assert.equal(hasCode(report, CODE.X509_WILDCARD_SAN), true);
  assert.equal(report.findings.find((finding) => finding.code === CODE.X509_WILDCARD_SAN).severity, 'warning');
  assert.equal(report.ok, true);
});

test('wildcard SANs can be forbidden by policy', () => {
  const report = reportFor({ extensions: [basicConstraintsExtension(false, null, false), sanExtension([{ type: 'dns', value: '*.example.com' }])] }, { allowWildcardSans: false });
  assert.equal(report.ok, false);
  assert.equal(hasCode(report, CODE.X509_WILDCARD_SAN), true);
});

for (const domain of ['*.com', '*.co.uk', '*.org', '*.com.au']) {
  test('broad public-suffix wildcard SAN rejected: ' + domain, () => {
    const report = reportFor({ extensions: [basicConstraintsExtension(false, null, false), sanExtension([{ type: 'dns', value: domain }])] });
    assert.equal(hasCode(report, CODE.X509_BROAD_WILDCARD_SAN), true);
    assert.equal(report.findings.find((finding) => finding.code === CODE.X509_BROAD_WILDCARD_SAN).severity, 'critical');
  });
}

for (const domain of ['www.*.com', '*example.com', 'foo.*', '*.bad..com', '*.-bad.com']) {
  test('invalid wildcard or DNS SAN rejected: ' + domain, () => {
    const report = reportFor({ extensions: [basicConstraintsExtension(false, null, false), sanExtension([{ type: 'dns', value: domain }])] });
    assert.equal(hasCode(report, CODE.X509_SAN_INVALID) || hasCode(report, CODE.X509_BROAD_WILDCARD_SAN), true);
  });
}

for (const ip of [
  [10, 0, 0, 1],
  [172, 16, 0, 1],
  [192, 168, 1, 1],
  [127, 0, 0, 1],
  [169, 254, 1, 1],
  [100, 64, 0, 1],
  [224, 0, 0, 1]
]) {
  test('internal or non-public IPv4 SAN rejected: ' + ip.join('.'), () => {
    const report = reportFor({ extensions: [basicConstraintsExtension(false, null, false), sanExtension([{ type: 'ip', bytes: ip }])] });
    assert.equal(hasCode(report, CODE.X509_IP_SAN_DENIED) || hasCode(report, CODE.X509_METADATA_IP_SAN), true);
  });
}

for (const ip of [[169, 254, 169, 254], [169, 254, 170, 23]]) {
  test('cloud metadata IPv4 SAN rejected as critical: ' + ip.join('.'), () => {
    const report = reportFor({ extensions: [basicConstraintsExtension(false, null, false), sanExtension([{ type: 'ip', bytes: ip }])] });
    assert.equal(hasCode(report, CODE.X509_METADATA_IP_SAN), true);
    assert.equal(report.findings.find((finding) => finding.code === CODE.X509_METADATA_IP_SAN).severity, 'critical');
  });
}

test('public IPv4 SAN is accepted', () => {
  const report = reportFor({ extensions: [basicConstraintsExtension(false, null, false), sanExtension([{ type: 'ip', bytes: [8, 8, 8, 8] }])] });
  assert.equal(report.ok, true);
});

test('IPv6 loopback SAN is rejected', () => {
  const loopback = Array.from({ length: 16 }, (_, index) => index === 15 ? 1 : 0);
  const report = reportFor({ extensions: [basicConstraintsExtension(false, null, false), sanExtension([{ type: 'ip', bytes: loopback }])] });
  assert.equal(hasCode(report, CODE.X509_IP_SAN_DENIED), true);
});

test('malformed IP SAN length is rejected', () => {
  const badSan = extension(OIDS.subjectAltName, false, seq(context(7, Buffer.from([1, 2, 3]), false)));
  const report = reportFor({ extensions: [basicConstraintsExtension(false, null, false), badSan] });
  assert.equal(report.ok, false);
});

test('public HTTPS AIA URL is accepted', () => {
  const report = reportFor({ extensions: leafExtensions([aiaExtension(['https://ocsp.example.com/'])]) });
  assert.equal(report.ok, true);
});

test('cleartext HTTP AIA URL is rejected', () => {
  const report = reportFor({ extensions: leafExtensions([aiaExtension(['http://ocsp.example.com/'])]) });
  assert.equal(hasCode(report, CODE.X509_CLEARTEXT_URL), true);
});

for (const url of [
  'https://127.0.0.1/',
  'https://10.0.0.1/',
  'https://192.168.1.1/',
  'https://localhost/',
  'https://metadata.google.internal/',
  'https://[::1]/',
  'https://169.254.169.254/'
]) {
  test('AIA SSRF target rejected: ' + url, () => {
    const report = reportFor({ extensions: leafExtensions([aiaExtension([url])]) });
    assert.equal(hasCode(report, CODE.X509_AIA_SSRF), true);
  });
}

test('AIA URL with embedded credentials is rejected', () => {
  const report = reportFor({ extensions: leafExtensions([aiaExtension(['https://user:pass@example.com/'])]) });
  assert.equal(hasCode(report, CODE.X509_AIA_SSRF), true);
});

test('AIA non-HTTPS scheme is rejected', () => {
  const report = reportFor({ extensions: leafExtensions([aiaExtension(['ftp://example.com/ca'])]) });
  assert.equal(hasCode(report, CODE.X509_AIA_SSRF), true);
});

for (const url of [
  'https://127.0.0.1/ca.crl',
  'https://10.0.0.1/ca.crl',
  'http://crl.example.com/ca.crl',
  'https://localhost/ca.crl'
]) {
  test('CRL distribution point risk rejected: ' + url, () => {
    const report = reportFor({ extensions: leafExtensions([crlDpExtension([url])]) });
    assert.equal(hasCode(report, CODE.X509_CRL_SSRF) || hasCode(report, CODE.X509_CLEARTEXT_URL), true);
  });
}

test('public HTTPS CRL distribution point is accepted', () => {
  const report = reportFor({ extensions: leafExtensions([crlDpExtension(['https://crl.example.com/ca.crl'])]) });
  assert.equal(report.ok, true);
});

test('mtls policy requires clientAuth or serverAuth EKU', () => {
  const report = reportFor({}, { policy: 'mtls' });
  assert.equal(hasCode(report, CODE.X509_EKU_MISSING), true);
});

for (const usage of [[OIDS.serverAuth], [OIDS.clientAuth], [OIDS.serverAuth, OIDS.clientAuth]]) {
  test('mtls EKU accepted: ' + usage.join(','), () => {
    const report = reportFor({ extensions: leafExtensions([ekuExtension(usage)]) }, { policy: 'mtls' });
    assert.equal(report.ok, true);
  });
}

test('unrelated EKU does not satisfy mtls policy', () => {
  const report = reportFor({ extensions: leafExtensions([ekuExtension(['1.3.6.1.4.1.99999.1'])]) }, { policy: 'mtls' });
  assert.equal(hasCode(report, CODE.X509_EKU_MISSING), true);
});

test('self-signed strict leaf is rejected', () => {
  const report = reportFor({ issuer: 'www.example.com' });
  assert.equal(hasCode(report, CODE.X509_SELF_SIGNED_LEAF), true);
});

test('deeply nested CRL distribution point traversal remains iterative', () => {
  let nested = context(6, Buffer.from('https://crl.example.com/ca.crl', 'ascii'), false);
  for (let index = 0; index < 5000; index += 1) nested = context(0, nested, true);
  const deepCrl = extension(OIDS.crlDp, false, seq(nested));
  const report = reportFor({
    extensions: [
      basicConstraintsExtension(false, null, false),
      sanExtension([{ type: 'dns', value: 'www.example.com' }]),
      deepCrl
    ]
  }, { maxDepth: 10000, maxNodes: 20000 });
  assert.equal(report.certificate === null, false);
  assert.equal(hasCode(report, CODE.X509_EXTENSION_INVALID), false);
});

test('validateCertificate returns the safe report', () => {
  assert.equal(validateCertificate(certificatePem(), { now: DEFAULT_NOW }).ok, true);
});

test('validateCertificate throws typed first finding for hostile input', () => {
  assert.throws(() => validateCertificate(certificatePem({ signatureOid: OIDS.md5WithRSA }), { now: DEFAULT_NOW }), (error) => {
    assert.equal(error instanceof PemCageError, true);
    assert.equal(error.code, CODE.X509_ALGORITHM_INSECURE);
    return true;
  });
});

test('isSafeCertificate returns boolean fail-closed answers', () => {
  assert.equal(isSafeCertificate(certificatePem(), { now: DEFAULT_NOW }), true);
  assert.equal(isSafeCertificate(certificatePem({ signatureOid: OIDS.sha1WithRSA }), { now: DEFAULT_NOW }), false);
  assert.equal(isSafeCertificate(42), false);
});

test('unknown certificate option is rejected', () => {
  assert.throws(() => auditCertificate(certificatePem(), { noSuchOption: true }), (error) => error instanceof PemCageError && error.code === CODE.INVALID_OPTIONS);
});

test('certificate audit never echoes PEM Base64 in findings', () => {
  const pem = certificatePem({ signatureOid: OIDS.sha1WithRSA });
  const report = auditCertificate(pem, { now: DEFAULT_NOW });
  const body = pem.split('\n').slice(1, -2).join('');
  assert.equal(JSON.stringify(report).includes(body.slice(0, 80)), false);
});

for (const maxFindings of [0, 1, 2, 10]) {
  test('certificate finding cap fail-closed behavior: ' + maxFindings, () => {
    const input = 'junk\n' + certificatePem({ signatureOid: OIDS.sha1WithRSA });
    const report = auditCertificate(input, { now: DEFAULT_NOW, maxFindings });
    assert.equal(report.ok, false);
    assert.ok(report.findings.length <= Math.max(1, maxFindings));
  });
}
