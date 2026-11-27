import test from 'node:test';
import assert from 'node:assert/strict';
import {
  CODE,
  PEMCAGE_POLICY_PRESETS,
  PemCageError,
  auditChain,
  createPemPolicy,
  getPolicy,
  isSafeChain,
  validateChain
} from '../src/index.mjs';
import {
  DEFAULT_NOW,
  OIDS,
  basicConstraintsExtension,
  buildCertificate,
  buildChain,
  ekuExtension,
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

function validChain() {
  return buildChain().pemChain;
}

test('strict policy accepts a correctly ordered leaf, intermediate, root chain', () => {
  const report = auditChain(validChain(), { now: DEFAULT_NOW });
  assert.equal(report.ok, true);
  assert.equal(report.chainLength, 3);
  assert.equal(report.certificates.length, 3);
});

test('mtls policy accepts a complete strict chain with TLS EKU', () => {
  const report = auditChain(validChain(), { now: DEFAULT_NOW, policy: 'mtls' });
  assert.equal(report.ok, true);
});

test('chain audit accepts DER byte entries', () => {
  const chain = buildChain();
  const report = auditChain([chain.leaf, chain.intermediate, chain.root], { now: DEFAULT_NOW });
  assert.equal(report.ok, true);
});

test('chain audit accepts one concatenated PEM bundle', () => {
  const bundle = validChain().join('');
  const report = auditChain(bundle, { now: DEFAULT_NOW });
  assert.equal(report.ok, true);
  assert.equal(report.chainLength, 3);
});

test('chain audit accepts one concatenated PEM bundle as bytes', () => {
  const bundle = Buffer.from(validChain().join(''), 'utf8');
  const report = auditChain(bundle, { now: DEFAULT_NOW });
  assert.equal(report.ok, true);
  assert.equal(report.chainLength, 3);
});

test('reversed chain order is rejected', () => {
  const chain = validChain().reverse();
  const report = auditChain(chain, { now: DEFAULT_NOW });
  assert.equal(report.ok, false);
  assert.equal(hasCode(report, CODE.X509_CHAIN_ORDER_INVALID), true);
});

test('swapped intermediate and root order is rejected', () => {
  const chain = validChain();
  const report = auditChain([chain[0], chain[2], chain[1]], { now: DEFAULT_NOW });
  assert.equal(hasCode(report, CODE.X509_CHAIN_ORDER_INVALID), true);
});

test('duplicate certificates in a chain are rejected', () => {
  const chain = validChain();
  const report = auditChain([chain[0], chain[0], chain[1], chain[2]], { now: DEFAULT_NOW, maxChainLength: 4 });
  assert.equal(hasCode(report, CODE.X509_CHAIN_DUPLICATE), true);
});

test('duplicate fingerprints are surfaced deterministically', () => {
  const chain = validChain();
  const report = auditChain([chain[0], chain[0]], { now: DEFAULT_NOW });
  assert.equal(report.fingerprintsSha256[0], report.fingerprintsSha256[1]);
  assert.equal(hasCode(report, CODE.X509_CHAIN_DUPLICATE), true);
});

test('self-signed leaf is rejected when policy disallows it', () => {
  const pem = pemBlock('CERTIFICATE', buildCertificate({ issuer: 'www.example.com', subject: 'www.example.com' }));
  const report = auditChain([pem], { now: DEFAULT_NOW });
  assert.equal(hasCode(report, CODE.X509_SELF_SIGNED_LEAF), true);
});

test('idp policy allows a self-signed signing certificate chain of one', () => {
  const pem = pemBlock('CERTIFICATE', buildCertificate({
    issuer: 'www.example.com',
    subject: 'www.example.com',
    extensions: [basicConstraintsExtension(false, null, false)]
  }));
  const report = auditChain([pem], { now: DEFAULT_NOW, policy: 'idp' });
  assert.equal(report.ok, true);
});

test('non-leaf certificate without cA=TRUE is rejected', () => {
  const chain = buildChain();
  const badIntermediate = buildCertificate({
    subject: 'Example Intermediate CA',
    issuer: 'Example Root CA',
    serial: 202,
    extensions: [basicConstraintsExtension(false, null, false)]
  });
  const report = auditChain([chain.leafPem, pemBlock('CERTIFICATE', badIntermediate), chain.rootPem], { now: DEFAULT_NOW });
  assert.equal(hasCode(report, CODE.X509_CHAIN_CA_MISSING), true);
});

test('root pathLenConstraint zero is enforced against one intermediate', () => {
  const chain = buildChain({ rootPathLen: 0 });
  const report = auditChain(chain.pemChain, { now: DEFAULT_NOW });
  assert.equal(hasCode(report, CODE.X509_PATHLEN_EXCEEDED), true);
});

test('root pathLenConstraint one permits exactly one intermediate', () => {
  const chain = buildChain({ rootPathLen: 1 });
  const report = auditChain(chain.pemChain, { now: DEFAULT_NOW });
  assert.equal(hasCode(report, CODE.X509_PATHLEN_EXCEEDED), false);
  assert.equal(report.ok, true);
});

test('intermediate pathLenConstraint zero permits a directly issued leaf', () => {
  const chain = buildChain({ intermediatePathLen: 0 });
  const report = auditChain(chain.pemChain, { now: DEFAULT_NOW });
  assert.equal(hasCode(report, CODE.X509_PATHLEN_EXCEEDED), false);
});

test('leaf-only incomplete chain is a warning under strict policy', () => {
  const chain = buildChain();
  const report = auditChain([chain.leafPem], { now: DEFAULT_NOW });
  assert.equal(hasCode(report, CODE.X509_CHAIN_INCOMPLETE), true);
  assert.equal(report.findings.find((finding) => finding.code === CODE.X509_CHAIN_INCOMPLETE).severity, 'warning');
  assert.equal(report.ok, true);
});

test('leaf-only incomplete chain fails closed under mtls policy', () => {
  const chain = buildChain();
  const report = auditChain([chain.leafPem], { now: DEFAULT_NOW, policy: 'mtls' });
  assert.equal(hasCode(report, CODE.X509_CHAIN_INCOMPLETE), true);
  assert.equal(report.findings.find((finding) => finding.code === CODE.X509_CHAIN_INCOMPLETE).severity, 'error');
  assert.equal(report.ok, false);
});

test('empty chain array is rejected', () => {
  const report = auditChain([], { now: DEFAULT_NOW });
  assert.equal(hasCode(report, CODE.X509_CHAIN_EMPTY), true);
});

test('invalid chain entry type is rejected', () => {
  const report = auditChain([42], { now: DEFAULT_NOW });
  assert.equal(hasCode(report, CODE.X509_CHAIN_INPUT_INVALID), true);
});

test('chain length cap is enforced', () => {
  const chain = validChain();
  const extra = pemBlock('CERTIFICATE', buildCertificate({ serial: 900, subject: 'extra.example.com' }));
  const report = auditChain([...chain, extra, extra], { now: DEFAULT_NOW, maxChainLength: 4 });
  assert.equal(hasCode(report, CODE.X509_CHAIN_TOO_LONG), true);
});

test('chain length exact cap is accepted', () => {
  const chain = validChain();
  const extra = pemBlock('CERTIFICATE', buildCertificate({ serial: 900, subject: 'extra.example.com' }));
  const report = auditChain([...chain, extra], { now: DEFAULT_NOW, maxChainLength: 4 });
  assert.equal(hasCode(report, CODE.X509_CHAIN_TOO_LONG), false);
});

test('invalid member certificate creates a chain-level failure finding', () => {
  const chain = validChain();
  const badLeaf = pemBlock('CERTIFICATE', buildCertificate({ signatureOid: OIDS.md5WithRSA }));
  const report = auditChain([badLeaf, chain[1], chain[2]], { now: DEFAULT_NOW });
  assert.equal(hasCode(report, CODE.X509_CHAIN_CERTIFICATE_INVALID), true);
  assert.equal(report.certificates[0].ok, false);
});

test('member certificate PEM smuggling makes the chain fail closed', () => {
  const chain = validChain();
  const report = auditChain(['junk\n' + chain[0], chain[1], chain[2]], { now: DEFAULT_NOW });
  assert.equal(report.ok, false);
  assert.equal(hasCode(report, CODE.X509_CHAIN_CERTIFICATE_INVALID), true);
});

test('chain report is deeply frozen', () => {
  const report = auditChain(validChain(), { now: DEFAULT_NOW });
  assert.equal(Object.isFrozen(report), true);
  assert.equal(Object.isFrozen(report.certificates), true);
  assert.equal(Object.isFrozen(report.certificates[0]), true);
  assert.equal(Object.isFrozen(report.fingerprintsSha256), true);
});

test('validateChain returns safe reports', () => {
  assert.equal(validateChain(validChain(), { now: DEFAULT_NOW }).ok, true);
});

test('validateChain throws typed chain failures', () => {
  assert.throws(() => validateChain([], { now: DEFAULT_NOW }), (error) => error instanceof PemCageError && error.code === CODE.X509_CHAIN_EMPTY);
});

test('isSafeChain returns boolean fail-closed answers', () => {
  assert.equal(isSafeChain(validChain(), { now: DEFAULT_NOW }), true);
  assert.equal(isSafeChain([], { now: DEFAULT_NOW }), false);
  assert.equal(isSafeChain(42), false);
});

test('chain maxFindings zero fails closed when findings exist', () => {
  const report = auditChain([], { now: DEFAULT_NOW, maxFindings: 0 });
  assert.equal(report.ok, false);
  assert.equal(report.truncated, true);
  assert.equal(report.findings.length, 0);
});

test('unknown chain option is rejected', () => {
  assert.throws(() => auditChain(validChain(), { noSuchOption: true }), (error) => error instanceof PemCageError && error.code === CODE.INVALID_OPTIONS);
});

test('all policy presets exist and are deeply frozen', () => {
  assert.deepEqual(Object.keys(PEMCAGE_POLICY_PRESETS).sort(), ['ca', 'idp', 'mtls', 'strict']);
  for (const policy of Object.values(PEMCAGE_POLICY_PRESETS)) {
    assert.equal(Object.isFrozen(policy), true);
    assert.equal(Object.isFrozen(policy.allowedEcCurves), true);
    assert.equal(Object.isFrozen(policy.allowedCertificateLabels), true);
  }
});

test('getPolicy returns the frozen preset object', () => {
  assert.equal(getPolicy('strict'), PEMCAGE_POLICY_PRESETS.strict);
  assert.equal(getPolicy('mtls').requireCompleteChain, true);
  assert.equal(getPolicy('idp').allowSelfSignedLeaf, true);
  assert.equal(getPolicy('ca').certificateRole, 'ca');
});

test('unknown policy preset throws a typed error', () => {
  assert.throws(() => getPolicy('unknown'), (error) => error instanceof PemCageError && error.code === CODE.POLICY_UNKNOWN);
});

test('createPemPolicy applies valid overrides', () => {
  const policy = createPemPolicy('strict', {
    maxBytes: 8192,
    maxBlockBytes: 4096,
    maxDepth: 16,
    requireSan: false,
    certificateRole: 'any',
    allowedEcCurves: ['P-256']
  });
  assert.equal(policy.maxBytes, 8192);
  assert.equal(policy.maxBlockBytes, 4096);
  assert.equal(policy.maxDepth, 16);
  assert.equal(policy.requireSan, false);
  assert.equal(policy.certificateRole, 'any');
  assert.deepEqual(policy.allowedEcCurves, ['P-256']);
});

test('createPemPolicy copies arrays and does not freeze caller objects', () => {
  const curves = ['P-256'];
  const labels = ['CERTIFICATE'];
  const overrides = { allowedEcCurves: curves, allowedCertificateLabels: labels };
  const policy = createPemPolicy('strict', overrides);
  curves.push('P-384');
  labels.push('PUBLIC KEY');
  assert.deepEqual(policy.allowedEcCurves, ['P-256']);
  assert.deepEqual(policy.allowedCertificateLabels, ['CERTIFICATE']);
  assert.equal(Object.isFrozen(overrides), false);
  assert.equal(Object.isFrozen(policy.allowedEcCurves), true);
});

test('createPemPolicy accepts a policy object as its base', () => {
  const base = createPemPolicy('strict', { maxDepth: 12 });
  const policy = createPemPolicy(base, { maxNodes: 500 });
  assert.equal(policy.maxDepth, 12);
  assert.equal(policy.maxNodes, 500);
});

for (const invalid of [
  ['boolean field type', { rejectPrivateKeys: 'yes' }],
  ['integer field type', { maxDepth: 1.5 }],
  ['integer below range', { maxDepth: 0 }],
  ['integer above range', { maxBytes: 16777217 }],
  ['negative findings cap', { maxFindings: -1 }],
  ['curve array empty', { allowedEcCurves: [] }],
  ['unsupported curve', { allowedEcCurves: ['P-224'] }],
  ['empty certificate label array', { allowedCertificateLabels: [] }],
  ['lowercase certificate label', { allowedCertificateLabels: ['certificate'] }],
  ['unknown role', { certificateRole: 'root' }],
  ['reversed rsa range', { minRsaBits: 4096, maxRsaBits: 2048 }],
  ['unsupported field', { noSuchOption: true }],
  ['block cap above input cap', { maxBytes: 1024, maxBlockBytes: 2048 }]
]) {
  test('invalid custom policy rejected: ' + invalid[0], () => {
    assert.throws(() => createPemPolicy('strict', invalid[1]), (error) => error instanceof PemCageError && (error.code === CODE.POLICY_INVALID || error.code === CODE.POLICY_UNKNOWN));
  });
}

test('nested prototype pollution in policy overrides is rejected', () => {
  const overrides = { nested: undefined };
  overrides.allowedCertificateLabels = ['CERTIFICATE'];
  const malicious = JSON.parse('{"maxDepth":64,"__proto__":{"x":1}}');
  assert.throws(() => createPemPolicy('strict', malicious), (error) => error instanceof PemCageError && error.code === CODE.PROTOTYPE_POLLUTION);
});

test('direct audit option overrides are applied without changing the preset', () => {
  const before = getPolicy('strict').maxDepth;
  const chain = validChain();
  const report = auditChain(chain, { now: DEFAULT_NOW, maxChainLength: 2 });
  assert.equal(hasCode(report, CODE.X509_CHAIN_TOO_LONG), true);
  assert.equal(getPolicy('strict').maxDepth, before);
  assert.equal(getPolicy('strict').maxChainLength, 4);
});

for (const preset of ['strict', 'mtls', 'idp', 'ca']) {
  test('chain audit resolves named preset: ' + preset, () => {
    const report = auditChain(validChain(), { now: DEFAULT_NOW, policy: preset, requireCompleteChain: false, requireTlsEku: false, certificateRole: 'leaf' });
    assert.equal(report.policy, preset);
  });
}
