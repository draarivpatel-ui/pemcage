import {
  CODE,
  PEMCAGE_VERSION,
  PemCageError,
  auditCertificate,
  auditChain,
  auditDer,
  auditPem,
  createPemPolicy,
  decodeOidBytes,
  getPolicy,
  isSafeCertificate,
  neutralizeTerminal,
  parseDer,
  parsePem,
  validateCertificate
} from '../types/index.js';

const version: '1.0.0' = PEMCAGE_VERSION;
void version;

const policy = createPemPolicy('strict', {
  maxBytes: 4096,
  rejectPrivateKeys: true,
  allowedEcCurves: ['P-256', 'P-384']
});
const maxBytes: number = policy.maxBytes;
void maxBytes;

const namedPolicy = getPolicy('mtls');
const pemOptions = { policy: namedPolicy, maxBlocks: 2 };
const pem = parsePem('-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n', pemOptions);
const firstLabel: string | undefined = pem.blocks[0]?.label;
void firstLabel;

const pemReport = auditPem('-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n');
const pemOk: boolean = pemReport.ok;
void pemOk;

const der = parseDer(new Uint8Array([5, 0]));
const depth: number = der.maxDepth;
void depth;
const derReport = auditDer(new Uint8Array([5, 0]).buffer);
const nodes: number = derReport.nodeCount;
void nodes;

const oidText: string | null = decodeOidBytes(new Uint8Array([42, 3]));
void oidText;

const certificateReport = auditCertificate(new Uint8Array([48, 0]), {
  now: '2025-01-01T00:00:00Z',
  policy: 'strict',
  maxDepth: 32
});
const fingerprint: string | null = certificateReport.fingerprintSha256;
void fingerprint;

const validated = validateCertificate(new Uint8Array([48, 0]));
const serial: string | undefined = validated.certificate?.serialNumber;
void serial;

const chainReport = auditChain([new Uint8Array([48, 0])], { policy: 'mtls' });
const chainLength: number = chainReport.chainLength;
void chainLength;

const safe: boolean = isSafeCertificate(new Uint8Array([48, 0]));
void safe;

const neutral: string = neutralizeTerminal('value');
void neutral;

const error = new PemCageError(CODE.INVALID_INPUT, 'fixture');
const errorCode = error.code;
void errorCode;

// @ts-expect-error unknown policy fields are rejected
createPemPolicy('strict', { noSuchOption: true });

// @ts-expect-error maxBytes must be a number
createPemPolicy('strict', { maxBytes: '4096' });

// @ts-expect-error unknown policy preset names are rejected
getPolicy('unknown');

// @ts-expect-error PEM parsing does not accept numeric input
parsePem(123);
