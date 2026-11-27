/* Deterministic synthetic DER and X.509 fixtures. No private keys or real credentials are used. */

export function concatBytes(...parts) {
  return Buffer.concat(parts.map((part) => Buffer.from(part)));
}

export function lengthBytes(length) {
  if (!Number.isSafeInteger(length) || length < 0) throw new Error('invalid test length');
  if (length < 128) return Buffer.from([length]);
  const bytes = [];
  let remaining = length;
  while (remaining > 0) {
    bytes.unshift(remaining & 0xff);
    remaining = Math.floor(remaining / 256);
  }
  return Buffer.from([0x80 + bytes.length, ...bytes]);
}

export function tlv(tagByte, content) {
  const body = Buffer.from(content);
  return concatBytes(Buffer.from([tagByte]), lengthBytes(body.length), body);
}

export function seq(...children) {
  return tlv(0x30, concatBytes(...children));
}

export function setOf(...children) {
  return tlv(0x31, concatBytes(...children));
}

export function contextTag(number, constructed) {
  return 0x80 + (constructed ? 0x20 : 0) + number;
}

export function context(number, content, constructed = true) {
  return tlv(contextTag(number, constructed), content);
}

function encodeBase128(value) {
  if (value === 0) return [0];
  const digits = [];
  let remaining = value;
  while (remaining > 0) {
    digits.unshift(remaining % 128);
    remaining = Math.floor(remaining / 128);
  }
  for (let index = 0; index < digits.length - 1; index += 1) digits[index] |= 0x80;
  return digits;
}

export function oid(value) {
  const arcs = value.split('.').map((part) => Number(part));
  if (arcs.length < 2 || arcs.some((part) => !Number.isSafeInteger(part) || part < 0)) throw new Error('invalid test oid');
  const first = arcs[0] * 40 + arcs[1];
  const bytes = [...encodeBase128(first)];
  for (const arc of arcs.slice(2)) bytes.push(...encodeBase128(arc));
  return tlv(0x06, Buffer.from(bytes));
}

export function integerBytes(bytes) {
  return tlv(0x02, bytes);
}

export function integer(value) {
  if (Buffer.isBuffer(value) || value instanceof Uint8Array) return integerBytes(Buffer.from(value));
  let number = BigInt(value);
  if (number < 0n) throw new Error('negative test integers must be supplied as bytes');
  if (number === 0n) return tlv(0x02, Buffer.from([0]));
  let hex = number.toString(16);
  if (hex.length % 2 === 1) hex = '0' + hex;
  let bytes = Buffer.from(hex, 'hex');
  if ((bytes[0] & 0x80) !== 0) bytes = concatBytes(Buffer.from([0]), bytes);
  return tlv(0x02, bytes);
}

export function booleanDer(value) {
  return tlv(0x01, Buffer.from([value ? 0xff : 0]));
}

export function nullDer() {
  return tlv(0x05, Buffer.alloc(0));
}

export function bitString(payload, unusedBits = 0) {
  return tlv(0x03, concatBytes(Buffer.from([unusedBits]), payload));
}

export function octetString(payload) {
  return tlv(0x04, payload);
}

export function utf8String(value) {
  return tlv(0x0c, Buffer.from(value, 'utf8'));
}

export function printableString(value) {
  return tlv(0x13, Buffer.from(value, 'ascii'));
}

export function ia5String(value) {
  return tlv(0x16, Buffer.from(value, 'ascii'));
}

export function utcTime(value) {
  return tlv(0x17, Buffer.from(value, 'ascii'));
}

export function generalizedTime(value) {
  return tlv(0x18, Buffer.from(value, 'ascii'));
}

export const OIDS = Object.freeze({
  sha256WithRSA: '1.2.840.113549.1.1.11',
  sha384WithRSA: '1.2.840.113549.1.1.12',
  sha512WithRSA: '1.2.840.113549.1.1.13',
  sha1WithRSA: '1.2.840.113549.1.1.5',
  md5WithRSA: '1.2.840.113549.1.1.4',
  md2WithRSA: '1.2.840.113549.1.1.2',
  rsaEncryption: '1.2.840.113549.1.1.1',
  rsassaPss: '1.2.840.113549.1.1.10',
  ecdsaSha256: '1.2.840.10045.4.3.2',
  ecdsaSha1: '1.2.840.10045.4.1',
  dsa: '1.2.840.10040.4.1',
  dsaWithSha1: '1.2.840.10040.4.3',
  ecPublicKey: '1.2.840.10045.2.1',
  p256: '1.2.840.10045.3.1.7',
  p384: '1.3.132.0.34',
  p521: '1.3.132.0.35',
  secp256k1: '1.3.132.0.10',
  ed25519: '1.3.101.112',
  ed448: '1.3.101.113',
  cn: '2.5.4.3',
  basicConstraints: '2.5.29.19',
  subjectAltName: '2.5.29.17',
  keyUsage: '2.5.29.15',
  mgf1: '1.2.840.113549.1.1.8',
  extendedKeyUsage: '2.5.29.37',
  aia: '1.3.6.1.5.5.7.1.1',
  crlDp: '2.5.29.31',
  ocsp: '1.3.6.1.5.5.7.48.1',
  caIssuers: '1.3.6.1.5.5.7.48.2',
  serverAuth: '1.3.6.1.5.5.7.3.1',
  clientAuth: '1.3.6.1.5.5.7.3.2',
  sha256: '2.16.840.1.101.3.4.2.1',
  sha1: '1.3.14.3.2.26'
});

export function algorithmIdentifier(algorithmOid, includeNull = true, parameters = null) {
  if (parameters !== null) return seq(oid(algorithmOid), parameters);
  return includeNull ? seq(oid(algorithmOid), nullDer()) : seq(oid(algorithmOid));
}

export function name(commonName) {
  return seq(setOf(seq(oid(OIDS.cn), utf8String(commonName))));
}

export function rsaModulus(bits) {
  const length = Math.ceil(bits / 8);
  const bytes = Buffer.alloc(length);
  const topBits = bits % 8 === 0 ? 8 : bits % 8;
  bytes[0] = 1 << (topBits - 1);
  for (let index = 1; index < length; index += 1) bytes[index] = (index * 37 + 11) % 251;
  bytes[length - 1] |= 1;
  return bytes;
}

export function rsaSpki(bits = 2048, exponent = 65537) {
  const modulus = rsaModulus(bits);
  const positiveModulus = (modulus[0] & 0x80) === 0 ? modulus : concatBytes(Buffer.from([0]), modulus);
  const key = seq(integerBytes(positiveModulus), integer(exponent));
  return seq(algorithmIdentifier(OIDS.rsaEncryption, true), bitString(key));
}

export function ecSpki(curveOid = OIDS.p256, firstByte = 0x04) {
  const bits = curveOid === OIDS.p256 ? 256 : curveOid === OIDS.p384 ? 384 : curveOid === OIDS.p521 ? 521 : 256;
  const coordinateBytes = Math.ceil(bits / 8);
  const point = Buffer.alloc(1 + coordinateBytes * 2);
  point[0] = firstByte;
  for (let index = 1; index < point.length; index += 1) point[index] = (index * 19 + 7) % 256;
  return seq(seq(oid(OIDS.ecPublicKey), oid(curveOid)), bitString(point));
}

export function explicitEcSpki() {
  return seq(seq(oid(OIDS.ecPublicKey), seq(integer(1), integer(2))), bitString(Buffer.alloc(65, 7)));
}

export function edwardsSpki(kind = 'ed25519') {
  const algorithmOid = kind === 'ed448' ? OIDS.ed448 : OIDS.ed25519;
  const size = kind === 'ed448' ? 57 : 32;
  const key = Buffer.alloc(size);
  for (let index = 0; index < size; index += 1) key[index] = (index * 13 + 5) % 256;
  return seq(seq(oid(algorithmOid)), bitString(key));
}

export function dsaSpki() {
  return seq(algorithmIdentifier(OIDS.dsa, true), bitString(Buffer.alloc(64, 9)));
}

export function extension(extensionOid, critical, valueDer, includeCritical = false) {
  const parts = [oid(extensionOid)];
  if (critical || includeCritical) parts.push(booleanDer(critical));
  parts.push(octetString(valueDer));
  return seq(...parts);
}

export function basicConstraintsExtension(ca, pathLen = null, critical = true) {
  const children = [];
  if (ca) children.push(booleanDer(true));
  if (pathLen !== null) children.push(typeof pathLen === 'object' ? integerBytes(pathLen) : integer(pathLen));
  return extension(OIDS.basicConstraints, critical, seq(...children));
}

export function sanExtension(entries, critical = false) {
  const names = entries.map((entry) => {
    if (entry.type === 'dns') return context(2, Buffer.from(entry.value, 'ascii'), false);
    if (entry.type === 'ip') return context(7, Buffer.from(entry.bytes), false);
    if (entry.type === 'uri') return context(6, Buffer.from(entry.value, 'ascii'), false);
    if (entry.type === 'email') return context(1, Buffer.from(entry.value, 'ascii'), false);
    throw new Error('unknown test SAN type');
  });
  return extension(OIDS.subjectAltName, critical, seq(...names));
}

export function aiaExtension(urls) {
  const descriptions = urls.map((url, index) => seq(
    oid(index % 2 === 0 ? OIDS.ocsp : OIDS.caIssuers),
    context(6, Buffer.from(url, 'ascii'), false)
  ));
  return extension(OIDS.aia, false, seq(...descriptions));
}

export function crlDpExtension(urls) {
  const points = urls.map((url) => seq(
    context(0, context(0, context(6, Buffer.from(url, 'ascii'), false), true), true)
  ));
  return extension(OIDS.crlDp, false, seq(...points));
}

export function keyUsageExtension(byte, unusedBits, critical = true) {
  return extension(OIDS.keyUsage, critical, bitString(Buffer.from([byte]), unusedBits));
}

export function ekuExtension(usages = [OIDS.serverAuth]) {
  return extension(OIDS.extendedKeyUsage, false, seq(...usages.map((usage) => oid(usage))));
}

export const DEFAULT_NOW = '2025-06-01T00:00:00Z';

export function buildCertificate(options = {}) {
  const version = options.version === undefined ? 3 : options.version;
  const signatureOid = options.signatureOid || OIDS.sha256WithRSA;
  const outerSignatureOid = options.outerSignatureOid || signatureOid;
  const signatureIncludeNull = options.signatureIncludeNull !== false;
  const signatureParameters = options.signatureParameters || null;
  const outerSignatureIncludeNull = options.outerSignatureIncludeNull === undefined ? signatureIncludeNull : options.outerSignatureIncludeNull;
  const outerSignatureParameters = options.outerSignatureParameters === undefined ? signatureParameters : options.outerSignatureParameters;
  const subject = options.subject || 'www.example.com';
  const issuer = options.issuer || 'Example Root CA';
  const notBefore = options.notBefore || '250101000000Z';
  const notAfter = options.notAfter || '260101000000Z';
  const spki = options.spki || rsaSpki(options.rsaBits || 2048, options.rsaExponent || 65537);
  const serial = options.serial === undefined ? 1 : options.serial;
  let extensions = options.extensions;
  if (extensions === undefined) {
    extensions = [
      basicConstraintsExtension(false, null, false),
      sanExtension([{ type: 'dns', value: subject.startsWith('*.') ? subject : subject }])
    ];
  }
  const tbsChildren = [];
  if (version !== 1) tbsChildren.push(context(0, integer(version - 1), true));
  tbsChildren.push(
    integer(serial),
    algorithmIdentifier(signatureOid, signatureIncludeNull, signatureParameters),
    name(issuer),
    seq(utcTime(notBefore), utcTime(notAfter)),
    name(subject),
    spki
  );
  if (extensions !== null) {
    tbsChildren.push(context(3, seq(...extensions), true));
  }
  const tbs = seq(...tbsChildren);
  const signature = Buffer.alloc(32);
  for (let index = 0; index < signature.length; index += 1) signature[index] = (index * 29 + 3) % 256;
  return seq(
    tbs,
    algorithmIdentifier(outerSignatureOid, outerSignatureIncludeNull, outerSignatureParameters),
    bitString(options.signatureBytes || signature)
  );
}

export function pemBlock(label, der, lineWidth = 64) {
  const base64 = Buffer.from(der).toString('base64');
  const lines = [];
  for (let index = 0; index < base64.length; index += lineWidth) lines.push(base64.slice(index, index + lineWidth));
  return '-----BEGIN ' + label + '-----\n' + lines.join('\n') + '\n-----END ' + label + '-----\n';
}

export function certificatePem(options = {}) {
  return pemBlock('CERTIFICATE', buildCertificate(options));
}

export function buildChain(options = {}) {
  const nowOptions = {
    notBefore: options.notBefore || '250101000000Z',
    notAfter: options.notAfter || '260101000000Z'
  };
  const rootExtensions = [basicConstraintsExtension(true, options.rootPathLen === undefined ? 1 : options.rootPathLen, true), keyUsageExtension(0x06, 1, true)];
  const intermediateExtensions = [basicConstraintsExtension(true, options.intermediatePathLen === undefined ? 0 : options.intermediatePathLen, true), keyUsageExtension(0x06, 1, true)];
  const leafExtensions = [
    basicConstraintsExtension(false, null, false),
    sanExtension([{ type: 'dns', value: options.leafDns || 'www.example.com' }]),
    ...(options.leafEku === false ? [] : [ekuExtension([OIDS.serverAuth, OIDS.clientAuth])])
  ];
  const root = buildCertificate({
    ...nowOptions,
    subject: 'Example Root CA',
    issuer: 'Example Root CA',
    serial: 101,
    extensions: rootExtensions
  });
  const intermediate = buildCertificate({
    ...nowOptions,
    subject: 'Example Intermediate CA',
    issuer: 'Example Root CA',
    serial: 102,
    extensions: intermediateExtensions
  });
  const leaf = buildCertificate({
    ...nowOptions,
    subject: options.leafDns || 'www.example.com',
    issuer: 'Example Intermediate CA',
    serial: 103,
    extensions: leafExtensions
  });
  return {
    leaf,
    intermediate,
    root,
    leafPem: pemBlock('CERTIFICATE', leaf),
    intermediatePem: pemBlock('CERTIFICATE', intermediate),
    rootPem: pemBlock('CERTIFICATE', root),
    pemChain: [leaf, intermediate, root].map((cert) => pemBlock('CERTIFICATE', cert))
  };
}
