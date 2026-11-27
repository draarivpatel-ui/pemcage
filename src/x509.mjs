/* X.509 certificate structure decoding and security policy enforcement. */

import { createHash } from 'node:crypto';
import { TextDecoder } from 'node:util';
import { CODE, PEMCAGE_SEVERITY, PemCageError } from './errors.mjs';
import { decodeOidBytes, parseDerBytes, scanDerInternal } from './der.mjs';
import { classifyIpAddress, isCloudMetadataIpv4, isInternalHostname, normalizeUrlHostname } from './network.mjs';
import { scanPemInternal } from './pem.mjs';
import { createPemPolicy, PEMCAGE_POLICY_KEYS, resolvePolicy } from './policy.mjs';
import {
  bytesFromInput,
  deepFreeze,
  errorToFinding,
  finishAudit,
  hasErrorFinding,
  hexLower,
  makeFinding,
  normalizeNow,
  validateOptionsObject
} from './util.mjs';

const CERTIFICATE_OPTION_KEYS = Object.freeze(['policy', 'now', ...PEMCAGE_POLICY_KEYS]);
const DAY_MS = 86400000;

const OID = Object.freeze({
  BASIC_CONSTRAINTS: '2.5.29.19',
  SUBJECT_ALT_NAME: '2.5.29.17',
  AUTHORITY_INFO_ACCESS: '1.3.6.1.5.5.7.1.1',
  CRL_DISTRIBUTION_POINTS: '2.5.29.31',
  KEY_USAGE: '2.5.29.15',
  EXTENDED_KEY_USAGE: '2.5.29.37',
  EKU_SERVER_AUTH: '1.3.6.1.5.5.7.3.1',
  EKU_CLIENT_AUTH: '1.3.6.1.5.5.7.3.2',
  SHA1: '1.3.14.3.2.26',
  MGF1: '1.2.840.113549.1.1.8',
  SHA256: '2.16.840.1.101.3.4.2.1',
  SHA384: '2.16.840.1.101.3.4.2.2',
  SHA512: '2.16.840.1.101.3.4.2.3'
});

const PROCESSED_CRITICAL_EXTENSION_OIDS = new Set([
  OID.BASIC_CONSTRAINTS,
  OID.SUBJECT_ALT_NAME,
  OID.AUTHORITY_INFO_ACCESS,
  OID.CRL_DISTRIBUTION_POINTS,
  OID.KEY_USAGE,
  OID.EXTENDED_KEY_USAGE
]);

const SIGNATURE_ALGORITHMS = Object.freeze({
  '1.2.840.113549.1.1.2': { name: 'md2WithRSAEncryption', secure: false, family: 'rsa' },
  '1.2.840.113549.1.1.4': { name: 'md5WithRSAEncryption', secure: false, family: 'rsa' },
  '1.2.840.113549.1.1.5': { name: 'sha1WithRSAEncryption', secure: false, family: 'rsa' },
  '1.2.840.113549.1.1.11': { name: 'sha256WithRSAEncryption', secure: true, family: 'rsa' },
  '1.2.840.113549.1.1.12': { name: 'sha384WithRSAEncryption', secure: true, family: 'rsa' },
  '1.2.840.113549.1.1.13': { name: 'sha512WithRSAEncryption', secure: true, family: 'rsa' },
  '1.2.840.113549.1.1.10': { name: 'rsassaPss', secure: true, family: 'rsa-pss' },
  '1.2.840.10045.4.1': { name: 'ecdsa-with-SHA1', secure: false, family: 'ecdsa' },
  '1.2.840.10045.4.3.2': { name: 'ecdsa-with-SHA256', secure: true, family: 'ecdsa' },
  '1.2.840.10045.4.3.3': { name: 'ecdsa-with-SHA384', secure: true, family: 'ecdsa' },
  '1.2.840.10045.4.3.4': { name: 'ecdsa-with-SHA512', secure: true, family: 'ecdsa' },
  '1.2.840.10040.4.3': { name: 'dsaWithSHA1', secure: false, family: 'dsa' },
  '2.16.840.1.101.3.4.3.2': { name: 'dsaWithSHA256', secure: false, family: 'dsa' },
  '1.3.101.112': { name: 'Ed25519', secure: true, family: 'eddsa' },
  '1.3.101.113': { name: 'Ed448', secure: true, family: 'eddsa' }
});

const PUBLIC_KEY_ALGORITHMS = Object.freeze({
  '1.2.840.113549.1.1.1': 'rsaEncryption',
  '1.2.840.10040.4.1': 'dsa',
  '1.2.840.10045.2.1': 'ecPublicKey',
  '1.3.101.112': 'Ed25519',
  '1.3.101.113': 'Ed448'
});

const EC_CURVES = Object.freeze({
  '1.2.840.10045.3.1.7': { name: 'P-256', bits: 256 },
  '1.3.132.0.34': { name: 'P-384', bits: 384 },
  '1.3.132.0.35': { name: 'P-521', bits: 521 }
});

const ATTRIBUTE_NAMES = Object.freeze({
  '2.5.4.3': 'CN',
  '2.5.4.4': 'SN',
  '2.5.4.5': 'serialNumber',
  '2.5.4.6': 'C',
  '2.5.4.7': 'L',
  '2.5.4.8': 'ST',
  '2.5.4.10': 'O',
  '2.5.4.11': 'OU'
});

const BROAD_PUBLIC_SUFFIXES = new Set([
  'com', 'net', 'org', 'edu', 'gov', 'mil', 'int', 'io', 'dev', 'app', 'ai', 'co',
  'uk', 'co.uk', 'org.uk', 'ac.uk', 'gov.uk',
  'au', 'com.au', 'net.au', 'org.au',
  'jp', 'co.jp', 'or.jp', 'ne.jp',
  'cn', 'com.cn', 'net.cn', 'org.cn',
  'br', 'com.br', 'in', 'co.in', 'mx', 'com.mx', 'sg', 'com.sg',
  'de', 'fr', 'nl', 'ca', 'us', 'nz', 'co.nz'
]);

function structureError(message, node, code = CODE.X509_STRUCTURE_INVALID) {
  throw new PemCageError(code, message, { offset: node && node.headerOffset });
}

function expectUniversal(node, tagNumber, constructed, description) {
  if (!node || node.tagClass !== 'universal' || node.tagNumber !== tagNumber || node.constructed !== constructed) {
    structureError('X.509 ' + description + ' has an invalid ASN.1 type', node);
  }
}

function expectSequence(node, description) {
  expectUniversal(node, 16, true, description);
}

function unsignedInteger(node, description) {
  expectUniversal(node, 2, false, description);
  if (node.value.length === 0 || (node.value[0] & 0x80) !== 0) {
    structureError('X.509 ' + description + ' must be a positive INTEGER', node);
  }
  return BigInt('0x' + (node.value.length === 0 ? '0' : hexLower(node.value)));
}

function signedInteger(node, description) {
  expectUniversal(node, 2, false, description);
  if (node.value.length === 0) structureError('X.509 ' + description + ' INTEGER is empty', node);
  const unsigned = BigInt('0x' + hexLower(node.value));
  if ((node.value[0] & 0x80) === 0) return unsigned;
  return unsigned - (1n << BigInt(node.value.length * 8));
}

function integerNumber(node, description) {
  const value = unsignedInteger(node, description);
  if (value > BigInt(Number.MAX_SAFE_INTEGER)) structureError('X.509 ' + description + ' INTEGER is too large', node);
  return Number(value);
}

function asciiFromNode(node, description) {
  for (const byte of node.value) {
    if (byte < 0x20 || byte > 0x7e) structureError('X.509 ' + description + ' contains non-printable ASCII', node);
  }
  return Buffer.from(node.value).toString('ascii');
}

function decodeDirectoryString(node) {
  if (node.tagClass !== 'universal' || node.constructed) return null;
  if (node.tagNumber === 12) return Buffer.from(node.value).toString('utf8');
  if (node.tagNumber === 19 || node.tagNumber === 22) return Buffer.from(node.value).toString('latin1');
  if (node.tagNumber === 20) return Buffer.from(node.value).toString('latin1');
  if (node.tagNumber === 30) {
    if (node.value.length % 2 !== 0) return null;
    let output = '';
    for (let index = 0; index < node.value.length; index += 2) {
      output += String.fromCharCode((node.value[index] << 8) | node.value[index + 1]);
    }
    return output;
  }
  return null;
}

function hasUnsafeNameCharacters(text) {
  for (const character of text) {
    const codePoint = character.codePointAt(0);
    if (codePoint >= 0xd800 && codePoint <= 0xdfff) return true;
    if (codePoint <= 0x1f || (codePoint >= 0x7f && codePoint <= 0x9f)) return true;
    if (codePoint === 0x00ad || (codePoint >= 0x200b && codePoint <= 0x200f) || (codePoint >= 0x202a && codePoint <= 0x202e) || (codePoint >= 0x2066 && codePoint <= 0x2069) || codePoint === 0xfeff) return true;
  }
  return false;
}

function decodeName(node) {
  expectSequence(node, 'Name');
  const parts = [];
  for (const rdn of node.children) {
    expectUniversal(rdn, 17, true, 'RelativeDistinguishedName');
    for (const attribute of rdn.children) {
      expectSequence(attribute, 'AttributeTypeAndValue');
      if (attribute.children.length !== 2) structureError('X.509 AttributeTypeAndValue must have two elements', attribute);
      expectUniversal(attribute.children[0], 6, false, 'attribute type');
      const oid = decodeOidBytes(attribute.children[0].value);
      const text = decodeDirectoryString(attribute.children[1]);
      if (oid === null || text === null) structureError('X.509 name attribute is malformed', attribute);
      if (hasUnsafeNameCharacters(text)) {
        structureError('X.509 name attribute contains control, surrogate, or bidirectional characters', attribute.children[1], CODE.X509_NAME_INVALID);
      }
      const shortName = ATTRIBUTE_NAMES[oid] || oid;
      parts.push(shortName + '=' + text);
    }
  }
  return {
    text: parts.join(', '),
    key: hexLower(node.value)
  };
}

function parseTimeNode(node) {
  if (!node || node.tagClass !== 'universal' || node.constructed || (node.tagNumber !== 23 && node.tagNumber !== 24)) {
    structureError('X.509 validity time must be UTCTime or GeneralizedTime', node, CODE.X509_TIME_INVALID);
  }
  const text = Buffer.from(node.value).toString('ascii');
  let year;
  let rest;
  if (node.tagNumber === 23) {
    const shortYear = Number(text.slice(0, 2));
    year = shortYear >= 50 ? 1900 + shortYear : 2000 + shortYear;
    rest = text.slice(2, 12);
  } else {
    year = Number(text.slice(0, 4));
    rest = text.slice(4, 14);
  }
  const month = Number(rest.slice(0, 2));
  const day = Number(rest.slice(2, 4));
  const hour = Number(rest.slice(4, 6));
  const minute = Number(rest.slice(6, 8));
  const second = Number(rest.slice(8, 10));
  const time = Date.UTC(year, month - 1, day, hour, minute, second);
  const check = new Date(time);
  if (
    check.getUTCFullYear() !== year ||
    check.getUTCMonth() !== month - 1 ||
    check.getUTCDate() !== day ||
    check.getUTCHours() !== hour ||
    check.getUTCMinutes() !== minute ||
    check.getUTCSeconds() !== second
  ) {
    structureError('X.509 validity time contains an impossible calendar value', node, CODE.X509_TIME_INVALID);
  }
  return { time, iso: check.toISOString() };
}

function decodeAlgorithmIdentifier(node, description) {
  expectSequence(node, description);
  if (node.children.length < 1 || node.children.length > 2) {
    structureError('X.509 ' + description + ' must contain an algorithm OID and optional parameters', node);
  }
  expectUniversal(node.children[0], 6, false, description + ' algorithm');
  const oid = decodeOidBytes(node.children[0].value);
  if (oid === null) structureError('X.509 ' + description + ' algorithm OID is malformed', node);
  return {
    oid,
    params: node.children.length === 2 ? node.children[1] : null,
    node
  };
}

function bitStringPayload(node, description) {
  expectUniversal(node, 3, false, description);
  if (node.value.length === 0) structureError('X.509 ' + description + ' BIT STRING is empty', node);
  if (node.value[0] !== 0) structureError('X.509 ' + description + ' BIT STRING must have zero unused bits', node);
  return Buffer.from(node.value.subarray(1));
}

function decodeBasicConstraints(node) {
  expectSequence(node, 'BasicConstraints');
  if (node.children.length > 2) structureError('BasicConstraints has too many fields', node, CODE.X509_BASIC_CONSTRAINTS_INVALID);
  let ca = false;
  let pathLen = null;
  if (node.children.length >= 1) {
    expectUniversal(node.children[0], 1, false, 'BasicConstraints cA');
    ca = node.children[0].value[0] === 0xff;
    if (!ca) structureError('BasicConstraints encodes the default cA value false', node.children[0], CODE.X509_BASIC_CONSTRAINTS_INVALID);
  }
  if (node.children.length === 2) {
    pathLen = signedInteger(node.children[1], 'pathLenConstraint');
  }
  return { ca, pathLen };
}

function decodeGeneralNames(node) {
  expectSequence(node, 'GeneralNames');
  if (node.children.length === 0) structureError('GeneralNames must contain at least one name', node, CODE.X509_SAN_INVALID);
  const names = [];
  for (const child of node.children) {
    if (child.tagClass !== 'context' || child.constructed && ![4, 0].includes(child.tagNumber)) {
      structureError('GeneralName uses an invalid ASN.1 form', child, CODE.X509_SAN_INVALID);
    }
    if (child.tagNumber === 2 && !child.constructed) {
      names.push({ type: 'dns', value: asciiFromNode(child, 'dNSName') });
    } else if (child.tagNumber === 7 && !child.constructed) {
      if (child.value.length !== 4 && child.value.length !== 16) {
        structureError('iPAddress SAN must be four or sixteen bytes', child, CODE.X509_SAN_INVALID);
      }
      names.push({ type: 'ip', bytes: Buffer.from(child.value) });
    } else if (child.tagNumber === 6 && !child.constructed) {
      names.push({ type: 'uri', value: asciiFromNode(child, 'uniformResourceIdentifier') });
    } else if (child.tagNumber === 1 && !child.constructed) {
      names.push({ type: 'email', value: asciiFromNode(child, 'rfc822Name') });
    } else {
      names.push({ type: 'other', tagNumber: child.tagNumber });
    }
  }
  return names;
}

function decodeAuthorityInfoAccess(node) {
  expectSequence(node, 'AuthorityInfoAccess');
  const urls = [];
  for (const access of node.children) {
    expectSequence(access, 'AccessDescription');
    if (access.children.length !== 2) structureError('AccessDescription must have two fields', access, CODE.X509_EXTENSION_INVALID);
    expectUniversal(access.children[0], 6, false, 'accessMethod');
    const location = access.children[1];
    if (location.tagClass === 'context' && location.tagNumber === 6 && !location.constructed) {
      urls.push(asciiFromNode(location, 'authority information access URI'));
    }
  }
  return urls;
}

function collectContextUrls(node, output) {
  const stack = [node];
  while (stack.length > 0) {
    const current = stack.pop();
    if (current.tagClass === 'context' && current.tagNumber === 6 && !current.constructed) {
      try {
        output.push(asciiFromNode(current, 'CRL distribution point URI'));
      } catch {
        output.push('');
      }
    }
    for (let index = current.children.length - 1; index >= 0; index -= 1) stack.push(current.children[index]);
  }
}

function decodeEku(node) {
  expectSequence(node, 'ExtendedKeyUsage');
  const usages = [];
  for (const child of node.children) {
    expectUniversal(child, 6, false, 'extended key usage');
    const oid = decodeOidBytes(child.value);
    if (oid === null) structureError('extended key usage OID is malformed', child, CODE.X509_EXTENSION_INVALID);
    usages.push(oid);
  }
  return usages;
}

function decodeKeyUsage(node) {
  expectUniversal(node, 3, false, 'KeyUsage');
  if (node.value.length < 2) structureError('KeyUsage must contain at least one bit', node, CODE.X509_KEY_USAGE_INVALID);
  const unused = node.value[0];
  if (unused > 7) structureError('KeyUsage BIT STRING has an invalid unused-bit count', node, CODE.X509_KEY_USAGE_INVALID);
  const totalBits = (node.value.length - 1) * 8 - unused;
  const names = [
    'digitalSignature',
    'nonRepudiation',
    'keyEncipherment',
    'dataEncipherment',
    'keyAgreement',
    'keyCertSign',
    'crlSign',
    'encipherOnly',
    'decipherOnly'
  ];
  const usage = {};
  let anyRecognized = false;
  for (let bit = 0; bit < names.length; bit += 1) {
    let enabled = false;
    if (bit < totalBits) {
      const byte = node.value[1 + Math.floor(bit / 8)];
      enabled = (byte & (0x80 >> (bit % 8))) !== 0;
    }
    usage[names[bit]] = enabled;
    if (enabled) anyRecognized = true;
  }
  if (!anyRecognized) structureError('KeyUsage does not enable any recognized key usage bit', node, CODE.X509_KEY_USAGE_INVALID);
  return usage;
}

function decodeExtension(node, policy) {
  expectSequence(node, 'Extension');
  if (node.children.length < 2 || node.children.length > 3) {
    structureError('X.509 extension must contain an OID, optional critical flag, and value', node, CODE.X509_EXTENSION_INVALID);
  }
  expectUniversal(node.children[0], 6, false, 'extension OID');
  const oid = decodeOidBytes(node.children[0].value);
  if (oid === null) structureError('X.509 extension OID is malformed', node, CODE.X509_EXTENSION_INVALID);
  let critical = false;
  let valueIndex = 1;
  if (node.children.length === 3) {
    expectUniversal(node.children[1], 1, false, 'extension critical flag');
    critical = node.children[1].value[0] === 0xff;
    if (!critical) structureError('X.509 extension encodes the default critical value false', node.children[1], CODE.X509_EXTENSION_INVALID);
    valueIndex = 2;
  }
  expectUniversal(node.children[valueIndex], 4, false, 'extension value');
  const encodedValue = node.children[valueIndex].value;
  let valueNode;
  try {
    valueNode = parseDerBytes(encodedValue, policy).root;
  } catch {
    structureError('X.509 extension value is not valid strict DER', node.children[valueIndex], CODE.X509_EXTENSION_INVALID);
  }
  const extension = { oid, critical, valueNode };
  try {
    if (oid === OID.BASIC_CONSTRAINTS) extension.basicConstraints = decodeBasicConstraints(valueNode);
    if (oid === OID.SUBJECT_ALT_NAME) extension.subjectAltNames = decodeGeneralNames(valueNode);
    if (oid === OID.AUTHORITY_INFO_ACCESS) extension.authorityInfoAccessUrls = decodeAuthorityInfoAccess(valueNode);
    if (oid === OID.CRL_DISTRIBUTION_POINTS) {
      const urls = [];
      collectContextUrls(valueNode, urls);
      extension.crlDistributionPointUrls = urls;
    }
    if (oid === OID.EXTENDED_KEY_USAGE) extension.extendedKeyUsages = decodeEku(valueNode);
    if (oid === OID.KEY_USAGE) extension.keyUsage = decodeKeyUsage(valueNode);
  } catch (error) {
    if (error instanceof PemCageError) throw error;
    structureError('X.509 extension could not be decoded', node, CODE.X509_EXTENSION_INVALID);
  }
  return extension;
}

function decodeExtensions(node, policy) {
  if (node.tagClass !== 'context' || node.tagNumber !== 3 || !node.constructed) {
    structureError('X.509 extensions must use context-specific constructed tag 3', node);
  }
  if (node.children.length !== 1) structureError('X.509 extensions wrapper must contain one SEQUENCE', node);
  const sequence = node.children[0];
  expectSequence(sequence, 'Extensions');
  const extensions = [];
  for (const child of sequence.children) extensions.push(decodeExtension(child, policy));
  return extensions;
}

export function decodeCertificateStructure(root, policy) {
  expectSequence(root, 'Certificate');
  if (root.children.length !== 3) structureError('X.509 Certificate must contain exactly three fields', root);
  const [tbs, outerSignatureNode, signatureValueNode] = root.children;
  expectSequence(tbs, 'TBSCertificate');
  const outerSignature = decodeAlgorithmIdentifier(outerSignatureNode, 'signatureAlgorithm');
  const signatureValue = bitStringPayload(signatureValueNode, 'signatureValue');

  let index = 0;
  let version = 1;
  if (tbs.children[index] && tbs.children[index].tagClass === 'context' && tbs.children[index].tagNumber === 0) {
    const wrapper = tbs.children[index];
    if (!wrapper.constructed || wrapper.children.length !== 1) structureError('X.509 version wrapper is malformed', wrapper, CODE.X509_VERSION_INVALID);
    const versionValue = integerNumber(wrapper.children[0], 'version');
    if (![0, 1, 2].includes(versionValue)) structureError('X.509 version must be v1, v2, or v3', wrapper, CODE.X509_VERSION_INVALID);
    version = versionValue + 1;
    index += 1;
  }
  if (tbs.children.length < index + 6) structureError('X.509 TBSCertificate is missing required fields', tbs);
  const serialNode = tbs.children[index];
  const serial = unsignedInteger(serialNode, 'serialNumber');
  if (serial === 0n) structureError('X.509 serial number must be positive', serialNode);
  index += 1;
  const tbsSignature = decodeAlgorithmIdentifier(tbs.children[index], 'tbs signature');
  index += 1;
  const issuer = decodeName(tbs.children[index]);
  index += 1;
  const validityNode = tbs.children[index];
  expectSequence(validityNode, 'validity');
  if (validityNode.children.length !== 2) structureError('X.509 validity must contain notBefore and notAfter', validityNode);
  const notBefore = parseTimeNode(validityNode.children[0]);
  const notAfter = parseTimeNode(validityNode.children[1]);
  index += 1;
  const subject = decodeName(tbs.children[index]);
  index += 1;
  const spkiNode = tbs.children[index];
  expectSequence(spkiNode, 'subjectPublicKeyInfo');
  if (spkiNode.children.length !== 2) structureError('X.509 subjectPublicKeyInfo must contain algorithm and key', spkiNode, CODE.X509_PUBLIC_KEY_INVALID);
  const spkiAlgorithm = decodeAlgorithmIdentifier(spkiNode.children[0], 'subject public key algorithm');
  const publicKeyBits = bitStringPayload(spkiNode.children[1], 'subjectPublicKey');
  index += 1;

  while (index < tbs.children.length && tbs.children[index].tagClass === 'context' && (tbs.children[index].tagNumber === 1 || tbs.children[index].tagNumber === 2)) {
    index += 1;
  }
  let extensions = [];
  if (index < tbs.children.length && tbs.children[index].tagClass === 'context' && tbs.children[index].tagNumber === 3) {
    extensions = decodeExtensions(tbs.children[index], policy);
    index += 1;
  }
  if (index !== tbs.children.length) structureError('X.509 TBSCertificate contains trailing or unknown fields', tbs.children[index]);

  return {
    version,
    serial,
    serialHex: serial.toString(16),
    tbsSignature,
    outerSignature,
    issuer,
    subject,
    notBefore,
    notAfter,
    spkiAlgorithm,
    publicKeyBits,
    extensions,
    signatureValue,
    issuerKey: issuer.key,
    subjectKey: subject.key,
    selfIssued: issuer.key === subject.key
  };
}

function add(findings, code, message, field, severity = PEMCAGE_SEVERITY.ERROR, offset = undefined) {
  findings.push(makeFinding(code, message, field, severity, offset));
}

function collectOidStrings(node, output) {
  const stack = [node];
  while (stack.length > 0) {
    const current = stack.pop();
    if (current.tagClass === 'universal' && current.tagNumber === 6 && !current.constructed) {
      const oid = decodeOidBytes(current.value);
      if (oid !== null) output.push(oid);
    }
    for (let index = current.children.length - 1; index >= 0; index -= 1) stack.push(current.children[index]);
  }
}

function looseAlgorithmIdentifier(node) {
  if (!node || node.tagClass !== 'universal' || node.tagNumber !== 16 || !node.constructed) return null;
  if (node.children.length < 1 || node.children.length > 2) return null;
  const first = node.children[0];
  if (!first || first.tagClass !== 'universal' || first.tagNumber !== 6 || first.constructed) return null;
  const oid = decodeOidBytes(first.value);
  if (oid === null) return null;
  return {
    oid,
    params: node.children.length === 2 ? node.children[1] : null
  };
}

function explicitWrapperAlgorithm(node) {
  if (!node || node.tagClass !== 'context' || !node.constructed || node.children.length !== 1) return null;
  return looseAlgorithmIdentifier(node.children[0]);
}

function pssDigestFromAlgorithm(node) {
  const algorithm = looseAlgorithmIdentifier(node);
  if (algorithm === null) return null;
  if (![OID.SHA256, OID.SHA384, OID.SHA512].includes(algorithm.oid)) return null;
  if (algorithm.params !== null && !(algorithm.params.tagClass === 'universal' && algorithm.params.tagNumber === 5 && algorithm.params.length === 0)) return null;
  return algorithm.oid;
}

function unsignedIntegerBytesAreValidNegativeFree(node) {
  return node && node.tagClass === 'universal' && node.tagNumber === 2 && !node.constructed && node.value.length > 0 && (node.value[0] & 0x80) === 0;
}

function analyzePssParameters(params) {
  if (params === null) return { malformed: false, insecureSha1: true };
  if (params.tagClass !== 'universal' || params.tagNumber !== 16 || !params.constructed) return { malformed: true, insecureSha1: false };
  const fields = new Map();
  let previousTag = -1;
  for (const child of params.children) {
    if (child.tagClass !== 'context' || !child.constructed || child.tagNumber > 3 || fields.has(child.tagNumber) || child.tagNumber <= previousTag) {
      return { malformed: true, insecureSha1: false };
    }
    previousTag = child.tagNumber;
    fields.set(child.tagNumber, child);
  }
  for (const tag of [2, 3]) {
    if (fields.has(tag) && fields.get(tag).children.length !== 1) return { malformed: true, insecureSha1: false };
  }
  if (fields.has(2) && !unsignedIntegerBytesAreValidNegativeFree(fields.get(2).children[0])) {
    return { malformed: true, insecureSha1: false };
  }
  if (fields.has(3)) {
    const trailer = fields.get(3).children[0];
    if (!unsignedIntegerBytesAreValidNegativeFree(trailer) || trailer.value.length !== 1 || trailer.value[0] !== 1) {
      return { malformed: true, insecureSha1: false };
    }
  }
  const hashField = fields.get(0);
  const mgfField = fields.get(1);
  if (!hashField || !mgfField) return { malformed: false, insecureSha1: true };
  const hashAlgorithm = explicitWrapperAlgorithm(hashField);
  if (hashAlgorithm === null || hashAlgorithm.params !== null && !(hashAlgorithm.params.tagClass === 'universal' && hashAlgorithm.params.tagNumber === 5 && hashAlgorithm.params.length === 0)) {
    return { malformed: true, insecureSha1: false };
  }
  if (![OID.SHA256, OID.SHA384, OID.SHA512].includes(hashAlgorithm.oid)) {
    return { malformed: false, insecureSha1: true };
  }
  const mgfAlgorithm = explicitWrapperAlgorithm(mgfField);
  if (mgfAlgorithm === null || mgfAlgorithm.oid !== OID.MGF1 || mgfAlgorithm.params === null) {
    return { malformed: true, insecureSha1: false };
  }
  const mgfDigest = pssDigestFromAlgorithm(mgfAlgorithm.params);
  if (mgfDigest === null || mgfDigest !== hashAlgorithm.oid) {
    return { malformed: true, insecureSha1: false };
  }
  return { malformed: false, insecureSha1: false };
}

function auditSignatureAlgorithm(cert, findings) {
  if (cert.tbsSignature.oid !== cert.outerSignature.oid || hexLower(cert.tbsSignature.node.value) !== hexLower(cert.outerSignature.node.value)) {
    add(findings, CODE.X509_SIGNATURE_ALGORITHM_MISMATCH, 'inner and outer signature algorithm encodings differ', 'certificate.signatureAlgorithm', PEMCAGE_SEVERITY.CRITICAL);
  }
  const metadata = SIGNATURE_ALGORITHMS[cert.tbsSignature.oid];
  if (!metadata) {
    add(findings, CODE.X509_ALGORITHM_UNKNOWN, 'certificate uses an unknown signature algorithm OID', 'certificate.signatureAlgorithm', PEMCAGE_SEVERITY.ERROR, cert.tbsSignature.node.headerOffset);
    return null;
  }
  if (!metadata.secure) {
    add(findings, CODE.X509_ALGORITHM_INSECURE, 'certificate uses a broken or obsolete signature algorithm', 'certificate.signatureAlgorithm', PEMCAGE_SEVERITY.CRITICAL, cert.tbsSignature.node.headerOffset);
  }
  const params = cert.tbsSignature.params;
  if (metadata.family === 'rsa-pss') {
    const pss = analyzePssParameters(params);
    if (pss.insecureSha1) {
      add(findings, CODE.X509_ALGORITHM_INSECURE, 'RSASSA-PSS parameters are absent or use SHA-1 defaults', 'certificate.signatureAlgorithm.parameters', PEMCAGE_SEVERITY.CRITICAL);
    }
    if (pss.malformed) {
      add(findings, CODE.X509_ALGORITHM_PARAMETERS_INVALID, 'RSASSA-PSS parameters are malformed or do not bind a strong digest to MGF1', 'certificate.signatureAlgorithm.parameters', PEMCAGE_SEVERITY.ERROR);
    }
  } else if (metadata.family === 'rsa') {
    if (params !== null && !(params.tagClass === 'universal' && params.tagNumber === 5 && params.length === 0)) {
      add(findings, CODE.X509_ALGORITHM_PARAMETERS_INVALID, 'RSA signature algorithm parameters must be NULL or absent', 'certificate.signatureAlgorithm.parameters', PEMCAGE_SEVERITY.ERROR);
    }
  } else if ((metadata.family === 'ecdsa' || metadata.family === 'eddsa') && params !== null) {
    add(findings, CODE.X509_ALGORITHM_PARAMETERS_INVALID, 'signature algorithm parameters must be absent for this algorithm', 'certificate.signatureAlgorithm.parameters', PEMCAGE_SEVERITY.ERROR);
  }
  return metadata;
}

function rsaBitLength(modulusBytes) {
  let index = 0;
  while (index < modulusBytes.length && modulusBytes[index] === 0) index += 1;
  if (index === modulusBytes.length) return 0;
  const first = modulusBytes[index];
  let leadingZeros = 0;
  for (let bit = 7; bit >= 0; bit -= 1) {
    if ((first & (1 << bit)) === 0) leadingZeros += 1;
    else break;
  }
  return (modulusBytes.length - index) * 8 - leadingZeros;
}

function auditPublicKey(cert, policy, findings) {
  const oid = cert.spkiAlgorithm.oid;
  const kind = PUBLIC_KEY_ALGORITHMS[oid];
  if (!kind) {
    add(findings, CODE.X509_PUBLIC_KEY_INVALID, 'certificate uses an unknown public key algorithm OID', 'certificate.subjectPublicKeyInfo.algorithm', PEMCAGE_SEVERITY.ERROR, cert.spkiAlgorithm.node.headerOffset);
    return { algorithm: 'unknown', keyBits: null, curve: null, exponent: null };
  }
  if (kind === 'dsa') {
    add(findings, CODE.X509_DSA_KEY_DENIED, 'DSA public keys are forbidden', 'certificate.subjectPublicKeyInfo', PEMCAGE_SEVERITY.CRITICAL, cert.spkiAlgorithm.node.headerOffset);
    return { algorithm: 'dsa', keyBits: null, curve: null, exponent: null };
  }
  if (kind === 'rsaEncryption') {
    let keyNode;
    try {
      keyNode = parseDerBytes(cert.publicKeyBits, policy).root;
    } catch {
      add(findings, CODE.X509_PUBLIC_KEY_INVALID, 'RSA public key is not strict DER', 'certificate.subjectPublicKeyInfo', PEMCAGE_SEVERITY.ERROR);
      return { algorithm: 'rsaEncryption', keyBits: null, curve: null, exponent: null };
    }
    if (!keyNode || keyNode.tagClass !== 'universal' || keyNode.tagNumber !== 16 || keyNode.children.length !== 2) {
      add(findings, CODE.X509_PUBLIC_KEY_INVALID, 'RSA public key must be a two-field SEQUENCE', 'certificate.subjectPublicKeyInfo', PEMCAGE_SEVERITY.ERROR);
      return { algorithm: 'rsaEncryption', keyBits: null, curve: null, exponent: null };
    }
    let modulus;
    let exponent;
    try {
      modulus = unsignedInteger(keyNode.children[0], 'RSA modulus');
      exponent = unsignedInteger(keyNode.children[1], 'RSA public exponent');
    } catch {
      add(findings, CODE.X509_PUBLIC_KEY_INVALID, 'RSA modulus and exponent must be positive INTEGER values', 'certificate.subjectPublicKeyInfo', PEMCAGE_SEVERITY.ERROR);
      return { algorithm: 'rsaEncryption', keyBits: null, curve: null, exponent: null };
    }
    const keyBits = rsaBitLength(keyNode.children[0].value);
    if (keyBits < policy.minRsaBits) {
      add(findings, CODE.X509_RSA_KEY_TOO_SMALL, 'RSA public key is smaller than the configured minimum', 'certificate.subjectPublicKeyInfo', PEMCAGE_SEVERITY.CRITICAL, keyNode.children[0].headerOffset);
    }
    if (keyBits > policy.maxRsaBits) {
      add(findings, CODE.X509_RSA_KEY_TOO_LARGE, 'RSA public key is large enough to create a verification denial-of-service risk', 'certificate.subjectPublicKeyInfo', PEMCAGE_SEVERITY.ERROR, keyNode.children[0].headerOffset);
    }
    if (exponent < 65537n || exponent % 2n === 0n) {
      add(findings, CODE.X509_RSA_EXPONENT_WEAK, 'RSA public exponent must be odd and at least 65537', 'certificate.subjectPublicKeyInfo.publicExponent', PEMCAGE_SEVERITY.CRITICAL, keyNode.children[1].headerOffset);
    }
    if (modulus === 0n) {
      add(findings, CODE.X509_PUBLIC_KEY_INVALID, 'RSA modulus must not be zero', 'certificate.subjectPublicKeyInfo', PEMCAGE_SEVERITY.ERROR);
    }
    return { algorithm: 'rsaEncryption', keyBits, curve: null, exponent: exponent <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(exponent) : exponent.toString(10) };
  }
  if (kind === 'ecPublicKey') {
    const params = cert.spkiAlgorithm.params;
    if (!params || params.tagClass !== 'universal' || params.tagNumber !== 6) {
      add(findings, CODE.X509_EC_CURVE_DENIED, 'elliptic curve keys must use a named curve OID rather than explicit parameters', 'certificate.subjectPublicKeyInfo.algorithm.parameters', PEMCAGE_SEVERITY.CRITICAL);
      return { algorithm: 'ecPublicKey', keyBits: null, curve: null, exponent: null };
    }
    const curveOid = decodeOidBytes(params.value);
    const curve = curveOid ? EC_CURVES[curveOid] : null;
    if (!curve || !policy.allowedEcCurves.includes(curve.name)) {
      add(findings, CODE.X509_EC_CURVE_DENIED, 'elliptic curve is absent from the policy allowlist', 'certificate.subjectPublicKeyInfo.algorithm.parameters', PEMCAGE_SEVERITY.CRITICAL, params.headerOffset);
      return { algorithm: 'ecPublicKey', keyBits: null, curve: curve ? curve.name : 'unknown', exponent: null };
    }
    const coordinateBytes = Math.ceil(curve.bits / 8);
    if (cert.publicKeyBits.length !== coordinateBytes * 2 + 1 || cert.publicKeyBits[0] !== 0x04) {
      add(findings, CODE.X509_PUBLIC_KEY_INVALID, 'elliptic curve public key point is not a canonical uncompressed point', 'certificate.subjectPublicKeyInfo.subjectPublicKey', PEMCAGE_SEVERITY.ERROR);
    }
    return { algorithm: 'ecPublicKey', keyBits: curve.bits, curve: curve.name, exponent: null };
  }
  const expectedLength = kind === 'Ed25519' ? 32 : 57;
  if (cert.spkiAlgorithm.params !== null) {
    add(findings, CODE.X509_ALGORITHM_PARAMETERS_INVALID, 'EdDSA public key algorithm parameters must be absent', 'certificate.subjectPublicKeyInfo.algorithm.parameters', PEMCAGE_SEVERITY.ERROR);
  }
  if (cert.publicKeyBits.length !== expectedLength) {
    add(findings, CODE.X509_PUBLIC_KEY_INVALID, 'EdDSA public key has an invalid length', 'certificate.subjectPublicKeyInfo.subjectPublicKey', PEMCAGE_SEVERITY.ERROR);
  }
  return { algorithm: kind, keyBits: kind === 'Ed25519' ? 255 : 448, curve: kind, exponent: null };
}

function auditValidity(cert, policy, nowMs, isCa, findings) {
  if (cert.notAfter.time <= cert.notBefore.time) {
    add(findings, CODE.X509_VALIDITY_INVERTED, 'certificate notAfter is not later than notBefore', 'certificate.validity', PEMCAGE_SEVERITY.ERROR);
  }
  const skewMs = policy.clockSkewSeconds * 1000;
  if (nowMs + skewMs < cert.notBefore.time) {
    add(findings, CODE.X509_NOT_YET_VALID, 'certificate is not valid yet at the configured time', 'certificate.validity.notBefore', PEMCAGE_SEVERITY.ERROR);
  }
  if (nowMs - skewMs > cert.notAfter.time) {
    add(findings, CODE.X509_EXPIRED, 'certificate is expired at the configured time', 'certificate.validity.notAfter', PEMCAGE_SEVERITY.ERROR);
  }
  const lifetimeDays = (cert.notAfter.time - cert.notBefore.time) / DAY_MS;
  const limit = isCa ? policy.maxCaValidityDays : policy.maxLeafValidityDays;
  if (lifetimeDays > limit) {
    add(findings, CODE.X509_VALIDITY_TOO_LONG, 'certificate validity lifetime exceeds the configured limit', 'certificate.validity', PEMCAGE_SEVERITY.ERROR);
  }
}

function wildcardIsBroad(domain) {
  const rest = domain.slice(2).toLowerCase();
  return BROAD_PUBLIC_SUFFIXES.has(rest) || !rest.includes('.');
}

function validDnsLabels(domain) {
  if (domain.length === 0 || domain.length > 253) return false;
  const labels = domain.split('.');
  return labels.every((label) => label.length >= 1 && label.length <= 63 && /^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$/u.test(label));
}

function auditSanExtension(cert, policy, findings) {
  const sanExtension = cert.extensions.find((extension) => extension.oid === OID.SUBJECT_ALT_NAME);
  if (!sanExtension) {
    if (policy.requireSan && policy.certificateRole === 'leaf') {
      add(findings, CODE.X509_SAN_REQUIRED, 'TLS leaf certificate is missing SubjectAltName', 'certificate.extensions.subjectAltName', PEMCAGE_SEVERITY.ERROR);
    }
    return [];
  }
  const names = sanExtension.subjectAltNames || [];
  for (const name of names) {
    if (name.type === 'dns') {
      const domain = name.value;
      if (domain.includes('*')) {
        const canonicalWildcard = domain.startsWith('*.') && domain.indexOf('*') === 0 && domain.lastIndexOf('*') === 0;
        if (!canonicalWildcard) {
          add(findings, CODE.X509_SAN_INVALID, 'wildcard SAN is not confined to the complete leftmost label', 'certificate.extensions.subjectAltName', PEMCAGE_SEVERITY.ERROR);
        } else {
          if (!policy.allowWildcardSans) {
            add(findings, CODE.X509_WILDCARD_SAN, 'wildcard SANs are forbidden by the active policy', 'certificate.extensions.subjectAltName', PEMCAGE_SEVERITY.ERROR);
          } else {
            add(findings, CODE.X509_WILDCARD_SAN, 'certificate contains a wildcard SAN', 'certificate.extensions.subjectAltName', PEMCAGE_SEVERITY.WARNING);
          }
          if (wildcardIsBroad(domain)) {
            add(findings, CODE.X509_BROAD_WILDCARD_SAN, 'wildcard SAN covers a public suffix or otherwise overly broad domain', 'certificate.extensions.subjectAltName', PEMCAGE_SEVERITY.CRITICAL);
          }
        }
      }
      const validationDomain = domain.startsWith('*.') ? 'a.' + domain.slice(2) : domain;
      if (!validDnsLabels(validationDomain)) {
        add(findings, CODE.X509_SAN_INVALID, 'DNS SAN is not a syntactically valid DNS name', 'certificate.extensions.subjectAltName', PEMCAGE_SEVERITY.ERROR);
      }
    } else if (name.type === 'ip') {
      const bytes = Array.from(name.bytes);
      const text = bytes.length === 4 ? bytes.join('.') : bytes.map((byte) => byte.toString(16).padStart(2, '0')).join('');
      const classification = bytes.length === 4 ? classifyIpAddress(text) : null;
      if (bytes.length === 4 && isCloudMetadataIpv4(bytes)) {
        add(findings, CODE.X509_METADATA_IP_SAN, 'IP SAN points at cloud instance metadata infrastructure', 'certificate.extensions.subjectAltName', PEMCAGE_SEVERITY.CRITICAL);
      } else if ((classification && classification.internal) || bytes.length === 16) {
        let internalV6 = false;
        if (bytes.length === 16) {
          const hex = text.match(/.{1,4}/gu).join(':');
          const parsed = classifyIpAddress(hex);
          internalV6 = parsed !== null && parsed.internal;
        }
        if ((classification && classification.internal) || internalV6) {
          add(findings, CODE.X509_IP_SAN_DENIED, 'IP SAN points at loopback, private, link-local, or otherwise internal address space', 'certificate.extensions.subjectAltName', PEMCAGE_SEVERITY.ERROR);
        }
      }
    } else if (name.type === 'uri') {
      auditCertificateUrl(name.value, 'certificate.extensions.subjectAltName', findings, policy, CODE.X509_SAN_INVALID);
    }
  }
  return names;
}

function auditCertificateUrl(url, field, findings, policy, ssrfCode) {
  if (typeof url !== 'string' || url.length === 0 || url.length > 2048 || /[\u0000-\u0020\u007f]/u.test(url)) {
    add(findings, ssrfCode, 'certificate URL is empty, too long, or contains control whitespace', field, PEMCAGE_SEVERITY.ERROR);
    return;
  }
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    add(findings, ssrfCode, 'certificate URL is not an absolute URL', field, PEMCAGE_SEVERITY.ERROR);
    return;
  }
  if (parsed.username !== '' || parsed.password !== '') {
    add(findings, ssrfCode, 'certificate URL contains embedded credentials', field, PEMCAGE_SEVERITY.ERROR);
  }
  if (parsed.protocol === 'http:') {
    add(findings, CODE.X509_CLEARTEXT_URL, 'certificate URL uses cleartext HTTP', field, policy.rejectCleartextUrls ? PEMCAGE_SEVERITY.ERROR : PEMCAGE_SEVERITY.WARNING);
  } else if (parsed.protocol !== 'https:') {
    add(findings, ssrfCode, 'certificate URL uses a non-HTTPS scheme', field, PEMCAGE_SEVERITY.ERROR);
  }
  const host = normalizeUrlHostname(parsed.hostname);
  if (isInternalHostname(host)) {
    add(findings, ssrfCode, 'certificate URL targets loopback, private, or internal network infrastructure', field, policy.rejectInternalUrls ? PEMCAGE_SEVERITY.ERROR : PEMCAGE_SEVERITY.WARNING);
  }
}

function auditUrls(cert, policy, findings) {
  for (const extension of cert.extensions) {
    if (extension.oid === OID.AUTHORITY_INFO_ACCESS) {
      for (const url of extension.authorityInfoAccessUrls || []) {
        auditCertificateUrl(url, 'certificate.extensions.authorityInfoAccess', findings, policy, CODE.X509_AIA_SSRF);
      }
    }
    if (extension.oid === OID.CRL_DISTRIBUTION_POINTS) {
      for (const url of extension.crlDistributionPointUrls || []) {
        auditCertificateUrl(url, 'certificate.extensions.crlDistributionPoints', findings, policy, CODE.X509_CRL_SSRF);
      }
    }
  }
}

function extensionAudit(cert, policy, findings) {
  const seen = new Set();
  let basicConstraints = null;
  let keyUsageExtension = null;
  let sanPresent = false;
  let ekuPresent = false;
  let ekuUsages = [];
  for (const extension of cert.extensions) {
    if (seen.has(extension.oid)) {
      add(findings, CODE.X509_DUPLICATE_EXTENSION, 'certificate contains duplicate extension OIDs', 'certificate.extensions', PEMCAGE_SEVERITY.CRITICAL);
    }
    if (extension.critical && !PROCESSED_CRITICAL_EXTENSION_OIDS.has(extension.oid)) {
      add(findings, CODE.X509_CRITICAL_EXTENSION_UNKNOWN, 'certificate contains a critical extension that pemcage does not process', 'certificate.extensions', PEMCAGE_SEVERITY.CRITICAL);
    }
    seen.add(extension.oid);
    if (extension.oid === OID.BASIC_CONSTRAINTS) basicConstraints = extension;
    if (extension.oid === OID.KEY_USAGE) keyUsageExtension = extension;
    if (extension.oid === OID.SUBJECT_ALT_NAME) sanPresent = true;
    if (extension.oid === OID.EXTENDED_KEY_USAGE) {
      ekuPresent = true;
      ekuUsages = extension.extendedKeyUsages || [];
    }
  }
  const bc = basicConstraints ? basicConstraints.basicConstraints : null;
  const isCa = bc !== null && bc.ca === true;
  if (bc !== null) {
    if (bc.pathLen !== null && bc.pathLen < 0n) {
      add(findings, CODE.X509_PATHLEN_INVALID, 'pathLenConstraint must not be negative', 'certificate.extensions.basicConstraints', PEMCAGE_SEVERITY.ERROR);
    }
    if (bc.pathLen !== null && !bc.ca) {
      add(findings, CODE.X509_BASIC_CONSTRAINTS_INVALID, 'pathLenConstraint is present on a non-CA certificate', 'certificate.extensions.basicConstraints', PEMCAGE_SEVERITY.ERROR);
    }
    if (bc.ca && !basicConstraints.critical) {
      add(findings, CODE.X509_BASIC_CONSTRAINTS_INVALID, 'BasicConstraints on a CA certificate must be critical', 'certificate.extensions.basicConstraints', PEMCAGE_SEVERITY.ERROR);
    }
  }
  const keyUsage = keyUsageExtension ? keyUsageExtension.keyUsage : null;
  if (isCa && (keyUsage === null || keyUsage.keyCertSign !== true)) {
    add(findings, CODE.X509_KEY_USAGE_INVALID, 'CA certificate does not assert the keyCertSign key usage', 'certificate.extensions.keyUsage', PEMCAGE_SEVERITY.CRITICAL);
  }
  if (!isCa && keyUsage !== null && keyUsage.keyCertSign === true) {
    add(findings, CODE.X509_KEY_USAGE_INVALID, 'non-CA certificate asserts the keyCertSign key usage', 'certificate.extensions.keyUsage', PEMCAGE_SEVERITY.ERROR);
  }
  if (policy.requireCertificateV3 && cert.version !== 3) {
    add(findings, CODE.X509_VERSION_NOT_V3, 'certificate is not X.509 v3', 'certificate.version', PEMCAGE_SEVERITY.ERROR);
  }
  if (policy.certificateRole === 'leaf' && isCa && !policy.allowCaLeaf) {
    add(findings, CODE.X509_CA_LEAF_DENIED, 'certificate is a CA but the policy expects a leaf certificate', 'certificate.extensions.basicConstraints', PEMCAGE_SEVERITY.CRITICAL);
  }
  if ((policy.certificateRole === 'ca' || policy.requireCa) && !isCa) {
    add(findings, CODE.X509_CA_REQUIRED, 'certificate does not have BasicConstraints cA=TRUE', 'certificate.extensions.basicConstraints', PEMCAGE_SEVERITY.ERROR);
  }
  if (policy.certificateRole === 'ca' && basicConstraints === null) {
    add(findings, CODE.X509_BASIC_CONSTRAINTS_INVALID, 'CA certificate is missing BasicConstraints', 'certificate.extensions.basicConstraints', PEMCAGE_SEVERITY.ERROR);
  }
  if (policy.requireTlsEku && policy.certificateRole === 'leaf') {
    const tlsUsage = ekuUsages.includes(OID.EKU_SERVER_AUTH) || ekuUsages.includes(OID.EKU_CLIENT_AUTH);
    if (!ekuPresent || !tlsUsage) {
      add(findings, CODE.X509_EKU_MISSING, 'mTLS certificate lacks a clientAuth or serverAuth extended key usage', 'certificate.extensions.extendedKeyUsage', PEMCAGE_SEVERITY.ERROR);
    }
  }
  return { isCa, pathLen: bc === null ? null : bc.pathLen, sanPresent };
}

function certificateSummary(cert, fingerprintSha256, publicKey, extensionInfo) {
  const signatureMetadata = SIGNATURE_ALGORITHMS[cert.tbsSignature.oid];
  return deepFreeze({
    version: cert.version,
    serialNumber: cert.serialHex,
    subject: cert.subject.text,
    issuer: cert.issuer.text,
    selfIssued: cert.selfIssued,
    notBefore: cert.notBefore.iso,
    notAfter: cert.notAfter.iso,
    signatureAlgorithm: {
      oid: cert.tbsSignature.oid,
      name: signatureMetadata ? signatureMetadata.name : 'unknown'
    },
    publicKey,
    isCa: extensionInfo.isCa,
    pathLenConstraint: extensionInfo.pathLen === null ? null : extensionInfo.pathLen.toString(10),
    extensions: cert.extensions.map((extension) => ({
      oid: extension.oid,
      critical: extension.critical
    })),
    fingerprintSha256
  });
}

const pemTextDecoder = new TextDecoder('utf-8', { fatal: false });

function looksLikePemBytes(bytes) {
  const limit = Math.min(bytes.length, 4096);
  for (let index = 0; index < limit; index += 1) {
    const byte = bytes[index];
    if (byte === 0x20 || byte === 0x09 || byte === 0x0a || byte === 0x0d) continue;
    return byte === 0x2d;
  }
  return false;
}

function certificateInputKind(input) {
  if (typeof input === 'string') return 'pem';
  if (input instanceof Uint8Array && looksLikePemBytes(input)) return 'pem';
  return 'der';
}

export function auditCertificateInternal(input, policy, nowMs) {
  const findings = [];
  let derBytes = null;
  let pemInfo = null;
  let pemText = null;
  if (typeof input === 'string') pemText = input;
  else if (input instanceof Uint8Array && looksLikePemBytes(input)) pemText = pemTextDecoder.decode(input);
  if (pemText !== null) {
    const scan = scanPemInternal(pemText, policy);
    findings.push(...scan.findings);
    pemInfo = {
      blockCount: scan.blocks.length,
      labels: scan.blocks.map((block) => block.label)
    };
    if (!hasErrorFinding(scan.findings)) {
      const certificateBlocks = scan.blocks.filter((block) => policy.allowedCertificateLabels.includes(block.label));
      const unexpected = scan.blocks.filter((block) => !policy.allowedCertificateLabels.includes(block.label));
      for (const block of unexpected) {
        add(findings, CODE.PEM_UNEXPECTED_LABEL, 'PEM block label is not allowed when a certificate is expected', 'pem.label', PEMCAGE_SEVERITY.ERROR, block.offset);
      }
      if (certificateBlocks.length === 0) {
        add(findings, CODE.PEM_CERTIFICATE_REQUIRED, 'input does not contain an allowed certificate PEM block', 'pem', PEMCAGE_SEVERITY.ERROR);
      } else if (certificateBlocks.length > 1) {
        add(findings, CODE.PEM_MULTIPLE_CERTIFICATES, 'certificate audit expects exactly one certificate PEM block', 'pem', PEMCAGE_SEVERITY.ERROR);
      } else {
        derBytes = certificateBlocks[0].bytes;
      }
    }
  } else {
    try {
      derBytes = bytesFromInput(input, 'auditCertificate');
    } catch (error) {
      findings.push(errorToFinding(error, 'input'));
    }
  }

  let cert = null;
  let derInfo = {
    nodeCount: 0,
    maxDepth: 0
  };
  if (derBytes !== null && !hasErrorFinding(findings)) {
    const derScan = scanDerInternal(derBytes, policy);
    findings.push(...derScan.findings);
    derInfo = {
      nodeCount: derScan.nodeCount,
      maxDepth: derScan.maxDepth
    };
    if (derScan.root !== null && !hasErrorFinding(findings)) {
      try {
        cert = decodeCertificateStructure(derScan.root, policy);
      } catch (error) {
        findings.push(errorToFinding(error, 'certificate'));
      }
    }
  }

  let fingerprintSha256 = null;
  let publicKey = {
    algorithm: null,
    keyBits: null,
    curve: null,
    exponent: null
  };
  let extensionInfo = {
    isCa: false,
    pathLen: null,
    sanPresent: false
  };
  let sanNames = [];
  let summary = null;
  if (cert !== null) {
    fingerprintSha256 = createHash('sha256').update(derBytes).digest('hex');
    auditSignatureAlgorithm(cert, findings);
    publicKey = auditPublicKey(cert, policy, findings);
    extensionInfo = extensionAudit(cert, policy, findings);
    if (policy.certificateRole === 'leaf' && cert.selfIssued && !policy.allowSelfSignedLeaf) {
      add(findings, CODE.X509_SELF_SIGNED_LEAF, 'leaf certificate is self-signed and self-signed leaves are forbidden', 'certificate', PEMCAGE_SEVERITY.ERROR);
    }
    auditValidity(cert, policy, nowMs, extensionInfo.isCa, findings);
    sanNames = auditSanExtension(cert, policy, findings);
    auditUrls(cert, policy, findings);
    publicKey = deepFreeze(publicKey);
    summary = certificateSummary(cert, fingerprintSha256, publicKey, extensionInfo);
  }
  const report = finishAudit('certificate', policy.name, findings, {
    inputType: certificateInputKind(input),
    pem: pemInfo,
    der: derInfo,
    certificate: summary,
    subjectAltNames: sanNames.map((name) => {
      if (name.type === 'dns' || name.type === 'uri' || name.type === 'email') return { type: name.type, value: name.value };
      if (name.type === 'ip') return { type: 'ip', bytes: Array.from(name.bytes) };
      return { type: name.type, tagNumber: name.tagNumber };
    }),
    fingerprintSha256
  }, policy.maxFindings);
  return { report, certificate: cert, derBytes };
}

export function auditCertificate(input, options = {}) {
  validateOptionsObject(options, CERTIFICATE_OPTION_KEYS, 'auditCertificate');
  const policy = resolvePolicy(options, 'auditCertificate');
  const nowMs = normalizeNow(options.now, 'auditCertificate');
  return auditCertificateInternal(input, policy, nowMs).report;
}

export function validateCertificate(input, options = {}) {
  const report = auditCertificate(input, options);
  const first = report.findings.find((finding) => finding.severity === PEMCAGE_SEVERITY.ERROR || finding.severity === PEMCAGE_SEVERITY.CRITICAL);
  if (!report.ok && first) {
    throw new PemCageError(first.code, first.message, { field: first.field, offset: first.offset });
  }
  if (!report.ok) {
    throw new PemCageError(CODE.FINDINGS_TRUNCATED, 'certificate audit findings were truncated and validation failed closed');
  }
  return report;
}

export function isSafeCertificate(input, options = {}) {
  try {
    return auditCertificate(input, options).ok;
  } catch {
    return false;
  }
}

function expandCertificateInputs(input, policy, findings) {
  const sourceItems = Array.isArray(input) ? input : [input];
  const output = [];
  for (let index = 0; index < sourceItems.length; index += 1) {
    const item = sourceItems[index];
    if (typeof item === 'string') {
      const scan = scanPemInternal(item, policy);
      const certificateBlocks = scan.blocks.filter((block) => policy.allowedCertificateLabels.includes(block.label));
      if (certificateBlocks.length > 1 && !hasErrorFinding(scan.findings)) {
        for (const block of certificateBlocks) output.push(block.bytes);
      } else {
        output.push(item);
      }
    } else if (item instanceof ArrayBuffer || ArrayBuffer.isView(item)) {
      const bytes = bytesFromInput(item, 'auditChain');
      if (looksLikePemBytes(bytes)) {
        const pemText = pemTextDecoder.decode(bytes);
        const scan = scanPemInternal(pemText, policy);
        const certificateBlocks = scan.blocks.filter((block) => policy.allowedCertificateLabels.includes(block.label));
        if (certificateBlocks.length > 1 && !hasErrorFinding(scan.findings)) {
          for (const block of certificateBlocks) output.push(block.bytes);
        } else {
          output.push(pemText);
        }
      } else {
        output.push(bytes);
      }
    } else {
      add(findings, CODE.X509_CHAIN_INPUT_INVALID, 'chain entries must be PEM strings or DER byte arrays', 'chain[' + index + ']', PEMCAGE_SEVERITY.ERROR);
    }
  }
  return output;
}

function certificateAuthorityPolicy(policy) {
  return createPemPolicy(policy, {
    certificateRole: 'any',
    requireSan: false,
    allowCaLeaf: true,
    requireCa: false,
    requireTlsEku: false
  });
}

export function auditChain(input, options = {}) {
  validateOptionsObject(options, CERTIFICATE_OPTION_KEYS, 'auditChain');
  const policy = resolvePolicy(options, 'auditChain');
  const nowMs = normalizeNow(options.now, 'auditChain');
  const findings = [];
  const items = expandCertificateInputs(input, policy, findings);
  if (items.length === 0) {
    add(findings, CODE.X509_CHAIN_EMPTY, 'certificate chain is empty', 'chain', PEMCAGE_SEVERITY.ERROR);
  }
  if (items.length > policy.maxChainLength) {
    add(findings, CODE.X509_CHAIN_TOO_LONG, 'certificate chain exceeds the configured length cap', 'chain', PEMCAGE_SEVERITY.ERROR);
  }
  const caPolicy = certificateAuthorityPolicy(policy);
  const audited = [];
  for (let index = 0; index < items.length && index < policy.maxChainLength; index += 1) {
    const effectivePolicy = index === 0 ? policy : caPolicy;
    const result = auditCertificateInternal(items[index], effectivePolicy, nowMs);
    audited.push(result);
    if (!result.report.ok) {
      add(findings, CODE.X509_CHAIN_CERTIFICATE_INVALID, 'certificate at this chain position failed its individual audit', 'chain[' + index + ']', PEMCAGE_SEVERITY.ERROR);
    }
  }
  const valid = audited.map((item) => item.certificate === null ? null : item);
  const fingerprints = new Map();
  for (let index = 0; index < audited.length; index += 1) {
    const fingerprint = audited[index].report.fingerprintSha256;
    if (typeof fingerprint === 'string') {
      if (fingerprints.has(fingerprint)) {
        add(findings, CODE.X509_CHAIN_DUPLICATE, 'certificate chain contains duplicate certificates', 'chain[' + index + ']', PEMCAGE_SEVERITY.ERROR);
      }
      fingerprints.set(fingerprint, index);
    }
  }
  const subjectPositions = new Map();
  for (let index = 0; index < valid.length; index += 1) {
    const item = valid[index];
    if (item === null) continue;
    const key = item.certificate.subjectKey;
    if (!subjectPositions.has(key)) subjectPositions.set(key, []);
    subjectPositions.get(key).push(index);
  }
  for (const positions of subjectPositions.values()) {
    if (positions.length > 1) {
      add(findings, CODE.X509_CHAIN_LOOP, 'certificate chain repeats a subject identity and cannot be a unique linear path', 'chain[' + positions[1] + ']', PEMCAGE_SEVERITY.ERROR);
    }
  }
  for (let index = 0; index < valid.length; index += 1) {
    const item = valid[index];
    if (item === null) continue;
    const issuerPositions = subjectPositions.get(item.certificate.issuerKey) || [];
    for (const issuerPosition of issuerPositions) {
      if (item.certificate.selfIssued && issuerPosition === index) continue;
      if (issuerPosition !== index + 1) {
        add(findings, CODE.X509_CHAIN_LOOP, 'certificate chain contains an issuer loop or ambiguous branch', 'chain[' + index + ']', PEMCAGE_SEVERITY.ERROR);
        break;
      }
    }
  }
  if (valid[0] && valid[0].certificate.selfIssued && !policy.allowSelfSignedLeaf) {
    add(findings, CODE.X509_SELF_SIGNED_LEAF, 'leaf certificate is self-signed and self-signed leaves are forbidden', 'chain[0]', PEMCAGE_SEVERITY.ERROR);
  }
  for (let index = 0; index + 1 < valid.length; index += 1) {
    const current = valid[index];
    const issuer = valid[index + 1];
    if (current !== null && issuer !== null && current.certificate.issuerKey !== issuer.certificate.subjectKey) {
      add(findings, CODE.X509_CHAIN_ORDER_INVALID, 'certificates are not ordered leaf through issuer chain', 'chain[' + index + ']', PEMCAGE_SEVERITY.ERROR);
    }
  }
  for (let index = 1; index < valid.length; index += 1) {
    const item = valid[index];
    if (item === null) continue;
    const bcExtension = item.certificate.extensions.find((extension) => extension.oid === OID.BASIC_CONSTRAINTS);
    const bc = bcExtension ? bcExtension.basicConstraints : null;
    if (bc === null || bc.ca !== true) {
      add(findings, CODE.X509_CHAIN_CA_MISSING, 'non-leaf certificate does not have BasicConstraints cA=TRUE', 'chain[' + index + ']', PEMCAGE_SEVERITY.ERROR);
    } else if (bc.pathLen !== null && bc.pathLen >= 0n) {
      let caBelow = 0;
      for (let lower = 0; lower < index; lower += 1) {
        if (valid[lower] === null) continue;
        const lowerBcExtension = valid[lower].certificate.extensions.find((extension) => extension.oid === OID.BASIC_CONSTRAINTS);
        if (lowerBcExtension && lowerBcExtension.basicConstraints.ca) caBelow += 1;
      }
      if (BigInt(caBelow) > bc.pathLen) {
        add(findings, CODE.X509_PATHLEN_EXCEEDED, 'chain violates a CA pathLenConstraint', 'chain[' + index + ']', PEMCAGE_SEVERITY.ERROR);
      }
    }
  }
  const last = valid.length === 0 ? null : valid[valid.length - 1];
  if (last !== null && !last.certificate.selfIssued) {
    add(findings, CODE.X509_CHAIN_INCOMPLETE, 'certificate chain does not terminate in a self-signed root', 'chain[' + (valid.length - 1) + ']', policy.requireCompleteChain ? PEMCAGE_SEVERITY.ERROR : PEMCAGE_SEVERITY.WARNING);
  }
  return finishAudit('chain', policy.name, findings, {
    chainLength: items.length,
    certificates: audited.map((item) => item.report),
    fingerprintsSha256: audited.map((item) => item.report.fingerprintSha256)
  }, policy.maxFindings);
}

export function validateChain(input, options = {}) {
  const report = auditChain(input, options);
  const first = report.findings.find((finding) => finding.severity === PEMCAGE_SEVERITY.ERROR || finding.severity === PEMCAGE_SEVERITY.CRITICAL);
  if (!report.ok && first) {
    throw new PemCageError(first.code, first.message, { field: first.field, offset: first.offset });
  }
  if (!report.ok) {
    throw new PemCageError(CODE.FINDINGS_TRUNCATED, 'chain audit findings were truncated and validation failed closed');
  }
  return report;
}

export function isSafeChain(input, options = {}) {
  try {
    return auditChain(input, options).ok;
  } catch {
    return false;
  }
}
