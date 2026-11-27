/* Iterative strict ASN.1 DER TLV parser with depth, node, and byte budgets. */

import { CODE, PEMCAGE_SEVERITY, PemCageError } from './errors.mjs';
import { classifyPrivateKeyRoot, hasOpenSshPrivateKeyMagic } from './private-key.mjs';
import { PEMCAGE_POLICY_KEYS, resolvePolicy } from './policy.mjs';
import {
  bytesFromInput,
  deepFreeze,
  errorToFinding,
  finishAudit,
  makeFinding,
  validateOptionsObject
} from './util.mjs';

const DER_OPTION_KEYS = Object.freeze(['policy', ...PEMCAGE_POLICY_KEYS]);
const UTF8_DECODER = new TextDecoder('utf-8', { fatal: true });

const TAG_CLASS_NAMES = Object.freeze(['universal', 'application', 'context', 'private']);
const PRIMITIVE_UNIVERSAL_TAGS = new Set([
  1, 2, 3, 4, 5, 6, 9, 10, 12, 13, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 30, 31, 32, 33, 34
]);
const CONSTRUCTED_UNIVERSAL_TAGS = new Set([16, 17]);

function fail(code, message, offset) {
  throw new PemCageError(code, message, { offset });
}

function readTag(bytes, offset) {
  if (offset >= bytes.length) fail(CODE.DER_TRUNCATED, 'DER tag octet is truncated', offset);
  const first = bytes[offset];
  const tagClass = (first & 0xc0) >> 6;
  const constructed = (first & 0x20) !== 0;
  let tagNumber = first & 0x1f;
  let position = offset + 1;
  if (tagNumber === 0x1f) {
    let value = 0;
    let digits = 0;
    let finished = false;
    while (position < bytes.length && digits < 10) {
      const digit = bytes[position];
      const payload = digit & 0x7f;
      if (digits === 0 && payload === 0 && (digit & 0x80) !== 0) {
        fail(CODE.DER_TAG_ENCODING_NONCANONICAL, 'DER high-tag-number form contains leading zero digits', position);
      }
      if (value > (Number.MAX_SAFE_INTEGER - payload) / 128) {
        fail(CODE.DER_TAG_MALFORMED, 'DER tag number exceeds the safe integer range', position);
      }
      value = value * 128 + payload;
      digits += 1;
      position += 1;
      if ((digit & 0x80) === 0) {
        finished = true;
        break;
      }
    }
    if (!finished) {
      fail(position >= bytes.length ? CODE.DER_TRUNCATED : CODE.DER_TAG_MALFORMED, 'DER high-tag-number form is truncated or too large', offset);
    }
    if (value < 31) {
      fail(CODE.DER_TAG_ENCODING_NONCANONICAL, 'DER tag uses high-tag-number form for a low tag number', offset);
    }
    tagNumber = value;
  }
  return {
    tagClass,
    tagClassName: TAG_CLASS_NAMES[tagClass],
    constructed,
    tagNumber,
    position
  };
}

function readLength(bytes, position, headerOffset) {
  if (position >= bytes.length) fail(CODE.DER_TRUNCATED, 'DER length octets are truncated', position);
  const first = bytes[position];
  if ((first & 0x80) === 0) {
    return { length: first, position: position + 1 };
  }
  const count = first & 0x7f;
  if (count === 0) {
    fail(CODE.DER_INDEFINITE_LENGTH, 'DER forbids indefinite-length encoding', position);
  }
  if (count > 8) {
    fail(CODE.DER_VALUE_INVALID, 'DER length uses too many octets', position);
  }
  if (position + 1 + count > bytes.length) {
    fail(CODE.DER_TRUNCATED, 'DER long-form length is truncated', position);
  }
  if (bytes[position + 1] === 0) {
    fail(CODE.DER_LEADING_ZERO_LENGTH, 'DER long-form length contains leading zero octets', position + 1);
  }
  let length = 0;
  for (let index = 0; index < count; index += 1) {
    length = length * 256 + bytes[position + 1 + index];
  }
  if (!Number.isSafeInteger(length)) {
    fail(CODE.DER_VALUE_INVALID, 'DER length exceeds the safe integer range', position);
  }
  if (length < 128) {
    fail(CODE.DER_NON_MINIMAL_LENGTH, 'DER long-form length is not minimal', position);
  }
  if (length > bytes.length) {
    fail(CODE.DER_TRUNCATED, 'DER length exceeds the available input', headerOffset);
  }
  return { length, position: position + 1 + count };
}

export function decodeOidBytes(value) {
  if (value.length === 0) return null;
  const subidentifiers = [];
  let current = 0;
  let digits = 0;
  for (let index = 0; index < value.length; index += 1) {
    const byte = value[index];
    const payload = byte & 0x7f;
    if (digits === 0 && payload === 0 && (byte & 0x80) !== 0) return null;
    if (current > (Number.MAX_SAFE_INTEGER - payload) / 128) return null;
    current = current * 128 + payload;
    digits += 1;
    if ((byte & 0x80) === 0) {
      subidentifiers.push(current);
      current = 0;
      digits = 0;
    }
  }
  if (digits !== 0 || subidentifiers.length === 0) return null;
  const first = subidentifiers[0];
  const arcs = [];
  if (first < 40) {
    arcs.push(0, first);
  } else if (first < 80) {
    arcs.push(1, first - 40);
  } else {
    arcs.push(2, first - 80);
  }
  arcs.push(...subidentifiers.slice(1));
  return arcs.join('.');
}

function validateOid(value) {
  return decodeOidBytes(value) !== null;
}

function validateInteger(value) {
  if (value.length === 0) return false;
  if (value.length > 1) {
    if (value[0] === 0x00 && (value[1] & 0x80) === 0) return false;
    if (value[0] === 0xff && (value[1] & 0x80) !== 0) return false;
  }
  return true;
}

function validateBitString(value) {
  if (value.length === 0) return false;
  const unused = value[0];
  if (unused > 7) return false;
  if (value.length === 1) return unused === 0;
  if (unused === 0) return true;
  const mask = (1 << unused) - 1;
  return (value[value.length - 1] & mask) === 0;
}

function validAsciiDigitsAndZ(value, digits) {
  if (value.length !== digits + 1 || value[value.length - 1] !== 0x5a) return false;
  for (let index = 0; index < digits; index += 1) {
    if (value[index] < 0x30 || value[index] > 0x39) return false;
  }
  const text = Buffer.from(value).toString('ascii');
  let year;
  let rest;
  if (digits === 12) {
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
  return check.getUTCFullYear() === year &&
    check.getUTCMonth() === month - 1 &&
    check.getUTCDate() === day &&
    check.getUTCHours() === hour &&
    check.getUTCMinutes() === minute &&
    check.getUTCSeconds() === second;
}

function validNumericString(value) {
  for (const byte of value) {
    if ((byte < 0x30 || byte > 0x39) && byte !== 0x20) return false;
  }
  return true;
}

function validPrintableString(value) {
  for (const byte of value) {
    const upper = byte >= 0x41 && byte <= 0x5a;
    const lower = byte >= 0x61 && byte <= 0x7a;
    const digit = byte >= 0x30 && byte <= 0x39;
    const allowed = byte === 0x20 || byte === 0x27 || byte === 0x28 || byte === 0x29 || byte === 0x2b || byte === 0x2c || byte === 0x2d || byte === 0x2e || byte === 0x2f || byte === 0x3a || byte === 0x3d || byte === 0x3f;
    if (!upper && !lower && !digit && !allowed) return false;
  }
  return true;
}

function validUtf8(value) {
  try {
    UTF8_DECODER.decode(value);
    return true;
  } catch {
    return false;
  }
}

function validAsciiString(value, minimum, maximum) {
  for (const byte of value) {
    if (byte < minimum || byte > maximum) return false;
  }
  return true;
}

function validateUniversalNode(node) {
  if (node.tagClass !== 'universal') return;
  const tag = node.tagNumber;
  if (tag === 0) fail(CODE.DER_UNIVERSAL_ENCODING_INVALID, 'DER contains an end-of-contents marker outside indefinite encoding', node.headerOffset);
  if (CONSTRUCTED_UNIVERSAL_TAGS.has(tag) && !node.constructed) {
    fail(CODE.DER_UNIVERSAL_ENCODING_INVALID, 'DER SEQUENCE or SET is not constructed', node.headerOffset);
  }
  if (PRIMITIVE_UNIVERSAL_TAGS.has(tag) && node.constructed) {
    fail(CODE.DER_UNIVERSAL_ENCODING_INVALID, 'DER uses forbidden constructed encoding for a primitive universal type', node.headerOffset);
  }
  if (!CONSTRUCTED_UNIVERSAL_TAGS.has(tag) && !PRIMITIVE_UNIVERSAL_TAGS.has(tag)) {
    fail(CODE.DER_UNIVERSAL_ENCODING_INVALID, 'DER universal tag is outside the supported ASN.1 type range', node.headerOffset);
  }
  const value = node.value;
  if (tag === 1 && (value.length !== 1 || (value[0] !== 0x00 && value[0] !== 0xff))) {
    fail(CODE.DER_BOOLEAN_NONCANONICAL, 'DER BOOLEAN must be exactly 00 or ff', node.valueOffset);
  }
  if (tag === 2 && !validateInteger(value)) {
    fail(CODE.DER_INTEGER_NONCANONICAL, 'DER INTEGER uses non-minimal sign-extension padding or is empty', node.valueOffset);
  }
  if (tag === 3 && !validateBitString(value)) {
    fail(CODE.DER_BITSTRING_INVALID, 'DER BIT STRING has invalid unused-bit padding', node.valueOffset);
  }
  if (tag === 5 && value.length !== 0) {
    fail(CODE.DER_VALUE_INVALID, 'DER NULL must have zero length', node.valueOffset);
  }
  if (tag === 6 && !validateOid(value)) {
    fail(CODE.DER_OID_MALFORMED, 'DER OBJECT IDENTIFIER uses malformed or non-minimal subidentifier encoding', node.valueOffset);
  }
  if (tag === 12 && !validUtf8(value)) {
    fail(CODE.DER_VALUE_INVALID, 'DER UTF8String is not valid UTF-8', node.valueOffset);
  }
  if (tag === 18 && !validNumericString(value)) {
    fail(CODE.DER_VALUE_INVALID, 'DER NumericString contains a character outside its restricted alphabet', node.valueOffset);
  }
  if (tag === 19 && !validPrintableString(value)) {
    fail(CODE.DER_VALUE_INVALID, 'DER PrintableString contains a character outside its restricted alphabet', node.valueOffset);
  }
  if (tag === 22 && !validAsciiString(value, 0x20, 0x7e)) {
    fail(CODE.DER_VALUE_INVALID, 'DER IA5String contains a non-printable character', node.valueOffset);
  }
  if (tag === 23 && !validAsciiDigitsAndZ(value, 12)) {
    fail(CODE.DER_VALUE_INVALID, 'DER UTCTime is not canonical UTC Zulu time', node.valueOffset);
  }
  if (tag === 24 && !validAsciiDigitsAndZ(value, 14)) {
    fail(CODE.DER_VALUE_INVALID, 'DER GeneralizedTime is not canonical UTC Zulu time', node.valueOffset);
  }
}

function makeNode(header, length, valueOffset, end, depth, bytes) {
  return {
    tagClass: header.tagClassName,
    constructed: header.constructed,
    tagNumber: header.tagNumber,
    headerOffset: header.offset,
    lengthOffset: header.lengthOffset,
    valueOffset,
    length,
    endOffset: end,
    depth,
    value: bytes.subarray(valueOffset, end),
    children: []
  };
}

function readHeader(bytes, offset) {
  const tag = readTag(bytes, offset);
  const lengthResult = readLength(bytes, tag.position, offset);
  return {
    offset,
    tagClass: tag.tagClass,
    tagClassName: tag.tagClassName,
    constructed: tag.constructed,
    tagNumber: tag.tagNumber,
    lengthOffset: tag.position,
    length: lengthResult.length,
    valueOffset: lengthResult.position
  };
}

export function parseDerBytes(bytes, policy) {
  if (bytes.length === 0) fail(CODE.DER_TRUNCATED, 'DER input is empty', 0);
  if (policy.rejectPrivateKeys && hasOpenSshPrivateKeyMagic(bytes)) {
    fail(CODE.DER_PRIVATE_KEY, 'input encodes OpenSSH private key material', 0);
  }
  let offset = 0;
  let root = null;
  let nodeCount = 0;
  let maxDepthSeen = 0;
  const stack = [];
  while (offset < bytes.length) {
    while (stack.length > 0 && offset === stack[stack.length - 1].end) stack.pop();
    if (root !== null && stack.length === 0) {
      fail(CODE.DER_TRAILING_DATA, 'DER input contains trailing garbage after the root TLV', offset);
    }
    const parentFrame = stack.length === 0 ? null : stack[stack.length - 1];
    if (parentFrame !== null && offset >= parentFrame.end) {
      fail(CODE.DER_TRUNCATED, 'DER child extends beyond its parent', offset);
    }
    const header = readHeader(bytes, offset);
    const end = header.valueOffset + header.length;
    if (!Number.isSafeInteger(end) || end > bytes.length) {
      fail(CODE.DER_TRUNCATED, 'DER value is truncated', header.valueOffset);
    }
    if (parentFrame !== null && end > parentFrame.end) {
      fail(CODE.DER_TRUNCATED, 'DER child length crosses its parent boundary', offset);
    }
    const depth = stack.length;
    if (depth > policy.maxDepth) {
      fail(CODE.DER_DEPTH_EXCEEDED, 'DER nesting depth exceeds the configured budget', offset);
    }
    nodeCount += 1;
    if (nodeCount > policy.maxNodes) {
      fail(CODE.DER_NODES_EXCEEDED, 'DER node count exceeds the configured budget', offset);
    }
    maxDepthSeen = Math.max(maxDepthSeen, depth);
    const node = makeNode({
      offset,
      tagClass: header.tagClass,
      tagClassName: header.tagClassName,
      constructed: header.constructed,
      tagNumber: header.tagNumber,
      lengthOffset: header.lengthOffset
    }, header.length, header.valueOffset, end, depth, bytes);
    validateUniversalNode(node);
    if (parentFrame !== null) parentFrame.node.children.push(node);
    if (root === null) root = node;
    if (header.constructed && header.length > 0) {
      stack.push({ node, end });
      offset = header.valueOffset;
    } else {
      offset = end;
    }
  }
  if (root === null) fail(CODE.DER_TRUNCATED, 'DER input has no root TLV', 0);
  if (offset !== root.endOffset) {
    fail(CODE.DER_TRUNCATED, 'DER root value is incomplete', offset);
  }
  if (root.endOffset !== bytes.length) {
    fail(CODE.DER_TRAILING_DATA, 'DER input contains trailing garbage after the root TLV', root.endOffset);
  }
  if (policy.rejectPrivateKeys) {
    const privateKeyKind = classifyPrivateKeyRoot(root);
    if (privateKeyKind !== null) {
      fail(CODE.DER_PRIVATE_KEY, 'DER input encodes ' + privateKeyKind + ' private key material', 0);
    }
  }
  return {
    root,
    nodeCount,
    maxDepth: maxDepthSeen
  };
}

export function scanDerInternal(input, policy) {
  const result = {
    findings: [],
    root: null,
    nodeCount: 0,
    maxDepth: 0
  };
  let bytes;
  try {
    bytes = bytesFromInput(input, 'parseDer');
  } catch (error) {
    result.findings.push(errorToFinding(error, 'input'));
    return result;
  }
  if (bytes.length > policy.maxBytes) {
    result.findings.push(makeFinding(CODE.DER_TOO_LARGE, 'DER input exceeds the configured byte budget', 'input', PEMCAGE_SEVERITY.ERROR, policy.maxBytes));
    return result;
  }
  try {
    const parsed = parseDerBytes(bytes, policy);
    result.root = parsed.root;
    result.nodeCount = parsed.nodeCount;
    result.maxDepth = parsed.maxDepth;
  } catch (error) {
    result.findings.push(errorToFinding(error, 'der'));
  }
  return result;
}

export function parseDer(input, options = {}) {
  validateOptionsObject(options, DER_OPTION_KEYS, 'parseDer');
  const policy = resolvePolicy(options, 'parseDer');
  const bytes = bytesFromInput(input, 'parseDer');
  if (bytes.length > policy.maxBytes) {
    throw new PemCageError(CODE.DER_TOO_LARGE, 'DER input exceeds the configured byte budget', { offset: policy.maxBytes });
  }
  const parsed = parseDerBytes(bytes, policy);
  return deepFreeze({
    root: parsed.root,
    nodeCount: parsed.nodeCount,
    maxDepth: parsed.maxDepth,
    byteLength: bytes.length
  });
}

export function auditDer(input, options = {}) {
  validateOptionsObject(options, DER_OPTION_KEYS, 'auditDer');
  const policy = resolvePolicy(options, 'auditDer');
  const scan = scanDerInternal(input, policy);
  return finishAudit('der', policy.name, scan.findings, {
    nodeCount: scan.nodeCount,
    maxDepth: scan.maxDepth,
    rootTag: scan.root === null ? null : {
      tagClass: scan.root.tagClass,
      tagNumber: scan.root.tagNumber,
      constructed: scan.root.constructed
    }
  }, policy.maxFindings);
}

export function validateDer(input, options = {}) {
  const report = auditDer(input, options);
  const first = report.findings.find((finding) => finding.severity === PEMCAGE_SEVERITY.ERROR || finding.severity === PEMCAGE_SEVERITY.CRITICAL);
  if (!report.ok && first) {
    throw new PemCageError(first.code, first.message, { field: first.field, offset: first.offset });
  }
  if (!report.ok) {
    throw new PemCageError(CODE.FINDINGS_TRUNCATED, 'DER audit findings were truncated and validation failed closed');
  }
  return report;
}

export function isSafeDer(input, options = {}) {
  try {
    return auditDer(input, options).ok;
  } catch {
    return false;
  }
}
