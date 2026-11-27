/* RFC 7468 PEM framing, strict Base64 validation, smuggling detection, and private-key leakage guards. */

import { CODE, PEMCAGE_SEVERITY, PemCageError } from './errors.mjs';
import { parseDerBytes } from './der.mjs';
import { classifyPrivateKeyRoot, firstSequenceForSecretDetection, hasOpenSshPrivateKeyMagic } from './private-key.mjs';
import { PEMCAGE_POLICY_KEYS, resolvePolicy } from './policy.mjs';
import {
  bytesFromInput,
  deepFreeze,
  errorToFinding,
  finishAudit,
  hasErrorFinding,
  isPrivateKeyLabel,
  makeFinding,
  validateOptionsObject
} from './util.mjs';

const PEM_OPTION_KEYS = Object.freeze(['policy', ...PEMCAGE_POLICY_KEYS]);
const BEGIN_PREFIX = '-----BEGIN ';
const END_PREFIX = '-----END ';
const MARKER_SUFFIX = '-----';
const BASE64_VALUES = new Map();
for (const character of 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/') {
  BASE64_VALUES.set(character, BASE64_VALUES.size);
}

function lineEndAt(text, start) {
  for (let index = start; index < text.length; index += 1) {
    const character = text[index];
    if (character === '\r' || character === '\n') {
      let next = index + 1;
      if (character === '\r' && text[next] === '\n') next += 1;
      return {
        line: text.slice(start, index),
        end: index,
        next
      };
    }
  }
  return {
    line: text.slice(start),
    end: text.length,
    next: text.length
  };
}

function atLineStart(text, index) {
  return index === 0 || text[index - 1] === '\n' || text[index - 1] === '\r';
}

function isValidLabel(label) {
  if (typeof label !== 'string' || label.length === 0 || label.length > 64) return false;
  if (!/^[A-Z0-9 -]+$/u.test(label)) return false;
  if (!/^[A-Z0-9]/u.test(label) || !/[A-Z0-9]$/u.test(label)) return false;
  if (label.includes('  ') || label.includes('--')) return false;
  return true;
}

function parseMarkerLine(line, kind, offset, state) {
  const prefix = kind === 'BEGIN' ? BEGIN_PREFIX : END_PREFIX;
  const code = kind === 'BEGIN' ? CODE.PEM_BEGIN_INVALID : CODE.PEM_END_INVALID;
  if (!line.startsWith(prefix) || !line.endsWith(MARKER_SUFFIX)) {
    addFinding(state, code, kind.toLowerCase() + ' encapsulation boundary is malformed', 'pem', PEMCAGE_SEVERITY.ERROR, offset);
    return null;
  }
  const label = line.slice(prefix.length, line.length - MARKER_SUFFIX.length);
  if (!isValidLabel(label)) {
    addFinding(state, CODE.PEM_LABEL_INVALID, 'PEM label is not canonical RFC 7468 text', 'pem.label', PEMCAGE_SEVERITY.ERROR, offset);
    return null;
  }
  return label;
}

function addFinding(state, code, message, field, severity, offset) {
  state.findings.push(makeFinding(code, message, field, severity, offset));
}

function scanEncodedControls(bytes, state) {
  for (let index = 0; index < bytes.length; index += 1) {
    const byte = bytes[index];
    if (byte === 0x00 || (byte < 0x20 && byte !== 0x09 && byte !== 0x0a && byte !== 0x0d) || byte === 0x7f) {
      addFinding(state, CODE.CONTROL_CHARACTER, 'PEM input contains a forbidden control byte', 'input', PEMCAGE_SEVERITY.ERROR, index);
    }
    if (byte === 0xe2 && index + 2 < bytes.length) {
      const second = bytes[index + 1];
      const third = bytes[index + 2];
      const directional = second === 0x80 && ((third >= 0x8b && third <= 0x8f) || (third >= 0xaa && third <= 0xae));
      const isolate = second === 0x81 && third >= 0xa6 && third <= 0xa9;
      if (directional || isolate) {
        addFinding(state, CODE.BIDI_CONTROL, 'PEM input contains a bidirectional Unicode control', 'input', PEMCAGE_SEVERITY.ERROR, index);
      }
    }
  }
}

function analyzeOutsideText(state, text, offset, beforeFirstBlock) {
  if (text.length === 0) return;
  let printableJunk = false;
  let hidden = false;
  let highByte = false;
  for (let index = 0; index < text.length; index += 1) {
    const codePoint = text.charCodeAt(index);
    if (codePoint === 0x20 || codePoint === 0x09 || codePoint === 0x0a || codePoint === 0x0d) continue;
    if (codePoint >= 0x80) {
      highByte = true;
    } else if (codePoint < 0x20 || codePoint === 0x7f) {
      hidden = true;
    } else {
      printableJunk = true;
    }
  }
  const field = beforeFirstBlock ? 'pem.preamble' : 'pem.trailing';
  const junkCode = beforeFirstBlock ? CODE.PEM_PREAMBLE_DATA : CODE.PEM_TRAILING_DATA;
  const rejected = beforeFirstBlock ? state.policy.rejectPemPreamble : state.policy.rejectPemTrailingData;
  const severity = rejected ? PEMCAGE_SEVERITY.ERROR : PEMCAGE_SEVERITY.WARNING;
  if (printableJunk) {
    addFinding(state, junkCode, 'non-whitespace data appears outside PEM encapsulation boundaries', field, severity, offset);
  }
  if (hidden) {
    addFinding(state, CODE.CONTROL_CHARACTER, 'control data appears outside PEM encapsulation boundaries', field, PEMCAGE_SEVERITY.ERROR, offset);
  }
  if (highByte) {
    addFinding(state, CODE.INVALID_ENCODING, 'PEM input contains non-ASCII data outside encapsulation boundaries', field, PEMCAGE_SEVERITY.ERROR, offset);
  }
}

function base64Value(character) {
  return BASE64_VALUES.has(character) ? BASE64_VALUES.get(character) : -1;
}

function strictBase64Decode(clean, state, offset) {
  if (clean.length === 0) {
    addFinding(state, CODE.PEM_BASE64_INVALID, 'PEM body contains no Base64 data', 'pem.body', PEMCAGE_SEVERITY.ERROR, offset);
    return null;
  }
  if (clean.length % 4 !== 0) {
    addFinding(state, CODE.PEM_BASE64_PADDING, 'PEM Base64 length is not a multiple of four', 'pem.body', PEMCAGE_SEVERITY.ERROR, offset);
    return null;
  }
  for (let index = 0; index < clean.length; index += 1) {
    const character = clean[index];
    if (character !== '=' && base64Value(character) === -1) {
      addFinding(state, CODE.PEM_BASE64_INVALID, 'PEM body contains a non-Base64 character', 'pem.body', PEMCAGE_SEVERITY.ERROR, offset + index);
      return null;
    }
  }
  const firstPadding = clean.indexOf('=');
  let padding = 0;
  if (firstPadding !== -1) {
    padding = clean.length - firstPadding;
    if (padding > 2 || !/^=+$/u.test(clean.slice(firstPadding))) {
      addFinding(state, CODE.PEM_BASE64_PADDING, 'PEM Base64 padding appears in a non-canonical position', 'pem.body', PEMCAGE_SEVERITY.ERROR, offset + firstPadding);
      return null;
    }
    const unpadded = clean.slice(0, firstPadding);
    if (unpadded.length % 4 === 0) {
      addFinding(state, CODE.PEM_BASE64_PADDING, 'PEM Base64 uses unnecessary padding', 'pem.body', PEMCAGE_SEVERITY.ERROR, offset + firstPadding);
      return null;
    }
    if (padding === 2) {
      if (unpadded.length % 4 !== 2 || (base64Value(unpadded[unpadded.length - 1]) & 0x0f) !== 0) {
        addFinding(state, CODE.PEM_BASE64_PADDING, 'PEM Base64 padding bits are not zero', 'pem.body', PEMCAGE_SEVERITY.ERROR, offset + firstPadding);
        return null;
      }
    } else if (padding === 1) {
      if (unpadded.length % 4 !== 3 || (base64Value(unpadded[unpadded.length - 1]) & 0x03) !== 0) {
        addFinding(state, CODE.PEM_BASE64_PADDING, 'PEM Base64 padding bits are not zero', 'pem.body', PEMCAGE_SEVERITY.ERROR, offset + firstPadding);
        return null;
      }
    }
  }
  const outputLength = (clean.length / 4) * 3 - padding;
  const output = Buffer.allocUnsafe(outputLength);
  let outputIndex = 0;
  for (let index = 0; index < clean.length; index += 4) {
    const first = base64Value(clean[index]);
    const second = base64Value(clean[index + 1]);
    const third = clean[index + 2] === '=' ? 0 : base64Value(clean[index + 2]);
    const fourth = clean[index + 3] === '=' ? 0 : base64Value(clean[index + 3]);
    const combined = (first << 18) | (second << 12) | (third << 6) | fourth;
    if (outputIndex < outputLength) output[outputIndex++] = (combined >> 16) & 0xff;
    if (outputIndex < outputLength) output[outputIndex++] = (combined >> 8) & 0xff;
    if (outputIndex < outputLength) output[outputIndex++] = combined & 0xff;
  }
  return output;
}

function validateBase64Body(state, body, bodyOffset) {
  const lines = body.split(/\r\n|\n|\r/u);
  const cleanedParts = [];
  let characterOffset = 0;
  let lastNonEmptyLineIndex = -1;
  for (let index = 0; index < lines.length; index += 1) {
    if (lines[index].length > 0) lastNonEmptyLineIndex = index;
  }
  for (let lineIndex = 0; lineIndex < lines.length; lineIndex += 1) {
    const line = lines[lineIndex];
    const lineStart = bodyOffset + characterOffset;
    characterOffset += line.length + 1;
    if (/^(?:Proc-Type|DEK-Info):/iu.test(line)) {
      addFinding(state, CODE.PEM_HEADER_LEGACY, 'legacy encrypted PEM headers use an obsolete MD5-based key derivation scheme', 'pem.headers', PEMCAGE_SEVERITY.CRITICAL, lineStart);
      continue;
    }
    if (line.length === 0) {
      if (lineIndex !== lines.length - 1) {
        const severity = state.policy.strictBase64 ? PEMCAGE_SEVERITY.ERROR : PEMCAGE_SEVERITY.WARNING;
        addFinding(state, CODE.PEM_WHITESPACE_SMUGGLING, 'PEM body contains an empty line', 'pem.body', severity, lineStart);
      }
      continue;
    }
    if (/[ \t\v\f]/u.test(line)) {
      const severity = state.policy.strictBase64 ? PEMCAGE_SEVERITY.ERROR : PEMCAGE_SEVERITY.WARNING;
      addFinding(state, CODE.PEM_WHITESPACE_SMUGGLING, 'PEM Base64 line contains whitespace that can create parser differentials', 'pem.body', severity, lineStart);
    }
    if (line.length > 64) {
      const severity = state.policy.strictBase64 ? PEMCAGE_SEVERITY.ERROR : PEMCAGE_SEVERITY.WARNING;
      addFinding(state, CODE.PEM_BASE64_LINE_LENGTH, 'PEM Base64 line exceeds the canonical 64 character width', 'pem.body', severity, lineStart);
    }
    const compact = line.replace(/[ \t\v\f]+/gu, '');
    if (compact.length < 64 && lineIndex < lastNonEmptyLineIndex) {
      addFinding(state, CODE.PEM_BASE64_LINE_LENGTH, 'PEM Base64 uses a non-canonical short line before the final line', 'pem.body', PEMCAGE_SEVERITY.WARNING, lineStart);
    }
    cleanedParts.push(compact);
  }
  const clean = cleanedParts.join('');
  return strictBase64Decode(clean, state, bodyOffset);
}

function detectPrivateKeyMaterial(bytes, policy) {
  if (hasOpenSshPrivateKeyMagic(bytes)) return true;
  const candidates = [bytes];
  const firstSequence = firstSequenceForSecretDetection(bytes);
  if (firstSequence !== null) candidates.push(firstSequence);
  for (const candidate of candidates) {
    try {
      const parsed = parseDerBytes(candidate, policy);
      if (classifyPrivateKeyRoot(parsed.root) !== null) return true;
    } catch (error) {
      if (error instanceof PemCageError && error.code === CODE.DER_PRIVATE_KEY) return true;
    }
  }
  return false;
}

export function scanPemInternal(input, policy) {
  const state = {
    policy,
    findings: [],
    blocks: []
  };
  let bytes;
  try {
    bytes = bytesFromInput(input, 'parsePem');
  } catch (error) {
    state.findings.push(errorToFinding(error, 'input'));
    return state;
  }
  if (bytes.length > policy.maxBytes) {
    addFinding(state, CODE.PEM_TOO_LARGE, 'PEM input exceeds the configured byte budget', 'input', PEMCAGE_SEVERITY.ERROR, policy.maxBytes);
    return state;
  }
  scanEncodedControls(bytes, state);
  const text = bytes.toString('latin1');
  let position = 0;
  let sawBlock = false;
  while (position < text.length) {
    const beginIndex = text.indexOf(BEGIN_PREFIX, position);
    const outsideEnd = beginIndex === -1 ? text.length : beginIndex;
    analyzeOutsideText(state, text.slice(position, outsideEnd), position, !sawBlock);
    if (beginIndex === -1) break;
    if (!atLineStart(text, beginIndex)) {
      addFinding(state, CODE.PEM_BEGIN_INVALID, 'BEGIN boundary does not start at a line boundary', 'pem', PEMCAGE_SEVERITY.ERROR, beginIndex);
      break;
    }
    const beginLine = lineEndAt(text, beginIndex);
    if (beginLine.end === text.length && beginLine.next === text.length && !text.slice(beginIndex).includes('\n') && !text.slice(beginIndex).includes('\r')) {
      addFinding(state, CODE.PEM_UNCLOSED_BLOCK, 'PEM BEGIN boundary is not followed by a body and END boundary', 'pem', PEMCAGE_SEVERITY.ERROR, beginIndex);
      break;
    }
    const beginLabel = parseMarkerLine(beginLine.line, 'BEGIN', beginIndex, state);
    if (beginLabel === null) break;
    sawBlock = true;
    if (state.blocks.length >= policy.maxBlocks) {
      addFinding(state, CODE.PEM_TOO_MANY_BLOCKS, 'PEM input exceeds the configured block count budget', 'pem', PEMCAGE_SEVERITY.ERROR, beginIndex);
      break;
    }
    const bodyStart = beginLine.next;
    const endIndex = text.indexOf(END_PREFIX, bodyStart);
    if (endIndex === -1) {
      addFinding(state, CODE.PEM_UNCLOSED_BLOCK, 'PEM block is missing its END encapsulation boundary', 'pem', PEMCAGE_SEVERITY.ERROR, beginIndex);
      break;
    }
    const nestedBegin = text.indexOf(BEGIN_PREFIX, bodyStart);
    if (nestedBegin !== -1 && nestedBegin < endIndex) {
      addFinding(state, CODE.PEM_NESTED_BEGIN, 'PEM block contains a nested BEGIN boundary', 'pem', PEMCAGE_SEVERITY.CRITICAL, nestedBegin);
    }
    if (!atLineStart(text, endIndex)) {
      addFinding(state, CODE.PEM_END_INVALID, 'END boundary does not start at a line boundary', 'pem', PEMCAGE_SEVERITY.ERROR, endIndex);
      break;
    }
    const endLine = lineEndAt(text, endIndex);
    const endLabel = parseMarkerLine(endLine.line, 'END', endIndex, state);
    if (endLabel === null) break;
    if (endLabel !== beginLabel) {
      addFinding(state, CODE.PEM_MISMATCHED_LABEL, 'PEM BEGIN and END labels do not match', 'pem.label', PEMCAGE_SEVERITY.ERROR, endIndex);
    }
    const body = text.slice(bodyStart, endIndex);
    const labeledPrivateKey = isPrivateKeyLabel(beginLabel);
    let decoded = null;
    let embeddedPrivateKey = false;
    if (labeledPrivateKey && policy.rejectPrivateKeys) {
      addFinding(state, CODE.PEM_PRIVATE_KEY, 'private key material is forbidden by the active policy', 'pem.label', PEMCAGE_SEVERITY.CRITICAL, beginIndex);
    } else {
      decoded = validateBase64Body(state, body, bodyStart);
      embeddedPrivateKey = decoded !== null && detectPrivateKeyMaterial(decoded, policy);
      if (embeddedPrivateKey && policy.rejectPrivateKeys) {
        addFinding(state, CODE.PEM_PRIVATE_KEY, 'private key material is hidden under a public PEM label', 'pem.body', PEMCAGE_SEVERITY.CRITICAL, bodyStart);
      }
    }
    const privateKey = labeledPrivateKey || embeddedPrivateKey;
    if (decoded !== null && decoded.length > policy.maxBlockBytes) {
      addFinding(state, CODE.PEM_BLOCK_TOO_LARGE, 'PEM block exceeds the configured decoded byte budget', 'pem.body', PEMCAGE_SEVERITY.ERROR, bodyStart);
    }
    state.blocks.push(deepFreeze({
      index: state.blocks.length,
      label: beginLabel,
      offset: beginIndex,
      endOffset: endLine.next,
      bodyOffset: bodyStart,
      byteLength: decoded === null ? 0 : decoded.length,
      privateKey,
      bytes: decoded
    }));
    position = endLine.next;
  }
  if (state.blocks.length === 0 && !hasErrorFinding(state.findings)) {
    addFinding(state, CODE.PEM_NO_BLOCKS, 'input does not contain a PEM encapsulation boundary', 'input', PEMCAGE_SEVERITY.ERROR, 0);
  }
  return state;
}

function firstErrorAsException(scan) {
  const first = scan.findings.find((finding) => finding.severity === PEMCAGE_SEVERITY.ERROR || finding.severity === PEMCAGE_SEVERITY.CRITICAL);
  if (!first) return null;
  return new PemCageError(first.code, first.message, { field: first.field, offset: first.offset });
}

export function parsePem(input, options = {}) {
  validateOptionsObject(options, PEM_OPTION_KEYS, 'parsePem');
  const policy = resolvePolicy(options, 'parsePem');
  const scan = scanPemInternal(input, policy);
  const failure = firstErrorAsException(scan);
  if (failure) throw failure;
  return deepFreeze({
    inputBytes: bytesFromInput(input, 'parsePem').length,
    blockCount: scan.blocks.length,
    blocks: scan.blocks.map((block) => ({
      index: block.index,
      label: block.label,
      offset: block.offset,
      endOffset: block.endOffset,
      bodyOffset: block.bodyOffset,
      byteLength: block.byteLength,
      privateKey: block.privateKey,
      bytes: block.bytes === null ? null : Buffer.from(block.bytes)
    }))
  });
}

export function auditPem(input, options = {}) {
  validateOptionsObject(options, PEM_OPTION_KEYS, 'auditPem');
  const policy = resolvePolicy(options, 'auditPem');
  const scan = scanPemInternal(input, policy);
  return finishAudit('pem', policy.name, scan.findings, {
    blockCount: scan.blocks.length,
    labels: scan.blocks.map((block) => block.label)
  }, policy.maxFindings);
}

export function validatePem(input, options = {}) {
  const report = auditPem(input, options);
  const first = report.findings.find((finding) => finding.severity === PEMCAGE_SEVERITY.ERROR || finding.severity === PEMCAGE_SEVERITY.CRITICAL);
  if (!report.ok && first) {
    throw new PemCageError(first.code, first.message, { field: first.field, offset: first.offset });
  }
  if (!report.ok) {
    throw new PemCageError(CODE.FINDINGS_TRUNCATED, 'PEM audit findings were truncated and validation failed closed');
  }
  return report;
}

export function isSafePem(input, options = {}) {
  try {
    return auditPem(input, options).ok;
  } catch {
    return false;
  }
}
