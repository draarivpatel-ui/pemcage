/* Shared validation, copying, freezing, reporting, and terminal output helpers. */

import { CODE, PEMCAGE_SEVERITY, PemCageError } from './errors.mjs';

export const OBJECT_INJECTION_KEYS = Object.freeze([
  '__proto__',
  'constructor',
  'prototype',
  'toString'
]);

export function isPlainObject(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false;
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

export function deepFreeze(value) {
  if (value === null || typeof value !== 'object') return value;
  const seen = new Set();
  const stack = [value];
  while (stack.length > 0) {
    const current = stack.pop();
    if (current === null || typeof current !== 'object' || seen.has(current)) continue;
    if (ArrayBuffer.isView(current) || current instanceof ArrayBuffer) continue;
    seen.add(current);
    const children = [];
    for (const key of Object.keys(current)) {
      const child = current[key];
      if (child !== null && typeof child === 'object' && !seen.has(child)) children.push(child);
    }
    Object.freeze(current);
    for (const child of children) stack.push(child);
  }
  return value;
}

export function bytesFromInput(input, caller) {
  if (typeof input === 'string') return Buffer.from(input, 'utf8');
  if (input instanceof ArrayBuffer) {
    const output = Buffer.allocUnsafe(input.byteLength);
    output.set(new Uint8Array(input));
    return output;
  }
  if (ArrayBuffer.isView(input)) {
    const view = new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
    const output = Buffer.allocUnsafe(view.length);
    output.set(view);
    return output;
  }
  throw new PemCageError(CODE.INVALID_INPUT, caller + ' requires a string, ArrayBuffer, or Uint8Array input');
}

export function scanPrototypeKeys(value) {
  if (value === null || typeof value !== 'object') return null;
  const seen = new Set();
  const stack = [value];
  while (stack.length > 0) {
    const current = stack.pop();
    if (current === null || typeof current !== 'object' || seen.has(current)) continue;
    seen.add(current);
    let keys;
    try {
      keys = Object.keys(current);
    } catch {
      return 'object_keys_unavailable';
    }
    for (const key of keys) {
      if (OBJECT_INJECTION_KEYS.includes(key)) return key;
      let descriptor;
      try {
        descriptor = Object.getOwnPropertyDescriptor(current, key);
      } catch {
        return key;
      }
      if (!descriptor || !Object.prototype.hasOwnProperty.call(descriptor, 'value')) return key;
      const nested = descriptor.value;
      if (nested !== null && typeof nested === 'object' && !seen.has(nested)) stack.push(nested);
    }
  }
  return null;
}

export function validateOptionsObject(options, allowedKeys, caller) {
  if (options === undefined) return {};
  if (!isPlainObject(options)) {
    throw new PemCageError(CODE.INVALID_OPTIONS, caller + ' options must be a plain object');
  }
  const polluted = scanPrototypeKeys(options);
  if (polluted !== null) {
    throw new PemCageError(CODE.PROTOTYPE_POLLUTION, caller + ' options contain a prototype pollution key');
  }
  for (const key of Object.keys(options)) {
    if (!allowedKeys.includes(key)) {
      throw new PemCageError(CODE.INVALID_OPTIONS, caller + ' received an unknown option', { field: key });
    }
  }
  return options;
}

export function makeFinding(code, message, field, severity = PEMCAGE_SEVERITY.ERROR, offset = undefined) {
  const finding = { code, severity, message, field };
  if (Number.isSafeInteger(offset) && offset >= 0) finding.offset = offset;
  return deepFreeze(finding);
}

export function hasErrorFinding(findings) {
  return findings.some((finding) => finding.severity === PEMCAGE_SEVERITY.ERROR || finding.severity === PEMCAGE_SEVERITY.CRITICAL);
}

export function finishAudit(kind, policyName, findings, extra, maxFindings = 150) {
  const totalFindings = findings.length;
  const truncated = totalFindings > maxFindings;
  const bounded = findings.slice(0, maxFindings);
  if (truncated && maxFindings > 0) {
    bounded[maxFindings - 1] = makeFinding(
      CODE.FINDINGS_TRUNCATED,
      'finding output was capped and the audit is failed closed',
      'findings',
      PEMCAGE_SEVERITY.ERROR
    );
  }
  return deepFreeze({
    kind,
    policy: policyName,
    ...(extra || {}),
    ok: !hasErrorFinding(findings) && !truncated,
    findings: bounded,
    truncated,
    totalFindings
  });
}

export function errorToFinding(error, fallbackField) {
  if (error instanceof PemCageError) {
    const severity = error.code === CODE.DER_PRIVATE_KEY || error.code === CODE.PEM_PRIVATE_KEY ? PEMCAGE_SEVERITY.CRITICAL : PEMCAGE_SEVERITY.ERROR;
    return makeFinding(error.code, error.detail, error.field || fallbackField, severity, error.offset);
  }
  return makeFinding(CODE.INVALID_INPUT, 'input could not be processed safely', fallbackField);
}

export function normalizeNow(value, caller) {
  if (value === undefined) return Date.now();
  if (value instanceof Date) {
    const time = value.getTime();
    if (!Number.isFinite(time)) throw new PemCageError(CODE.INVALID_OPTIONS, caller + ' now must be a valid time', { field: 'now' });
    return time;
  }
  if (typeof value === 'number' && Number.isFinite(value) && value >= -62167219200000 && value <= 253402300799999) {
    return Math.trunc(value);
  }
  if (typeof value === 'string') {
    const time = Date.parse(value);
    if (Number.isFinite(time)) return time;
  }
  throw new PemCageError(CODE.INVALID_OPTIONS, caller + ' now must be a Date, epoch milliseconds, or ISO time string', { field: 'now' });
}

export function neutralizeTerminal(value) {
  return String(value).replace(/[\u0000-\u001F\u007F-\u009F\u00AD\u200B-\u200F\u2028\u2029\u202A-\u202E\u2066-\u2069\uFEFF]/gu, (character) => {
    const hex = character.codePointAt(0).toString(16).toUpperCase().padStart(4, '0');
    return '\\u' + hex;
  });
}

export function neutralizeForTerminal(value, seen = new Set()) {
  if (typeof value === 'string') return neutralizeTerminal(value);
  if (value === null || typeof value !== 'object' || seen.has(value)) return value;
  seen.add(value);
  if (Array.isArray(value)) return value.map((item) => neutralizeForTerminal(item, seen));
  if (ArrayBuffer.isView(value) || value instanceof ArrayBuffer) return '[binary data omitted]';
  const output = {};
  for (const key of Object.keys(value)) output[key] = neutralizeForTerminal(value[key], seen);
  return output;
}

export function hexLower(bytes) {
  return Buffer.from(bytes).toString('hex');
}

export function isPrivateKeyLabel(label) {
  const normalized = label.toUpperCase().replace(/\s+/gu, ' ').trim();
  return normalized.split(/[ -]+/u).includes('PRIVATE');
}
