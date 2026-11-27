/* Frozen security policy presets and validated custom policy construction. */

import { CODE, PemCageError } from './errors.mjs';
import { deepFreeze, isPlainObject, scanPrototypeKeys } from './util.mjs';

const BOOLEAN_KEYS = Object.freeze([
  'rejectPrivateKeys',
  'rejectPemPreamble',
  'rejectPemTrailingData',
  'strictBase64',
  'requireCertificateV3',
  'requireSan',
  'allowCaLeaf',
  'requireCa',
  'allowWildcardSans',
  'allowSelfSignedLeaf',
  'requireCompleteChain',
  'rejectCleartextUrls',
  'rejectInternalUrls',
  'requireTlsEku'
]);

const INTEGER_KEYS = Object.freeze({
  maxBytes: [1, 16777216],
  maxBlocks: [1, 512],
  maxBlockBytes: [1, 16777216],
  maxDepth: [1, 20000],
  maxNodes: [1, 1000000],
  maxFindings: [0, 1000],
  clockSkewSeconds: [0, 86400],
  maxLeafValidityDays: [1, 36500],
  maxCaValidityDays: [1, 36500],
  maxChainLength: [1, 32],
  minRsaBits: [512, 16384],
  maxRsaBits: [1024, 32768]
});

const STRING_ARRAY_KEYS = Object.freeze([
  'allowedEcCurves',
  'allowedCertificateLabels'
]);

export const PEMCAGE_POLICY_KEYS = Object.freeze([
  ...BOOLEAN_KEYS,
  ...Object.keys(INTEGER_KEYS),
  ...STRING_ARRAY_KEYS,
  'certificateRole'
]);

const CERTIFICATE_ROLES = Object.freeze(['leaf', 'ca', 'any']);
const CURVE_NAMES = Object.freeze(['P-256', 'P-384', 'P-521']);
const CERTIFICATE_LABEL_PATTERN = /^[A-Z0-9](?:[A-Z0-9 -]{0,62}[A-Z0-9])?$/u;

const BASE_POLICY = {
  name: 'strict',
  rejectPrivateKeys: true,
  rejectPemPreamble: true,
  rejectPemTrailingData: true,
  strictBase64: true,
  requireCertificateV3: true,
  requireSan: true,
  allowCaLeaf: false,
  requireCa: false,
  allowWildcardSans: true,
  allowSelfSignedLeaf: false,
  requireCompleteChain: false,
  rejectCleartextUrls: true,
  rejectInternalUrls: true,
  requireTlsEku: false,
  certificateRole: 'leaf',
  maxBytes: 1048576,
  maxBlocks: 16,
  maxBlockBytes: 524288,
  maxDepth: 64,
  maxNodes: 100000,
  maxFindings: 150,
  clockSkewSeconds: 300,
  maxLeafValidityDays: 398,
  maxCaValidityDays: 7300,
  maxChainLength: 4,
  minRsaBits: 2048,
  maxRsaBits: 8192,
  allowedEcCurves: ['P-256', 'P-384', 'P-521'],
  allowedCertificateLabels: ['CERTIFICATE']
};

function copyArray(value, fallback) {
  if (value === undefined) return fallback.slice();
  return Array.isArray(value) ? value.slice() : value;
}

function makePolicy(name, overrides) {
  return deepFreeze({
    ...BASE_POLICY,
    ...overrides,
    name,
    allowedEcCurves: copyArray(overrides.allowedEcCurves, BASE_POLICY.allowedEcCurves),
    allowedCertificateLabels: copyArray(overrides.allowedCertificateLabels, BASE_POLICY.allowedCertificateLabels)
  });
}

export const PEMCAGE_POLICY_PRESETS = deepFreeze({
  strict: makePolicy('strict', {}),
  mtls: makePolicy('mtls', {
    requireCompleteChain: true,
    requireTlsEku: true,
    maxChainLength: 6
  }),
  idp: makePolicy('idp', {
    requireSan: false,
    allowSelfSignedLeaf: true,
    maxLeafValidityDays: 1826,
    maxChainLength: 3
  }),
  ca: makePolicy('ca', {
    certificateRole: 'ca',
    requireCa: true,
    allowCaLeaf: true,
    allowSelfSignedLeaf: true,
    requireSan: false,
    maxLeafValidityDays: 7300,
    maxChainLength: 8
  })
});

export const PEMCAGE_DEFAULT_POLICY = PEMCAGE_POLICY_PRESETS.strict;

function assertBoolean(policy, key) {
  if (typeof policy[key] !== 'boolean') {
    throw new PemCageError(CODE.POLICY_INVALID, 'policy boolean field is invalid', { field: key });
  }
}

function assertInteger(policy, key, range) {
  const value = policy[key];
  if (!Number.isSafeInteger(value) || value < range[0] || value > range[1]) {
    throw new PemCageError(CODE.POLICY_INVALID, 'policy integer field is outside its supported range', { field: key });
  }
}

function assertStringArray(policy, key) {
  const value = policy[key];
  if (!Array.isArray(value) || value.length === 0 || value.some((item) => typeof item !== 'string' || item.length === 0)) {
    throw new PemCageError(CODE.POLICY_INVALID, 'policy string array field is invalid', { field: key });
  }
  if (key === 'allowedEcCurves' && value.some((item) => !CURVE_NAMES.includes(item))) {
    throw new PemCageError(CODE.POLICY_INVALID, 'policy elliptic curve list contains an unsupported curve', { field: key });
  }
  if (key === 'allowedCertificateLabels' && value.some((item) => !CERTIFICATE_LABEL_PATTERN.test(item))) {
    throw new PemCageError(CODE.POLICY_INVALID, 'policy certificate label list contains an invalid label', { field: key });
  }
}

function validatePolicy(policy) {
  for (const key of BOOLEAN_KEYS) assertBoolean(policy, key);
  for (const [key, range] of Object.entries(INTEGER_KEYS)) assertInteger(policy, key, range);
  for (const key of STRING_ARRAY_KEYS) assertStringArray(policy, key);
  if (!CERTIFICATE_ROLES.includes(policy.certificateRole)) {
    throw new PemCageError(CODE.POLICY_INVALID, 'policy certificate role is invalid', { field: 'certificateRole' });
  }
  if (policy.minRsaBits > policy.maxRsaBits) {
    throw new PemCageError(CODE.POLICY_INVALID, 'minimum RSA size cannot exceed maximum RSA size', { field: 'minRsaBits' });
  }
  if (policy.maxBlockBytes > policy.maxBytes) {
    throw new PemCageError(CODE.POLICY_INVALID, 'maximum PEM block size cannot exceed the total input byte cap', { field: 'maxBlockBytes' });
  }
  return policy;
}

export function createPemPolicy(base = 'strict', overrides = {}) {
  let baseName = base;
  let patch = overrides;
  if (isPlainObject(base)) {
    baseName = typeof base.name === 'string' && PEMCAGE_POLICY_PRESETS[base.name] ? base.name : 'strict';
    patch = { ...base };
    delete patch.name;
    if (isPlainObject(overrides)) {
      for (const key of Object.keys(overrides)) patch[key] = overrides[key];
    } else {
      throw new PemCageError(CODE.POLICY_INVALID, 'policy overrides must be a plain object', { field: 'overrides' });
    }
  }
  if (typeof baseName !== 'string' || !PEMCAGE_POLICY_PRESETS[baseName]) {
    throw new PemCageError(CODE.POLICY_UNKNOWN, 'unknown PEM security policy preset', { field: 'policy' });
  }
  const basePolicy = PEMCAGE_POLICY_PRESETS[baseName];
  if (!isPlainObject(patch)) {
    throw new PemCageError(CODE.POLICY_INVALID, 'policy overrides must be a plain object', { field: 'overrides' });
  }
  const polluted = scanPrototypeKeys(patch);
  if (polluted !== null) {
    throw new PemCageError(CODE.PROTOTYPE_POLLUTION, 'policy overrides contain a prototype pollution key', { field: 'overrides' });
  }
  const allowedKeys = new Set(PEMCAGE_POLICY_KEYS);
  for (const key of Object.keys(patch)) {
    if (!allowedKeys.has(key) || key === 'name') {
      throw new PemCageError(CODE.POLICY_INVALID, 'policy override uses an unsupported field', { field: key });
    }
  }
  const merged = {
    ...basePolicy,
    ...patch,
    name: baseName,
    allowedEcCurves: copyArray(patch.allowedEcCurves, basePolicy.allowedEcCurves),
    allowedCertificateLabels: copyArray(patch.allowedCertificateLabels, basePolicy.allowedCertificateLabels)
  };
  return deepFreeze(validatePolicy(merged));
}

export function getPolicy(name = 'strict') {
  if (typeof name !== 'string' || !PEMCAGE_POLICY_PRESETS[name]) {
    throw new PemCageError(CODE.POLICY_UNKNOWN, 'unknown PEM security policy preset', { field: 'policy' });
  }
  return PEMCAGE_POLICY_PRESETS[name];
}

export function resolvePolicy(options, caller) {
  let base = 'strict';
  if (options && options.policy !== undefined) {
    const value = options.policy;
    if (typeof value === 'string') {
      if (!PEMCAGE_POLICY_PRESETS[value]) {
        throw new PemCageError(CODE.POLICY_UNKNOWN, caller + ' received an unknown policy preset', { field: 'policy' });
      }
      base = value;
    } else if (isPlainObject(value)) {
      base = value;
    } else {
      throw new PemCageError(CODE.POLICY_INVALID, caller + ' policy must be a preset name or plain object', { field: 'policy' });
    }
  }
  const overrides = {};
  if (options) {
    for (const key of PEMCAGE_POLICY_KEYS) {
      if (Object.prototype.hasOwnProperty.call(options, key)) overrides[key] = options[key];
    }
  }
  return createPemPolicy(base, overrides);
}
