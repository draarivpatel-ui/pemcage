/* Public pemcage API. */

import { CODE, PEMCAGE_ERROR_CODES, PEMCAGE_SEVERITY, PemCageError } from './errors.mjs';
import { PEMCAGE_DEFAULT_POLICY, PEMCAGE_POLICY_PRESETS, createPemPolicy, getPolicy } from './policy.mjs';
import { auditPem, isSafePem, parsePem, validatePem } from './pem.mjs';
import { auditDer, decodeOidBytes, isSafeDer, parseDer, validateDer } from './der.mjs';
import { auditCertificate, auditChain, isSafeCertificate, isSafeChain, validateCertificate, validateChain } from './x509.mjs';
import { neutralizeForTerminal, neutralizeTerminal } from './util.mjs';

export const PEMCAGE_VERSION = '1.0.0';

export {
  CODE,
  PEMCAGE_ERROR_CODES,
  PEMCAGE_SEVERITY,
  PemCageError,
  PEMCAGE_DEFAULT_POLICY,
  PEMCAGE_POLICY_PRESETS,
  createPemPolicy,
  getPolicy,
  parsePem,
  auditPem,
  validatePem,
  isSafePem,
  parseDer,
  auditDer,
  validateDer,
  isSafeDer,
  decodeOidBytes,
  auditCertificate,
  validateCertificate,
  isSafeCertificate,
  auditChain,
  validateChain,
  isSafeChain,
  neutralizeTerminal,
  neutralizeForTerminal
};
