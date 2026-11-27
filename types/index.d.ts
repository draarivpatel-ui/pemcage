export const PEMCAGE_VERSION: '1.0.0';

export interface PemCageErrorCodes {
  readonly INVALID_INPUT: 'PEMCAGE_INVALID_INPUT';
  readonly INVALID_OPTIONS: 'PEMCAGE_INVALID_OPTIONS';
  readonly RESOURCE_LIMIT: 'PEMCAGE_RESOURCE_LIMIT';
  readonly INPUT_TOO_LONG: 'PEMCAGE_INPUT_TOO_LONG';
  readonly CONTROL_CHARACTER: 'PEMCAGE_CONTROL_CHARACTER';
  readonly BIDI_CONTROL: 'PEMCAGE_BIDI_CONTROL';
  readonly INVALID_ENCODING: 'PEMCAGE_INVALID_ENCODING';
  readonly PROTOTYPE_POLLUTION: 'PEMCAGE_PROTOTYPE_POLLUTION';
  readonly FINDINGS_TRUNCATED: 'PEMCAGE_FINDINGS_TRUNCATED';
  readonly POLICY_INVALID: 'PEMCAGE_POLICY_INVALID';
  readonly POLICY_UNKNOWN: 'PEMCAGE_POLICY_UNKNOWN';
  readonly PEM_TOO_LARGE: 'PEMCAGE_PEM_TOO_LARGE';
  readonly PEM_TOO_MANY_BLOCKS: 'PEMCAGE_PEM_TOO_MANY_BLOCKS';
  readonly PEM_BLOCK_TOO_LARGE: 'PEMCAGE_PEM_BLOCK_TOO_LARGE';
  readonly PEM_LABEL_INVALID: 'PEMCAGE_PEM_LABEL_INVALID';
  readonly PEM_BEGIN_INVALID: 'PEMCAGE_PEM_BEGIN_INVALID';
  readonly PEM_END_INVALID: 'PEMCAGE_PEM_END_INVALID';
  readonly PEM_MISMATCHED_LABEL: 'PEMCAGE_PEM_MISMATCHED_LABEL';
  readonly PEM_NESTED_BEGIN: 'PEMCAGE_PEM_NESTED_BEGIN';
  readonly PEM_UNCLOSED_BLOCK: 'PEMCAGE_PEM_UNCLOSED_BLOCK';
  readonly PEM_TRAILING_DATA: 'PEMCAGE_PEM_TRAILING_DATA';
  readonly PEM_PREAMBLE_DATA: 'PEMCAGE_PEM_PREAMBLE_DATA';
  readonly PEM_HEADER_LEGACY: 'PEMCAGE_PEM_HEADER_LEGACY';
  readonly PEM_BASE64_INVALID: 'PEMCAGE_PEM_BASE64_INVALID';
  readonly PEM_BASE64_PADDING: 'PEMCAGE_PEM_BASE64_PADDING';
  readonly PEM_BASE64_LINE_LENGTH: 'PEMCAGE_PEM_BASE64_LINE_LENGTH';
  readonly PEM_WHITESPACE_SMUGGLING: 'PEMCAGE_PEM_WHITESPACE_SMUGGLING';
  readonly PEM_NO_BLOCKS: 'PEMCAGE_PEM_NO_BLOCKS';
  readonly PEM_PRIVATE_KEY: 'PEMCAGE_PEM_PRIVATE_KEY';
  readonly PEM_UNEXPECTED_LABEL: 'PEMCAGE_PEM_UNEXPECTED_LABEL';
  readonly PEM_MULTIPLE_CERTIFICATES: 'PEMCAGE_PEM_MULTIPLE_CERTIFICATES';
  readonly PEM_CERTIFICATE_REQUIRED: 'PEMCAGE_PEM_CERTIFICATE_REQUIRED';
  readonly DER_TOO_LARGE: 'PEMCAGE_DER_TOO_LARGE';
  readonly DER_DEPTH_EXCEEDED: 'PEMCAGE_DER_DEPTH_EXCEEDED';
  readonly DER_NODES_EXCEEDED: 'PEMCAGE_DER_NODES_EXCEEDED';
  readonly DER_TRUNCATED: 'PEMCAGE_DER_TRUNCATED';
  readonly DER_INDEFINITE_LENGTH: 'PEMCAGE_DER_INDEFINITE_LENGTH';
  readonly DER_NON_MINIMAL_LENGTH: 'PEMCAGE_DER_NON_MINIMAL_LENGTH';
  readonly DER_LEADING_ZERO_LENGTH: 'PEMCAGE_DER_LEADING_ZERO_LENGTH';
  readonly DER_TRAILING_DATA: 'PEMCAGE_DER_TRAILING_DATA';
  readonly DER_TAG_MALFORMED: 'PEMCAGE_DER_TAG_MALFORMED';
  readonly DER_TAG_ENCODING_NONCANONICAL: 'PEMCAGE_DER_TAG_ENCODING_NONCANONICAL';
  readonly DER_BOOLEAN_NONCANONICAL: 'PEMCAGE_DER_BOOLEAN_NONCANONICAL';
  readonly DER_INTEGER_NONCANONICAL: 'PEMCAGE_DER_INTEGER_NONCANONICAL';
  readonly DER_BITSTRING_INVALID: 'PEMCAGE_DER_BITSTRING_INVALID';
  readonly DER_OID_MALFORMED: 'PEMCAGE_DER_OID_MALFORMED';
  readonly DER_UNIVERSAL_ENCODING_INVALID: 'PEMCAGE_DER_UNIVERSAL_ENCODING_INVALID';
  readonly DER_VALUE_INVALID: 'PEMCAGE_DER_VALUE_INVALID';
  readonly DER_PRIVATE_KEY: 'PEMCAGE_DER_PRIVATE_KEY';
  readonly X509_STRUCTURE_INVALID: 'PEMCAGE_X509_STRUCTURE_INVALID';
  readonly X509_VERSION_INVALID: 'PEMCAGE_X509_VERSION_INVALID';
  readonly X509_VERSION_NOT_V3: 'PEMCAGE_X509_VERSION_NOT_V3';
  readonly X509_ALGORITHM_INSECURE: 'PEMCAGE_X509_ALGORITHM_INSECURE';
  readonly X509_ALGORITHM_UNKNOWN: 'PEMCAGE_X509_ALGORITHM_UNKNOWN';
  readonly X509_ALGORITHM_PARAMETERS_INVALID: 'PEMCAGE_X509_ALGORITHM_PARAMETERS_INVALID';
  readonly X509_SIGNATURE_ALGORITHM_MISMATCH: 'PEMCAGE_X509_SIGNATURE_ALGORITHM_MISMATCH';
  readonly X509_RSA_KEY_TOO_SMALL: 'PEMCAGE_X509_RSA_KEY_TOO_SMALL';
  readonly X509_RSA_KEY_TOO_LARGE: 'PEMCAGE_X509_RSA_KEY_TOO_LARGE';
  readonly X509_RSA_EXPONENT_WEAK: 'PEMCAGE_X509_RSA_EXPONENT_WEAK';
  readonly X509_DSA_KEY_DENIED: 'PEMCAGE_X509_DSA_KEY_DENIED';
  readonly X509_EC_CURVE_DENIED: 'PEMCAGE_X509_EC_CURVE_DENIED';
  readonly X509_PUBLIC_KEY_INVALID: 'PEMCAGE_X509_PUBLIC_KEY_INVALID';
  readonly X509_TIME_INVALID: 'PEMCAGE_X509_TIME_INVALID';
  readonly X509_EXPIRED: 'PEMCAGE_X509_EXPIRED';
  readonly X509_NOT_YET_VALID: 'PEMCAGE_X509_NOT_YET_VALID';
  readonly X509_VALIDITY_INVERTED: 'PEMCAGE_X509_VALIDITY_INVERTED';
  readonly X509_VALIDITY_TOO_LONG: 'PEMCAGE_X509_VALIDITY_TOO_LONG';
  readonly X509_DUPLICATE_EXTENSION: 'PEMCAGE_X509_DUPLICATE_EXTENSION';
  readonly X509_EXTENSION_INVALID: 'PEMCAGE_X509_EXTENSION_INVALID';
  readonly X509_CRITICAL_EXTENSION_UNKNOWN: 'PEMCAGE_X509_CRITICAL_EXTENSION_UNKNOWN';
  readonly X509_KEY_USAGE_INVALID: 'PEMCAGE_X509_KEY_USAGE_INVALID';
  readonly X509_NAME_INVALID: 'PEMCAGE_X509_NAME_INVALID';
  readonly X509_BASIC_CONSTRAINTS_INVALID: 'PEMCAGE_X509_BASIC_CONSTRAINTS_INVALID';
  readonly X509_CA_LEAF_DENIED: 'PEMCAGE_X509_CA_LEAF_DENIED';
  readonly X509_CA_REQUIRED: 'PEMCAGE_X509_CA_REQUIRED';
  readonly X509_PATHLEN_INVALID: 'PEMCAGE_X509_PATHLEN_INVALID';
  readonly X509_SAN_REQUIRED: 'PEMCAGE_X509_SAN_REQUIRED';
  readonly X509_SAN_INVALID: 'PEMCAGE_X509_SAN_INVALID';
  readonly X509_WILDCARD_SAN: 'PEMCAGE_X509_WILDCARD_SAN';
  readonly X509_BROAD_WILDCARD_SAN: 'PEMCAGE_X509_BROAD_WILDCARD_SAN';
  readonly X509_IP_SAN_DENIED: 'PEMCAGE_X509_IP_SAN_DENIED';
  readonly X509_METADATA_IP_SAN: 'PEMCAGE_X509_METADATA_IP_SAN';
  readonly X509_AIA_SSRF: 'PEMCAGE_X509_AIA_SSRF';
  readonly X509_CRL_SSRF: 'PEMCAGE_X509_CRL_SSRF';
  readonly X509_CLEARTEXT_URL: 'PEMCAGE_X509_CLEARTEXT_URL';
  readonly X509_EKU_MISSING: 'PEMCAGE_X509_EKU_MISSING';
  readonly X509_SELF_SIGNED_LEAF: 'PEMCAGE_X509_SELF_SIGNED_LEAF';
  readonly X509_CHAIN_TOO_LONG: 'PEMCAGE_X509_CHAIN_TOO_LONG';
  readonly X509_CHAIN_EMPTY: 'PEMCAGE_X509_CHAIN_EMPTY';
  readonly X509_CHAIN_DUPLICATE: 'PEMCAGE_X509_CHAIN_DUPLICATE';
  readonly X509_CHAIN_LOOP: 'PEMCAGE_X509_CHAIN_LOOP';
  readonly X509_CHAIN_ORDER_INVALID: 'PEMCAGE_X509_CHAIN_ORDER_INVALID';
  readonly X509_CHAIN_CA_MISSING: 'PEMCAGE_X509_CHAIN_CA_MISSING';
  readonly X509_CHAIN_INCOMPLETE: 'PEMCAGE_X509_CHAIN_INCOMPLETE';
  readonly X509_CHAIN_INPUT_INVALID: 'PEMCAGE_X509_CHAIN_INPUT_INVALID';
  readonly X509_CHAIN_CERTIFICATE_INVALID: 'PEMCAGE_X509_CHAIN_CERTIFICATE_INVALID';
  readonly X509_PATHLEN_EXCEEDED: 'PEMCAGE_X509_PATHLEN_EXCEEDED';
  readonly CLI_USAGE: 'PEMCAGE_CLI_USAGE';
  readonly INPUT_OUTPUT: 'PEMCAGE_INPUT_OUTPUT';
}

export const PEMCAGE_ERROR_CODES: PemCageErrorCodes;
export const CODE: PemCageErrorCodes;
export type PemCageErrorCode = PemCageErrorCodes[keyof PemCageErrorCodes];

export interface PemCageSeverityLevels {
  readonly INFO: 'info';
  readonly WARNING: 'warning';
  readonly ERROR: 'error';
  readonly CRITICAL: 'critical';
}

export const PEMCAGE_SEVERITY: PemCageSeverityLevels;
export type PemCageSeverity = PemCageSeverityLevels[keyof PemCageSeverityLevels];

export class PemCageError extends Error {
  constructor(code: PemCageErrorCode, detail?: string, options?: {
    field?: string;
    offset?: number;
    cause?: unknown;
  });
  readonly name: 'PemCageError';
  readonly code: PemCageErrorCode;
  readonly detail: string;
  readonly field?: string;
  readonly offset?: number;
  toJSON(): {
    name: 'PemCageError';
    code: PemCageErrorCode;
    detail: string;
    field?: string;
    offset?: number;
  };
}

export type PemCageCertificateRole = 'leaf' | 'ca' | 'any';
export type PemCageCurveName = 'P-256' | 'P-384' | 'P-521';
export type PemCagePolicyPresetName = 'strict' | 'mtls' | 'idp' | 'ca';

export interface PemPolicy {
  readonly name: PemCagePolicyPresetName;
  readonly rejectPrivateKeys: boolean;
  readonly rejectPemPreamble: boolean;
  readonly rejectPemTrailingData: boolean;
  readonly strictBase64: boolean;
  readonly requireCertificateV3: boolean;
  readonly requireSan: boolean;
  readonly allowCaLeaf: boolean;
  readonly requireCa: boolean;
  readonly allowWildcardSans: boolean;
  readonly allowSelfSignedLeaf: boolean;
  readonly requireCompleteChain: boolean;
  readonly rejectCleartextUrls: boolean;
  readonly rejectInternalUrls: boolean;
  readonly requireTlsEku: boolean;
  readonly certificateRole: PemCageCertificateRole;
  readonly maxBytes: number;
  readonly maxBlocks: number;
  readonly maxBlockBytes: number;
  readonly maxDepth: number;
  readonly maxNodes: number;
  readonly maxFindings: number;
  readonly clockSkewSeconds: number;
  readonly maxLeafValidityDays: number;
  readonly maxCaValidityDays: number;
  readonly maxChainLength: number;
  readonly minRsaBits: number;
  readonly maxRsaBits: number;
  readonly allowedEcCurves: readonly PemCageCurveName[];
  readonly allowedCertificateLabels: readonly string[];
}

export interface PemPolicyOverrides {
  rejectPrivateKeys?: boolean;
  rejectPemPreamble?: boolean;
  rejectPemTrailingData?: boolean;
  strictBase64?: boolean;
  requireCertificateV3?: boolean;
  requireSan?: boolean;
  allowCaLeaf?: boolean;
  requireCa?: boolean;
  allowWildcardSans?: boolean;
  allowSelfSignedLeaf?: boolean;
  requireCompleteChain?: boolean;
  rejectCleartextUrls?: boolean;
  rejectInternalUrls?: boolean;
  requireTlsEku?: boolean;
  certificateRole?: PemCageCertificateRole;
  maxBytes?: number;
  maxBlocks?: number;
  maxBlockBytes?: number;
  maxDepth?: number;
  maxNodes?: number;
  maxFindings?: number;
  clockSkewSeconds?: number;
  maxLeafValidityDays?: number;
  maxCaValidityDays?: number;
  maxChainLength?: number;
  minRsaBits?: number;
  maxRsaBits?: number;
  allowedEcCurves?: PemCageCurveName[];
  allowedCertificateLabels?: string[];
}

export interface PemCagePolicyPresets {
  readonly strict: PemPolicy;
  readonly mtls: PemPolicy;
  readonly idp: PemPolicy;
  readonly ca: PemPolicy;
}

export const PEMCAGE_POLICY_PRESETS: PemCagePolicyPresets;
export const PEMCAGE_DEFAULT_POLICY: PemPolicy;

export function createPemPolicy(base?: PemCagePolicyPresetName | PemPolicyOverrides | PemPolicy, overrides?: PemPolicyOverrides): PemPolicy;
export function getPolicy(name?: PemCagePolicyPresetName): PemPolicy;

export interface PemCageOptions extends PemPolicyOverrides {
  policy?: PemCagePolicyPresetName | PemPolicyOverrides | PemPolicy;
}

export interface PemCageTimedOptions extends PemCageOptions {
  now?: string | number | Date;
}

export interface PemCageFinding {
  readonly code: PemCageErrorCode;
  readonly severity: PemCageSeverity;
  readonly message: string;
  readonly field: string;
  readonly offset?: number;
}

export interface PemCageBaseReport {
  readonly kind: string;
  readonly policy: PemCagePolicyPresetName;
  readonly ok: boolean;
  readonly findings: readonly PemCageFinding[];
  readonly truncated: boolean;
  readonly totalFindings: number;
}

export type PemCageByteInput = string | Uint8Array | ArrayBuffer;
export type PemCageBinaryInput = Uint8Array | ArrayBuffer;

export interface PemBlock {
  readonly index: number;
  readonly label: string;
  readonly offset: number;
  readonly endOffset: number;
  readonly bodyOffset: number;
  readonly byteLength: number;
  readonly privateKey: boolean;
  readonly bytes: Uint8Array | null;
}

export interface PemParseResult {
  readonly inputBytes: number;
  readonly blockCount: number;
  readonly blocks: readonly PemBlock[];
}

export interface PemAuditReport extends PemCageBaseReport {
  readonly kind: 'pem';
  readonly blockCount: number;
  readonly labels: readonly string[];
}

export function parsePem(input: PemCageByteInput, options?: PemCageOptions): PemParseResult;
export function auditPem(input: PemCageByteInput, options?: PemCageOptions): PemAuditReport;
export function validatePem(input: PemCageByteInput, options?: PemCageOptions): PemAuditReport;
export function isSafePem(input: PemCageByteInput, options?: PemCageOptions): boolean;

export interface DerNode {
  readonly tagClass: 'universal' | 'application' | 'context' | 'private';
  readonly constructed: boolean;
  readonly tagNumber: number;
  readonly headerOffset: number;
  readonly lengthOffset: number;
  readonly valueOffset: number;
  readonly length: number;
  readonly endOffset: number;
  readonly depth: number;
  readonly value: Uint8Array;
  readonly children: readonly DerNode[];
}

export interface DerParseResult {
  readonly root: DerNode;
  readonly nodeCount: number;
  readonly maxDepth: number;
  readonly byteLength: number;
}

export interface DerAuditReport extends PemCageBaseReport {
  readonly kind: 'der';
  readonly nodeCount: number;
  readonly maxDepth: number;
  readonly rootTag: {
    readonly tagClass: 'universal' | 'application' | 'context' | 'private';
    readonly tagNumber: number;
    readonly constructed: boolean;
  } | null;
}

export function parseDer(input: PemCageBinaryInput, options?: PemCageOptions): DerParseResult;
export function auditDer(input: PemCageBinaryInput, options?: PemCageOptions): DerAuditReport;
export function validateDer(input: PemCageBinaryInput, options?: PemCageOptions): DerAuditReport;
export function isSafeDer(input: PemCageBinaryInput, options?: PemCageOptions): boolean;
export function decodeOidBytes(value: Uint8Array): string | null;

export interface PemSummary {
  readonly blockCount: number;
  readonly labels: readonly string[];
}

export interface DerSummary {
  readonly nodeCount: number;
  readonly maxDepth: number;
}

export interface SignatureAlgorithmSummary {
  readonly oid: string;
  readonly name: string;
}

export interface PublicKeySummary {
  readonly algorithm: string | null;
  readonly keyBits: number | null;
  readonly curve: string | null;
  readonly exponent: number | string | null;
}

export interface ExtensionSummary {
  readonly oid: string;
  readonly critical: boolean;
}

export interface CertificateSummary {
  readonly version: number;
  readonly serialNumber: string;
  readonly subject: string;
  readonly issuer: string;
  readonly selfIssued: boolean;
  readonly notBefore: string;
  readonly notAfter: string;
  readonly signatureAlgorithm: SignatureAlgorithmSummary;
  readonly publicKey: PublicKeySummary;
  readonly isCa: boolean;
  readonly pathLenConstraint: string | null;
  readonly extensions: readonly ExtensionSummary[];
  readonly fingerprintSha256: string;
}

export interface SubjectAltNameSummary {
  readonly type: string;
  readonly value?: string;
  readonly bytes?: readonly number[];
  readonly tagNumber?: number;
}

export interface CertificateAuditReport extends PemCageBaseReport {
  readonly kind: 'certificate';
  readonly inputType: 'pem' | 'der';
  readonly pem: PemSummary | null;
  readonly der: DerSummary;
  readonly certificate: CertificateSummary | null;
  readonly subjectAltNames: readonly SubjectAltNameSummary[];
  readonly fingerprintSha256: string | null;
}

export function auditCertificate(input: PemCageByteInput, options?: PemCageTimedOptions): CertificateAuditReport;
export function validateCertificate(input: PemCageByteInput, options?: PemCageTimedOptions): CertificateAuditReport;
export function isSafeCertificate(input: PemCageByteInput, options?: PemCageTimedOptions): boolean;

export interface ChainAuditReport extends PemCageBaseReport {
  readonly kind: 'chain';
  readonly chainLength: number;
  readonly certificates: readonly CertificateAuditReport[];
  readonly fingerprintsSha256: readonly (string | null)[];
}

export type PemCageChainInput = PemCageByteInput | readonly PemCageByteInput[];

export function auditChain(input: PemCageChainInput, options?: PemCageTimedOptions): ChainAuditReport;
export function validateChain(input: PemCageChainInput, options?: PemCageTimedOptions): ChainAuditReport;
export function isSafeChain(input: PemCageChainInput, options?: PemCageTimedOptions): boolean;

export function neutralizeTerminal(value: unknown): string;
export function neutralizeForTerminal<T>(value: T): T;
