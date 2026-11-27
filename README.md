# pemcage

`pemcage` is a zero-dependency X.509, PEM, ASN.1 DER, and private-key leakage security firewall for Node.js. It is designed for TLS and mTLS endpoints, custom-domain certificate upload handlers, SAML and OIDC signing-certificate import paths, CI secret scanners, and other services that must reject hostile certificate input before a general-purpose TLS parser sees it.

## Security properties

- Strict RFC 7468 PEM encapsulation parsing with byte, block-count, and block-size budgets.
- Detection of PEM smuggling and parser differentials, including hidden text outside markers, mismatched labels, nested BEGIN markers, unclosed blocks, legacy encrypted-PEM headers, malformed Base64, non-zero Base64 padding bits, whitespace smuggling, NUL bytes, control bytes, and non-ASCII input.
- Private-key leakage guards for private-key PEM labels and for PKCS#1, PKCS#8, encrypted PKCS#8, SEC1, DSA, and OpenSSH key structures hidden under public labels. Findings and errors never include private-key bytes or the Base64 body.
- Iterative ASN.1 DER parsing. The parser does not use recursion while scanning input and enforces depth, node, and byte budgets.
- Strict DER canonicality checks for indefinite lengths, non-minimal lengths, leading zero length octets, trailing garbage, truncations, BOOLEAN values, INTEGER sign extension, BIT STRING padding, malformed OIDs, high-tag encoding, primitive and constructed universal type misuse, and canonical time and string forms.
- Direct X.509 v1, v2, and v3 structure decoding without delegating security decisions to OpenSSL.
- Signature algorithm policy that blocks MD2, MD5, SHA-1, DSA, unknown algorithms, inner-outer algorithm confusion, and RSASSA-PSS parameters that are absent, malformed, SHA-1 based, or not bound to a strong MGF1 digest while allowing modern RSA, ECDSA, RSASSA-PSS, Ed25519, and Ed448 algorithms.
- Public-key strength policy for RSA size and exponent, named elliptic curves, Ed25519, and Ed448.
- Validity auditing with configurable time and clock skew, inverted dates, expiration, not-yet-valid certificates, and CA/Browser Forum style leaf lifetime caps.
- X.509 extension auditing for duplicate extension OIDs, unprocessed critical extensions, BasicConstraints, keyUsage and keyCertSign consistency, CA leaf misuse, empty or missing SANs, wildcard breadth, private or metadata IP SANs, cleartext URLs, and loopback, private-network, or internal AIA and CRL distribution point URLs. Distinguished names reject NUL, control, surrogate, and bidirectional characters that enable injection or display confusion.
- Chain auditing for length caps, duplicates, issuer loops, repeated subject identities, leaf-to-root ordering, CA constraints, pathLenConstraint, incomplete chains, and self-signed leaves.
- Prototype-pollution resistant option handling, typed errors, frozen policy objects, frozen reports, and fail-closed finding truncation.

## Install

```sh
npm install pemcage
```

Node.js 18 or newer is required. The package has no runtime dependencies and no development dependencies. It ships native ESM, generated CommonJS, TypeScript declarations, and a CLI.

## Quick start

```js
import { auditCertificate, isSafeCertificate } from 'pemcage';

const report = auditCertificate(pemText, {
  policy: 'strict',
  now: new Date()
});

if (!report.ok) {
  for (const finding of report.findings) {
    console.error(finding.code, finding.severity, finding.field, finding.message);
  }
}

const safe = isSafeCertificate(pemText, { policy: 'strict' });
```

`validateCertificate` has the same audit behavior but throws a typed `PemCageError` for the first error or critical finding.

## PEM scanning

```js
import { auditPem, parsePem } from 'pemcage';

const parsed = parsePem(input, {
  maxBytes: 1024 * 1024,
  maxBlocks: 4,
  maxBlockBytes: 256 * 1024
});

for (const block of parsed.blocks) {
  console.log(block.label, block.byteLength, block.privateKey);
}

const audit = auditPem(input, { policy: 'strict' });
```

Private-key labels are blocked by default. If a different lane explicitly needs to parse private-key PEM for a local key-management operation, it must opt in with `rejectPrivateKeys: false`. Certificate upload paths should not do that.

## DER scanning

```js
import { auditDer, parseDer } from 'pemcage';

const tree = parseDer(derBytes, {
  maxBytes: 1024 * 1024,
  maxDepth: 64,
  maxNodes: 100000
});

const report = auditDer(derBytes);
```

The scanner is iterative. A deeply nested input cannot exhaust the JavaScript call stack through the parser. The returned node tree is still bounded by `maxDepth`, `maxNodes`, and `maxBytes` and should remain the primary output consumers inspect.

## Certificate and chain audits

```js
import { auditCertificate, auditChain } from 'pemcage';

const leaf = auditCertificate(uploadedPem, {
  policy: 'strict',
  now: Date.now(),
  clockSkewSeconds: 300
});

const chain = auditChain([leafPem, intermediatePem, rootPem], {
  policy: 'mtls',
  now: Date.now()
});
```

Chain ordering is leaf first, then intermediates, then an optional self-issued root. The auditor compares encoded issuer and subject names, validates CA constraints, and enforces path length budgets. It is not a replacement for a TLS trust store or cryptographic path validation. It is a pre-validation security firewall that rejects malformed, weak, confused, or dangerous certificate input before trust validation.

## Policies

Use `getPolicy(name)` for a frozen preset or `createPemPolicy(base, overrides)` for a validated custom policy.

| Preset | Intended lane | Important behavior |
| --- | --- | --- |
| `strict` | Public TLS leaf uploads | SHA-256 or better, RSA at least 2048 bits or approved modern curves, SAN required, private keys rejected, 398 day leaf cap, CA leaves rejected, self-signed leaves rejected |
| `mtls` | mTLS client and server certificate ingestion | Strict leaf rules plus TLS EKU requirement and complete-chain requirement |
| `idp` | SAML or OIDC IdP signing certificate import | Allows self-signed leaf certificates and up to five calendar years while still blocking weak crypto, private keys, malformed DER, and PEM smuggling |
| `ca` | CA or root bundle review | Expects BasicConstraints cA=TRUE, does not require SANs, permits self-issued roots |

Example custom policy:

```js
import { createPemPolicy } from 'pemcage';

const policy = createPemPolicy('strict', {
  maxChainLength: 3,
  maxLeafValidityDays: 365,
  allowWildcardSans: false
});
```

Policies are validated, copied, and deeply frozen. Caller-owned override objects and arrays are not frozen or reused by reference.

## CLI

```sh
pemcage audit certificate.pem --policy strict --json
pemcage audit-chain leaf.pem intermediate.pem root.pem --policy mtls
pemcage inspect certificate.pem
pemcage audit-der certificate.der
```

When no file is supplied, the CLI reads bounded input from standard input without trimming it. Exit code `0` means no error or critical findings. Exit code `1` means the audit failed closed because of security findings. Exit code `2` means usage, input, or output failure. Human and JSON output is neutralized for terminal control characters, ANSI escapes, bidi controls, and Unicode line separators.

## API summary

- `parsePem`, `auditPem`, `validatePem`, `isSafePem`
- `parseDer`, `auditDer`, `validateDer`, `isSafeDer`, `decodeOidBytes`
- `auditCertificate`, `validateCertificate`, `isSafeCertificate`
- `auditChain`, `validateChain`, `isSafeChain`
- `createPemPolicy`, `getPolicy`, `PEMCAGE_POLICY_PRESETS`
- `PemCageError`, `PEMCAGE_ERROR_CODES`, `PEMCAGE_SEVERITY`
- `neutralizeTerminal`, `neutralizeForTerminal`

Reports contain audit metadata and public certificate metadata. They do not contain the original PEM text, raw Base64, private-key material, or raw certificate bytes.

## Error behavior

`PemCageError` exposes `name`, `code`, `detail`, optional `field`, and optional `offset`. Audit functions return frozen reports for hostile input. Validation functions throw the first error or critical finding. Boolean helpers catch input and option failures and return `false`.

A `maxFindings` value of zero is fail-closed. If hostile input creates findings, the report is not ok, is marked truncated, and exposes no findings. Positive caps replace the final visible finding with `PEMCAGE_FINDINGS_TRUNCATED` and fail the report.

## Threat model boundary

`pemcage` is a structural and cryptographic-policy firewall. It does not replace certificate transparency review, revocation checking, hostname verification, trust-root management, or full cryptographic chain verification in a TLS stack. Use it before those controls to reduce parser exposure, secret leakage, weak cryptography, parser differentials, SSRF references, and certificate confusion.

## Development

```sh
npm test
node scripts/build-cjs.mjs --check
node scripts/check-types.mjs
node scripts/cli-smoke.mjs
npm pack --dry-run
```

The test suite generates synthetic certificate fixtures in memory. No real private keys or vendor secrets are committed.
