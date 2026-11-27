# Changelog

## 1.0.0

Initial release.

- Strict RFC 7468 PEM scanner with smuggling and private-key leakage defenses, including hidden private-key structure detection.
- Iterative strict ASN.1 DER parser with resource budgets and canonicality enforcement.
- Direct X.509 certificate decoder and security auditor with critical-extension, keyUsage, name-injection, and RSASSA-PSS parameter hardening.
- Chain ordering, duplicate, issuer-loop, CA constraint, path length, and completeness audits.
- Strict, mTLS, IdP, and CA policy presets.
- Dual ESM and CommonJS package with strict TypeScript declarations.
- Terminal-safe CLI with audit, chain audit, inspection, and DER audit commands.
