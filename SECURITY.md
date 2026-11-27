# Security policy

## Reporting

Report suspected vulnerabilities through the issue tracker for the public repository only when the report can be shared publicly. For a report that must stay private, contact the maintainer through the security contact listed on the maintainer profile. Do not include private keys, production certificates with sensitive internal names, secrets, or personal data in a report.

## Scope

This package defends certificate ingestion paths against:

- PEM framing confusion and smuggling.
- ASN.1 DER parser resource exhaustion and canonicality attacks.
- Weak certificate signature algorithms and public keys.
- Accidental private-key upload or leakage.
- X.509 extension confusion, duplicate extension parser differentials, invalid CA use, unsafe SANs, and certificate metadata URLs that can lead scanners or fetchers toward internal network resources.

## Boundaries

The library is not a TLS trust store, certificate transparency monitor, revocation client, hostname verifier, or complete cryptographic path validation implementation. It is a pre-validation firewall. Callers remain responsible for trust anchors, revocation policy, host identity verification, and cryptographic chain validation in their TLS or identity platform.

## Secrets handling

Audit findings are designed not to echo private-key bytes, PEM Base64 bodies, or raw input. Do not disable `rejectPrivateKeys` in certificate upload lanes. Do not log complete untrusted PEM input alongside audit reports.

## Supported versions

Security fixes are applied to the latest published minor version. Users should pin exact versions and review changelogs before upgrading.
