# Contributing

Contributions are welcome for correctness, security hardening, deterministic tests, documentation clarity, packaging, and platform compatibility.

## Required checks

Run these checks before submitting a change:

```sh
npm test
node scripts/build-cjs.mjs --check
node scripts/check-types.mjs
node scripts/cli-smoke.mjs
npm pack --dry-run
```

All examples in `examples/` must also run successfully.

## Rules for security changes

- Keep the package free of runtime and development dependencies.
- Preserve Node.js 18 compatibility.
- Add adversarial regression tests for every parser or policy change.
- Do not commit real private keys, production secrets, or vendor credentials.
- Synthetic fixtures must be generated deterministically in test helpers or must contain only non-sensitive public test data.
- Do not echo private-key material, raw PEM Base64, or secrets in findings, errors, logs, or test snapshots.
- Keep the ESM source in `src/` as the source of truth and regenerate `cjs/index.cjs` with `node scripts/build-cjs.mjs`.
- Keep TypeScript declarations strict and free of the `any` type.
- Keep CLI output terminal-safe.

## Style

Use plain JavaScript, small explicit helpers, bounded loops, and immutable public reports. Avoid recursion in input-driven parsers. Prefer fail-closed behavior and typed errors over silent correction.
