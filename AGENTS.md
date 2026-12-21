# Working on @vanaheimr/cose

These instructions apply throughout the repository. Read [CONTRIBUTING.md](CONTRIBUTING.md)
before changing the library. Use English for code, comments, documentation and Git messages.

## Find the right module

- Start at `src/index.ts` for the public API. Keep internal helpers private.
- Use `src/cbor.ts` for codec access and `src/payload.ts` for payload canonicalization.
  Shared parsing budgets live in `src/limits.ts` and byte ownership in `src/snapshot.ts`.
- For signing, check `src/sign1.ts` (one signer), `src/sign.ts` (multiple signers)
  and `src/signature.ts` (individual signatures). Keep shared algorithm and detached
  payload decisions in `src/resolve.ts`.
- For MAC or encryption changes, check both message variants and `src/recipient.ts`.
  Check key restrictions in `src/key.ts`, shared key labels in `src/key-fields.ts`,
  family-specific parsing in the other `src/key-*.ts` files and header rules in
  `src/headers.ts`.
- Keep DER handling in `src/asn1.ts`, certificate parsing in `src/x509.ts` and
  `src/x509-extensions.ts`, and chain validation in `src/x5chain.ts`.

## Preserve interoperability

- Preserve the original protected header bytes, including the distinction between
  `h''` and `h'A0'`. Keep header map order and the presence or absence of the COSE tag.
  Test byte equality with the input separately from stability after one round trip.
- Verify the original payload and external AAD. Keep signing-time canonicalization
  separate from verification. Test detached payloads with the actual transmitted bytes.
  Use deterministic CBOR for RFC 9679 thumbprints.
- Follow `src/errors.ts`. Malformed COSE input throws `CoseError`. Retain the codec
  error as its cause when wrapping a `CborError`. Failed verification or decryption
  returns a reason. Never return plaintext on authentication failure.
- Enforce key operations, algorithm restrictions and critical headers across entry
  points. Threshold verification counts distinct public keys by thumbprint and
  distinct signatures. A key ID alone cannot establish signer identity.
- Use the existing cryptographic primitives and deterministic signing conventions.
  Callers supply keys and nonces. Preserve full-length MAC tag comparison.
- Keep caller-owned byte arrays separate from internal state. Test mutation of
  constructor inputs and returned arrays. Exercise limits with both encoded bytes
  and decoded CBOR values, including values at and just beyond each boundary.

## Develop and verify

Use Node.js 24.11+ on the 24.x line or Node.js 26+ for development. The runtime
floor in `package.json` applies to the built package. Run `npm ci` in a fresh checkout.

- Match the surrounding TypeScript style, relative `.ts` imports and short Apache-2.0
  source header. Keep `src/` portable across Node and browsers. Avoid `node:*`,
  `Buffer` and WebCrypto there.
- Start with a focused test, for example `npm test -- tests/multi-signature.test.ts`.
  Add a negative case for each new rejection rule. Preserve published vectors.
  Check new algorithms against independent vectors and the external
  [conformance suite](https://github.com/Vanaheimr/MCBORConformanceTests).
  The C# counterpart is [COSE.NET](https://github.com/Vanaheimr/COSE.NET).
  Its library lives under `COSE/` and its tests under `COSETests/`.
- Run `npm run verify` for code changes. It checks both TypeScript configurations,
  lints, builds, runs Vitest and generates the API reference. Build before running
  `tests/bundle.test.ts` separately. Report which checks ran and any omissions.
- For parser changes run `npm run test:fuzz`. Increase `COSE_FUZZ_RUNS` for deeper
  runs. Preserve corpus acceptance floors. Use `npm run test:coverage` for coverage.
- For performance changes add deterministic checks in `tests/performance.test.ts`.
  Run `npm run test:perf` separately on an idle host. Use `npm run bench` to compare
  measurements on the same machine and Node version.
- For packaging or platform changes run `npm run build`, then
  `node scripts/runtime-smoke.mjs` and `npm run test:browser`. Use `--minimum`
  with the smoke script only on the exact runtime floor. Install missing browser
  engines with `npx playwright install chromium firefox webkit`.

## Prepare the change

- Document public exports with TypeDoc and update examples in [README.md](README.md).
  Review `npm run test:api` changes against `tests/public-api.txt` before updating
  the snapshot. Test the installed tarball with `npm run test:package`.
  Record notable changes under `[Unreleased]` in [CHANGELOG.md](CHANGELOG.md).
- Keep generated output in `dist/`, `docs/api/` and `coverage/` out of source changes.
  Include lockfile updates when changing dependencies or package metadata that it tracks.
- Follow [SECURITY.md](SECURITY.md) for private reports. Releases are manual
  maintainer actions with signed tags and MFA. See [docs/releasing.md](docs/releasing.md).
  Use `npm pack --dry-run` to inspect package contents without publishing.
