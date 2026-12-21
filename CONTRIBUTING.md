# Contributing

Thank you for considering a contribution. This library signs measurement data
that legal metrology depends on, so a few of the rules below are stricter than
in an average TypeScript project. They exist because a signature that fails in
another implementation — or verifies when it must not — is worse than a
missing feature.

## Getting started

Use Node.js 24.11+ on the 24.x line or Node.js 26+ for development.
The published package runs on Node.js 24.0.0 and later. The build tool
`tsup` requires at least 24.11.0 on the 24.x line.

```bash
npm ci
npm run verify
```

`verify` runs both type checks, the linter, the build, the tests and the API
reference — the same sequence as CI and as `prepublishOnly`. Run it before
opening a pull request.

## Project language

English, everywhere: code, identifiers, comments, documentation, commit
messages, issues and pull requests.

## The rules that are not negotiable

1. **Preserve authenticated bytes.** Reuse the protected byte string verbatim
   and preserve header map order and tag presence. Outer CBOR heads may
   shorten during serialization. Test the original protected bytes separately
   from the stable encoding after the first round trip. RFC 9679 thumbprints
   require deterministic encoding.

2. **Verification returns; malformation throws; nothing else escapes.**
   A failed signature, tag or decryption is the expected outcome of checking
   untrusted data and comes back as a value carrying the reason. Structurally
   broken input throws `CoseError`. A `TypeError` or `RangeError` escaping a
   parser is a defect — `tests/fuzz` exists to catch exactly that, and has.

3. **Check algorithms across implementations.** Pin the implementation to
   independent vectors and check interoperability with
   [COSE.NET](https://github.com/Vanaheimr/COSE.NET) through the
   [conformance suite](https://github.com/Vanaheimr/MCBORConformanceTests).
   The suite also covers COSE.PY and COSE.RS. Explain how a proposed
   algorithm will be checked against another implementation before adding it.

4. **One implementation, both platforms.** Nothing in `src/` touches `node:*`,
   `Buffer` or WebCrypto; the cryptography is the `@noble` family end to end.
   The claim is enforced twice — `tsconfig.browser.json` type-checks `src/`
   against a world with no Node in it, and `tests/bundle.test.ts` runs the
   bundled library in a V8 context with no Node globals at all.

5. **Signing is deterministic and takes no randomness.** ECDSA is RFC 6979,
   ML-DSA is the deterministic variant of FIPS 204, and keys and nonces are
   the caller's — nothing in this library draws randomness, which is what
   makes every published example recomputable. An API that generated either
   would make messages unreproducible and hide nonce management from the one
   party who can do it correctly.

6. **Symmetry buys constant time.** Whoever can verify a MAC can forge one,
   so the tag comparison must not say where the first difference lies. Keep
   the accumulating-XOR shape; an early return there is a security bug, not a
   style choice.

## Tests

After building, run `npx playwright install chromium firefox webkit` once
and `npm run test:browser` to exercise the built package in all three engines.
Run `node scripts/runtime-smoke.mjs` to check the built package with both
ESM and CommonJS. CI passes `--minimum` to check the exact Node.js version
declared in `engines.node`.

`npm run bench` measures ES256, ML-DSA-44, composite signing and verification,
certificate parsing and chain validation. It reports the median of five
warmed-up batches. Compare runs on the same machine and Node version.

Run `npm run test:perf` on an idle host, separately from coverage. It checks
paired timing budgets for certificate parsing and large Sign1 messages.
The README lists the reference operations and thresholds. Investigate both
sides of a failed comparison before changing a budget. Keep deterministic
work checks in `tests/performance.test.ts` so they run with the normal suite.

- Golden vectors are somebody else's published bytes — RFC 9052, RFC 9338,
  RFC 6979, RFC 4231, the worked record of the Metrological CBOR
  specification, certificates minted by Bouncy Castle. They are not to be
  "adjusted": if a vector fails, the code is wrong.
- Negative tests belong to every normative MUST.
- The fuzz suites in `tests/fuzz` measure how often their corpus is
  *accepted*, not only what it produces. Every other property there is of the
  form "if it was accepted, then …", which holds vacuously over a corpus that
  has stopped reaching the parser. If you narrow the corpus, expect those
  floors to fail, and fix the corpus rather than the floor.

## Public API and compatibility

After building, `npm run test:api` compares the public declarations with
[the reviewed snapshot](tests/public-api.txt). It follows re-exports, omits
private members and records the external codec exports by name. Review
dependency changes separately. The check runs in the normal test suite.
For intentional changes, inspect the failing diff against the previous release,
update with `npm run test:api -- -u` and review the snapshot diff in Git.
Record behavior changes and migration steps under `[Unreleased]`.

Mark deprecated exports with TypeDoc `@deprecated`, name the replacement,
provide a migration example and keep the old behavior tested. Remove them
only in an announced breaking release (minor before 1.0, major afterwards).
Keep existing consumer fixtures in [tests/consumers](tests/consumers) working
through the migration period.

`npm run test:package` installs the tarball in a fresh project, checks ESM and
CommonJS and compiles and runs the previous API consumer there. It requires
a build and either registry access or cached dependencies. Follow the
[release checklist](docs/releasing.md) for a release.

## Documentation

- Keep the [message architecture](docs/architecture.md) in sync with changes
  to message layouts, authenticated inputs and dependencies between modules.
- After changing the algorithm or curve registry, run `npm run docs:algorithms`.
  Review and commit both [the reference](docs/algorithms.md) and the generated
  table in README.md. The test suite checks both against the source registries.
- Every TypeScript fence in README.md has a unique `<!-- example: name -->`
  marker. Add its inputs and expected result to [the example tests](tests/readme.test.ts).
  They compile and execute the exact snippets against the built package.

- Every exported function, class and interface carries a doc comment saying
  what it is for, not what it does. `npm run docs:api` builds the reference,
  and treats a symbol reachable from the API but not exported, or a link that
  goes nowhere, as an error.
- Typedoc's `notDocumented` check is deliberately off, as it is for the
  codec: what it reports is fields whose one-line restatement of the type
  would bury the warning that matters.

## Commits and pull requests

- One logical change per pull request; keep the diff reviewable.
- Update `CHANGELOG.md` under `## [Unreleased]`.
- New source files carry the same short Apache-2.0 header the existing files
  do.

## Security

Please report vulnerabilities privately; see [SECURITY.md](SECURITY.md) —
which also says what counts as one here.

## License

By contributing you agree that your contributions are licensed under the
Apache License 2.0, as described in [LICENSE](LICENSE).
