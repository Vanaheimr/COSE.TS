# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Until 1.0.0 the public API may change in minor releases.

The C# implementation is now [COSE.NET](https://github.com/Vanaheimr/COSE.NET).
Earlier entries use its current name for continuity. C# revision IDs before
[the standalone repository was created](https://github.com/Vanaheimr/COSE.NET/commit/8ab765fe93d1e917d6bae92652c02a5c6cb25e5d)
refer to the original repository's history.

## [Unreleased]

### Tooling

- Type checking and declaration generation use TypeScript 7.1 through
  `@typescript/native`. TypeDoc and typescript-eslint 8.79 still require
  the TypeScript 6 compiler API.

### Fixed

- A certificate whose `keyUsage` named BIT STRING contains trailing zero bits
  (such as `03 02 06 80` or `03 03 00 80 00`) is refused, as X.690, Section
  11.2.2 demands.

## [0.20.1] — 2026-12-28

A patch. No export is added or removed. Malformed keys are refused with a
`CoseError` where an error of the elliptic curve library came through, and a
certificate with a badly encoded bit string is no longer accepted. The codec
stays at `@vanaheimr/metrological-cbor` 0.15.0.

### Fixed

- `CoseKey.parse`, `X509Certificate.parse` and `decompressY` throw a `CoseError`
  for a compressed point that does not exist on its curve or whose x coordinate
  has the wrong width. They let the error of the elliptic curve library through,
  usually a `RangeError`. Such a key was refused before as well.
- `CoseKey.fromPrivateScalar`, `publicKeyFor` and ECDSA signing throw a `CoseError`
  for a private key that is zero or not below the group order. `publicKeyFor` does
  so for a private key of the wrong width as well. These cases also raised an
  error of the elliptic curve library.
- A DER BIT STRING whose unused bits are not zero is refused, as X.690, Section
  11.2.1 demands and COSE.RS does already. A certificate whose `keyUsage`
  extension had such bits set was read as if they were zero.

### Changed

- The lockfile moves to `@noble/post-quantum` 0.8.1, `@noble/curves` 2.5.2 and
  `@noble/hashes` 2.5.1. The published ranges already allow them and stay as they
  are. ML-DSA is rewritten for speed in 0.8.1. Its keys and signatures are
  byte-identical to those of 0.8.0 in a randomized comparison.
- CI skips macOS with a warning when GitHub has no macOS runner free. A failure
  on macOS still fails the run.

## [0.20.0] — 2026-12-22

A minor, because it adds an option to certificate chain verification. The
option is off by default, and without it nothing changes from 0.19.0. The codec
stays at `@vanaheimr/metrological-cbor` 0.15.0.

### Added

- Added `requireProtectedCertificate` to both `verifyWithCertificateChain` methods.
  It refuses a signer whose protected header holds neither `x5chain` nor `x5t`,
  as RFC 9360 section 2 asks for. The default still accepts such a message.

## [0.19.0] — 2026-12-22

A minor, because the codec moves to `@vanaheimr/metrological-cbor` 0.15.0 and
COSE re-exports `cbor` and `CborValue`. The code of this library is the one in
0.18.0: the same input is accepted and the same output written. Projects that
also depend on the codec should move both packages together. COSE 0.18.0
requires codec 0.14, so npm would install a second copy next to 0.15.0.

### Changed

- Updated `@vanaheimr/metrological-cbor` to 0.15.0, which is ESM only. Its
  accepted input and output are unchanged. `require()` keeps working on every
  supported Node.js version.

### Fixed

- CommonJS code that loaded both packages with `require()` had every codec
  class twice. The `CborError` that is the `cause` of a `CoseError` was no
  `instanceof` the `CborError` it had required. Both are now the same class.

## [0.18.0] — 2026-12-22

This release fixes a denial of service in certificate chain verification.
Update if you call `verifyWithCertificateChain` or
`CoseCertificateChain.validate` on untrusted input. Earlier versions with
these methods have no limit on the length of a chain.

It is a minor for three reasons. The minimum Node.js version rises to 24.11.0.
The codec moves to `@vanaheimr/metrological-cbor` 0.14.0, and because COSE
re-exports `cbor` and `CborValue`, every codec minor is a COSE minor. And it
adds API: certificate chains for each signer of a `CoseSign`, and limits on
strings and certificate chains. Chains of more than 16 certificates and strings
above 16 MiB are now refused unless the caller raises the limit.

### Added

- Documented the six COSE message types, their dependencies and the
  nested charging transaction in the [architecture overview](https://github.com/Vanaheimr/COSE.TS/blob/master/docs/architecture.md).
- Generated an algorithm and curve reference from the TypeScript registries.
  Run `npm run docs:algorithms` to refresh it and the README summary.
- `CoseParseLimits.maxStringBytes` sets the per-string byte limit on both
  encoded and pre-decoded input. It defaults to 16 MiB and counts text in
  UTF-8 bytes. Raise it explicitly for larger attached payloads. Callers
  building a `Required<CoseParseLimits>` object should spread
  `DEFAULT_COSE_LIMITS` before applying their overrides.
- `maxCertificates` in the chain validation options limits the certificates
  in an `x5chain`. It defaults to 16. Raise it explicitly for longer chains.
- `CoseSign.verifyWithCertificateChain` checks one signature against the
  `x5chain` of its signer. `CoseSign.sign` and `addSignature` write a chain
  given as `certificateChain`. `CoseSignature` exposes `certificateChain` and
  `certificateThumbprint`.
- Examples for a quick start and a quorum of certified signers in the README.

### Changed

- Updated `@vanaheimr/metrological-cbor` to 0.14.0. Its decoder now counts
  indefinite string chunks against `maxItems`, removing a separate wire scan.
- **Breaking change.** The minimum Node.js runtime is now 24.11.0. CI tests
  the built package on that exact version and runs the full suite on Node.js
  24 and 26. Browser support is unchanged.

### Security

- An untrusted `x5chain` could hold thousands of certificates, and validation
  checked every signature before looking for a trust anchor. One 1 MiB message
  blocked `verifyWithCertificateChain` for several seconds. Chains above
  `maxCertificates` now fail before any signature check, and signatures are
  checked from the trust anchor down. When a chain has several defects, the
  reported reason can differ from 0.17.0. Apart from chains above the limit,
  the verdict is the same.

### Fixed

- Corrected the README on the supported key types and the certificate corpus.
- Count each indefinite string chunk towards `maxItems` during decoding.
  Decoded values contain only the joined string.
- Pre-decoded CBOR values now respect the same per-string limit as wire input.
- Payload canonicalization and detection propagate unexpected exceptions.
  Non-CBOR payloads still pass through unchanged and report as noncanonical.
- Clarified that serialization preserves protected bytes and tag presence.
  Non-preferred CBOR heads in the envelope can be shortened.

### Development

- Updated the development tooling. The fuzz suites now await the asynchronous
  runner and sampler of fast-check 5.
- Linked the generated cross-language feature matrix. The conformance suite
  now checks `maxVerificationPairs` on messages from all four implementations.
- Added six COSE_Sign1 test vectors shared with COSE.NET, COSE.PY and
  COSE.RS to check string limits on encoded and pre-decoded input.
- Split key decoding into common labels and curve, symmetric, RSA and AKP
  modules. The public factories and parser signatures remain unchanged.
- Test the README examples and reviewed TypeScript declarations in Vitest.
  CI installs a real tarball and runs a consumer of the 0.17 API.
- Consolidated the manual release procedure and added version consistency
  checks for the tag, manifest, lockfile and changelog.
- Added `AGENTS.md` with repository guidance for COSE interoperability,
  focused tests and package verification.
- Updated references and test vector provenance for the standalone COSE.NET
  project. [MCBORConformanceTests](https://github.com/Vanaheimr/MCBORConformanceTests)
  now handles cross-signing in place of the local interop runner.
- COSE.NET includes the following changes from the original C# repository
  for compatibility with COSE.TS 0.17.0.
  - Certificate path checks including constraints, policies, critical extensions,
    trust anchor selection and the revocation callback (`0376ca90`).
  - Key operations, algorithm restrictions and rejection of duplicate key
    labels and conflicting or unsupported algorithm headers (`53fa6ddf`).
  - The six [parsing limits](https://github.com/Vanaheimr/COSE.NET/blob/master/COSE/COSEParseLimits.cs)
    present in 0.17.0 (`6868346b`).
  - `COSESign.VerifySignatures`, `VerifyAll`, `VerifyThreshold`, per-signature
    external data and `MaxVerificationPairs` (`9479fcd8`).
  - Codec errors wrapped in `COSEException` with the original `CBORException`
    as the inner exception (`280cba1f`).
  - Defensive copies of byte arrays and read-only lists (`04c51e86`).

## [0.17.0] — 2026-12-13

A minor, for three reasons. The codec moves to `@vanaheimr/metrological-cbor`
0.13.0, and because COSE re-exports `cbor` and `CborValue`, every codec minor
is a COSE minor. It adds API: verification of several signers at once, parse
limits, key operations and options for certificate purpose, policy and
revocation. And it refuses what 0.16.1 accepted: keys used against their
`key_ops` or `alg`, conflicting `alg` headers, COSE keys with a label given
twice, certificate paths that break a path length, a name constraint, a
restricted extended key usage or a critical extension it cannot process.
Codec failures now arrive as `CoseError`, with the `CborError` as `cause`, and
messages, keys and certificates are frozen. Code that changed their fields in
place, or caught `CborError` from `parse`, needs a change. The RFC and cose-wg
vectors are still reproduced byte for byte. At release time the C# code
now in COSE.NET lacked these path checks, so the implementations could
disagree about chains carrying such constraints.

### Added

- `CoseSign.verifyAll(keys, options)` requires one valid signature per
  expected public key. `verifyThreshold(keys, n, options)` accepts a quorum
  of distinct signers. Both deduplicate public key thumbprints and signature
  bytes. `verifySignatures(keys, options)` returns individual outcomes and
  failure reasons indexed by signature and key. All three support
  per-signature external data and default to at most 4,096 candidate pairs.
- `CoseParseLimits` sets per-call limits on message size, CBOR depth and
  items, signature count, total recipients and recipient depth. The defaults
  are 32 MiB, 64 levels, 65,536 items, 64 signatures, 128 recipients and
  eight recipient levels. See `DEFAULT_COSE_LIMITS` and the README.
- `CoseKeyOperation` and `keyOperations` configure permitted operations.
  X.509 callers can specify an extended key usage, certificate policy and
  synchronous revocation callback.

### Changed

- Messages, headers, keys, recipients and certificates copy byte arrays
  on input and on public reads. To modify a message, build a new object
  or edit the serialized bytes and parse them again. Nested collections
  are frozen.
- COSE parsing and encoding wrap codec failures in `CoseError`. Inspect
  `cause` for the original `CborError`, now re-exported. The CBOR dependency
  moves to `@vanaheimr/metrological-cbor` 0.13.0.
- Message and recipient operations enforce key usage and algorithm
  restrictions. Key import rejects duplicate labels. Certificate validation
  checks path length, name constraints and critical extensions and tries
  same-subject trust anchors. Restricted EKUs require an application purpose.
- The minimum Node.js runtime is 20.19.0.

### Performance

- X.509 parsing shares a private DER buffer across nested fields and keeps
  public byte access isolated. Single-octet OID arcs skip bigint arithmetic.
- CI checks DER buffer ownership, signature input reuse and paired timing
  budgets for EC, RSA-PSS and post-quantum certificate parsing and 1 MiB
  Sign1 messages. Run the timing checks with `npm run test:perf`.
- Reuse owned payload and ciphertext buffers internally during verification
  and serialization. Avoid a second copy of independently decoded bodies.
  Prepare the signature input once per signer across candidate keys.
  Header duplicate detection now uses a set.

### Development

- The 0.17.0 nightly workflow ran `npm run test:interop` against the
  predecessor of COSE.NET for detached three-party signing and the
  complete encrypted charging record.
- Added regression tests for modified nested signatures, duplicate signers,
  key restrictions, certificate policy, byte ownership, codec errors and
  resource boundaries. `npm run bench` measures large messages, post-quantum
  keys, multi-signature verification and certificate operations.
- CI tests Node.js 22, 24 and 26, the built package on 20.19.0 and three
  browser engines through Playwright. Nightly dependency resolution ignores
  the lock file. Updated ESLint, tsx, Node types and transitive development
  dependencies within their existing ranges.
- The README links the Python, TypeScript and C# implementations of
  metrological CBOR and says what the conformance suite covers (3a37e52).

## [0.16.1] — 2026-12-09

A patch for the declarations of 0.16.0, which a project without the Node types
could not compile against. The code, the API and the dependencies are
unchanged; every message 0.16.0 wrote, this release writes byte for byte the
same.

### Fixed

- **The declarations compile without the Node types again.** 0.16.0 declared
  `COMPOSITE_PREFIX` as a `NodeJS.NonSharedUint8Array`: tsc inferred the type
  of `new TextEncoder().encode()` with `@types/node` in scope and wrote it into
  `dist/composite.d.ts` as it was. A project without the Node types — any
  browser project — that checks its libraries (`skipLibCheck: false`) failed
  with "Cannot find namespace 'NodeJS'", and ChargyCore's packed-consumer test
  did. The constant is now typed `Uint8Array<ArrayBuffer>` by hand; its bytes
  are unchanged.
- `tests/bundle.test.ts` type-checks `dist/index.d.ts` as a browser project
  sees it, with the DOM library, no `types` and `skipLibCheck: false`, so a
  Node type that leaks into a declaration fails `npm run verify` rather than a
  user.

## [0.16.0] — 2026-12-09

A minor, for two reasons. It adds an algorithm and with it new API: the
composite of ML-DSA-44 and Ed25519 of RFC 10073, as COSE algorithm −58, which
draft-ietf-jose-pq-composite-sigs requests and IANA has not registered yet.
And it refuses what it accepted before: Ed25519 is verified as RFC 8032 says
and no longer by the laxer rules of ZIP-215, as COSE.NET verifies it. Every message
0.15.1 wrote, this release writes byte for byte the same, and every signature
an RFC 8032 signer makes still verifies. The dependencies are unchanged.

### Added

- **The composite of ML-DSA-44 and Ed25519** [RFC 10073],
  id-MLDSA44-Ed25519-SHA512, as COSE algorithm `ML-DSA-44-Ed25519`
  (`CoseAlgorithms.MLDSA44_Ed25519`) at −58, the identifier
  draft-ietf-jose-pq-composite-sigs requests. IANA has not registered it yet,
  and the entry is provisional until it does, as it is in COSE.NET (a6be9f36).
  Both halves sign `Prefix ‖ Label ‖ len(ctx) ‖ ctx ‖ SHA-512(M)`, ML-DSA with
  the label as its context and the zero randomness of FIPS 204, Ed25519 as it
  is; a signature is valid only if both halves are, and the Ed25519 half is
  checked as RFC 8032 says, as all of EdDSA now is (below). A new algorithm
  family, `composite`.
- Its COSE key is of key type AKP: `pub` the ML-DSA public key and then the
  Ed25519 one (1344 bytes), `priv` the ML-DSA seed and then the Ed25519 private
  key (64 bytes), made by `CoseKey.fromAkpSeed` and `fromAkpPublicKey` as an
  ML-DSA key is. A composite private key that does not belong to the public key
  beside it is refused when it is used to sign.
- Certificates whose key or signature is the composite, OID
  1.3.6.1.5.5.7.6.39, are read and verified, in `x5chain` as everywhere; its
  algorithm identifier has to be written with the parameters absent, as
  RFC 10073 Section 7 says.
- `src/composite.ts`, exported: `CompositeAlgorithms`, `compositeByName`,
  `compositeMessageRepresentative`, `compositePublicKeyFor`, `compositeSign`,
  `compositeVerify` (each with an optional context, for the RFC's vectors),
  `COMPOSITE_PREFIX` and the type `CompositeParameters`.
- `tests/composite.test.ts`, against the vectors COSE.NET checks itself with
  (`tests/composite-vectors.json`): the vector of the RFC's authors — its key,
  its PKCS#8, its self-signed certificate, its signature with and without a
  context — and Figure 7 of the draft, a COSE_Sign1 under the key two seeds of
  zeroes make, read and written again byte for byte.

### Changed

- **Ed25519 is verified as RFC 8032 says, no longer by the rules of ZIP-215.**
  `eddsaVerify`, and with it every COSE_Sign1, COSE_Sign, countersignature and
  certificate signed with `EdDSA` or `Ed25519`, now refuses a public key or an
  R whose encoding is not canonical (y not below p) and a public key of small
  order. `@noble/curves` checks Ed25519 by ZIP-215 unless told otherwise, and
  under ZIP-215 the neutral element written as y = p + 1, as the key and as R
  with S zero, verifies for every message; COSE.NET refuses it, as RFC 8032 does,
  and the two now agree. No signature an RFC 8032 signer makes is affected.
  Ed448 was strict already.

## [0.15.1] — 2026-12-09

A patch: nothing in the API or in what this package accepts or refuses
changes. It takes `@noble/post-quantum` 0.8.0, whose range moves because under
0.x a minor is outside the old one, and with it ML-DSA signing and verifying
several times faster. The codec stays at `^0.12.0`, and every message 0.15.0
wrote, this release writes byte for byte the same. The development tooling
leaves behind two advisories that never reached the published package.

### Changed

- **`@noble/post-quantum` 0.8.0**, the range moving from `^0.7.1` to `^0.8.0`
  because under 0.x a minor is outside it. It brings ML-DSA up to 15 times
  faster in signing and 11 times in verifying, by its own measurements, and the
  noble curves, hashes and ciphers 2.5.0 with it, which the `^2.4.0` ranges
  already admit. ML-DSA signs byte for byte as before: the deterministic
  vectors still pass. 0.8.0 throws on an ML-DSA signature of the wrong length
  where 0.7 returned false, which this package never reaches, because it
  refuses such a signature by its width before calling noble. No type of
  `@noble/post-quantum` is part of this package's API, so nothing changes for
  a caller but the speed.

### Development

- **The `minimatch` override now starts at `^11.0.7`**, for GHSA-cf2h-pxjq-68xw
  (CVE-2026-140008): long wildcard patterns compile in quadratic time, a
  regression of 11.0.0 that 11.0.7 fixes. The override is what kept every copy
  at 11.0.3, so Dependabot could raise an alert and no pull request; the lock
  file has 11.0.10 now. `cross-spawn` goes to 7.1.2 alongside, for
  GHSA-ghv9-86vm-4v8m. Both are reached only through eslint and typedoc, and
  neither is in the published package. The caveat of 0.11.0 stands: the
  override holds while `src/` stays flat.
- **The development tooling moved within its ranges**, by the two Dependabot
  pull requests #4 and #5 and an `npm update`: eslint 10.14.0 → 10.16.0,
  typescript-eslint 8.72.1 → 8.75.0, vitest and `@vitest/coverage-v8` 5.1.0 →
  5.1.2, fast-check 4.10.2 → 4.11.0, globals 17.14.0 → 17.15.0 and
  `@types/node` 26.6.6 → 26.6.11. TypeScript stays at 6, which typedoc and
  typescript-eslint still require.
- **The test corpus carries the key of `rsaRoot`** (fd446d4). The conformance
  suite's `issuerKeys` gained it, because the suite issues the authority again
  with its key written as `id-RSASSA-PSS` to ask both implementations what
  0.15.0 made this package refuse. Every certificate and every other key is
  what it was, and nothing here reads `issuerKeys`: the copy only stays level
  with the suite's.

## [0.15.0] — 2026-11-05

A minor, for either of two reasons. It reads and verifies the countersignature
of RFC 8152 at label 7, which RFC 9052 says new implementations must
understand, and adds public API for it and for the restriction a certificate
puts on its key. And it refuses what 0.14.0 accepted under a key written as
`id-RSASSA-PSS`: a message signed with RSASSA-PKCS1-v1_5 under such an
end-entity key, and a certificate signed in the other scheme, or with another
hash than the key names, by such an authority or trust anchor. An
`rsaEncryption` key is not affected. The codec stays at `^0.12.0`, and every
message 0.14.0 wrote, this release writes byte for byte the same. COSE.NET refuses
the same since 70e1eac1 and 7642de3d.

### Added

- **The countersignature of RFC 8152 is read and verified** (header parameter
  7). RFC 9052, Section 3.1 says it "must be understood by new implementations,
  to remain compatible with senders that adhere to" RFC 8152, and until now
  this library carried the name and read nothing there.
  `CoseSign1.rfc8152Countersignatures` reads it, a COSE_Signature or an array
  of them, through the same reader as `countersignatures`.
  `verifyRfc8152Countersignature` verifies one over the Sig_structure of RFC
  8152, Section 4.4, which the static `toBeRfc8152Countersigned` builds, with
  the context `RFC8152_COUNTERSIGNATURE_CONTEXT` ("CounterSignature"). The
  checks on the countersignature itself, its `crit` and its algorithm, are the
  ones version 2 runs. Nothing writes one: `addCountersignature` writes
  version 2, as before. The doc comments say what a valid one does not
  attest. The body signature is not part of what it signs, so it can be
  replaced and the countersignature still verifies, and a test states exactly
  that. The tests are held to the working group's own examples,
  `countersign/signed1-01` and `signed1-02` of cose-wg/Examples, the ones COSE.NET
  is held to since fb3314be.
- **`X509Certificate.restrictedToRsassaPss`**: whether the certified key is
  written as `id-RSASSA-PSS` [RFC 4055, Section 3.1], with or without
  parameters.

### Changed

- **An `id-RSASSA-PSS` key verifies nothing but RSASSA-PSS.** Its owner writes
  that identifier "to limit the use of the public key exclusively to
  RSASSA-PSS", and `CoseSign1.verifyWithCertificateChain` now refuses a
  message in any other scheme under such a key: "... restricts its key to
  RSASSA-PSS, and this message is signed with 'RS256', which is not RSASSA-PSS
  [RFC 4055, Section 3.1]!". The scheme is asked before the hash, so a message
  under a key whose parameters name a hash is refused for its scheme as well.
  The 0.14.0 entry recorded the key without parameters as unenforced, because
  no COSE algorithm names "RSASSA-PSS with whichever hash". The certificate
  keeps the restriction now, which needs no such name. RFC 4055 states the
  restriction as a wish rather than as a MUST; it is honoured all the same, as
  COSE.NET honours it since 70e1eac1. A message signed with RSASSA-PKCS1-v1_5
  under such a key, which 0.14.0 verified when the parameters were absent, is
  refused. An `rsaEncryption` key stays open to either scheme.
- **An authority's `id-RSASSA-PSS` key signs nothing but RSASSA-PSS either.**
  The restriction is the key's, and the key of an issuer is what signs
  certificates, yet `X509Certificate.verifySignedBy` checked only that the
  signature verified under the issuer's two integers. It now refuses a
  certificate signed in the other scheme by such an issuer, with or without
  parameters, and, where the issuer's parameters name a hash, one signed with
  any other `PS*`: "all parameters in the signature structure algorithm
  identifier MUST match the parameters in the key structure algorithm
  identifier except the saltLength field" [RFC 4055, Section 3.3]. The salt
  needs no comparison of its own, since a certificate's `PS*` signs with a salt
  as long as its hash and a key's floor is never above it. A trust anchor is
  held to it too, because the last certificate of a chain is checked against
  it by the same method. Under such an authority, a certificate signed with
  RSASSA-PKCS1-v1_5, or with another hash than the one the authority's key
  names, which 0.14.0 accepted, is refused. COSE.NET refuses the same since
  7642de3d.

### Development

- **COSE.NET also signs with multi-prime RSA keys.** The C# implementation
  gained support in `244aa8c3`, an hour before 0.14.0 was published, correcting
  the assumption in that release's notes. Both implementations sign the
  conformance suite's three-prime key to the same 256 bytes, each verifies the
  other's message, and the suite's row for it is normative since e2e186b. The
  README records this correction.

## [0.14.0] — 2026-11-04

A minor, because it reads two forms of RSA key that 0.13.0 refused: a
certificate whose key is written as `id-RSASSA-PSS` [RFC 4055], which
restricts it to RSASSA-PSS, and a private key of more than two primes [RFC
8230, Section 4], which it now signs with. Both come with public API —
`RsaOtherPrime`, `RsaPrivateKey.other` and `CoseKey.other`. It also fixes the
public half of such a key, which handed out its third prime. Nothing 0.13.0
accepted is refused now, the codec stays at `^0.12.0`, and every message
0.13.0 wrote, this release writes byte for byte the same.

### Added

- **`id-RSASSA-PSS` as an X.509 key type [RFC 4055, Section 3.1].** The other
  way of writing an RSA key into a certificate, and the one that says what the
  key is *for*: `rsaEncryption` leaves a key open to either RSA scheme, while
  this identifier is used "when the RSA private key owner wishes to limit the
  use of the public key exclusively to RSASSA-PSS". Its parameters "may be
  either absent or present when used as subject public key information" — the
  one place in a certificate where this identifier may appear without them —
  and where they are present they name the hash, and a scheme with a hash is
  exactly one COSE algorithm. So the key carries that algorithm, and the
  message is held to it by `resolveAlgorithm`, where every other restricted
  key type is held to its own. Where they are absent, nothing is attached, for
  the reason under *Development* below.
- **RSA keys with more than two primes [RFC 8230, Section 4].** The further
  primes travel as an array at label −9, each a map of r_i, d_i and t_i at
  −10, −11 and −12, and a key carrying them is now signed with rather than
  refused: RSASP1 runs the multi-prime steps of RFC 8017 Section 5.1.2 — one
  more exponentiation per prime, then the two-prime join repeated — and the
  fault check that already verified every signature before returning it covers
  them as it covers the rest. `RsaPrivateKey` gains an optional `other` of
  `RsaOtherPrime` (`r`, `d`, `t`), `CoseKey.fromRsaPrivateKey` writes it, and
  `CoseKey.other` keeps the array as it travelled, the way `keyOperations` is
  kept. Signatures with RS256, RS384 and RS512 come out byte for byte as
  OpenSSL's for the same three-prime key, and PS256 verifies both ways. A key
  that carries the field and names no prime is refused, because a two-prime
  key must not carry it at all, and so is a prime missing one of its three
  fields. The form is optional — the section "provides support" for it and
  requires it of nobody. For COSE.NET support see the correction in 0.15.0.

### Changed

- The RSASSA-PSS parameter reader now knows which side of RFC 4055 Section 3.3
  it is reading, because one field differs between them. A **signature** states
  the salt it used, and for a COSE `PS*` that is the length of its hash [RFC
  8230, Section 2]. A **key** states a floor: "The saltLength field in the
  signature parameters MUST be greater or equal to that in the key parameters
  field". So a key asking for 20, which is also what the DEFAULT gives, is one
  every `PS*` can sign for, and requiring equality of it would have refused a
  certificate the specification allows. The refusals of a key's parameters read
  "holds a key restricted to RSASSA-PSS parameters that …" where a signature's
  read "was signed with …"; the seven conditions behind them are the same.

### Fixed

- **The public half of an RSA key now drops the further primes.** `publicKey()`
  removed the six private parameters it knew and kept the `other` array, which
  until now travelled among the parameters this package did not know — so a
  three-prime key's "public" half handed out its third prime, a factor of the
  modulus. RFC 8230 Section 4 says of a public key that "all other fields
  defined in the following table below MUST be absent", and `other` is in that
  table. No release published a key that could reach it through this
  package's own constructors; a parsed one could.
- **A key whose primes were read as two got the wrong sentence.** A three-prime
  key used to be refused with "The prime factors of this RSA private key do
  not multiply to its modulus!", which blamed the key for a form this package
  did not read. The check now multiplies every prime the key names and counts
  them in what it says.

### Development

- What an `id-RSASSA-PSS` key with **absent** parameters restricts is the
  scheme and not an algorithm, and nothing in this package enforces it: a key
  would have to carry a *family* rather than an algorithm for that, and the
  COSE algorithms bundle a scheme with a hash, so "RSASSA-PSS with whichever
  hash" is not a name this library has. It is scenario 2 of RFC 4055 Section
  3.3, where "no parameter validation is needed", and a message signed with
  RSASSA-PKCS1-v1_5 under such a key verifies here. Recorded rather than
  fixed; the cross-implementation suite has a row that measures it on both
  implementations.

## [0.13.0] — 2026-11-03

A minor, for either of two reasons. It adds RSA — RSASSA-PSS and
RSASSA-PKCS1-v1_5, as COSE signatures and as the signatures of certificate
chains — which were the algorithms COSE.NET had and this package did not. And it
refuses a message it used to decrypt: one that carries both an IV and a
Partial IV, which RFC 9052 forbids. The codec stays at `^0.12.0`, and every
message 0.12.0 wrote, this release writes byte for byte the same. COSE.NET
refuses the same message since the same day, and the cross-implementation
suite requires the refusal of both.

### Added

- **RSA signatures: PS256, PS384, PS512 [RFC 8230] and RS256, RS384, RS512
  [RFC 8812].** The six algorithms COSE.NET has had and this package did not,
  which is what the cross-implementation suite measured as the last asymmetry
  between the two. With them come key type **RSA** (3) and the eight
  parameters of RFC 8230 Section 4 — `CoseKey.fromRsaPrivateKey`,
  `CoseKey.fromRsaPublicKey`, the labels `−1` to `−8`, the RFC 9679 thumbprint
  over key type, modulus and public exponent, and the minimum-octet encoding
  those parameters travel in, a leading zero refused rather than stripped
  because the thumbprint covers the bytes as they stand.
- **`src/rsa.ts`**, which is the arithmetic: EMSA-PSS and EMSA-PKCS1-v1_5,
  MGF1, and signing through the Chinese remainder theorem with a verification
  of its own output before returning it, because a CRT exponentiation that
  goes wrong in one half reveals the factors of the modulus. The modular
  exponentiation is `@noble/curves`; the paddings are this package's, since
  noble has no RSA and WebCrypto is the asynchronous road this library does
  not take. **Neither is constant time** and pure-JavaScript RSA cannot be:
  `BigInt` has no constant-time multiply, and a square-and-multiply follows
  the exponent. For verifying that is no concern; where an attacker can
  measure the signer, the signing key does not belong in this process.
- **An RSASSA-PSS salt a caller can supply**, as `salt` on the signing
  options. It defaults to zeroes, which keeps this package free of randomness
  as every other algorithm here already is, and costs nothing: the salt is
  recovered from the signature and never compared [RFC 8017, Section 9.1.2],
  so no verifier can tell. COSE.NET signs the same way when asked for
  deterministic output, which is what lets the two be compared byte for byte.
- **RSA in X.509**, so that a certificate chain may be signed with it: the
  `rsaEncryption` key type with the `RSAPublicKey` structure inside its bit
  string, `sha256WithRSAEncryption` and its two wider siblings
  [RFC 4055 Section 5], and `id-RSASSA-PSS` — the one identifier in a
  certificate that does not say what it is, read from the parameters beside it
  [RFC 4055 Section 3.1] and held to the shape RFC 8230 Section 2 fixes for the
  `PS*` algorithms: MGF1 over the same hash, a salt as long as that hash, and
  the trailer field that must be 1. Those parameters must also match on both
  sides of the body they cover, which the object identifier alone no longer
  settles. Until now such a certificate was refused as *“signed with
  '1.2.840.113549.1.1.11', which is not a signature algorithm this
  implementation knows”*.
- `derUnsignedInteger` in `src/asn1.ts`: a DER INTEGER as the magnitude an RSA
  parameter is, the leading zero octet of a positive number dropped as the
  encoding artefact it is rather than carried into the key.
- `CoseKey.signingKey()` and `CoseKey.verificationKey()`, which hand a
  signature algorithm the key material in whichever of the two shapes it
  needs — one value, or the parameters of an RSA key. `privateKeyBytes()` and
  `publicKeyBytes()` refuse an RSA key and name these two instead.

### Changed

- **A Partial IV beside an IV is refused.** RFC 9052 Section 3.1 forbids the
  `IV` and `Partial IV` header parameters in the same security layer, and a
  `COSE_Encrypt0` or `COSE_Encrypt` message carrying both used to be decrypted
  by its IV with the Partial IV ignored. It is refused now, by the new
  `verifyInitializationVectors`, which the shared decryption path consults
  right after the `crit` check — so a sender who marked the Partial IV
  critical is still told about that demand first. Encrypting is untouched:
  `encrypt` writes the IV and cannot be asked for a Partial IV at all, so only
  a caller composing both header buckets itself was ever able to produce such a
  message. COSE.NET made the same change at the same time, and the
  cross-implementation suite now requires the refusal of both rather than
  recording what each one did.

### Fixed

- **A thumbprint labelled SHA-1 is refused for the true reason.** SHA-1 is a
  hash algorithm — RFC 9054 Section 3.1 registers it for `x5t` and recommends
  it "Filter Only" — and this package does not compute it. Refusing such a
  thumbprint is right; the sentence given for it was not, because it said
  SHA-1 was not a hash algorithm. `CoseCertificateHash` now tells the two
  reasons apart: an algorithm that is no hash algorithm at all keeps the
  wording it had (`ES256`, `HMAC 256/256`, `ECDH-ES + HKDF-256`), and a hash
  algorithm this implementation does not compute is said to be exactly that.
  No verdict changes anywhere.

### Development

- **Every checkout builds the same package.** `.gitattributes` keeps text
  files LF in the working tree whatever `core.autocrlf` says. The source map
  in `dist/` embeds the sources as they lie on disk, so 0.12.0's map carries
  4 801 carriage returns from a checkout that was partly CRLF, and a fully
  CRLF checkout built a map 6 906 bytes larger from the same commit; the
  JavaScript itself was identical. Now every checkout builds the same map:
  built from 08f557a's sources it is 504 148 bytes, 9 602 fewer than
  0.12.0's — two per escaped `\r`.

## [0.12.0] — 2026-11-01

A minor, and under 0.x it would be one for either of its two halves. It
adds encryption to a public key — ECDH-ES with HKDF, with a recipient that
can be named by its certificate — and ChaCha20/Poly1305 as the second content
encryption algorithm. It also reads one thing more strictly than before: a
certificate thumbprint that names a signature or MAC algorithm instead of a
hash is refused now. The codec stays at `^0.12.0`, and every message 0.11.0
wrote, this release writes byte for byte the same. COSE.NET gained all
of it at the same time, and the cross-implementation conformance suite holds
the two to the same bytes, including messages both must refuse.

### Added

- **ECDH-ES with HKDF** ([RFC 9053, Section 6.3](https://www.rfc-editor.org/rfc/rfc9053#section-6.3)):
  encryption and authentication to a party whose public key is all the sender
  knows. `CoseRecipient.ecdhDirect` agrees the content key itself
  (`ECDH-ES + HKDF-256`, `+ HKDF-512`) and returns it with the recipient
  structure; `CoseRecipient.ecdhKeyWrap` agrees a key-encryption key and wraps
  the content key with it (`ECDH-ES + A128KW`, `+ A192KW`, `+ A256KW`), so
  that any number of recipients can share a message. `CoseEncrypt.decrypt` and
  `CoseMac.verify` accept the recipient's private EC2 or OKP key. Every EC2
  curve this package computes with works, and X25519 and X448, which become
  real key pairs: `CoseKey.fromOkpPrivateKey` derives their RFC 7748 public
  keys, and the curve registry gives them their widths. The ephemeral key is
  the caller's, so nothing draws randomness and every message is
  reproducible. Salt and PartyU/PartyV information are written and read. A
  message whose content key was agreed directly refuses a second recipient.
  Pinned against all 31 ephemeral-static ECDH examples of the COSE working
  group, at every intermediate they publish, and against RFC 7748's X25519
  vectors. COSE.NET gained the same, and beyond the
  examples the two were given identical inputs on X25519, X448, brainpool
  P-256 and P-320, P-384 and secp256k1, with and without salt and party
  information: they wrote identical bytes in all 24 cases, each opening the
  other's. The static-static variants are not implemented.
- **ChaCha20/Poly1305** ([RFC 9053, Section 4.3](https://www.rfc-editor.org/rfc/rfc9053#section-4.3)),
  algorithm 24, as the second content encryption algorithm beside AES-GCM:
  `CoseEncrypt0` and `CoseEncrypt` encrypt with whichever AEAD the key names,
  and an ECDH-ES recipient agrees a 256-bit key for it like for any other.
  It was left out until now for want of a use; EVQI Transport §7.2 now names
  it beside AES-GCM, and a controller without AES instructions — the kind a
  charging station is built around — is where it pays. Pinned against RFC
  8439's AEAD example and both ChaCha20/Poly1305 examples of the COSE working
  group, `Enc_structure` included; COSE.NET gained the same at the same time.
  AES-CCM remains out, for the reasons the README gives. `chachaPolyEncrypt`
  and `chachaPolyDecrypt` are exported beside the AES-GCM pair.
- **An ECDH-ES recipient can be named by its certificate.** The option
  `certificateThumbprint` of `CoseRecipient.ecdhDirect` and `ecdhKeyWrap`
  writes `x5t` ([RFC 9360](https://www.rfc-editor.org/rfc/rfc9360)) into the
  recipient structure, and `CoseRecipient.certificateThumbprint` reads it back.
  `CoseEncrypt.decrypt` and `CoseMac.verify` take a `recipientCertificate`:
  given one, they pass over recipient structures naming another certificate
  instead of trying the key on them (`CoseRecipient.isFor`). For a party that
  rotates its keys and holds several at once — EVQI Transport §6.8. COSE.NET
  gained the same at the same time.
- **The ECDH primitives are exported**: `ecdhSharedSecret`, `kdfContext`,
  `hkdfDerive`, `isEcdhCurve` and `montgomeryPublicKeyFor`, for whoever needs
  to check an intermediate against an implementation of their own.

### Changed

- **A certificate thumbprint (`x5t`) must name a hash algorithm.** Every
  algorithm that names a digest used to pass — `ES256`, `HMAC 256/256` and,
  since this release, the ECDH-ES algorithms all name SHA-256 for a
  computation of their own, and an `x5t` carrying one of them was read as a
  SHA-256 thumbprint. It is refused now, when building one, when reading one
  and when matching one, because a thumbprint claiming a signature algorithm
  claims a computation nobody performed. Only the hash algorithms of
  RFC 9054 (`SHA-256`, `SHA-384`, `SHA-512`) qualify. COSE.NET made the same
  change at the same time: the lenient reading was a deliberate one both
  implementations shared, and they now share the strict one, so the two
  still reach the same verdict about the same message.

### Development

- **The certificate corpus carries key-agreement certificates.** An operator
  authority on P-256 and two generations of one station's key-agreement
  certificate, as EVQI Transport §6.8 shapes them, minted by Bouncy Castle in
  the conformance suite like the rest of the corpus. The `x5t` tests name the
  receiving key by them rather than by meter certificates standing in.
- **Dependabot opens pull requests for new releases** of the dependencies
  and the GitHub Actions (`.github/dependabot.yml`). Ranges move only when a
  release lies outside them; the `@noble` libraries arrive together, the
  codec on its own, and TypeScript 7 is held back for as long as
  typescript-eslint and typedoc do not accept it.

## [0.11.0] — 2026-11-01

A minor without a changed line of library code, for the reason 0.10.0 was
one: the CBOR codec underneath moves from `^0.11.1` to `^0.12.0`, which
under 0.x npm treats as a major step, and the codec is part of this
package's public surface — `cbor` and `CborValue` are re-exported, and its
`CborError` passes through `parse`. A patch would have handed the new codec
to every `^0.10.0` installer unasked. This release was prepared as 0.10.1
and never tagged; the codec release arrived first, and the number moved
with it.

### Changed

- **The codec is `@vanaheimr/metrological-cbor` 0.12.0.** Its only change is
  in JSON text conversion — a tag 1 outside the years 0001 to 9999 is now
  refused rather than written in ISO 8601's expanded form — and this package
  does not re-export that API. The CBOR layer is unchanged, so every message,
  key and structure written here is byte for byte what 0.10.0 wrote. **If
  you depend on the codec directly as well, move that dependency to
  `^0.12.0` alongside this upgrade**, so that npm installs one copy and
  `CborError` stays one class.
- **The licence file is `LICENSE` again, without an extension.** The Apache
  2.0 text is plain text, not Markdown, and rendered as Markdown its indented
  paragraphs turn into code blocks. `LICENSE` is also what the Apache
  Software Foundation and MetrologicalCBOR.TS use. The text is unchanged, and
  npm includes a `LICENSE` file in a package whatever `files` says.

### Development

- **The development dependencies are on their newest releases that fit.**
  `eslint` 10.14.0, `typescript-eslint` 8.72.1, `globals` 17.14.0,
  `@types/node` 26.6.6 and the transitive tree within its ranges. TypeScript
  stays on 6: typescript-eslint and typedoc accept nothing newer yet.

  `minimatch` is overridden to `^11.0.3` for GHSA-g3hv-75wg-m249, a denial
  of service below 11.0.1 that only the 11 line fixes, while
  `@eslint/config-array`, typescript-estree and typedoc still ask for `^10`
  in their newest releases. Here the override holds: lint, the suite, the
  coverage floor and typedoc all run on 11.0.3, and `npm audit` reports
  nothing. The override goes once those packages accept 11 themselves. The
  package has no runtime dependency on any of it.

  **It holds only while `src/` stays flat.** minimatch 11 removed
  `matchOne`, and typedoc 0.28.20 still calls it — but only from the glob
  walk that expands `entryPoints`, and only when that walk descends into a
  subdirectory of `src/`. This repository has none, so the call never
  happens; MetrologicalCBOR.TS has several, which is why the same override
  stops typedoc there with `mini.matchOne is not a function` under an
  otherwise identical configuration. The first subdirectory in `src/` will
  make `npm run docs:api` fail the same way — loudly, in `verify` and in CI,
  not with wrong output. At that point either typedoc has moved, or the
  override has to go and the nightly audit stays red until it does.

## [0.10.0] — 2026-10-25

A minor without a single changed line of library code, and deliberately so.
The CBOR codec underneath moves from `^0.10.0` to `^0.11.1`, and under 0.x
npm treats that as a major step: a range of `^0.10.0` will never admit 0.11.
The codec is part of this package's public surface — `cbor` and `CborValue`
are re-exported from it, and the `CborError` it throws on malformed input
passes through `parse` unchanged — so a patch release would have reached
every `^0.9.0` installer automatically and could have left one who also
depends on the codec directly holding two copies of it. Errors thrown by one
copy are not `instanceof` the other's `CborError`, and that is exactly the
check a careful caller writes around `parse`. A minor makes that step a
choice rather than a surprise. There was nothing for a patch to deliver
instead: no defect in the library was fixed.

### Changed

- **The codec is `@vanaheimr/metrological-cbor` 0.11.1.** Its CBOR layer is
  unchanged between 0.10.0 and 0.11.1, so every message, key and structure
  this library writes is byte for byte what 0.9.0 wrote, and every signature
  0.9.0 made still verifies. The codec's own breaking change in 0.11.0 — JSON
  conversion no longer guesses which strings are readings — concerns an API
  this package does not re-export. **If you depend on the codec directly as
  well, move that dependency to `^0.11.1` alongside this upgrade**, so that
  npm installs one copy and `CborError` stays one class.
- **The cryptography floor rises**: `@noble/hashes`, `@noble/ciphers` and
  `@noble/curves` to 2.4.0, `@noble/post-quantum` to 0.7.1. Fresh installs
  of 0.9.0 already resolved these through their caret ranges; the new floor
  says what this release was tested against.

### Development

None of this reaches an installer: the published package has the same
files, the same build shape and no new runtime dependency.

- **The browser-bundle test runs in one realm.** It used to hand its `vm`
  sandbox the host's `Object`, `Uint8Array` and two dozen other intrinsics,
  which shadowed the sandbox's own with foreign twins; `@noble/hashes` 2.4
  checks its option defaults for being plain objects and refused to load
  there. A browser has one realm, and the sandbox now does too — which also
  makes the test a truer stand-in for a browser than it was.
- **Two advisories in the development toolchain are closed**: `source-map-js`
  to 1.2.2 (GHSA-68fv-2mgg-jv7q, reached through tsup and the coverage
  provider) and `markdown-it` to 14.3.3 (GHSA-vfgh-jcmw-g37q and
  GHSA-gfr2-rv44-r23c, reached through typedoc).
- **The toolchain moves to current majors**: tsup 9, vitest and its coverage
  provider 5.0.5, with eslint, typescript-eslint, globals and tsx in minors.
  TypeScript stays at 6.0 until typedoc supports 7.
- **The workflows run on actions that run on Node 24** — checkout, setup-node
  and upload-artifact at v7 — instead of being force-migrated with an
  annotation on every run.
- `update.sh` scripts the dependency sweep, and `*.tgz` is ignored, since the
  release rehearsal in `docs/releasing.md` leaves one behind every time.

## [0.9.0] — 2026-08-22

**The first version published to npm**, on 2026-08-22 — by hand, with
multi-factor authentication and a maintainer at the keyboard, as every release
of this package will be; see
[docs/releasing.md](https://github.com/Vanaheimr/COSE.TS/blob/master/docs/releasing.md)
for why that is not a workflow's to do.

### Added

- **`COSE_Sign1` and `COSE_Sign`** (RFC 9052), with detached payloads,
  external additional authenticated data, and the `crit` header parameter
  throughout.
- **CBOR payloads are signed and authenticated in their deterministic
  spelling** (RFC 8949 §4.2.1): a payload that is one well-formed CBOR item is
  rewritten into that encoding before `CoseSign1`, `CoseSign`, `CoseMac0` or
  `CoseMac` covers it, unless `canonicalizePayload: false` asks for the bytes
  as given. A MAC dies the same death as a signature when a hop re-encodes. Forwarding is the reason — every hop that parses and
  re-encodes a record writes the deterministic form, and a signature over any
  other spelling arrives unaltered in meaning and broken in fact. A payload
  that is not CBOR passes through untouched, since text, JSON or an image has
  no canonical CBOR form to be rewritten into.
- **`COSE_Mac0` and `COSE_Mac`** with HMAC, including the truncated
  `HMAC 256/64`.
- **`COSE_Encrypt0` and `COSE_Encrypt`** with AES-GCM, and recipient
  structures carrying the content key by `direct` or AES key wrap (RFC 3394).
- **The version 2 countersignatures** of RFC 9338.
- **COSE keys** of key type EC2, OKP, AKP and Symmetric, with the key
  thumbprints of RFC 9679.
- **Three signature families, kept apart by the API**: the ECDSA algorithms of
  RFC 9053 and RFC 9864 — including all four brainpool curves, with
  brainpoolP320r1 defined from its RFC 5639 domain parameters — EdDSA of
  RFC 8032, and ML-DSA of RFC 9964.
- **X.509 chains** (RFC 9360): DER read by its own reader, chains walked to a
  trust anchor and bound to the key that signed — so a certificate on a
  brainpool curve or an ML-DSA key verifies through the same path as every
  other signature here.
- **Runs under Node and in browsers alike**: the cryptography is the `@noble`
  family end to end, nothing touches `node:crypto` or WebCrypto, and
  `tests/bundle.test.ts` proves it by running the bundled library in a V8
  context with no Node globals at all.
- **Published as ESM** with one bundled `dist/index.js` and per-module
  declaration files. Deliberately no `.cjs` twin: every runtime dependency
  ships as ESM only, so a CommonJS build would promise a compatibility its
  own imports cannot honour. Node that can `require(esm)` — 20.19 and later —
  loads the ESM build fine.
- **A fuzz suite** (`tests/fuzz`): every parser against damaged messages,
  damaged certificates and arbitrary bytes — a value or a typed refusal,
  never a third thing; whatever is accepted re-encodes to a fixed point; a
  `COSE_Sign1` signature with any single byte damaged never verifies. Two
  thousand cases per property on every test run, two hundred thousand in the
  nightly.
- **The toolchain the codec has**: ESLint with the typed rule sets, coverage,
  an API reference that validates as it renders, and a nightly dependency
  audit — with `npm run verify` running the lot.

### Fixed

- **Two untyped escapes in the DER string reader**, both found by the fuzz
  suite's first run: a certificate name holding invalid UTF-8 escaped as the
  platform's own `TypeError`, and a UniversalString character beyond U+10FFFF
  would have escaped as a `RangeError`. Both are `CoseError` refusals now,
  and the wide-string decoder builds its result a character at a time, so a
  large enough hostile string is no longer a stack overflow.

### Verified against

- RFC 9052 C.1.1, C.1.2 and C.2.1, RFC 9338 A.2.1, RFC 6979 A.2.5 and
  RFC 4231 — published vectors, byte for byte.
- The worked signed record of the Metrological CBOR specification, produced
  by the C# code now in COSE.NET and never seen being made.
- Certificates minted by Bouncy Castle rather than by this package's own
  writer, so the DER reader cannot agree with itself about a misreading.
