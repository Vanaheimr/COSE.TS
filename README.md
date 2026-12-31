# CBOR Object Signing and Encryption (COSE) for TypeScript

[![CI](https://github.com/Vanaheimr/COSE.TS/actions/workflows/ci.yml/badge.svg?branch=master&event=push)](https://github.com/Vanaheimr/COSE.TS/actions/workflows/ci.yml?query=branch%3Amaster+event%3Apush)
[![Nightly](https://github.com/Vanaheimr/COSE.TS/actions/workflows/nightly.yml/badge.svg?branch=master)](https://github.com/Vanaheimr/COSE.TS/actions/workflows/nightly.yml?query=branch%3Amaster)
[![Conformance CI](https://github.com/Vanaheimr/MCBORConformanceTests/actions/workflows/ci.yml/badge.svg?branch=master&event=push)](https://github.com/Vanaheimr/MCBORConformanceTests/actions/workflows/ci.yml?query=branch%3Amaster+event%3Apush)
[![Cross-signing](https://img.shields.io/github/actions/workflow/status/Vanaheimr/MCBORConformanceTests/ci.yml?branch=master&event=push&label=cross-signing)](https://github.com/Vanaheimr/MCBORConformanceTests/actions/workflows/ci.yml?query=branch%3Amaster+event%3Apush)
[![npm](https://img.shields.io/npm/v/@vanaheimr/cose.svg)](https://www.npmjs.com/package/@vanaheimr/cose)

**CBOR Object Signing and Encryption** ([RFC 9052](https://www.rfc-editor.org/rfc/rfc9052))
in TypeScript, built on the CBOR codec of
[MetrologicalCBOR.TS](https://github.com/Vanaheimr/MetrologicalCBOR.TS) — the
TypeScript counterpart of [COSE.NET](https://github.com/Vanaheimr/COSE.NET),
[COSE.PY](https://github.com/Vanaheimr/COSE.PY) and [COSE.RS](https://github.com/Vanaheimr/COSE.RS), continuously cross-verified
by the [COSE cross-signing conformance suite](https://github.com/Vanaheimr/MCBORConformanceTests).

The same suite also tests measurement payloads and JSON conversion across
[MetrologicalCBOR.NET](https://github.com/Vanaheimr/MetrologicalCBOR.NET),
[MetrologicalCBOR.TS](https://github.com/Vanaheimr/MetrologicalCBOR.TS),
[MetrologicalCBOR.PY](https://github.com/Vanaheimr/MetrologicalCBOR.PY), and
[MetrologicalCBOR.RS](https://github.com/Vanaheimr/MetrologicalCBOR.RS).

Signing is what turns the [metrological value extension](https://github.com/OpenChargingTechnology/Whitepapers/blob/master/MetrologicalCBOR/README.md)
into something a third party can check: the encoding of a reading is a pure
function of its value, scale, unit, prefix and uncertainty, so the same reading
always produces the same bytes — and therefore the same signature. Two codecs
that disagree about one byte of one reading produce signatures that fail at the
other, which is a conformance failure worth catching before a meter ships.

## Why it is a repository of its own

`@vanaheimr/metrological-cbor` has zero runtime dependencies and a documented
rule that it will never do cryptography: a data format that also carried a
crypto stack would be unusable as the leaf of somebody else's schema. COSE.TS
adds the cryptography through the `@noble` libraries. The .NET projects use
the same separation. [COSE.NET](https://github.com/Vanaheimr/COSE.NET) builds on
[MetrologicalCBOR.NET](https://github.com/Vanaheimr/MetrologicalCBOR.NET).

## Where it runs

Under Node and in a browser alike. The cryptography is the `@noble` family end
to end — [curves](https://github.com/paulmillr/noble-curves),
[hashes](https://github.com/paulmillr/noble-hashes),
[ciphers](https://github.com/paulmillr/noble-ciphers),
[post-quantum](https://github.com/paulmillr/noble-post-quantum) — and nothing
touches `node:crypto` or WebCrypto, so both platforms run the same
implementation, byte for byte. That is a choice with reasons beyond
portability: WebCrypto is asynchronous end to end, which would put an `await`
into every signature of this API, and it speaks neither brainpool nor ML-DSA,
so the platform's own crypto could not carry the algorithm registry anyway.

The claim is enforced rather than intended:
[`tsconfig.browser.json`](https://github.com/Vanaheimr/COSE.TS/blob/master/tsconfig.browser.json) type-checks `src/` a second
time against a browser's view of the world, where `node:*` does not resolve
and `Buffer` is not a name. A Node-only import is a build failure here, not a
bug report from somebody's bundler.

## Installation

```bash
npm install @vanaheimr/cose
```

The runtime requires Node.js 24.11.0 or later, or a modern browser.
The package is ESM, with one bundled `dist/index.js` and per-module type
declarations. There is deliberately no `.cjs` twin: every runtime dependency
ships as ESM only, so a CommonJS build would promise a compatibility its own
imports cannot honour. Supported Node.js versions can load the same ESM
bundle with `require()`.

## Quick start

Create a key, sign a reading and verify the received bytes.

<!-- example: quickstart -->
```typescript
import { CoseAlgorithms, CoseCurves, CoseKey, CoseSign1 } from '@vanaheimr/cose';

// The library draws no randomness. Supply the private key yourself.
const key = CoseKey.fromPrivateScalar(
    CoseCurves.P256, crypto.getRandomValues(new Uint8Array(32)),
    { algorithm: CoseAlgorithms.ESP256, keyIdentifier: new TextEncoder().encode('meter-1') });

const reading = new TextEncoder().encode('12.345 kWh');
const bytes   = CoseSign1.sign(reading, key).toBytes();

// The receiver holds the public key from a trusted source.
const result  = CoseSign1.parse(bytes).verify(key.publicKey());
console.log(result.verified);
```

See [Signing and verifying](#signing-and-verifying) for failures and payload
handling, [Verifying multiple signatures](#verifying-multiple-signatures) for
quorums, [Encryption](#encryption) and [Certificate chains](#certificate-chains).

[`src/cbor.ts`](https://github.com/Vanaheimr/COSE.TS/blob/master/src/cbor.ts)
imports [`@vanaheimr/metrological-cbor`](https://www.npmjs.com/package/@vanaheimr/metrological-cbor)
from npm. The conformance suite runs COSE.TS from source with that installed
package and tests the MetrologicalCBOR.TS checkout separately for measurements.
The [repository dependency map](https://github.com/Vanaheimr/MCBORConformanceTests/blob/master/docs/architecture.md)
shows which revisions the four language runners and the validator use.

## What is implemented

The [architecture overview](https://github.com/Vanaheimr/COSE.TS/blob/master/docs/architecture.md)
maps the six COSE message types to their wire formats and source modules.
It follows a signed meter reading through countersigning and encryption.

- **`CoseSign1`** — a payload signed by a single signer (CBOR tag 18): sign,
  verify, detached payloads, external additional authenticated data, and the
  `crit` header parameter.
- **`CoseSign` / `CoseSignature`** — one payload, several signers (CBOR tag
  98). Each signature carries its own header buckets, so every party signs with
  its own algorithm, its own key and its own certificate chain.
- **Countersignatures** ([RFC 9338](https://www.rfc-editor.org/rfc/rfc9338),
  header parameter 11) on a `CoseSign1` — a signature *of a signature*, in the
  version 2 form that actually covers the signature it countersigns. The older
  `counter signature` of RFC 8152 (header parameter 7) is read and verified as
  well, because [RFC 9052 §3.1](https://www.rfc-editor.org/rfc/rfc9052#section-3.1)
  says it "must be understood by new implementations", but never written: it
  covers the payload and not the signature, so a valid one says "I signed the
  same thing" and nothing more.
- **`CoseKey`** — COSE keys of key type EC2 ([RFC 9052 §7](https://www.rfc-editor.org/rfc/rfc9052#section-7),
  including compressed `y`), OKP, RSA ([RFC 8230](https://www.rfc-editor.org/rfc/rfc8230)),
  Symmetric and AKP ([RFC 9964](https://www.rfc-editor.org/rfc/rfc9964)), with the COSE Key
  Thumbprints of [RFC 9679](https://www.rfc-editor.org/rfc/rfc9679).
- **The algorithm and curve registries**, including the fully-specified
  algorithms of [RFC 9864](https://www.rfc-editor.org/rfc/rfc9864) and the
  brainpool curves registered by ISO/IEC 18013-5.
- **`CoseMac0` / `CoseMac`** — a payload authenticated with a shared key
  (CBOR tags 17 and 97), with the HMAC algorithms of
  [RFC 9053 §3.1](https://www.rfc-editor.org/rfc/rfc9053#section-3.1). Not a
  small signature. See below.
- **`CoseEncrypt0` / `CoseEncrypt`** — content encrypted with AES-GCM or
  ChaCha20/Poly1305 (CBOR tags 16 and 96).
- **`CoseRecipient`** — how a content key reaches a party: `direct`, AES key
  wrap ([RFC 3394](https://www.rfc-editor.org/rfc/rfc3394)), and ECDH-ES with
  HKDF ([RFC 9053 §6.3](https://www.rfc-editor.org/rfc/rfc9053#section-6.3)),
  directly or with key wrap, on every EC2 curve here and on X25519 and X448.
  This is what the enveloped forms have and the bare ones do not.
- **X.509 certificate chains** ([RFC 9360](https://www.rfc-editor.org/rfc/rfc9360),
  header parameters `x5chain` and `x5t`) — parsed, walked to a trust anchor,
  and bound to the key that signed. See below.

### Supported algorithms

The [algorithm reference](https://github.com/Vanaheimr/COSE.TS/blob/master/docs/algorithms.md)
lists COSE IDs, TypeScript names, key requirements and output sizes. The
[curve table](https://github.com/Vanaheimr/COSE.TS/blob/master/docs/algorithms.md#curves)
shows which curves support signatures and ECDH-ES.

<!-- algorithms:start -->

| Operation | Count | COSE names |
| --- | --- | --- |
| [Signatures](https://github.com/Vanaheimr/COSE.TS/blob/master/docs/algorithms.md#signatures) | 24 | `ES256`, `ES384`, `ES512`, `ES256K`, `ESP256`, `ESP384`, `ESP512`, `ESB256`, `ESB320`, `ESB384`, `ESB512`, `EdDSA`, `Ed25519`, `Ed448`, `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, `ML-DSA-44-Ed25519`, `PS256`, `PS384`, `PS512`, `RS256`, `RS384`, `RS512` |
| [Message authentication](https://github.com/Vanaheimr/COSE.TS/blob/master/docs/algorithms.md#message-authentication) | 4 | `HMAC 256/64`, `HMAC 256/256`, `HMAC 384/384`, `HMAC 512/512` |
| [Content encryption](https://github.com/Vanaheimr/COSE.TS/blob/master/docs/algorithms.md#content-encryption) | 4 | `A128GCM`, `A192GCM`, `A256GCM`, `ChaCha20/Poly1305` |
| [Recipients](https://github.com/Vanaheimr/COSE.TS/blob/master/docs/algorithms.md#recipients) | 9 | `A128KW`, `A192KW`, `A256KW`, `direct`, `ECDH-ES + HKDF-256`, `ECDH-ES + HKDF-512`, `ECDH-ES + A128KW`, `ECDH-ES + A192KW`, `ECDH-ES + A256KW` |
| [Digests](https://github.com/Vanaheimr/COSE.TS/blob/master/docs/algorithms.md#digests) | 3 | `SHA-256`, `SHA-384`, `SHA-512` |
| [Recognized only](https://github.com/Vanaheimr/COSE.TS/blob/master/docs/algorithms.md#recognized-only) | 1 | `SHA-1` |

<!-- algorithms:end -->

**Two signature families are pure.** EdDSA ([RFC 8032](https://www.rfc-editor.org/rfc/rfc8032))
and ML-DSA ([FIPS 204](https://doi.org/10.6028/NIST.FIPS.204), registered for
COSE by [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964)) sign the
`Sig_structure` itself rather than a digest of it. Handing a pure signer a hash
yields a signature that is valid for the hash and that nobody else accepts —
which is why the family is a property of the algorithm here and not an
afterthought. EdDSA is verified as RFC 8032 says: the encodings of the public
key and of R have to be canonical, and a public key of small order is refused.
The Ed25519 of `@noble/curves` would otherwise check by the laxer rules of
ZIP-215, under which the neutral element written as y = p + 1 verifies with S
zero for every message — and COSE.NET, like RFC 8032, refuses it.

**One algorithm is two**: `ML-DSA-44-Ed25519` is the composite of
[RFC 10073](https://www.rfc-editor.org/rfc/rfc10073), id-MLDSA44-Ed25519-SHA512,
in COSE as [draft-ietf-jose-pq-composite-sigs](https://datatracker.ietf.org/doc/draft-ietf-jose-pq-composite-sigs/)
has it. One key that is two keys, one signature that is two signatures, valid
only where both are — should either scheme fall, the other still holds. Both
halves sign the same representative, `Prefix ‖ Label ‖ len(ctx) ‖ ctx ‖
SHA-512(M)` with COSE's empty context, ML-DSA with the label as its FIPS 204
context; the public key is the ML-DSA key and then the Ed25519 one (1344
bytes), `priv` the ML-DSA seed and then the Ed25519 private key (64 bytes), a
signature 2484 bytes. The draft requests −58 and IANA has not assigned it yet, so
the identifier is provisional, as it is in COSE.NET. It is checked against the
vector of the RFC's authors and the COSE example of the draft, and a
certificate with a composite key or signature is read and verified like any
other.

**The two RSA families** are one primitive and two paddings
([RFC 8230](https://www.rfc-editor.org/rfc/rfc8230) for RSASSA-PSS,
[RFC 8812](https://www.rfc-editor.org/rfc/rfc8812) for RSASSA-PKCS1-v1_5), and
they are not interchangeable: a verifier that tries the wrong padding sees a
forgery. PSS is what the registry recommends; PKCS1-v1_5 is registered "Not
Recommended" and is here for the reason it is registered at all — it is what
WebAuthn authenticators and TPMs offer when they offer RSA. Both are
implemented in [`src/rsa.ts`](https://github.com/Vanaheimr/COSE.TS/blob/master/src/rsa.ts)
rather than taken from a dependency, because the `@noble` family has no RSA and
WebCrypto is the asynchronous road not taken; the modular exponentiation is
noble's, the paddings are this package's, and **neither is constant time, which
pure-JavaScript RSA cannot be** — `BigInt` has no constant-time multiply. For
verifying that is no concern; where an attacker can measure the *signer*, the
signing key does not belong in this process.

They bring three more key types. EdDSA uses **OKP**, where the public key is
the whole of `x` and there is no `y`. ML-DSA uses **AKP**, a key pair belonging
to an algorithm rather than to a curve — and there the labels shift underfoot:
`−1` is the public key and `−2` the private one, where an EC2 or OKP key has
the curve and the x coordinate. RSA uses **RSA** (key type 3), where `−1` is
the modulus, `−2` the public exponent and `−3` the private one — the label
that is the *y coordinate* of an EC2 key. Parsing therefore establishes the key
type before it reads anything else. Two further RFC 9964 particulars: `priv` is
the **32-byte seed**, not the expanded secret key (for the composite, its two
seeds), and the thumbprint covers
`alg`, because an ML-DSA public key does not say which parameter set produced
it. One RFC 8230 particular: every RSA parameter travels in the fewest octets
that represent it, and a leading zero is refused rather than stripped, because
the thumbprint is computed over those bytes as they stand — one key would
otherwise have two identities. And one more: a key may have **more than two
primes**, the further ones travelling as an array at label `−9` of maps of
r_i, d_i and t_i. They are read and signed with, through the multi-prime steps
of RFC 8017 Section 5.1.2; they never reach the thumbprint, which takes kty, n
and e and nothing else; and the public half drops them with the rest, because
each of them is a factor of the modulus. The form is optional in RFC 8230.
COSE.NET signs with it too, and the conformance suite requires that both do, to the
same bytes — a requirement of the suite and not of the RFC.

EdDSA is deterministic by construction; ML-DSA is not, and RFC 9964 does not
choose. This library always takes the deterministic variant of FIPS 204, where
the per-signature randomness is 32 zero bytes — the choice that decides whether
two implementations can be compared byte for byte or only asked whether each
accepts the other. RSASSA-PSS is the third of these: its salt defaults to
zeroes here, and a caller who wants a random one passes it to `sign`. This
package draws no randomness anywhere, and a fixed PSS salt costs nothing
([RFC 8017 §9.1.2](https://www.rfc-editor.org/rfc/rfc8017#section-9.1.2) — the
salt is recovered from the signature, never compared, so no verifier can tell),
unlike a repeated ECDSA nonce, which is fatal.

Every EC2 curve in the COSE registry is computable here. **brainpoolP320r1 is
the one this package defines itself**, in [`src/ecdsa.ts`](https://github.com/Vanaheimr/COSE.TS/blob/master/src/ecdsa.ts), from
the domain parameters of [RFC 5639 §3.4](https://www.rfc-editor.org/rfc/rfc5639#section-3.4):
the underlying library ships the three other brainpool curves and not that one.
Transcribing 320-bit constants is the kind of task that fails silently, so they
are checked three times over — the curve constructor refuses a generator that
is not on the curve, [`tests/brainpool.test.ts`](https://github.com/Vanaheimr/COSE.TS/blob/master/tests/brainpool.test.ts)
checks that the order really is the order, and the conformance suite signs with
them and compares the bytes against Bouncy Castle's own brainpoolP320r1. A
single wrong digit survives none of the three.

### Key usage restrictions

`CoseKey` accepts `keyOperations` in its creation options and preserves the
COSE `key_ops` array (label 4) on import. The numeric values follow
[RFC 9052 Table 5](https://www.rfc-editor.org/rfc/rfc9052#table-5).

<!-- example: key-usage -->
```typescript
import { CoseAlgorithms, CoseCurves, CoseKey, CoseKeyOperation } from '@vanaheimr/cose';

const key = CoseKey.fromPrivateScalar(CoseCurves.P256, privateScalar, {
    algorithm: CoseAlgorithms.ESP256,
    keyOperations: [CoseKeyOperation.Sign, CoseKeyOperation.Verify],
});
```

Omitting `key_ops` leaves operations unrestricted by this field. Unknown labels
grant no permissions. `allowsOperation` checks this field alone. The message
APIs also check the key type, curve and algorithm. An explicit
`expectedAlgorithm` must agree with the key and the message. An incompatible
key raises `CoseError` on creation and fails verification or decryption on
receipt. A recipient that cannot use a key is skipped.

For ECDH, the private key needs derive key or derive bits when restricted.
The public key must have absent or empty operations. Calling `publicKey()` on
a key restricted to derivation produces an empty list. For AES key wrap and
content encryption the allowed operation pairs follow
[RFC 9053](https://www.rfc-editor.org/rfc/rfc9053#section-6.2.1).
Raw byte functions such as `signWith` have no access to COSE key metadata.
Provision keys and their restrictions from a trusted source.

### Message authentication is not signing

`CoseMac0` is the structural twin of `CoseSign1`: four elements in the same
order, CBOR tag 17 against 18, and a MAC_structure differing from the
Sig_structure in one string — `"MAC0"` where the other says `"Signature1"`.
Everything the signature code learned applies unchanged: the protected bucket
kept verbatim, the CBOR tag not covered, detached payloads, external additional
authenticated data.

**What is not the same is what a verified message means**, and that difference
is the whole reason this section exists rather than a line in the table above.

A signature says *"the holder of that private key produced this"*, to anybody
who cares to check. A tag says *"someone holding the shared key produced this"*
— and it says it only to someone who holds that key too, because verifying one
requires the very key that creates one. Between two parties that is still
useful: each knows the other made it, having not made it themselves. Towards a
third party it is worth nothing, and a party who later denies having produced a
message cannot be contradicted with a tag.

That is why a metrological record is **signed**. The customer, the operator and
the regulator all have to be able to check a reading, and none of them may be
able to manufacture one. What a MAC buys instead is size and speed: eight bytes
and one pass of a hash, against sixty-four bytes and a curve multiplication for
the smallest signature here — or 4627 bytes post-quantum. It belongs where the
two ends of a link already share a secret and want cheap tamper detection, with
the durable evidence carried by a signature underneath. COSE nests, so both can
travel at once.

The API keeps them apart deliberately: `signWith` refuses an HMAC algorithm and
`macWith` refuses a signature one, so neither can stand in for the other by
accident.

#### Only HMAC, and why

[RFC 9053 §3.2](https://www.rfc-editor.org/rfc/rfc9053#section-3.2) also
registers AES-CBC-MAC (algorithms 14, 15, 25, 26). It is deliberately absent
here. Raw CBC-MAC is secure only for messages of a **fixed** length: given the
tag `T` of a one-block message `M`, the two-block message `M ‖ (T ⊕ M)` has the
very same tag, which is a forgery constructed without the key. §3.2.1 says so
itself, and names what saves it inside COSE — *"the current structure mitigates
this problem, as a specific encoding structure that includes lengths is built
and signed"*. Its safety there rests on the MAC_structure, not on the
primitive. HMAC needs no such argument, and it is what a device without an AES
accelerator would reach for anyway.

Worth knowing if you ever read the two RFCs side by side: RFC 9052's own
Appendix C.6.1 describes algorithm 15 as *"AES-CMAC"*, while RFC 9053 §3.2
states outright that AES-CBC-MAC **is not** AES-CMAC ([RFC 4493](https://www.rfc-editor.org/rfc/rfc4493)),
which is a different construction that fixes exactly the length problem above.
The identifier is CBC-MAC; the prose of the other RFC is wrong.

#### Three details that are easy to get backwards

- **Truncation applies to the output, never to the key.** `HMAC 256/64` is the
  leftmost eight bytes of the full HMAC-SHA-256. An implementation that
  shortened the key instead would produce tags nobody else accepts, and would
  verify its own perfectly.
- **The comparison is constant time.** A byte-by-byte compare returning early
  tells an attacker how many leading bytes of a guessed tag were right, which
  turns forging a 32-byte tag from 2^256 work into 32 × 256. Signature
  verification has no equivalent exposure, because everything it compares is
  public — this is a requirement a MAC has and a signature does not.
- **A key issued for one algorithm is not talked into another.** Using an
  `HMAC 256/256` key to produce a 64-bit tag is a downgrade its holder never
  agreed to, so `CoseMac0` refuses it — one of the key checks RFC 9053 §3.1
  asks for.

#### Recipient structures, and what they cost

`CoseMac` (tag 97) and `CoseEncrypt` (tag 96) differ from their bare
counterparts in one element: a list of **recipient structures**, each
delivering the one content key to one party by a route only that party can
walk. `CoseMac0` and `CoseEncrypt0` assume both sides already hold the key;
these solve the distribution problem inside the message.

Four routes are implemented. Two of them start from a pre-shared secret.
**`direct`** transports nothing — the recipient's key *is* the content
key, and the structure carries an empty protected bucket, an empty ciphertext
and a key identifier. That makes a one-`direct`-recipient `CoseMac` a
`CoseMac0` with ceremony, which is exactly why the bare forms exist. **AES key
wrap** carries the content key encrypted under a key-encryption key; note that
the algorithm follows the width of the *key-encryption* key, so `A256KW` wraps
a 128-bit content key perfectly well. Key wrap is deterministic — no nonce, no
salt — which is safe only because what it wraps is a uniformly random key
rather than a message.

**A recipient list costs more than bytes.** Every recipient holds the same
content key afterwards, so with more than one of them the tag stops
distinguishing them at all: any recipient can produce a message the others will
accept as coming from the sender. A `CoseMac0` between two parties at least
tells each of them that the other made it, on the grounds that they did not
make it themselves; a `CoseMac` to three parties tells nobody that. RFC 9052
§8.2 is blunt about it — a MAC *"cannot be used to prove the identity of the
sender to a third party"*.

#### Encrypting to a public key: ECDH-ES

The other two routes need no shared secret at all, only the recipient's
**public** key — the one in its certificate, say. The sender makes a key pair
for this one message (the *ephemeral* key, the "E" of ECDH-ES), agrees a
secret between its private half and the recipient's public key, and sends the
ephemeral public half along in the recipient structure. The recipient agrees
the same secret from the other side. HKDF turns that secret into a key, and
then either **ECDH-ES + HKDF-256** uses it as the content key — so the message
may have only this one recipient — or **ECDH-ES + A128KW** (192, 256) wraps
the content key with it, so any number of recipients can each receive it.

<!-- example: ecdh -->
```typescript
import { CoseAlgorithms, CoseEncrypt, CoseRecipient } from '@vanaheimr/cose';

const { recipient, contentKey } =
    CoseRecipient.ecdhDirect(theirPublicKey, ephemeralKey, CoseAlgorithms.A128GCM);

const message = CoseEncrypt.encrypt(plaintext, contentKey, [recipient], { iv });
const opened  = CoseEncrypt.parse(message.toBytes()).decrypt(theirPrivateKey);
```

The ephemeral key is the caller's, like the nonce and the content key, so that
nothing here draws randomness and every message can be rewritten byte for byte.
Making a fresh one per message is the caller's duty: a reused ephemeral key
gives every message to the same recipient the same key.

Three things decide whether two implementations derive the same key, and all
three live in `COSE_KDF_Context` ([RFC 9053 §5.2](https://www.rfc-editor.org/rfc/rfc9053#section-5.2)),
the info HKDF derives *for*. **`AlgorithmID` names what the key is for** — the
content algorithm when the key *is* the content key, `A128KW` when it wraps
one — and never the ECDH algorithm. **The key length is in bits.** And **the
recipient's protected bucket is part of it**, so a recipient re-read as another
variant of itself derives a different key and opens nothing. All three are
pinned against the COSE working group's examples below. Salt and the PartyU
and PartyV information travel in the recipient's headers when a sender wants
them.

The secret of an EC2 agreement is the x coordinate, padded to the field — the
same trap as an unpadded `r ‖ s`, one time in 256. An X25519 or X448 public key
of small order yields an all-zero secret that anybody can compute, and is
refused.

**A recipient can be named by its certificate** rather than by a key
identifier: `certificateThumbprint: CoseCertificateHash.from(theirCertificate)`
writes it as `x5t` ([RFC 9360](https://www.rfc-editor.org/rfc/rfc9360)) into
the recipient structure. A party that rotates its key-agreement keys holds more
than one at a time, and passing its certificate to `decrypt` or `verify` as
`recipientCertificate` makes recipient structures that name *another*
certificate be passed over rather than tried; one that names none is tried as
before. The thumbprint names a certificate, it does not vouch for one — that
the certificate is valid, trusted and belongs to the key in hand is the
caller's to have checked. EVQI Transport §6.8 addresses ECDH-ES recipients
this way.

Not implemented: the static-static variants (ECDH-SS), in which the sender
agrees the key from a long-lived key of its own. What they add is that the
recipient learns who sent the message, and a signature inside the envelope
says that to everybody rather than to the recipient alone.

### Encryption

`CoseEncrypt0.encrypt(plaintext, key, { iv })` and
`CoseEncrypt.encrypt(plaintext, contentKey, recipients, { iv })`, with AES-GCM
in all three key widths or with ChaCha20/Poly1305
([RFC 9053 §4.3](https://www.rfc-editor.org/rfc/rfc9053#section-4.3)). The key
says which. Three things here differ from everything else in this package, and
all three catch people out.

**The `Enc_structure` has three elements, not four.** It is
`[context, protected, external_aad]` — no payload. The payload is what is being
*encrypted*; the `Enc_structure` is what is merely *authenticated* alongside
it, as the AEAD's additional data, and the recipient rebuilds it from the
message rather than receiving it.

**The authentication tag is not a field.** The AEAD's 16-byte tag is appended
to the ciphertext and travels inside the same byte string.

**The nonce is public and must never repeat.** It travels in the `iv` header
parameter in the clear, and that is fine; using one twice with the same key is
not. GCM fails catastrophically on nonce reuse — two messages under one nonce
leak the XOR of their plaintexts *and* the authentication subkey, which lets an
attacker forge afterwards. `iv` is therefore a required option with no default:
only the caller knows which nonces it has spent.

And the point to keep in view: an encrypted message says nothing about *who*
sent it. AEAD integrity means "whoever holds this key wrote this". RFC 9052
§8.3 calls it *"either no or very limited data origination"*. A signed payload
inside an encrypted envelope is how one gets both — and COSE nests, so both can
travel at once.

**ChaCha20/Poly1305 is there for hardware without AES instructions.** A
charging station's controller often has none, and a software AES there is slow
or leaks its key through cache timing; ChaCha20 is additions, rotations and
XORs, constant-time by construction. EVQI Transport §7.2 names it beside
AES-GCM as the AEAD for messages that need confidentiality, which is what
turned it from "nothing here asked for" into something that was. Within COSE it
is shaped like `A256GCM` on purpose — one 256-bit key, a 96-bit nonce, the
128-bit tag appended — so everything above applies unchanged, the nonce rule
included: Poly1305's one-time key is derived from the nonce, and a nonce used
twice under one key hands over the means to forge.

Not implemented: AES-CCM — scope rather than judgement. It is eight registered
variants of nonce and tag width (64-bit tags included, a constrained-radio
economy), serving a world this library does not live in — and since the crypto
moved to `@noble/ciphers`, a primitive without a supplier: noble deliberately
ships no CCM, and `node:crypto`, which did, is exactly what the browser support
removed. COSE.NET also omits AES-CCM.

#### The symmetric key

Key type 4 [[RFC 9053 §7.3](https://www.rfc-editor.org/rfc/rfc9053#section-7.3)],
carrying its value under label `−1`. That label means a **fourth** thing here:
the curve on an EC2 or OKP key, the public key on an algorithm key pair, the
modulus on an RSA key, and the shared secret here — which is why the key type
is established in a pass of its own before anything else is read.

`publicKey()` throws on one rather than returning it unchanged. RFC 9053 states
outright that the structure *"does not have a form that contains only public
members"*, so stripping the private fields would hand a caller the shared
secret under a name promising the opposite.

Its thumbprint [[RFC 9679 §4.4](https://www.rfc-editor.org/rfc/rfc9679#section-4.4)]
covers `kty` and `k` — and is a hash **of the secret**. §7 of the same RFC warns
about it plainly: a low-entropy key can simply be looked up in a precomputed
table, so thumbprints MUST NOT be used with passwords or anything resembling
one.

No key length is enforced. RFC 9053 says a key SHOULD be as wide as the hash
output, which is advice about key management rather than a rule about the
primitive — RFC 2104 accepts any width, and the published vectors of RFC 4231
include a four-byte key. What a caller must not do is derive one from a
password, and no length check would catch that.

### Certificate chains

`CoseSign1.verifyWithCertificateChain(trustAnchors, { at })` verifies a message
against the chain it carries rather than against a public key somebody handed
over: the chain is walked to one of the given anchors, and the key of its
end-entity certificate is then the key the signature has to verify with. The
two are never answered apart from one another, because a chain that validates
beautifully says nothing about the message it arrived with unless the key it
ends in is the key that signed — and that is a failure no chain check alone
catches.

Checked: the validity periods (at an instant the caller may name, which an
archived message needs), that each certificate was signed by the next, that
every issuer is actually a certification authority allowed to sign
certificates, that the chain ends at an anchor or at something an anchor
issued, and that the end-entity certificate is allowed to create signatures at
all. `x5t`, when present, must name the certificate that travelled.

Issuers, including configured anchors, enforce `pathLenConstraint` and
permitted and excluded name subtrees for directory names, DNS, email, URI hosts
and IPv4/IPv6 addresses. Each issuer's restrictions apply independently.
Self-issued intermediates are exempt from the name check and the path length
count. If several candidate anchors have the same subject, validation tries
each until one succeeds. Unsupported critical extensions fail validation.

In a `CoseSign` every signer carries its own chain, in the header of its
signature. `message.verifyWithCertificateChain(signature, trustAnchors, { at })`
checks one of them. Pass `certificateChain` to `CoseSign.sign` or
`addSignature` to write one into the protected bucket of that signature. A
chain in the header of the message body names no signer and is not used.

A verified chain vouches for one signature. To require several signers, collect
the certified keys and count them with `verifyThreshold`, which counts each key
once.

<!-- example: certified-quorum -->
```typescript
import { CoseSign, type CoseKey } from '@vanaheimr/cose';

const message = CoseSign.parse(bytes);
const certified: CoseKey[] = [];

for (const signature of message.signatures) {
    const result = message.verifyWithCertificateChain(signature, trustAnchors, { at });
    if (result.verified)
        certified.push(result.signer.publicKey);
}

const quorum = message.verifyThreshold(certified, 2);
```

`CoseCertificateChain.validate` and both `verifyWithCertificateChain` methods
accept the same path options.

- `requiredExtendedKeyUsage` requires the specified purpose OID on the leaf.
  Issuer EKUs must also allow it. A restrictive EKU requires the caller to
  supply the intended purpose.
- `requiredCertificatePolicy` requires the exact policy OID on the signer and
  every intermediate. This is a strict, explicit policy profile. It does not
  expand `anyPolicy` or construct an RFC 5280 policy tree. Policy mappings,
  policy constraints, inhibitAnyPolicy and critical policy qualifiers cause
  rejection. Omit the option when no specific policy is required.
- `checkRevocation(certificate, issuer, at)` is an optional synchronous
  callback for each certificate below the anchor. Return `'good'`, `'revoked'`
  or `'unknown'`. Only `'good'` passes. Exceptions also fail validation.
  Without this callback no revocation check takes place. The library never
  downloads a CRL or contacts an OCSP responder.
- `maxCertificates` limits the certificates a chain may hold. The default
  is 16, and an anchor counts only when the chain includes it. A longer chain
  fails before any signature is checked, and in a message before any of its
  certificates is parsed.

RFC 9360 section 2 requires the end-entity certificate to be integrity
protected, for example by `x5chain` or `x5t` in the protected header. By default
a certificate that only the unprotected header names is accepted, because the
application may protect it through `externalAad` instead, which the library cannot
see. Pass `requireProtectedCertificate: true` to either
`verifyWithCertificateChain` method to refuse it. Do so when a trusted CA may
issue certificates without proof of possession of the key. Otherwise somebody on
the path can swap in a certificate for the same key and another name.

Signatures are checked from the trust anchor down to the signer. A chain that
no configured anchor issued costs at most one check per anchor of that name.

The DER is read here rather than by a library, in
[`src/asn1.ts`](https://github.com/Vanaheimr/COSE.TS/blob/master/src/asn1.ts) and [`src/x509.ts`](https://github.com/Vanaheimr/COSE.TS/blob/master/src/x509.ts), and the reason
is the same one that made brainpoolP320r1 a local definition. A certificate
chain has to be verifiable with every algorithm this package signs with — which
includes the four brainpool curves, the three ML-DSA parameter sets and the
composite of ML-DSA-44 with Ed25519 — and
the TypeScript X.509 libraries verify through WebCrypto, which supports
neither. A meter certificate on brainpoolP256r1 is exactly the certificate they
cannot check. Verification here goes through the same path as every other
signature this package verifies, so whatever COSE can verify, a certificate can
be signed with.

One algorithm needs more than its object identifier. RSASSA-PSS says only
"PSS", and which PSS — the digest, the mask generation function, the length of
the salt, the trailer field — is written in the parameters beside it
[[RFC 4055 §3.1](https://www.rfc-editor.org/rfc/rfc4055#section-3.1)]. Those
are read, and held to the one shape the COSE `PS*` algorithms name
[[RFC 8230 §2](https://www.rfc-editor.org/rfc/rfc8230#section-2)]: MGF1 over
the same hash, and a salt as long as that hash. A certificate stating anything
else is refused where it states it, which is the same answer as a signature
that will not verify and a far better reason. The parameters also have to be
the same on both sides of the body they cover — a certificate names its
signature algorithm twice — since for this one algorithm the identifier alone
is not the statement.

The same identifier is also a *key* type, and there it says something no other
key type in a certificate says. An `rsaEncryption` key is two integers and no
opinion: the same key serves PSS and PKCS #1 v1.5, and the message's own
algorithm is what a verification goes by. `id-RSASSA-PSS` in the subject public
key info is written there "when the RSA private key owner wishes to limit the
use of the public key exclusively to RSASSA-PSS", and its parameters — which
may be absent here, and nowhere else in a certificate — name the hash. A scheme
with a hash is exactly one `PS*`, so the key carries it and the message is held
to it, which is how an Ed25519 or an ML-DSA key is held to its own. One field is
read differently from a signature's: a signature states the salt it used, a key
states a floor the signature's must reach
[[RFC 4055 §3.3](https://www.rfc-editor.org/rfc/rfc4055#section-3.3)], so a key
asking for twenty octets is a key every `PS*` can sign for. With the parameters
absent, what the identifier restricts is the scheme and not an algorithm, and
"RSASSA-PSS with whichever hash" is not a name COSE has. So the certificate
keeps it, as `restrictedToRsassaPss`, and `verifyWithCertificateChain` refuses
a message in any other scheme under such a key, with or without parameters.
RFC 4055 states the restriction as what the key owner wishes rather than as a
duty of the verifier, and it is honoured all the same. It is the key's and not
the message's, so an authority whose key is written that way is held to it for
the certificates it signs as well, in the chain or as the trust anchor: the
scheme, and where its parameters name a hash, that `PS*`, which Section 3.3
does make a MUST.

The certificates the test suite reads are minted by Bouncy Castle rather than
written here, which is not a convenience: a DER parser checked against
certificates its own package produced would agree with itself about any
misreading whatsoever. The one certificate Bouncy Castle will not write — an
`id-RSASSA-PSS` key, which it derives from the key and not from the request —
is minted by the cross-implementation suite's own encoder, where both
implementations are asked about it.

Not implemented, deliberately in every case: `COSE_Countersignature0`, the
abbreviated countersignature of RFC 9338 — a bare signature with no header
buckets of its own, so which algorithm made it and which key checks it travel
outside the message, by agreement, which is the opposite direction from
everything else here; AES-CBC-MAC, argued in the MAC chapter above; AES-CCM,
argued in the encryption chapter above; the
static-static ECDH variants, argued with ECDH-ES above; and the `x5bag` and
`x5u` header parameters — a bag is an
unordered heap with no path to follow, and a URI is a fetch, which a signature
library has no business performing.

## Signing and verifying

<!-- example: sign1 -->
```typescript
import { CoseAlgorithms, CoseCurves, CoseKey, CoseSign1 } from '@vanaheimr/cose';

const key      = CoseKey.fromPrivateScalar(CoseCurves.P256, privateScalar,
                                           { algorithm: CoseAlgorithms.ES256 });

const signed   = CoseSign1.sign(payload, key);
const bytes    = signed.toBytes();

const message  = CoseSign1.parse(bytes);
const result   = message.verify(key.publicKey());

if (!result.verified)
    console.log(result.reason);
```

A failed verification returns `{ verified: false, reason }`. Malformed COSE
input throws `CoseError`. When the CBOR codec rejects the input or cannot
encode a COSE structure, `error.cause` holds the original `CborError`.
Both classes are exported from `@vanaheimr/cose`. Calling the raw
`cbor.decode()` or `cbor.encode()` directly still exposes the codec's errors.

Messages, headers, keys and certificates copy byte arrays on input and on
read, including nested CBOR byte strings and Node.js buffers. You can edit
the returned bytes without changing the object. To modify a message, build
a new one or edit a copy from `toBytes()` and parse it again.

Signing is **deterministic** ([RFC 6979](https://www.rfc-editor.org/rfc/rfc6979)):
the nonce is derived from the private key and the message rather than drawn at
random. Signing the same data twice yields the same bytes, which makes a
published example recomputable — and it matters rather more for a device with
no dependable source of randomness, since a repeated nonce hands over the
private key.

The **payload** is rewritten in the deterministic encoding of
[RFC 8949](https://www.rfc-editor.org/rfc/rfc8949) §4.2.1 before it is
signed, unless `canonicalizePayload: false` says otherwise. A COSE payload is
an opaque byte string, so a signature covers one *spelling* of a record rather
than the record — and a receiver that decodes it and encodes it again
produces the deterministic spelling. Where the signer wrote a different one,
that receiver forwards a signature that no longer verifies, having altered
nothing, and the failure looks exactly like tampering. A payload that is not
CBOR is signed as it is; a *detached* payload that canonicalizing would change
is refused, because the message does not carry it and the verifier would be
handed the caller's own bytes. `CoseMac0` and `CoseMac` do the same, for the
same reason: an authentication tag covers bytes exactly as a signature does.

Whenever the signing key does not live in this process, `toBeSigned()` hands
out exactly the byte string that has to be signed.

## Verifying multiple signatures

Supply the expected public keys from your application's trust configuration.

<!-- example: quorum -->
```typescript
import { CoseSign } from '@vanaheimr/cose';

const message = CoseSign.parse(bytes);
const keys = [meterPublicKey, stationPublicKey, operatorPublicKey];

const unanimous = message.verifyAll(keys);
const quorum = message.verifyThreshold(keys, 2);

if (!quorum.verified)
    console.log(quorum.reason);
```

- `verifyAll(keys)` requires exactly one valid signature per expected key.
  Missing, duplicate or extra signatures fail the check.
- `verifyThreshold(keys, n)` accepts at least `n` distinct valid signers.
  Extra or invalid signatures may be present. A non-positive, fractional
  or unreachable threshold returns a failed verification.
- Both count each public key thumbprint and each signature byte string at
  most once. Two keys can share a `kid`. Changing a `kid` never adds a vote.

Both methods accept the usual verification options as their final argument,
including `detachedPayload` and `externalAad`. For different external data
per signature, supply `externalAadForSignature(signature, index)`. It
overrides `externalAad` and receives the zero-based index in wire order.

For diagnostics, `verifySignatures(keys, options)` checks every pair. Each
row identifies a signature in wire order and contains one result per input
key in caller order. Failure reasons are the same as for `verify()`. A
duplicate key produces another column. Use `verifyThreshold()` for counting.

<!-- example: diagnostics -->
```typescript
import { CoseSign } from '@vanaheimr/cose';

const message = CoseSign.parse(bytes, { maxSignatures: 8 });
const rows = message.verifySignatures(keys);
for (const { signatureIndex, results } of rows) {
    for (const result of results) {
        if (!result.verified)
            console.log(signatureIndex, result.keyIndex, result.reason);
    }
}
```

## Resource limits

The message and key parsers accept an optional second argument of type
`CoseParseLimits`. The table lists the defaults exported as
`DEFAULT_COSE_LIMITS`. These are library defaults that applications can
tighten per call.

| Option | Default | Scope |
| --- | ---: | --- |
| `maxMessageBytes` | 32 MiB | Whole input before decoding, or the encoded size of a supplied CBOR value |
| `maxStringBytes` | 16 MiB | Each byte string and each UTF-8 text string in the outer CBOR item, including map keys |
| `maxDepth` | 64 | Outer CBOR nesting depth, with the root at zero. The hard ceiling is 64 |
| `maxItems` | 65,536 | Outer CBOR items including map keys and, on wire input, each indefinite string chunk |
| `maxSignatures` | 64 | Signatures in Sign, or the Sign1 signature plus countersignatures under labels 7 and 11 |
| `maxRecipients` | 128 | Total across all branches in Encrypt, Mac or a standalone recipient |
| `maxRecipientDepth` | 8 | Recipient levels, counting the roots as level one |

An exceeded parsing limit throws `CoseError`. Both encoded bytes and decoded
CBOR values use the same string limit. All chunks of one indefinite-length
string count together. Separate strings have independent budgets and a zero
limit permits only empty strings. The corresponding option is `MaxStringBytes`
in COSE.NET and `max_string_bytes` in COSE.PY and COSE.RS.
Signing does not impose parsing limits.
For a 20 MiB attached payload, pass `{ maxStringBytes: 20 * 1024 * 1024 }`
to the parser or use a detached payload. Allow room for the envelope in
`maxMessageBytes`. Protected header contents are decoded separately with the
default codec limits. Payloads are opaque.
Apply limits again when opening an embedded message and bound detached data
and the number of application-level layers at the transport boundary.

The three multi-key methods accept `maxVerificationPairs` in the verification
options. They check the number of signatures times the number of supplied
keys before any signature checks. Above the default of 4,096 pairs,
`verifyAll()` and `verifyThreshold()` return a failed verification and
`verifySignatures()` throws `CoseError` without returning partial results.

Certificate chains have their own limit, `maxCertificates`, in the
[chain validation options](#certificate-chains).

## Five things that are easy to get wrong

1. **The signature never covers the message.** It covers the `Sig_structure`
   `["Signature1", protected, external_aad, payload]` (RFC 9052 §4.4). The CBOR
   tag is therefore *not* signed: the same message with and without tag 18
   carries the very same signature bytes. Serialization preserves tag presence
   and header map order. Outer CBOR heads can be shortened, for example tag 18
   from `d8 12` to `d2`. Keep the received bytes if you need an exact archive.
2. **The protected bucket is kept verbatim.** A re-serialization differing in a
   single byte — a non-preferred integer head, a different map order —
   changes the signed input. The original protected bytes are reused verbatim.
3. **An empty protected bucket is `h''`, not `h'A0'`.** A zero-length byte
   string, not an encoded empty map, and the parser never "repairs" it.
4. **ECDSA signatures are `r ‖ s`, not DER**, each component zero-padded to the
   width of the group order (RFC 9053 §2.1) — 64 bytes on P-256, 132 on P-521.
   A DER signature produces an error message that says so.
5. **Low-S normalization is a policy, not a rule.** `@noble/curves` normalizes
   `s` by default; COSE does not, and RFC 6979 publishes the un-normalized
   values. Signing here passes `lowS: false` so that the bytes match COSE.NET
   in deterministic mode. Verification passes it too so that a meter
   which signs without normalizing is not refused.

Key material has its own version of the same trap: coordinates and private keys
are fixed-width byte strings whose **leading zeroes must be preserved**
(RFC 9053 §7.1.1). A plain big-integer serialization shortens them roughly one
time in 256, and the resulting keys are rejected elsewhere. `CoseKey` always
pads, and checks the width whenever a key is actually used.

## Golden vectors

```bash
npm install && npm test
```

The tests use the same published vectors as the
[COSE.NET test suite](https://github.com/Vanaheimr/COSE.NET/tree/master/COSETests).

- **RFC 9052 C.2.1** — `COSE_Sign1`, including the external-AAD variant and the
  untagged form.
- **RFC 9052 C.1.1 / C.1.2** — `COSE_Sign` with one and with two signatures,
  the latter on P-256 and P-521 at once.
- **RFC 9338 A.2.1** — the countersignature the RFC prints in diagnostic
  notation only, assembled here from its documented parts. That both its body
  signature and its countersignature then verify is what proves the assembly.
- **cose-wg/Examples `countersign/signed1-01` and `signed1-02`** — the RFC 8152
  countersignature of label 7, once with EdDSA and then with EdDSA and ES256 in
  an array. The working group publishes what each countersigner signed, and the
  Sig_structure is compared with it byte for byte.
- **RFC 6979 A.2.5** — the deterministic P-256 signatures, reproduced exactly.
- **RFC 8032 §7.1 and §7.4** — Ed25519 and Ed448, also reproduced exactly, and
  that is a stronger check than any ECDSA vector allows: EdDSA has no nonce to
  draw, so a published signature is not merely verifiable but *recomputable*.
- **RFC 4231** — the canonical HMAC-SHA-2 vectors, all three digests, including
  the four-byte key and the one longer than the block size. RFC 9052's only
  `COSE_Mac0` example uses AES-CBC-MAC rather than HMAC, so no published
  message pins both the structure and the primitive at once; the structure is
  pinned against that example all the same — its 37 bytes are parsed, checked
  field by field, re-encoded identically and its MAC_structure asserted — and
  the primitive against these.
- **RFC 9052 Appendix C.5.4 and the COSE working group examples** — for the
  encrypted and enveloped structures. C.5.4 is a `COSE_Mac` whose recipient
  wraps the content key under a published 256-bit key: unwrapping it and
  recomputing the tag reproduces the RFC's published value byte for byte, which
  pins the key wrap, the recipient structure, the `"MAC"` context and HMAC in
  one chain. The working group's examples carry whole AES-GCM messages
  *together with their intermediates* — the `Enc_structure` as hex, the content
  key, the nonce — and every one of those is checked, not merely the final
  bytes: a message that comes out right by way of a wrong additional-data
  structure stops coming out right the moment anything changes.
- **ChaCha20/Poly1305** — the AEAD example of RFC 8439 §2.8.2 for the
  primitive, and the working group's two ChaCha20/Poly1305 examples, a
  `COSE_Encrypt0` and a `COSE_Encrypt` with a `direct` recipient, each with the
  `Enc_structure` it publishes.
- **The working group's ECDH-ES examples** — 31 of them, on P-256, P-521 and
  X25519, direct and wrapped, under AES-GCM and HMAC. Each is checked at every
  step it publishes: the agreed secret from both sides, the encoded
  `COSE_KDF_Context`, the derived key, then the whole message — written here
  byte for byte, and the published bytes opened with the recipient's key.
  Two details of the examples are recorded where the corpus is read: the
  generator kept the low 521 bits of the 66 random bytes it drew for a P-521
  key, and the P-521 examples send a key identifier other than their key's.
  RFC 7748's X25519 key pairs and shared secret are checked as well.
- **A certificate corpus minted by Bouncy Castle** — 26 certificates and
  the hierarchies they form, read back here field by field and walked to their
  anchors at a fixed instant. They cover an ECDSA root signing a brainpool
  authority, chains signed with Ed25519, ML-DSA-65 and RSA in both paddings,
  key agreement certificates, expired and not-yet-valid certificates, an issuer
  that is not an authority, and a chain that certifies the wrong key.
- **The worked signed record of the specification** — 713 bytes produced by
  the C# code now in COSE.NET. The station's signature verifies *and is reproduced byte
  for byte*, both meter readings verify and are reproduced, the operator's
  countersignature verifies, the two metrological readings decode to the values
  the document prints, and all three key identifiers recompute as RFC 9679
  thumbprints.

ECDSA is randomized, so published signature bytes generally cannot be
reproduced by signing — but they can be *verified*, which is the stronger
statement: a single wrong byte anywhere in the `Sig_structure`, the header
buckets or the key would make the verification fail. Where the signer used
RFC 6979, reproduction is available too, and the tests take it.

RFC 5639 publishes brainpoolP320r1's domain parameters and no ECDSA vector for
them, so that curve is checked by arithmetic identity instead — the generator
lies on the curve, and the order really is the order of the generator — and
then, decisively, by the conformance suite comparing its signatures against a
second implementation of the same curve. ML-DSA is checked the same way, by the
properties RFC 9964 pins down (the sizes, the seed-derived key pair, the
label-shifting AKP parameters) and then by that same comparison.

RSA has no published COSE vector either, and is checked against the platform
instead: [`tests/rsa.test.ts`](https://github.com/Vanaheimr/COSE.TS/blob/master/tests/rsa.test.ts)
hands the same eight key parameters to `node:crypto` — the only place in this
repository that uses it — and requires that what this package signs OpenSSL
verifies, that what OpenSSL signs this package verifies, and that
RSASSA-PKCS1-v1_5, which has no randomness at all, comes out of both as the
very same bytes. [COSE.NET's RSA tests](https://github.com/Vanaheimr/COSE.NET/blob/master/COSETests/COSERSATests.cs)
use the .NET platform implementation for an independent comparison.

## Benchmarks

Cross-implementation signing and verification with COSE.NET, COSE.PY and
COSE.RS live in [MCBORConformanceTests](https://github.com/Vanaheimr/MCBORConformanceTests).

`npm run bench` reports median milliseconds per operation and throughput
over five warmed-up batches. It covers ES256, ML-DSA-44, composite keys,
1 KiB to 8 MiB payloads, a three-by-three verification matrix, a two-of-three
quorum, EC, RSA-PSS and post-quantum certificates, and chain validation.
Compare runs on the same machine and runtime. Reading a payload allocates
a copy. Cache that copy when reading it repeatedly.

The X.509 parser copies the DER input once. Nested records, the signed
certificate body and the signature share that private buffer. Public DER
and certificate byte getters still return independent copies.

`npm test` checks buffer ownership and the number of signature inputs built
when verifying several keys. `npm run test:perf` also checks timing in CI.
It alternates each operation with a reference operation on the same host
and takes the median of seven paired ratios after warm-up.

| Operation | Reference | Maximum ratio |
| --- | --- | ---: |
| Parse EC certificate | Validate the pre-parsed meter chain | 1.5% |
| Parse RSA-PSS certificate | Same chain validation | 2.3% |
| Parse post-quantum certificate | Same chain validation | 1.7% |
| Parse 1 MiB Sign1 | Decode the same CBOR bytes | 1.8× |
| Serialize 1 MiB Sign1 | Encode the same CBOR tree | 1.6× |

These ratios track relative overhead. A slowdown shared by both operations
may leave the ratio unchanged. Use `npm run bench` to check absolute times.

## Continuous integration

`ci.yml` installs everything from the lock file — the CBOR codec included,
which since its first release arrives here the way it arrives everywhere —
then type-checks both views of `src/`, assembles the same artifact a release
would publish, and runs the vectors above on Node 24 and 26 on Linux, and
on Node 24 on Windows and macOS. A separate job runs the built package in
Chromium, Firefox and WebKit and checks its public entry on Node 24.11.0.
The normal suite compiles and executes the TypeScript examples in this README
and checks the public declaration snapshot. CI also installs the packed
tarball into a fresh TypeScript project and runs an existing consumer.

`nightly.yml` is a real drift detector rather than the same run on a timer.
The foundations here — the CBOR codec and the `@noble` libraries — are
versioned releases, which pull requests install from the lock file and the
nightly installs without one. A release cut yesterday can break these tests
overnight — the curve library has already done it once, by normalising ECDSA's
`s` where COSE does not. Drift in the codec's *unreleased* master belongs to
the conformance suite below, which builds the implementations from source.

Dependabot turns those releases into pull requests, so that a release that
passes arrives through `ci.yml` like any other change: daily for npm — the
`@noble` libraries together, the codec on its own because under 0.x each of
its minors is a range change and a COSE minor with it, the development
tooling in one — and weekly for the GitHub Actions.

The cross-signing badge tracks
[MCBORConformanceTests](https://github.com/Vanaheimr/MCBORConformanceTests).
The suite passes messages between COSE.NET, COSE.TS, COSE.PY and COSE.RS
to check interoperability across C#, TypeScript, Python and Rust.
The [generated COSE feature matrix](https://github.com/Vanaheimr/MCBORConformanceTests/blob/master/docs/cose-features.md)
shows which message types, algorithms and resource limits the suite tests in each library.

## A note on German calibration law

COSE does not make a data format legally usable in the regulated part of the
charging infrastructure. That follows from the type approval of the measuring
instrument and from the data being checkable with the verification software the
conformity assessment covers — in practice OCMF or a signed meter format today,
not a free-form CBOR structure.

What this is for is the integrity of measurement data along the rest of the
chain, and for the conversation about what a digital, signed SI quantity should
look like.


## Publishing

Follow the [release checklist](https://github.com/Vanaheimr/COSE.TS/blob/master/docs/releasing.md).
The tag workflow tests the packed library in an isolated project. A maintainer
publishes manually with MFA after the signed tag has passed verification.


## License

[Apache License 2.0](LICENSE).
