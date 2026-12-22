# COSE message architecture

Choose the operation first, then decide how the message carries signatures
or distributes a content key. All six classes are exported from
[`@vanaheimr/cose`](../src/index.ts). Call the selected class's `parse()`
with encoded bytes or a decoded CBOR value. Parsing alone establishes no trust.

[Message layout](#message-layout) · [Code dependencies](#code-dependencies) · [Authenticated bytes](#authenticated-bytes) · [Charging transaction](#charging-transaction)

For dependencies across .NET, TypeScript, Python and Rust, see the
[COSE and MetrologicalCBOR repository map](https://github.com/Vanaheimr/MCBORConformanceTests/blob/master/docs/architecture.md).

## Message layout

All six CBOR arrays start with a protected header byte string and an
unprotected header map. The last column shows the remaining fields in order.
Each parser accepts its own tag or an untagged array. For untagged inputs the
application must know the intended type from its protocol.

| Operation | Wire type | Tag | Class and source | Fields after the two headers |
| --- | --- | ---: | --- | --- |
| Single signer | `COSE_Sign1` | 18 | [CoseSign1](../src/sign1.ts) | payload, signature bytes |
| One or more signers | `COSE_Sign` | 98 | [CoseSign](../src/sign.ts) | payload, list of signatures |
| Shared-key authentication | `COSE_Mac0` | 17 | [CoseMac0](../src/mac0.ts) | payload, MAC tag |
| Authentication with recipients | `COSE_Mac` | 97 | [CoseMac](../src/mac.ts) | payload, MAC tag, recipients |
| Encryption with a supplied key | `COSE_Encrypt0` | 16 | [CoseEncrypt0](../src/encrypt.ts) | ciphertext including the AEAD tag |
| Encryption with recipients | `COSE_Encrypt` | 96 | [CoseEncrypt](../src/encrypt.ts) | ciphertext including the AEAD tag, recipients |

The arrows below mean **contains**. Shared headers and plaintext payloads
are omitted. The two forms of a MAC or encrypted message differ in how the
recipient obtains the key.

```mermaid
flowchart LR
    S1["CoseSign1"] --> Primary["Primary signature bytes"]
    S1 -->|"optional countersignatures"| Sig["CoseSignature"]
    S["CoseSign"] -->|"one or more signers"| Sig
    M0["CoseMac0"] --> Tag["MAC tag bytes"]
    M["CoseMac"] --> Tag
    M -->|"one or more recipients"| R["CoseRecipient"]
    E0["CoseEncrypt0"] --> Body["Ciphertext or null"]
    E["CoseEncrypt"] --> Body
    E -->|"one or more recipients"| R
    R -->|"optional nested recipients"| R
```

- A [CoseSignature](../src/signature.ts) contains its own two headers and
  signature bytes. Each signer in `CoseSign` signs the same payload independently.
  In `CoseSign1`, the primary signature is a byte string. A version 2
  countersignature also covers that primary signature.
- A [CoseRecipient](../src/recipient.ts) contains two headers, key transport
  bytes and optionally child recipients. `CoseMac` and `CoseEncrypt` each
  produce one protected body for all recipients. The recipient mechanism
  determines how each party obtains the same content key.
- A detached body uses CBOR `null` in the payload or ciphertext position.
  Supply `detachedPayload` to verification or `detachedCiphertext` to decryption.
  An empty byte string is an attached body of length zero.

## Code dependencies

Each arrow here means **imports runtime code from**. This view selects the
dependencies that distinguish the families. It omits type-only imports and
the common infrastructure listed below. Both encryption classes live in
`encrypt.ts` and extend its internal `CoseEncryptedBase`.

```mermaid
flowchart LR
    S["sign.ts"] -->|"signature and certified signer checks"| S1["sign1.ts"]
    S --> Sig["signature.ts"]
    Sig -->|"certificate chain"| X
    S1 --> Sig
    S1 -->|"certificate verification"| X["x5chain.ts"]
    S -->|"signWith"| A["algorithm.ts"]
    S1 -->|"signWith and verifyWith"| A
    M0["mac0.ts"] -->|"MAC operations"| A
    M["mac.ts"] -->|"MAC operations"| A
    M --> R["recipient.ts"]
    E["encrypt.ts"] -->|"CoseEncrypt only"| R
    E -->|"AES-GCM"| AES["aes.ts"]
    E --> C["chacha.ts"]
    R -->|"AES key wrap"| AES
    R --> K["ecdh.ts"]
    R -->|"certificate thumbprint"| X
    X --> Cert["x509.ts"]
    Cert --> DER["asn1.ts"]
```

| Responsibility | Where to follow it |
| --- | --- |
| Parse and serialize | [limits.ts](../src/limits.ts) bounds each item before the message parser checks its shape. [cbor.ts](../src/cbor.ts) adapts the Metrological CBOR codec. [snapshot.ts](../src/snapshot.ts) isolates stored arrays from callers. |
| Interpret headers | [headers.ts](../src/headers.ts) parses each header bucket and checks critical parameters. [labels.ts](../src/labels.ts) defines header labels. The original protected bytes remain available alongside the parsed map. |
| Select a key and algorithm | [key.ts](../src/key.ts) enforces key operations and algorithm restrictions. [algorithm.ts](../src/algorithm.ts) supplies the registry and dispatches signatures and MACs. Content encryption dispatches in [encrypt.ts](../src/encrypt.ts). See the [algorithm and curve tables](algorithms.md). |
| Prepare a payload | The signing and MAC creation paths use [payload.ts](../src/payload.ts) for optional CBOR canonicalization. Their verification paths use [resolve.ts](../src/resolve.ts) to resolve the algorithm and payload, preserving the bytes to check. Encryption consumes plaintext bytes directly. |
| Report results | [errors.ts](../src/errors.ts) defines `CoseError` for malformed input and results for verification and decryption. Check `verified` or `decrypted` before using the result. A failed decryption exposes no plaintext. |

**Signer policy.** `CoseSign` reuses the verifier in `sign1.ts` after assembling
its own signature input. `verifySignatures()` reports each signature/key pair.
`verifyThreshold()` counts distinct public key thumbprints and distinct
signatures. `verifyAll()` also requires exactly as many signatures as keys.
See the [multi-signature tests](../tests/multi-signature.test.ts).

**Recipient selection.** `CoseMac.verify()` and `CoseEncrypt.decrypt()` try
top-level recipients via `contentKey()`. Parsing preserves nested recipients.
The application handles any further key distribution through those children.
`CoseMac0` and `CoseEncrypt0` take the shared key directly.

**Certificate handling.** `CoseSign1.verifyWithCertificateChain()` validates
the supplied chain against caller-provided trust anchors and verifies the
message with the leaf key. `CoseSign.verifyWithCertificateChain()` does the same
for one signature and the chain in its own header. Both check signatures from
the anchor down and stop at `maxCertificates`. With `requireProtectedCertificate`
they refuse a certificate that only the unprotected header names. A recipient's
`isFor()` only filters candidates by certificate thumbprint. The caller establishes trust in that certificate.
See the [certificate path tests](../tests/chain-policy.test.ts).

## Authenticated bytes

The message tag and array layout identify the envelope. Each operation builds
a separate CBOR input. In the table, `P` is the body's protected byte string,
`S` is the signer's protected byte string and `A` is external additional
authenticated data supplied by the caller. An omitted `A` becomes `h''`.

| Operation | Encoded input |
| --- | --- |
| `CoseSign1.toBeSigned()` | `["Signature1", P, A, payload]` |
| `CoseSign.toBeSigned()` for each signer | `["Signature", P, S, A, payload]` |
| `CoseSign1.toBeCountersigned()` at label 11 | `["CounterSignatureV2", P, S, A, payload, [signature]]` |
| Legacy countersignature at label 7, verification only | `["CounterSignature", P, S, A, payload]` |
| `CoseMac0.toBeMaced()` | `["MAC0", P, A, payload]` |
| `CoseMac.toBeMaced()` | `["MAC", P, A, payload]` |
| `CoseEncrypt0.toBeEncrypted()` | `["Encrypt0", P, A]` as AEAD additional data |
| `CoseEncrypt.toBeEncrypted()` | `["Encrypt", P, A]` as AEAD additional data |

Keep protected bytes verbatim, including the distinction between `h''` and
`h'A0'`. Outer CBOR heads can shorten during serialization. When signing or
MACing an already serialized message that must survive byte for byte, pass
`canonicalizePayload: false`. See [wire format](../tests/wire-format.test.ts)
and [payload tests](../tests/payload.test.ts).

## Charging transaction

The [charging fixture](../tests/charging-record.ts) composes messages at the
application layer. These arrows follow the data from the meter to the backend.

```mermaid
flowchart TD
    Start["Start reading · CoseSign1"] -->|"serialized bytes"| T["CBOR transaction and station metadata"]
    Finish["End reading · CoseSign1"] -->|"serialized bytes"| T
    T -->|"station signs"| Station["CoseSign1"]
    Station -->|"operator countersigns"| Signed["Station message with header 11"]
    Signed -->|"serialized plaintext"| Envelope["CoseEncrypt · A128GCM"]
    Backend["Backend recipient · A128KW"] -->|"wrapped content key"| Envelope
```

On receipt, decrypt with the backend key and matching external data. Parse the
plaintext as `CoseSign1`, verify the station and operator separately, then
decode the transaction and verify both embedded meter messages. Apply
[parse limits](../src/limits.ts) at each layer and bound application nesting
separately. The [end-to-end test](../tests/signed-example.test.ts) shows why
each check matters. A valid station signature and operator countersignature
can cover a transaction whose final meter signature fails.
