/*
 * Copyright (c) 2026-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.TS>
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * CBOR Object Signing and Encryption [RFC 9052] in TypeScript.
 *
 * The TypeScript counterpart of [COSE.NET](https://github.com/Vanaheimr/COSE.NET),
 * COSE.PY and COSE.RS, built on the Metrological CBOR codec. The
 * encoding of a metrological reading is a pure function of its value, unit,
 * prefix and uncertainty, so the same reading always produces the same bytes
 * and therefore the same signature. Two implementations that disagree about
 * one byte of a reading produce signatures that fail at the other, and that is
 * a conformance failure a test can catch.
 *
 * What is implemented: `COSE_Sign1` (tag 18) and `COSE_Sign` (tag 98);
 * `COSE_Mac0` (tag 17) and `COSE_Mac` (tag 97) with HMAC; `COSE_Encrypt0`
 * (tag 16) and `COSE_Encrypt` (tag 96) with AES-GCM and ChaCha20/Poly1305;
 * recipient structures
 * carrying a content key by `direct`, by AES key wrap, or by ECDH-ES with
 * HKDF — directly or wrapped — on the EC2 curves, X25519 and X448; the version 2
 * countersignatures of RFC 9338, and reading and verifying the older one of
 * RFC 8152 at label 7; COSE keys of key type EC2, OKP, AKP and
 * Symmetric with the key thumbprints of RFC 9679; the ECDSA algorithms of
 * RFC 9053 and RFC 9864, EdDSA of RFC 8032, ML-DSA of RFC 9964 and its
 * composite with Ed25519 of RFC 10073 (as COSE algorithm -58, requested by
 * draft-ietf-jose-pq-composite-sigs and not yet registered); and the
 * X.509 chains of RFC 9360, walked to a trust anchor and bound to the key that
 * signed. Detached payloads, external additional authenticated data and the
 * `crit` header parameter throughout.
 *
 * The three families mean three different things, and the API keeps them
 * apart. A **signature** says "the holder of that private key produced this",
 * to anybody. A **MAC** says "someone holding the shared key produced this",
 * and only to someone holding that key — so it proves nothing to a third
 * party, and with several recipients nothing to the recipients either.
 * **Encryption** says even less about origin: AEAD integrity means "whoever
 * holds this key wrote this". That is why a metrological record is *signed*,
 * and why a signed payload inside an encrypted envelope is how one gets both.
 * `signWith` and `macWith` refuse each other's algorithms accordingly.
 *
 * What is not, each for a reason. AES-CBC-MAC, whose safety within COSE rests
 * on the encoding rather than on the primitive, see RFC 9053 Section 3.2.1.
 * AES-CCM, as scope rather than judgement: eight registered variants of
 * nonce and tag width for a constrained-radio world this library does not
 * live in — and, since the crypto moved to noble, a primitive without a
 * supplier. `COSE_Countersignature0`, a bare signature with no
 * header buckets of its own: which algorithm made it and which key checks it
 * travel outside the message, by agreement, and everything else here works in
 * the opposite direction. The static-static ECDH variants, whose one
 * addition — telling the recipient who sent it — a signature inside the
 * envelope makes to everybody. HKDF over a shared secret without ECDH, which
 * starts where `direct` already stands. And the
 * `x5bag` and `x5u` header parameters: a bag is an unordered heap with no
 * path to follow, and a URI is a fetch, which a signature library has no
 * business performing.
 */

export { DEFAULT_COSE_LIMITS, type CoseParseLimits } from './limits.ts';

export { CoseError, notDecrypted, notVerified,
         VERIFIED }                                 from './errors.ts';
export type { Decryption, NotVerified,
              Verification }                        from './errors.ts';

export { bytesEqual, cbor, CborError, DETERMINISTIC,
         NO_BYTES, PRESERVE }                       from './cbor.ts';

export { canonicalizePayload,
         isCanonicalPayload }                       from './payload.ts';
export type { CborEntry, CborValue }                from './cbor.ts';

export { HeaderLabel, headerLabelName,
         isUnderstood, label, sameLabel }           from './labels.ts';

export { ALL_CURVES, CoseCurves, curveById,
         curveByName, KEY_TYPE_EC2, KEY_TYPE_OKP }  from './curve.ts';
export type { CoseCurve }                           from './curve.ts';

export { ALL_ALGORITHMS, algorithmById,
         algorithmByName, algorithmFromCbor,
         algorithmToCbor, CoseAlgorithms,
         macWith, resolveCurve, sameAlgorithm,
         signWith, verifyMacWith, verifyWith }      from './algorithm.ts';
export type { AlgorithmFamily, CoseAlgorithm }      from './algorithm.ts';

export { decompressY, digest, isImplemented,
         isOnCurve, publicKeyFor }                  from './ecdsa.ts';
export type { DigestAlgorithm }                     from './ecdsa.ts';

export { eddsaPublicKeyFor, eddsaSign,
         eddsaSignatureSize, eddsaVerify,
         isEddsaCurve }                             from './eddsa.ts';

export { isMldsaParameterSet, MLDSA_PARAMETER_SETS,
         MLDSA_SEED_SIZE, MLDSA_SIZES,
         mldsaPublicKeyFor, mldsaSign,
         mldsaVerify }                              from './mldsa.ts';
export type { MldsaParameterSet }                   from './mldsa.ts';

export { COMPOSITE_PREFIX, CompositeAlgorithms,
         compositeByName,
         compositeMessageRepresentative,
         compositePublicKeyFor, compositeSign,
         compositeVerify }                          from './composite.ts';
export type { CompositeParameters }                 from './composite.ts';

export { RSA_MINIMUM_MODULUS_BITS,
         rsaSign, rsaVerify }                       from './rsa.ts';
export type { RsaOtherPrime, RsaPrivateKey,
              RsaPublicKey, RsaScheme }             from './rsa.ts';

export { CoseHeaders,
         verifyCriticalHeaderParameters,
         verifyInitializationVectors }              from './headers.ts';

export { CoseKey, CoseKeyOperation, KEY_TYPE_AKP, KEY_TYPE_RSA,
         KEY_TYPE_SYMMETRIC, KeyLabel }             from './key.ts';
export type { CoseKeyParts }                        from './key.ts';

export { CoseSignature }                            from './signature.ts';

export { COSE_SIGN1_TAG, COUNTERSIGNATURE_CONTEXT,
         CoseSign1, RFC8152_COUNTERSIGNATURE_CONTEXT,
         SIGNATURE_CONTEXT }                        from './sign1.ts';
export type { CertificateChainVerification,
              CertificateChainVerifyOptions,
              Sign1Options, VerifyOptions }         from './sign1.ts';

export type { MultiVerifyOptions, SignatureVerification,
              SignerOptions }                       from './sign.ts';
export { COSE_SIGN_TAG, CoseSign }                  from './sign.ts';

export { COSE_MAC0_TAG, CoseMac0, MAC0_CONTEXT }     from './mac0.ts';
export type { Mac0Options, Mac0VerifyOptions }      from './mac0.ts';

export { hmac, macTag, tagsEqual }                  from './hmac.ts';

export { aesGcmDecrypt, aesGcmEncrypt, aesKeyUnwrap,
         aesKeyWrap, GCM_NONCE_SIZE, GCM_TAG_SIZE }  from './aes.ts';

export { CHACHA_KEY_SIZE, CHACHA_NONCE_SIZE,
         CHACHA_TAG_SIZE, chachaPolyDecrypt,
         chachaPolyEncrypt }                        from './chacha.ts';

export { CoseRecipient, keyWrapAlgorithmFor }       from './recipient.ts';
export type { AgreedRecipient, EcdhRecipientOptions,
              RecipientOptions }                    from './recipient.ts';

export { ecdhSharedSecret, hkdfDerive, isEcdhCurve,
         kdfContext, montgomeryPublicKeyFor }        from './ecdh.ts';
export type { KdfContextParts, PartyInfo }          from './ecdh.ts';

export { COSE_MAC_TAG, CoseMac, MAC_CONTEXT }       from './mac.ts';
export type { MacOptions, MacVerifyOptions }        from './mac.ts';

export { COSE_ENCRYPT0_TAG, COSE_ENCRYPT_TAG,
         CoseEncrypt, CoseEncrypt0, encStructure,
         ENCRYPT0_CONTEXT, ENCRYPT_CONTEXT }        from './encrypt.ts';
export type { DecryptOptions, EncryptOptions }      from './encrypt.ts';

export { contentsOf, contextTag, derBitString,
         derBitStringRaw, derBoolean, derInteger,
         derObjectIdentifier, derString, derTime,
         DerReader, Tag }                           from './asn1.ts';
export type { Asn1Node }                            from './asn1.ts';

export { curveByOid, KeyUsage, oidOfCurve,
         signatureAlgorithmByOid, X509Certificate,
         X509Name }                                 from './x509.ts';
export type { GeneralName, NameConstraints }        from './x509-extensions.ts';
export type { BasicConstraints, NameAttribute }     from './x509.ts';

export { CoseCertificateChain,
         CoseCertificateHash }                      from './x5chain.ts';
export type { ChainValidationOptions }              from './x5chain.ts';
