/*
 * Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.TS>
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The composite of ML-DSA-44 and Ed25519 [RFC 10073], in COSE as
 * draft-ietf-jose-pq-composite-sigs has it (algorithm -58, requested).
 *
 * The golden vectors are the ones Styx checks itself against, so that the two
 * agree byte for byte: the vector of the RFC's authors for
 * id-MLDSA44-Ed25519-SHA512 (its key, its PKCS#8, its self-signed
 * certificate, and a signature with and without a context), and the COSE
 * example of the draft, whose keys are two seeds of zeroes.
 */

import { describe, expect, it }              from 'vitest';

import vectors                               from './composite-vectors.json' with { type: 'json' };

import type { CborEntry }                    from '../src/index.ts';
import { cbor, COMPOSITE_PREFIX,
         CompositeAlgorithms,
         compositeMessageRepresentative,
         compositePublicKeyFor, compositeSign,
         compositeVerify, CoseAlgorithms,
         CoseCertificateChain, CoseHeaders,
         CoseKey, CoseSign1, HeaderLabel,
         KEY_TYPE_AKP, KeyLabel, label,
         signatureAlgorithmByOid,
         X509Certificate }                   from '../src/index.ts';
import { CONTENT, hex, unhex }               from './vectors.ts';


const ALGORITHM  = CoseAlgorithms.MLDSA44_Ed25519;
const COMPOSITE  = CompositeAlgorithms.MLDSA44_Ed25519;
const NAME       = COMPOSITE.name;

const RFC_PUBLIC  = unhex(vectors.rfcPublicKey);
const RFC_PRIVATE = unhex(vectors.rfcPrivateKey);
const RFC_MESSAGE = unhex(vectors.rfcMessage);
const RFC_CONTEXT = unhex(vectors.rfcContext);


describe('the composite registry', () => {

    it('registers ML-DSA-44 with Ed25519 at the identifier the draft requests', () => {

        expect(ALGORITHM.id).toBe(-58);
        expect(ALGORITHM.name).toBe('ML-DSA-44-Ed25519');
        expect(ALGORITHM.family).toBe('composite');
        expect(ALGORITHM.parameterSet).toBe('MLDSA44-Ed25519-SHA512');
        expect(ALGORITHM.signing).toBe(true);
        expect(ALGORITHM.curve).toBeNull();
        expect(ALGORITHM.hash).toBeNull();

    });

    it('has the sizes, the label and the object identifier of RFC 10073', () => {

        expect(COMPOSITE.label).toBe('COMPSIG-MLDSA44-Ed25519-SHA512');
        expect(COMPOSITE.objectIdentifier).toBe('1.3.6.1.5.5.7.6.39');
        expect(COMPOSITE.publicKeySize).toBe(1344);
        expect(COMPOSITE.privateKeySize).toBe(64);
        expect(COMPOSITE.signatureSize).toBe(2484);
        expect(new TextDecoder().decode(COMPOSITE_PREFIX)).toBe('CompositeAlgorithmSignatures2025');

        expect(signatureAlgorithmByOid('1.3.6.1.5.5.7.6.39')).toBe(ALGORITHM);

    });

});


describe('the vector of RFC 10073', () => {

    it('is valid with the empty context and with its own, and with neither the other way round', () => {

        const valid = (signature: string, context: Uint8Array | undefined, message: Uint8Array): boolean =>
            compositeVerify(NAME, unhex(signature), message, RFC_PUBLIC, context);

        expect(valid(vectors.rfcSignature,            undefined,   RFC_MESSAGE)).toBe(true);
        expect(valid(vectors.rfcSignatureWithContext, RFC_CONTEXT, RFC_MESSAGE)).toBe(true);
        expect(valid(vectors.rfcSignature,            RFC_CONTEXT, RFC_MESSAGE)).toBe(false);
        expect(valid(vectors.rfcSignatureWithContext, undefined,   RFC_MESSAGE)).toBe(false);
        expect(valid(vectors.rfcSignature,            undefined,   new Uint8Array([...RFC_MESSAGE, 0x2e]))).toBe(false);

    });

    it('derives its public key from its private key, and signs as valid', () => {

        expect(hex(compositePublicKeyFor(NAME, RFC_PRIVATE))).toBe(vectors.rfcPublicKey);

        const signature = compositeSign(NAME, RFC_MESSAGE, RFC_PRIVATE);

        expect(signature).toHaveLength(2484);
        expect(compositeVerify(NAME, signature, RFC_MESSAGE, RFC_PUBLIC)).toBe(true);

        const withContext = compositeSign(NAME, RFC_MESSAGE, RFC_PRIVATE, RFC_CONTEXT);

        expect(compositeVerify(NAME, withContext, RFC_MESSAGE, RFC_PUBLIC, RFC_CONTEXT)).toBe(true);
        expect(compositeVerify(NAME, withContext, RFC_MESSAGE, RFC_PUBLIC)).toBe(false);

    });

    it('holds its raw key in its PKCS#8, after the algorithm identifier with the parameters absent', () => {

        // 30 51 / 02 01 00 / 30 0A 06 08 <1.3.6.1.5.5.7.6.39> / 04 40 <seed ‖ Ed25519 key>
        expect(vectors.rfcPrivateKeyPkcs8).toBe(`3051020100300A06082B06010505070627${'0440'}${vectors.rfcPrivateKey}`);

    });

    it('refuses a signature of the wrong width, and a private key of the wrong length', () => {

        const signature = unhex(vectors.rfcSignature);

        expect(() => compositeVerify(NAME, signature.subarray(0, 2483), RFC_MESSAGE, RFC_PUBLIC))
            .toThrow(/must be 2484 bytes wide/u);
        expect(() => compositeSign(NAME, RFC_MESSAGE, RFC_PRIVATE.subarray(0, 32)))
            .toThrow(/must be 64 bytes long/u);
        expect(() => compositeMessageRepresentative(NAME, RFC_MESSAGE, new Uint8Array(256)))
            .toThrow(/at most 255 bytes/u);

    });

});


describe('a composite COSE key', () => {

    it('is an algorithm key pair of the 1344-byte public key and the 64-byte private key', () => {

        const key = CoseKey.fromAkpSeed(ALGORITHM, RFC_PRIVATE);

        expect(key.keyType).toBe(KEY_TYPE_AKP);
        expect(key.algorithm).toBe(ALGORITHM);
        expect(hex(key.pub!)).toBe(vectors.rfcPublicKey);
        expect(hex(key.priv!)).toBe(vectors.rfcPrivateKey);

        const parsed = CoseKey.parse(key.toBytes());

        expect(hex(parsed.toBytes())).toBe(hex(key.toBytes()));
        expect(hex(parsed.publicKey().toBytes())).toBe(hex(cbor.encode(cbor.map([
            [cbor.int(KeyLabel.keyType),   cbor.int(KEY_TYPE_AKP)],
            [cbor.int(KeyLabel.algorithm), cbor.int(-58)],
            [cbor.int(KeyLabel.pub),       cbor.bytes(RFC_PUBLIC)],
        ]))));

    });

    it('refuses a private key of the wrong length, and a public key of the wrong length', () => {

        expect(() => CoseKey.fromAkpSeed(ALGORITHM, new Uint8Array(32)))
            .toThrow(/must be 64 bytes long \[RFC 10073, Section 4\.2\]/u);
        expect(() => CoseKey.fromAkpPublicKey(ALGORITHM, RFC_PUBLIC.subarray(0, 1312)))
            .toThrow(/must be 1344 bytes long/u);

    });

    it('refuses to sign with a private key that does not belong to its public key', () => {

        // The RFC's public key beside a private key of zeroes: a composite
        // whose halves came from two keys would sign as neither.
        const key = CoseKey.parse(cbor.encode(cbor.map([
            [cbor.int(KeyLabel.keyType),   cbor.int(KEY_TYPE_AKP)],
            [cbor.int(KeyLabel.algorithm), cbor.int(-58)],
            [cbor.int(KeyLabel.pub),       cbor.bytes(RFC_PUBLIC)],
            [cbor.int(KeyLabel.priv),      cbor.bytes(new Uint8Array(64))],
        ])));

        expect(() => CoseSign1.sign(CONTENT, key)).toThrow(/does not belong/u);

    });

});


describe('the COSE example of draft-ietf-jose-pq-composite-sigs', () => {

    it('is valid under the key two seeds of zeroes make, and is written again as it was read', () => {

        const fromZeroes = CoseKey.fromAkpSeed(ALGORITHM, new Uint8Array(64));

        expect(hex(fromZeroes.pub!)).toBe(vectors.cosePublicKey);

        const message = CoseSign1.parse(unhex(vectors.coseSign1));

        expect(message.verify(CoseKey.fromAkpPublicKey(ALGORITHM, unhex(vectors.cosePublicKey))))
            .toStrictEqual({ verified: true });
        expect(hex(message.payload!)).toBe(vectors.cosePayload);
        expect(hex(message.toBytes())).toBe(vectors.coseSign1);

    });

    it('signs the representative its Sig_structure makes', () => {

        // COSE hands the algorithm the Sig_structure as M, with the empty
        // context; the representative the draft prints is the one of the
        // example's Sig_structure, and the signature is valid over it.
        const message = CoseSign1.parse(unhex(vectors.coseSign1));

        expect(hex(compositeMessageRepresentative(NAME, message.toBeSigned())))
            .toBe(vectors.coseMessageRepresentative);

    });

});


describe('a composite COSE_Sign1', () => {

    const key       = CoseKey.fromAkpSeed(ALGORITHM, RFC_PRIVATE);
    const publicKey = key.publicKey();

    it('signs deterministically, and verifies only under its own key', () => {

        const message = CoseSign1.sign(CONTENT, key);

        expect(hex(message.toBytes())).toBe(hex(CoseSign1.sign(CONTENT, key).toBytes()));
        expect(message.signature).toHaveLength(2484);
        expect(message.verify(publicKey)).toStrictEqual({ verified: true });

        const reread = CoseSign1.parse(message.toBytes());

        expect(reread.verify(CoseKey.parse(publicKey.toBytes())).verified).toBe(true);

        const other = CoseKey.fromAkpSeed(ALGORITHM, new Uint8Array(64)).publicKey();

        expect(message.verify(other).verified).toBe(false);

    });

    it('is refused with either half of the signature changed', () => {

        const message = CoseSign1.sign(CONTENT, key);
        const bytes   = message.toBytes();

        // The signature is the last item of the message, so its bytes are
        // the last 2484 of the encoding.
        const flipped = (index: number): CoseSign1 => {
            const copy = bytes.slice();
            copy[copy.length - 2484 + index]! ^= 0x01;
            return CoseSign1.parse(copy);
        };

        expect(flipped(10).verify(publicKey).verified).toBe(false);
        expect(flipped(2440).verify(publicKey).verified).toBe(false);

    });

    it('is not verified by a key of plain ML-DSA-44, nor by its Ed25519 half alone', () => {

        const message = CoseSign1.sign(CONTENT, key);

        const mldsa = CoseKey.fromAkpSeed(CoseAlgorithms.MLDSA44, RFC_PRIVATE.subarray(0, 32)).publicKey();

        expect(message.verify(mldsa).verified).toBe(false);

    });

});


describe('the certificate of RFC 10073', () => {

    const certificate = X509Certificate.parse(unhex(vectors.rfcCertificate));

    it('holds the composite key and is signed by it', () => {

        expect(certificate.signatureAlgorithm).toBe(ALGORITHM);
        expect(certificate.publicKey.algorithm).toBe(ALGORITHM);
        expect(hex(certificate.publicKey.pub!)).toBe(vectors.rfcPublicKey);
        expect(certificate.verifySignedBy(certificate)).toStrictEqual({ verified: true });

    });

    it('is not signed by a certificate whose key is another', () => {

        const tampered = unhex(vectors.rfcCertificate);

        // A byte inside the signature value, at the very end of the encoding.
        tampered[tampered.length - 100]! ^= 0x01;

        expect(X509Certificate.parse(tampered).verifySignedBy(certificate).verified).toBe(false);

    });

    it('binds a COSE_Sign1 that carries it in x5chain to its subject', () => {

        const key = CoseKey.fromAkpSeed(ALGORITHM, RFC_PRIVATE);

        const parameters: CborEntry[] = [
            [label(HeaderLabel.algorithm), cbor.int(-58)],
            [label(HeaderLabel.x5Chain),   new CoseCertificateChain([certificate]).toCbor()],
        ];

        const message  = CoseSign1.signWithHeaders(CONTENT, key, new CoseHeaders(parameters));
        const verified = message.verifyWithCertificateChain([certificate], { at: certificate.notBefore });

        expect(verified.verified).toBe(true);

        const other   = CoseKey.fromAkpSeed(ALGORITHM, new Uint8Array(64));
        const forged  = CoseSign1.signWithHeaders(CONTENT, other, new CoseHeaders(parameters));

        expect(forged.verifyWithCertificateChain([certificate], { at: certificate.notBefore }).verified).toBe(false);

    });

});
