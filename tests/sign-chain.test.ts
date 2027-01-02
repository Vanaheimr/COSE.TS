/*
 * Copyright (c) 2026-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.TS>
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Certificate chains in a COSE_Sign message: every signer brings its own, and
 * each is bound to the one signature that carries it.
 */

import { describe, expect, it } from 'vitest';

import { algorithmByName, cbor, CoseCertificateChain, CoseCertificateHash, CoseHeaders, CoseKey,
         CoseSign, CoseSign1, CoseSignature, curveByName, HeaderLabel, label, signWith,
         X509Certificate, type CborValue } from '../src/index.ts';
import corpus from './certificate-corpus.json' with { type: 'json' };
import { CONTENT, unhex } from './vectors.ts';

type Name = keyof typeof corpus.certificates;
const certificate = (name: Name) => X509Certificate.parse(unhex(corpus.certificates[name]));
const at = new Date(corpus.validateAt);

function keyOf(name: 'meter' | 'edwardsMeter' | 'pqMeter'): CoseKey {
    const entry = corpus.privateKeys[name] as { algorithm: string; curve?: string; keyD: string };
    const algorithm = algorithmByName(entry.algorithm)!;
    return algorithm.family === 'mldsa'
        ? CoseKey.fromAkpSeed(algorithm, unhex(entry.keyD))
        : CoseKey.fromPrivateScalar(curveByName(entry.curve!)!, unhex(entry.keyD), { algorithm });
}

const ecChain = new CoseCertificateChain([certificate('meter'), certificate('manufacturerCA')]);
const edChain = new CoseCertificateChain([certificate('edwardsMeter')]);
const pqChain = new CoseCertificateChain([certificate('pqMeter')]);
const anchors = [certificate('metrologyRoot'), certificate('edwardsRoot'), certificate('pqRoot')];

const message = CoseSign.parse(CoseSign.sign(CONTENT, keyOf('meter'), { certificateChain: ecChain })
                                       .addSignature(keyOf('edwardsMeter'), { certificateChain: edChain })
                                       .addSignature(keyOf('pqMeter'), { certificateChain: pqChain })
                                       .toBytes());

/** One signature by the Ed25519 meter, with arbitrary headers in all four buckets. */
function custom(signer: CoseHeaders, body = CoseHeaders.empty,
                bodyUnprotected = CoseHeaders.empty): CoseSign {
    const key = keyOf('edwardsMeter');
    const protectedBytes = signer.toProtectedBytes();
    const bytes = signWith(key.algorithm!, key.curve,
                           CoseSign.toBeSigned(body.toProtectedBytes(), protectedBytes, CONTENT),
                           key.signingKey(key.algorithm));
    return new CoseSign(body.toProtectedBytes(), bodyUnprotected, CONTENT,
                        [new CoseSignature(protectedBytes, null, bytes)]);
}

const signerHeaders = CoseHeaders.create(keyOf('edwardsMeter').algorithm);
const x5chain = label(HeaderLabel.x5Chain);
const critical = (headers: CoseHeaders, ...labels: CborValue[]) =>
    headers.set(label(HeaderLabel.critical), cbor.array(labels));
const only = (sign: CoseSign) => sign.verifyWithCertificateChain(sign.signatures[0]!, anchors, { at });


describe('certificate chains of several signers', () => {

    it('names the certified signer of every signature, across algorithms', () => {
        const names = message.signatures.map(signature => {
            expect(signature.protectedHeader.has(x5chain)).toBe(true);
            const result = message.verifyWithCertificateChain(signature, anchors, { at });
            return result.verified ? result.signer.subject.toString() : result.reason;
        });
        expect(names).toEqual([certificate('meter'), certificate('edwardsMeter'), certificate('pqMeter')]
                                  .map(each => each.subject.toString()));
        expect(message.signatures[0]!.certificateChain?.certificates).toHaveLength(2);
    });

    it('lets the certified keys be counted as distinct signers', () => {
        const certified = (sign: CoseSign) => sign.signatures.flatMap(signature => {
            const result = sign.verifyWithCertificateChain(signature, anchors, { at });
            return result.verified ? [result.signer.publicKey] : [];
        });
        expect(message.verifyAll(certified(message)).verified).toBe(true);
        // The same signature twice stays one signer.
        const doubled = new CoseSign(message.protectedHeaderBytes, null, message.payload,
                                     [message.signatures[1]!, message.signatures[1]!]);
        expect(certified(doubled)).toHaveLength(2);
        expect(doubled.verifyThreshold(certified(doubled), 2).verified).toBe(false);
    });

    it('binds each chain to the signature that carries it', () => {
        const [first, second] = message.signatures as [CoseSignature, CoseSignature];
        const swapped = new CoseSign(message.protectedHeaderBytes, null, message.payload,
            [new CoseSignature(first.protectedHeaderBytes, null, second.signature)]);
        expect(only(swapped).verified).toBe(false);
        // A valid chain for somebody else's key.
        const borrowed = CoseSign.sign(CONTENT, keyOf('edwardsMeter'), { certificateChain: ecChain });
        expect(only(borrowed).verified).toBe(false);
        expect(message.verifyWithCertificateChain(borrowed.signatures[0]!, anchors, { at }))
            .toMatchObject({ verified: false, reason: expect.stringContaining('not one of the signatures') as string });
    });

    it('refuses missing, malformed, untrusted, expired and oversized chains', () => {
        expect(only(CoseSign.sign(CONTENT, keyOf('meter')))).toMatchObject({
            verified: false, reason: 'This signature of a COSE_Sign message carries no certificate chain!' });
        expect(only(custom(signerHeaders.set(x5chain, cbor.int(1)))).verified).toBe(false);
        const signature = message.signatures[0]!;
        const verify = (trusted: X509Certificate[], options: object) =>
            message.verifyWithCertificateChain(signature, trusted, { at, ...options }).verified;
        expect(verify([certificate('otherRoot')], {})).toBe(false);
        expect(verify([], {})).toBe(false);
        expect(verify(anchors, { at: new Date('2099-01-01T00:00:00Z') })).toBe(false);
        expect(verify(anchors, { maxCertificates: 2 })).toBe(true);
        expect(verify(anchors, { maxCertificates: 1 })).toBe(false);
    });

    it('holds a thumbprint to the certificate that travelled', () => {
        const withThumbprint = (name: Name) => custom(signerHeaders.set(x5chain, edChain.toCbor())
            .set(label(HeaderLabel.x5T), CoseCertificateHash.from(certificate(name)).toCbor()));
        expect(only(withThumbprint('edwardsMeter')).verified).toBe(true);
        expect(withThumbprint('edwardsMeter').signatures[0]!.certificateThumbprint).not.toBeNull();
        expect(only(withThumbprint('meter')).verified).toBe(false);
    });

    it('ignores a chain in the body, which names no signer', () => {
        const body = CoseHeaders.empty.set(x5chain, edChain.toCbor());
        expect(only(custom(signerHeaders, body)).verified).toBe(false);
        expect(only(custom(signerHeaders, CoseHeaders.empty, body)).verified).toBe(false);
    });

    it('understands a critical x5chain of the signature, but not one of the body', () => {
        const chained = signerHeaders.set(x5chain, edChain.toCbor());
        const demanding = custom(critical(chained, x5chain));
        expect(only(demanding).verified).toBe(true);
        expect(demanding.verify(demanding.signatures[0]!, certificate('edwardsMeter').publicKey).verified).toBe(false);
        const body = critical(CoseHeaders.empty.set(x5chain, edChain.toCbor()), x5chain);
        expect(only(custom(chained, body)).verified).toBe(false);
    });

    it('passes detached payloads and external data through', () => {
        const externalAad = unhex('0102');
        const detached = CoseSign.sign(CONTENT, keyOf('meter'),
                                       { certificateChain: ecChain, detachPayload: true, externalAad });
        const verify = (options: object) =>
            detached.verifyWithCertificateChain(detached.signatures[0]!, anchors, { at, ...options }).verified;
        expect(verify({ detachedPayload: CONTENT, externalAad })).toBe(true);
        expect(verify({ detachedPayload: CONTENT })).toBe(false);
        expect(verify({ externalAad })).toBe(false);
    });

});


describe('requireProtectedCertificate [RFC 9360, Section 2]', () => {

    const key       = keyOf('edwardsMeter');
    const x5t       = label(HeaderLabel.x5T);
    const chain     = CoseHeaders.empty.set(x5chain, edChain.toCbor());
    const print     = CoseCertificateHash.from(certificate('edwardsMeter')).toCbor();
    const chained   = signerHeaders.set(x5chain, edChain.toCbor());
    const printed   = signerHeaders.set(x5t, print);

    /** Both message types, asked with and without the option. */
    function verdicts(signer: CoseHeaders, unprotected: CoseHeaders, body = CoseHeaders.empty) {
        const signed = custom(signer, body);
        const one    = CoseSign1.signWithHeaders(CONTENT, key, signer, unprotected);
        const many   = new CoseSign(signed.protectedHeaderBytes, null, CONTENT,
                                    [new CoseSignature(signer.toProtectedBytes(), unprotected, signed.signatures[0]!.signature)]);
        return [false, true].flatMap(requireProtectedCertificate => [
            one.verifyWithCertificateChain(anchors, { at, requireProtectedCertificate }),
            many.verifyWithCertificateChain(many.signatures[0]!, anchors, { at, requireProtectedCertificate }),
        ]);
    }

    it('accepts a protected chain, and an unprotected one named by a protected thumbprint', () => {
        for (const result of [...verdicts(chained, CoseHeaders.empty), ...verdicts(printed, chain)])
            expect(result).toMatchObject({ verified: true });
    });

    it('refuses a certificate that only the unprotected header names, and only when asked to', () => {
        for (const unprotected of [chain, chain.set(x5t, print)]) {
            const [one, many, strictOne, strictMany] = verdicts(signerHeaders, unprotected);
            expect(one).toMatchObject({ verified: true });
            expect(many).toMatchObject({ verified: true });
            for (const [result, what] of [[strictOne, 'This COSE_Sign1 message'],
                                          [strictMany, 'This signature of a COSE_Sign message']] as const)
                expect(result).toEqual({ verified: false, reason:
                    `${what} does not protect its end-entity certificate: neither "x5chain" nor "x5t" is in its protected header [RFC 9360, Section 2]!` });
        }
    });

    it('does not take the body of a COSE_Sign for the header of its signer', () => {
        const [, many, , strictMany] = verdicts(signerHeaders, chain, CoseHeaders.empty.set(x5t, print));
        expect(many).toMatchObject({ verified: true });
        expect(strictMany).toMatchObject({ verified: false });
    });

    it('still holds a protected thumbprint to the certificate that travelled', () => {
        const other = CoseCertificateHash.from(certificate('meter')).toCbor();
        for (const result of verdicts(signerHeaders.set(x5t, other), chain))
            expect(result).toMatchObject({ verified: false });
    });

});
