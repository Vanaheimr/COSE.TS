/*
 * Copyright (c) 2026-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.TS>
 * SPDX-License-Identifier: Apache-2.0
 */

import { describe, expect, it }              from 'vitest';

import { CoseAlgorithms, CoseCurves, CoseError,
         CoseKey, CoseKeyOperation, CoseSign, CoseSignature,
         type MultiVerifyOptions }           from '../src/index.ts';
import { CONTENT, KEY_11, unhex }            from './vectors.ts';


// Each party receives the previous party's bytes and supplies its own
// external data. Only the detached payload is common to all three.
const first  = KEY_11.withAlgorithm(CoseAlgorithms.ESP256);
const second = CoseKey.fromOkpPrivateKey(
    CoseCurves.Ed25519,
    unhex('9D61B19DEFFD5A60BA844AF492EC2CC44449C5697B326919703BAC031CAE7F60'),
    { algorithm: CoseAlgorithms.Ed25519 });
const third  = CoseKey.fromPrivateScalar(
    CoseCurves.P384,
    unhex('6952487A0A16EACE6E9A69EFD062D7671D68D23FF68722326348827C3A94E2A1' +
          '743A1DF8901B948412CCA26CA4372CED'),
    { algorithm: CoseAlgorithms.ESP384 });

const keys = [first, second, third].map(key => key.publicKey());
const aad  = [unhex('01'), unhex('02'), unhex('03')] as const;

const one = CoseSign.sign(CONTENT, first, { detachPayload: true, externalAad: aad[0] });
const two = CoseSign.parse(one.toBytes()).addSignature(second, { detachedPayload: CONTENT, externalAad: aad[1] });
const all = CoseSign.parse(two.toBytes()).addSignature(third,  { detachedPayload: CONTENT, externalAad: aad[2] });


const settings: MultiVerifyOptions = {
    detachedPayload: CONTENT,
    externalAadForSignature: (_, index) => aad[index]!
};

function damagedMiddle(): CoseSign {
    const signatures = [...all.signatures];
    const middle = signatures[1]!;
    const bytes = middle.signature;
    bytes[0] = bytes[0]! ^ 1;
    signatures[1] = new CoseSignature(middle.protectedHeaderBytes, middle.unprotectedHeader, bytes);
    return new CoseSign(all.protectedHeaderBytes, all.unprotectedHeader, all.payload, signatures);
}


function verifyEach(message:         CoseSign,
                    detachedPayload: Uint8Array | null     = CONTENT,
                    externalData:    readonly Uint8Array[] = aad): boolean[] {

    return message.signatures.map((signature, index) =>
        message.verify(signature, keys[index]!, { detachedPayload, externalAad: externalData[index] }).verified);

}


describe('COSE_Sign with three independent signers', () => {

    it('preserves the detached payload slot and each earlier signature across handovers', () => {

        const message = CoseSign.parse(all.toBytes());

        expect(message.isDetached).toBe(true);
        expect(message.signatures.map(each => each.algorithm?.name)).toEqual(['ESP256', 'Ed25519', 'ESP384']);
        expect(message.signatures[0]!.toBytes()).toEqual(one.signatures[0]!.toBytes());
        expect(message.signatures[1]!.toBytes()).toEqual(two.signatures[1]!.toBytes());
        expect(verifyEach(message)).toEqual([true, true, true]);

    });

    it('requires the common payload for every signer and verifier', () => {

        expect(() => one.addSignature(second)).toThrow(CoseError);
        expect(() => all.toBeSigned(all.signatures[0]!)).toThrow(CoseError);
        expect(verifyEach(all, null)).toEqual([false, false, false]);
        expect(verifyEach(all, CONTENT.slice(1))).toEqual([false, false, false]);

    });

    it('binds each signature to its own external data', () => {

        expect(verifyEach(all, CONTENT, [aad[0], aad[2], aad[1]])).toEqual([true, false, false]);
        expect(all.verifyAny(keys[1]!, { detachedPayload: CONTENT })).toBeNull();

    });

    it('skips a damaged middle signature and still finds the last signer', () => {

        const message = damagedMiddle();

        expect(verifyEach(message)).toEqual([true, false, true]);
        expect(message.verifyAny(keys[1]!, { detachedPayload: CONTENT, externalAad: aad[1] })).toBeNull();
        expect(message.verifyAny(keys[2]!, { detachedPayload: CONTENT, externalAad: aad[2] }))
            .toBe(message.signatures[2]);

    });

    it('keeps signatures valid when their order on the wire changes', () => {

        const reordered = new CoseSign(all.protectedHeaderBytes, all.unprotectedHeader,
                                       all.payload, [...all.signatures].reverse());
        const message   = CoseSign.parse(reordered.toBytes());

        expect(message.signatures).toHaveLength(keys.length);
        for (const [index, key] of keys.entries())
            expect(message.verifyAny(key, { detachedPayload: CONTENT, externalAad: aad[index] }))
                .toBe(message.signatures[keys.length - 1 - index]);

    });

    it('finds the right signer even when both keys use the same algorithm and key identifier', () => {

        const peer = CoseKey.fromPrivateScalar(CoseCurves.P256, new Uint8Array(32).fill(1),
                                               { algorithm: first.algorithm, keyIdentifier: first.keyIdentifier });
        const message = CoseSign.parse(CoseSign.sign(CONTENT, first).addSignature(peer).toBytes());

        expect(message.verifyAll([peer.publicKey(), first.publicKey()]).verified).toBe(true);
        expect(message.signatures).toHaveLength(2);
        expect(message.signatures.map(each => each.keyIdentifier)).toEqual([KEY_11.keyIdentifier, KEY_11.keyIdentifier]);
        expect(message.verify(message.signatures[0]!, peer.publicKey()).verified).toBe(false);
        expect(message.verifyAny(peer.publicKey())).toBe(message.signatures[1]);
        expect(message.verifyAny(first.publicKey())).toBe(message.signatures[0]);

    });

});


describe('COSE_Sign signer policies', () => {

    it('reports every pair in wire and key order, including failures and key aliases', () => {
        const candidates = [keys[2]!, keys[0]!, keys[1]!, first];
        const damaged = damagedMiddle();
        const rows = damaged.verifySignatures(candidates, settings);
        expect(rows.map(row => row.signatureIndex)).toEqual([0, 1, 2]);
        expect(rows.map(row => row.results.map(result => result.verified))).toEqual([
            [false, true,  false, true],
            [false, false, false, false],
            [true,  false, false, false],
        ]);
        for (const { signatureIndex, results } of rows) {
            for (const [keyIndex, key] of candidates.entries()) {
                const expected = damaged.verify(damaged.signatures[signatureIndex]!, key,
                    { detachedPayload: CONTENT, externalAad: aad[signatureIndex] });
                expect(results[keyIndex]).toEqual({ keyIndex, ...expected });
            }
        }
        expect(one.verifySignatures([])).toEqual([{ signatureIndex: 0, results: [] }]);
    });

    it('reports missing content for every key instead of losing the failure reason', () => {
        for (const result of one.verifySignatures(keys)[0]!.results)
            expect(!result.verified && result.reason.includes('detached')).toBe(true);
    });

    it('checks verification budgets before resolving external data', () => {
        const options = { maxVerificationPairs: 8, externalAadForSignature: () => { throw new Error('called'); } };
        expect(() => all.verifySignatures(keys, options)).toThrow(CoseError);
        expect(all.verifyAll(keys, options).verified).toBe(false);
        expect(all.verifyThreshold(keys, 1, options).verified).toBe(false);
        expect(all.verifyAll(keys, { ...settings, maxVerificationPairs: 9 }).verified).toBe(true);
        expect(() => all.verifySignatures(keys, { maxVerificationPairs: NaN })).toThrow(CoseError);
    });

    it('requires the complete expected signer set in any order', () => {
        const message = CoseSign.parse(all.toBytes());
        expect(message.verifyAll([...keys].reverse(), settings)).toEqual({ verified: true });
        expect(message.verifyAll(keys.slice(1), settings).verified).toBe(false);
        expect(two.verifyAll(keys, settings).verified).toBe(false);
        expect(message.verifyAll([keys[0]!, keys[0]!, keys[2]!], settings).verified).toBe(false);
        expect(message.verifyAll([], settings).verified).toBe(false);
    });

    it('distinguishes a quorum from unanimous approval', () => {
        const damaged = damagedMiddle();
        expect(damaged.verifyAll(keys, settings).verified).toBe(false);
        expect(damaged.verifyThreshold(keys, 2, settings).verified).toBe(true);
        const result = damaged.verifyThreshold(keys, 3, settings);
        expect(result.verified).toBe(false);
        if (!result.verified)
            expect(result.reason).toContain('2 distinct signers');
        expect(two.verifyThreshold(keys, 2, settings).verified).toBe(true);
        expect(all.verifyThreshold(keys.slice(1), 2, settings).verified).toBe(true);
    });

    it.each([0, -1, 1.5, NaN, Infinity, 4])('refuses threshold %s', threshold => {
        expect(all.verifyThreshold(keys, threshold, settings).verified).toBe(false);
    });

    it('applies detached content, shared or per-signature AAD and algorithm policy', () => {
        expect(all.verifyThreshold(keys, 1).verified).toBe(false);
        expect(all.verifyAll(keys, { ...settings, detachedPayload: CONTENT.slice(1) }).verified).toBe(false);
        const shared = { detachedPayload: CONTENT, externalAad: aad[1] };
        expect(all.verifyThreshold(keys, 1, shared).verified).toBe(true);
        expect(all.verifyThreshold(keys, 2, shared).verified).toBe(false);
        expect(all.verifyThreshold(keys, 2, { ...settings, expectedAlgorithm: first.algorithm }).verified).toBe(false);
    });

    it('counts neither repeated signature bytes nor a second signature by the same key', () => {
        const repeated = new CoseSign(one.protectedHeaderBytes, one.unprotectedHeader, null,
                                      [one.signatures[0]!, one.signatures[0]!]);
        expect(repeated.verifyThreshold(keys, 2, settings).verified).toBe(false);

        const alias = CoseKey.fromPrivateScalar(CoseCurves.P256, first.d!, {
            algorithm: first.algorithm, keyIdentifier: unhex('1234')
        });
        const twice = one.addSignature(alias, { detachedPayload: CONTENT, externalAad: aad[1] });
        expect(twice.signatures[0]!.signature).not.toEqual(twice.signatures[1]!.signature);
        expect(twice.verifyThreshold([first, alias.publicKey()], 2, settings).verified).toBe(false);
        expect(twice.verifyAll([first, alias], settings).verified).toBe(false);
        expect(twice.verifyThreshold([...keys, alias], 2, settings).verified).toBe(false);
    });

    it('checks key operations on each supplied alias and ignores symmetric keys', () => {
        const restricted = CoseKey.fromCoordinates(CoseCurves.P256, first.x!, first.y!, {
            algorithm: first.algorithm, keyOperations: [CoseKeyOperation.Sign]
        });
        const symmetric = CoseKey.fromSymmetricKey(new Uint8Array(16));
        expect(one.verifyThreshold([symmetric, restricted], 1, settings).verified).toBe(false);
        expect(one.verifyThreshold([restricted, first], 1, settings).verified).toBe(true);
    });

});
