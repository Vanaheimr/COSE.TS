/*
 * Copyright (c) 2026-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.TS>
 * SPDX-License-Identifier: Apache-2.0
 */

import { Buffer } from 'node:buffer';
import { describe, expect, it, vi } from 'vitest';

import { CoseSign, DerReader, Tag, X509Certificate } from '../src/index.ts';
import { DerCursor } from '../src/asn1.ts';
import { CONTENT, KEY_11, unhex } from './vectors.ts';
import corpus from './certificate-corpus.json' with { type: 'json' };

// Check work performed, independently of clock speed, coverage and CI load.
describe('performance invariants', () => {

    it.each(['meter', 'rsaPssMeter', 'pqMeter'] as const)(
        'reads every nested DER record from one private buffer for %s', name => {
            const der = unhex(corpus.certificates[name]);
            const input = Buffer.concat([Buffer.of(1), der, Buffer.of(2)]).subarray(1, -1);
            const buffers = new Set<ArrayBufferLike>();
            const spy = vi.spyOn(DerCursor.prototype, 'read');
            let certificate: X509Certificate;
            try {
                certificate = X509Certificate.parse(input);
                expect(spy.mock.calls.length).toBeGreaterThan(10);
                for (const result of spy.mock.results) {
                    if (result.type === 'return') {
                        buffers.add(result.value.content.buffer);
                        buffers.add(result.value.encoded.buffer);
                    }
                }
            }
            finally {
                spy.mockRestore();
            }

            expect(buffers.size).toBe(1);
            expect(buffers.has(input.buffer)).toBe(false);
            const tbs = certificate.tbsBytes;
            const signature = certificate.signatureValue;
            input.fill(0);
            for (const exposed of [certificate.encoded, certificate.tbsBytes, certificate.signatureValue,
                                   certificate.issuer.encoded, certificate.subject.encoded]) {
                expect(buffers.has(exposed.buffer)).toBe(false);
                exposed.fill(0);
            }
            expect(certificate.encoded).toEqual(der);
            expect(certificate.tbsBytes).toEqual(tbs);
            expect(certificate.signatureValue).toEqual(signature);
        });

    it('keeps the public DER cursor isolated, including optional reads', () => {
        const input = unhex('0201010401FF');
        const reader = new DerReader(input, 'test');
        input.fill(0);
        expect(reader.readOptional(Tag.octetString)).toBeNull();
        const integer = reader.readOptional(Tag.integer)!;
        integer.content.fill(0);
        integer.encoded.fill(0);
        reader.remaining.fill(0);
        expect(integer.encoded).toEqual(unhex('020101'));
        expect(reader.read(Tag.octetString).content).toEqual(unhex('FF'));
        reader.expectEnd();
    });

    it('builds one signature input per signer across all candidate keys', () => {
        const signed = CoseSign.sign(CONTENT, KEY_11).addSignature(KEY_11);
        const keys = [KEY_11.publicKey(), KEY_11.publicKey(), KEY_11.publicKey()];
        const spy = vi.spyOn(CoseSign, 'toBeSigned');
        try {
            const rows = signed.verifySignatures(keys);
            expect(rows).toHaveLength(2);
            expect(rows.every(row => row.results.length === 3 && row.results.every(r => r.verified))).toBe(true);
            expect(spy).toHaveBeenCalledTimes(2);
        }
        finally {
            spy.mockRestore();
        }
    });
});
