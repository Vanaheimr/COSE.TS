/*
 * Copyright (c) 2026-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.TS>
 * SPDX-License-Identifier: Apache-2.0
 */

import { describe, expect, it } from 'vitest';
import { cbor, CborError, CoseEncrypt, CoseEncrypt0, CoseError, CoseKey, CoseMac, CoseMac0,
         CoseRecipient, CoseSign, CoseSign1, DEFAULT_COSE_LIMITS, type CborValue } from '../src/index.ts';
import { CONTENT, KEY_11, KEY_BILBO } from './vectors.ts';
import { record } from './charging-record.ts';

const empty = cbor.bytes(new Uint8Array());
const headers = cbor.map([]);
const single = CoseSign1.sign(CONTENT, KEY_11);
const multi = CoseSign.sign(CONTENT, KEY_11).addSignature(KEY_BILBO);
const recipient = cbor.array([empty, headers, empty]);
const branch = cbor.array([empty, headers, empty, cbor.array([recipient, recipient])]);
const recipients = cbor.array([branch, branch]);
const encrypted = cbor.array([empty, headers, empty, recipients]);
const mac = cbor.array([empty, headers, empty, empty, recipients]);

describe('per-message resource limits', () => {

    it.each([
        ['8440a05f420102420304ff40', 7, 5],
        ['8440a1182a7f62c3a962c3a9ff4040', 9, 7],
        ['9f40bf182a5f4040ffff4040ff', 9, 7],
        ['8440a05b00000000000000045f7f00ff40', 5, 5],
        ['8440a1182afb3ff00000000000004040', 7, 7],
    ] as const)('counts wire heads and skips string contents in %s', (hex, wireItems, treeItems) => {
        const wire = cbor.hexToBytes(hex);
        const tree = cbor.decode(wire, { strict: false });
        expect(CoseSign1.parse(wire, { maxItems: wireItems })).toBeInstanceOf(CoseSign1);
        let failure: unknown;
        try {
            CoseSign1.parse(wire, { maxItems: wireItems - 1 });
        }
        catch (error) {
            failure = error;
        }
        expect(failure).toBeInstanceOf(CoseError);
        expect(failure).toMatchObject({ cause: { code: 'ERR_CBOR_LIMIT_EXCEEDED' } });
        expect(CoseSign1.parse(tree, { maxItems: treeItems })).toBeInstanceOf(CoseSign1);
        expect(() => CoseSign1.parse(tree, { maxItems: treeItems - 1 })).toThrow(/item count/u);
    });

    for (const parser of [CoseSign, CoseSign1, CoseMac, CoseMac0, CoseEncrypt, CoseEncrypt0, CoseKey]) {
        it(`checks wire length before decoding in ${parser.name}`, () => {
            expect(() => parser.parse(Uint8Array.of(0xff), { maxMessageBytes: 0 })).toThrow(/message size/u);
        });
    }

    it('accepts the exact encoded size and rejects one byte less on both input paths', () => {
        const bytes = single.toBytes();
        for (const input of [bytes, single.toCbor()]) {
            expect(CoseSign1.parse(input, { maxMessageBytes: bytes.length }).toBytes()).toEqual(bytes);
            expect(() => CoseSign1.parse(input, { maxMessageBytes: bytes.length - 1 })).toThrow(/message size/u);
            expect(() => CoseSign1.parse(input, { maxDepth: 1 })).toThrow(CoseError);
            expect(() => CoseSign1.parse(input, { maxItems: 2 })).toThrow(CoseError);
        }
        try {
            CoseSign1.parse(bytes, { maxDepth: 1 });
        }
        catch (error) {
            expect((error as CoseError).cause).toBeInstanceOf(CborError);
        }
    });

    // Shared COSE_Sign1 inputs in COSE.NET, COSE.PY and COSE.RS. Test both
    // wire forms and the values after an independent decode has joined chunks.
    it.each([
        ['byte string', '8440a0440102030440'],
        ['chunked byte string', '8440a05f420102420304ff40'],
        ['UTF-8 map value', '8440a1182a64f09f8c8d4040'],
        ['UTF-8 map key', '8440a164f09f8c8d004040'],
        ['chunked UTF-8', '8440a1182a7f62c3a962c3a9ff4040'],
        ['separate strings', '8440a1182a82440102030444050607084040'],
    ])('enforces the shared four-byte boundary for %s', (_, hex) => {
        const bytes = cbor.hexToBytes(hex);
        for (const input of [bytes, cbor.decode(bytes, { strict: false })]) {
            expect(CoseSign1.parse(input, { maxStringBytes: 4 })).toBeInstanceOf(CoseSign1);
            expect(() => CoseSign1.parse(input, { maxStringBytes: 3 })).toThrow(CoseError);
        }
    });

    it.each([
        [cbor.bytes(new Uint8Array(10)), 10],
        [cbor.text('Aé€🌍'), 10],
    ] as const)('counts string bytes, including UTF-8, in both representations (%s)', (item, size) => {
        const value = cbor.array([empty, cbor.map([[cbor.int(42), item]]), empty, empty]);
        for (const input of [value, cbor.encode(value)]) {
            expect(CoseSign1.parse(input, { maxStringBytes: size })).toBeInstanceOf(CoseSign1);
            expect(() => CoseSign1.parse(input, { maxStringBytes: size - 1 })).toThrow(CoseError);
        }
    });

    it('lets callers opt into a larger attached payload on either path', () => {
        const size = DEFAULT_COSE_LIMITS.maxStringBytes + 1;
        const message = CoseSign1.sign(new Uint8Array(size), KEY_11, { canonicalizePayload: false });
        for (const input of [message.toCbor(), message.toBytes()]) {
            expect(() => CoseSign1.parse(input)).toThrow(CoseError);
            const parsed = CoseSign1.parse(input, { maxStringBytes: size });
            expect(parsed.payload?.length).toBe(size);
            expect(parsed.verify(KEY_11.publicKey()).verified).toBe(true);
        }
    });

    it('permits empty strings at zero and checks text map keys too', () => {
        for (const key of ['', 'é']) {
            const value = cbor.array([empty, cbor.map([[cbor.text(key), empty]]), empty, empty]);
            for (const input of [value, cbor.encode(value)]) {
                const parse = () => CoseSign1.parse(input, { maxStringBytes: 0 });
                if (key === '')
                    expect(parse).not.toThrow();
                else
                    expect(parse).toThrow(CoseError);
            }
        }
    });

    it('rejects deeply nested pre-decoded input before copying or re-encoding', () => {
        let nested: CborValue = empty;
        for (let i = 0; i < 1000; i++)
            nested = cbor.array([nested]);
        expect(() => CoseSign.parse(nested)).toThrow(/nesting depth/u);
        expect(() => CoseSign.parse(multi.toCbor(), { maxMessageBytes: 1 })).toThrow(/message size/u);
    });

    it('counts signatures and both the primary signature and its countersignature', () => {
        for (const input of [multi.toBytes(), multi.toCbor()]) {
            expect(CoseSign.parse(input, { maxSignatures: 2 }).signatures).toHaveLength(2);
            expect(() => CoseSign.parse(input, { maxSignatures: 1 })).toThrow(/signature count/u);
        }
        expect(() => CoseSign1.parse(record.toBytes(), { maxSignatures: 1 })).toThrow(/signature count/u);
        expect(CoseSign1.parse(record.toBytes(), { maxSignatures: 2 }).countersignatures).toHaveLength(1);
        const counters = cbor.array([empty, headers, empty]);
        const header = cbor.map([[cbor.int(7), counters], [cbor.int(11), cbor.array([counters, counters])]]);
        const counted = cbor.array([empty, header, empty, empty]);
        expect(() => CoseSign1.parse(counted, { maxSignatures: 3 })).toThrow(/signature count/u);
        expect(CoseSign1.parse(counted, { maxSignatures: 4 }).countersignatures).toHaveLength(2);
    });

    it('applies the default signature bound before parsing individual signatures', () => {
        const signatures = Array.from({ length: DEFAULT_COSE_LIMITS.maxSignatures + 1 },
                                      () => multi.signatures[0]!.toCbor());
        const input = cbor.array([empty, headers, empty, cbor.array(signatures)]);
        expect(() => CoseSign.parse(input)).toThrow(/signature count/u);
        expect(CoseSign.parse(input, { maxSignatures: signatures.length }).signatures).toHaveLength(signatures.length);
    });

    it('shares the recipient count across siblings and bounds depth separately', () => {
        for (const [parser, message] of [[CoseEncrypt, encrypted], [CoseMac, mac]] as const) {
            for (const input of [message, cbor.encode(message)]) {
                expect(() => parser.parse(input, { maxRecipients: 5 })).toThrow(/recipient count/u);
                expect(() => parser.parse(input, { maxRecipientDepth: 1 })).toThrow(/recipient depth/u);
                const parsed = parser.parse(input, { maxRecipients: 6, maxRecipientDepth: 2 });
                expect(parsed.recipients).toHaveLength(2);
                expect(parsed.recipients[1]!.recipients).toHaveLength(2);
            }
        }
        expect(() => CoseRecipient.parse(branch, { maxRecipients: 2 })).toThrow(/recipient count/u);
        expect(CoseRecipient.parse(branch, { maxRecipients: 3 }).recipients).toHaveLength(2);
    });

    it('rejects invalid limits without changing the defaults', () => {
        for (const maximum of [-1, NaN, 0.1, Infinity, Number.MAX_SAFE_INTEGER + 1])
            expect(() => CoseSign.parse(multi.toBytes(), { maxSignatures: maximum })).toThrow(CoseError);
        expect(() => CoseSign.parse(multi.toBytes(), { maxDepth: 65 })).toThrow(CoseError);
        expect(CoseSign.parse(multi.toBytes()).signatures).toHaveLength(2);
    });
});
