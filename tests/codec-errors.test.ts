/*
 * Copyright (c) 2026-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.TS>
 * SPDX-License-Identifier: Apache-2.0
 */

import { describe, expect, it } from 'vitest';
import { cbor, CborError, CoseEncrypt, CoseEncrypt0, CoseError, CoseHeaders, CoseKey,
         CoseMac, CoseMac0, CoseSign, CoseSign1 } from '../src/index.ts';


function expectCodecFailure(operation: () => unknown): void {
    try {
        operation();
    }
    catch (error) {
        expect(error).toBeInstanceOf(CoseError);
        expect((error as CoseError).cause).toBeInstanceOf(CborError);
        return;
    }
    throw new Error('Expected a wrapped codec error');
}


describe('COSE codec errors', () => {

    for (const parser of [CoseKey, CoseSign, CoseSign1, CoseMac, CoseMac0, CoseEncrypt, CoseEncrypt0]) {
        it(`retains a CBOR decoding failure in ${parser.name}.parse`, () => {
            expectCodecFailure(() => parser.parse(Uint8Array.of(0xff)));
        });
    }

    it('wraps failures inside protected headers, including during encoding', () => {
        expectCodecFailure(() => CoseHeaders.parseProtected(Uint8Array.of(0x41)));
        expectCodecFailure(() => CoseSign1.parse(cbor.array([
            cbor.bytes(Uint8Array.of(0xff)), cbor.map([]), cbor.nullValue, cbor.bytes(new Uint8Array())
        ])));
        const headers = new CoseHeaders([[cbor.int(42), cbor.tag(-1, cbor.nullValue)]]);
        expectCodecFailure(() => headers.toProtectedBytes());
    });

    it('distinguishes malformed COSE structures from raw codec errors', () => {
        expect(() => CoseSign1.parse(Uint8Array.of(0x01))).toThrowError(CoseError);
        expect(() => cbor.decode(Uint8Array.of(0xff))).toThrowError(CborError);
    });

});
