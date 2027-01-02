/*
 * Copyright (c) 2026-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.TS>
 * SPDX-License-Identifier: Apache-2.0
 */

import { expect, it } from 'vitest';
import { cbor, CoseAlgorithms, CoseCurves, CoseSign1, signWith } from '../src/index.ts';
import { CONTENT, KEY_11 } from './vectors.ts';

it('shortens the outer tag while retaining the authenticated bytes', () => {
    const bytes = CoseSign1.sign(CONTENT, KEY_11).toBytes();
    expect(bytes[0]).toBe(0xd2);
    const longTag = Uint8Array.of(0xd8, 0x12, ...bytes.subarray(1));
    const parsed = CoseSign1.parse(longTag);
    expect(parsed.isTagged).toBe(true);
    expect(parsed.toBytes()).toEqual(bytes);
    expect(parsed.verify(KEY_11.publicKey()).verified).toBe(true);
    expect(CoseSign1.parse(parsed.toBytes()).toBytes()).toEqual(bytes);
});

it.each([true, false])('keeps a non-preferred protected algorithm label verbatim (tagged %s)', tagged => {
    // {1: -7}, with 1 deliberately encoded as 0x18 0x01.
    const bucket = Uint8Array.of(0xa1, 0x18, 0x01, 0x26);
    const signature = signWith(CoseAlgorithms.ES256, CoseCurves.P256,
                               CoseSign1.toBeSigned(bucket, CONTENT), KEY_11.d!);
    const body = cbor.array([cbor.bytes(bucket), cbor.map([]), cbor.bytes(CONTENT), cbor.bytes(signature)]);
    const wire = cbor.encode(tagged ? cbor.tag(18, body) : body);
    const parsed = CoseSign1.parse(wire);
    expect(parsed.isTagged).toBe(tagged);
    expect(parsed.protectedHeaderBytes).toEqual(bucket);
    expect(parsed.toBytes()).toEqual(wire);
    expect(parsed.verify(KEY_11.publicKey()).verified).toBe(true);
});
