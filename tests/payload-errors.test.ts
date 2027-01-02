/*
 * Copyright (c) 2026-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.TS>
 * SPDX-License-Identifier: Apache-2.0
 */

import { expect, it, vi } from 'vitest';
import { canonicalizePayload, isCanonicalPayload } from '../src/payload.ts';
import { cbor } from '../src/cbor.ts';

vi.mock(import('../src/cbor.ts'), async importOriginal => {
    const codec = await importOriginal();
    return { ...codec, cbor: { ...codec.cbor, decode: vi.fn(codec.cbor.decode), encode: vi.fn(codec.cbor.encode) } };
});

for (const operation of [canonicalizePayload, isCanonicalPayload]) {
    it.each(['decode', 'encode'] as const)(`${operation.name} propagates unexpected %s exceptions`, method => {
        const failure = new TypeError('unexpected codec failure');
        vi.mocked(cbor[method]).mockImplementationOnce(() => { throw failure; });
        expect(() => operation(Uint8Array.of(0x01))).toThrow(failure);
    });
}
