/*
 * Copyright (c) 2026-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.TS>
 * SPDX-License-Identifier: Apache-2.0
 */

import type { CborValue } from './cbor.ts';
import { curveById } from './curve.ts';
import { decompressY } from './ecdsa.ts';
import { CoseError } from './errors.ts';
import { KeyLabel, type CoseKeyFields, type KeyParameters } from './key-fields.ts';

/** Zero-pad a big-endian value to the given width, or refuse to shorten it. */
export function padded(value: Uint8Array, width: number, what: string): Uint8Array {

    if (value.length === width)
        return value;

    if (value.length > width) {

        // Leading zeroes may be dropped; significant bytes may not.
        const excess = value.length - width;

        for (let index = 0; index < excess; index++) {
            if (value[index] !== 0)
                throw new CoseError(`The ${what} of a COSE key must be ${String(width)} bytes wide, but a ${String(value.length)}-byte value was given that does not fit!`);
        }

        return value.slice(excess);

    }

    const result = new Uint8Array(width);
    result.set(value, width - value.length);

    return result;

}

// EC2 and OKP share the curve, x and d labels. Resolve compressed points
// only after reading x and the curve, irrespective of the incoming order.
export function readCurveKey(params: KeyParameters, fields: CoseKeyFields): void {
    const curve = params.take(KeyLabel.curve);
    if (curve !== null && curve.type !== 'int')
        throw new CoseError('The curve of a COSE key must be an integer!');
    fields.curveId = curve === null ? null : Number(curve.value);
    fields.x = params.bytes(KeyLabel.x, 'The x coordinate of a COSE key');
    fields.d = params.bytes(KeyLabel.d, 'The private key of a COSE key');
    fields.y = resolveY(params.take(KeyLabel.y), fields.x, fields.curveId);
}

/**
 * The y coordinate, which may travel as a byte string or as the parity bit
 * of a compressed point.
 */
function resolveY(value:   CborValue | null,
                   x:       Uint8Array | null,
                   curveId: number | null): Uint8Array | null {

    if (value === null)
        return null;

    if (value.type === 'bytes')
        return value.value;

    if (value.type === 'bool') {

        const curve = curveId === null ? null : curveById(curveId);

        if (curve === null)
            throw new CoseError('The y coordinate of a COSE key is a sign bit, which needs a known curve to be resolved!');

        if (x === null)
            throw new CoseError('The y coordinate of a COSE key is a sign bit, which needs the x coordinate to be resolved!');

        return decompressY(curve, x, value.value);

    }

    throw new CoseError('The y coordinate of a COSE key must be a byte string or a boolean sign bit!');

}
