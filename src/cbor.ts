/*
 * Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.TS>
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The one seam between this COSE implementation and a CBOR codec.
 *
 * COSE is a thin layer over CBOR, and everything delicate about it is a
 * question of exact bytes: what a signature covers, whether an empty protected
 * bucket is `h''` or `h'A0'`, whether a map keeps the order it arrived in.
 * Keeping the codec behind a single module means those questions are answered
 * in one place — and it means where the codec comes from is one line rather
 * than a hundred imports.
 *
 * That line names the published `@vanaheimr/metrological-cbor`, an ordinary
 * dependency pinned by the lock file. It was a sibling checkout until the
 * codec's first release; the one arrangement that still builds both sides
 * from source is the cross-signing conformance suite, whose job is exactly
 * that — what it signs has to be what the codec produces *today* — and which
 * has its own repository and its own checkout layout for it. Here, drift
 * arrives the way it does for every consumer: as a release, which the nightly
 * installs the day it appears.
 *
 * The codec is the one from Metrological CBOR, which is a deterministic
 * encoder by default — and that default is wrong here. A COSE message is
 * somebody else's bytes: its header maps are in the order the signer wrote
 * them, and re-sorting them on the way out would invalidate signatures this
 * implementation never touched. Every encode below therefore passes
 * `PRESERVE`, and the one place that does not is the RFC 9679 thumbprint,
 * where deterministic encoding is what the specification asks for.
 */

export { cbor, CborError } from '@vanaheimr/metrological-cbor';
export type { CborValue } from '@vanaheimr/metrological-cbor';

import { CoseError } from './errors.ts';
import { cbor, CborError } from '@vanaheimr/metrological-cbor';
import type { CborValue } from '@vanaheimr/metrological-cbor';


/** One entry of a CBOR map. */
export type CborEntry = readonly [CborValue, CborValue];


/**
 * Preserve map order and float widths. Outer CBOR heads may still be
 * shortened on output. Protected headers are carried as opaque bytes.
 */
export const PRESERVE = Object.freeze({ mapKeys: 'preserve', floats: 'preserve' } as const);


/**
 * Encoder options for the deterministic encoding of RFC 8949 Section 4.2.1,
 * which RFC 9679 requires for a COSE Key Thumbprint.
 */
export const DETERMINISTIC = Object.freeze({ mapKeys: 'sorted', floats: 'shortest' } as const);


/** Expose a single error type at the COSE boundary and retain the codec diagnostic. */
function withCodecErrors<T>(operation: () => T): T {
    try {
        return operation();
    }
    catch (error) {
        if (error instanceof CborError)
            throw new CoseError(error.message, { cause: error });
        throw error;
    }
}


/** Encode a COSE message, structure or deterministic key thumbprint input. */
export const encode = (value: CborValue, options: typeof PRESERVE | typeof DETERMINISTIC = PRESERVE): Uint8Array =>
    withCodecErrors(() => cbor.encode(value, options));


interface DecodeLimits {
    readonly maxDepth: number;
    readonly maxItems: number;
    readonly maxStringBytes: number;
}

export const DEFAULT_DECODE_LIMITS: DecodeLimits = Object.freeze({
    maxDepth: 64, maxItems: 65_536, maxStringBytes: 16 * 1024 * 1024,
});

/**
 * Decode the bytes of a COSE message.
 *
 * Deliberately not in strict mode: a COSE message arrives from the wire and
 * has to be read as it is. Rejecting a message because its unprotected bucket
 * is not in deterministic order would refuse messages that are perfectly valid
 * COSE — and would refuse them *after* the signature over the protected part
 * would have verified.
 */
export const decode = (data: Uint8Array, limits: DecodeLimits = DEFAULT_DECODE_LIMITS): CborValue =>
    withCodecErrors(() => cbor.decode(data, { strict: false, limits }));


/** Whether two byte strings are equal. */
export function bytesEqual(left: Uint8Array, right: Uint8Array): boolean {

    if (left.length !== right.length)
        return false;

    for (let index = 0; index < left.length; index++) {
        if (left[index] !== right[index])
            return false;
    }

    return true;

}


/** The empty byte string, which COSE uses rather more often than one expects. */
export const NO_BYTES = new Uint8Array();
