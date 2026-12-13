/*
 * Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.TS>
 * SPDX-License-Identifier: Apache-2.0
 */

import { decode, encode, type CborValue } from './cbor.ts';
import { CoseError } from './errors.ts';
import { rememberDecodedBody } from './snapshot.ts';

/** Per-call budgets for a single encoded COSE item. Zero disallows the corresponding resource. */
export interface CoseParseLimits {
    readonly maxMessageBytes?: number;
    readonly maxDepth?: number;
    readonly maxItems?: number;
    readonly maxSignatures?: number;
    readonly maxRecipients?: number;
    readonly maxRecipientDepth?: number;
}

export const DEFAULT_COSE_LIMITS: Required<CoseParseLimits> = Object.freeze({
    maxMessageBytes: 32 * 1024 * 1024,
    maxDepth: 64,
    maxItems: 65_536,
    maxSignatures: 64,
    maxRecipients: 128,
    maxRecipientDepth: 8,
});

export function resolveLimits(options?: CoseParseLimits): Required<CoseParseLimits> {
    if (options === undefined)
        return DEFAULT_COSE_LIMITS;
    const limits = { ...DEFAULT_COSE_LIMITS };
    for (const name of Object.keys(limits) as (keyof CoseParseLimits)[]) {
        const value = options[name] ?? limits[name];
        if (!Number.isSafeInteger(value) || value < 0)
            throw new CoseError(`${name} must be a non-negative safe integer!`);
        limits[name] = value;
    }
    if (limits.maxDepth > DEFAULT_COSE_LIMITS.maxDepth)
        throw new CoseError('maxDepth cannot exceed 64 levels!');
    return limits;
}

export function checkLimit(actual: number, maximum: number, name: string): void {
    if (actual > maximum)
        throw new CoseError(`COSE ${name} limit exceeded (maximum ${String(maximum)})!`);
}

/** Guard decoded input too, before recursive copying or serialization. */
export function readCose(input: Uint8Array | CborValue, limits: Required<CoseParseLimits>): CborValue {
    if (input instanceof Uint8Array) {
        checkLimit(input.byteLength, limits.maxMessageBytes, 'message size');
        // The codec slices its input. Use a plain view even for Node Buffers,
        // whose own slice would keep the caller's backing buffer alive.
        const view = new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
        const value = decode(view, { maxDepth: limits.maxDepth, maxItems: limits.maxItems });
        rememberDecodedBody(value, view);
        return value;
    }

    let count = 0;
    let minimumBytes = 0;
    function inspect(item: CborValue, depth: number): void {
        checkLimit(depth, limits.maxDepth, 'nesting depth');
        checkLimit(++count, limits.maxItems, 'item count');
        minimumBytes += 1;
        if (item.type === 'bytes' || item.type === 'text')
            minimumBytes += item.value.length;
        checkLimit(minimumBytes, limits.maxMessageBytes, 'message size');
        if (item.type === 'array') {
            for (const child of item.items)
                inspect(child, depth + 1);
        }
        else if (item.type === 'map') {
            for (const [key, child] of item.entries) {
                inspect(key, depth + 1);
                inspect(child, depth + 1);
            }
        }
        else if (item.type === 'tag')
            inspect(item.value, depth + 1);
    }
    inspect(input, 0);
    // No original wire length is available. Include CBOR heads and UTF-8 byte lengths.
    checkLimit(encode(input).byteLength, limits.maxMessageBytes, 'message size');
    return input;
}
