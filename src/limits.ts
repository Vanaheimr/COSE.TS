/*
 * Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.TS>
 * SPDX-License-Identifier: Apache-2.0
 */

import { decode, DEFAULT_DECODE_LIMITS, encode, type CborValue } from './cbor.ts';
import { CoseError } from './errors.ts';
import { rememberDecodedBody } from './snapshot.ts';

/** Per-call budgets for a single encoded COSE item. Zero disallows the corresponding resource. */
export interface CoseParseLimits {
    readonly maxMessageBytes?: number;
    /** Largest individual byte string or UTF-8 text string in the outer CBOR item. */
    readonly maxStringBytes?: number;
    readonly maxDepth?: number;
    readonly maxItems?: number;
    readonly maxSignatures?: number;
    readonly maxRecipients?: number;
    readonly maxRecipientDepth?: number;
}

export const DEFAULT_COSE_LIMITS: Required<CoseParseLimits> = Object.freeze({
    maxMessageBytes: 32 * 1024 * 1024,
    ...DEFAULT_DECODE_LIMITS,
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

/**
 * The 0.13.0 codec joins indefinite strings without charging their chunks
 * to maxItems. Count wire heads before it can build a large chunk list.
 * The codec still validates structure, truncation and reserved encodings.
 */
function checkWireItems(bytes: Uint8Array, maximum: number): void {
    if (bytes.length <= maximum)
        return;

    let items = 0;
    let offset = 0;
    while (offset < bytes.length) {
        const head = bytes[offset++]!;
        if (head === 0xff) // Break ends an indefinite item.
            continue;
        checkLimit(++items, maximum, 'item count');
        const argument = head & 31;
        if (argument === 31)
            continue;
        if (argument > 27)
            return;

        const width = argument < 24 ? 0 : 1 << (argument - 24);
        if (offset + width > bytes.length)
            return;
        const major = head >> 5;
        if (major === 2 || major === 3) {
            let size = width === 0 ? argument : 0;
            for (let i = 0; i < width; i++)
                size = size * 256 + bytes[offset++]!;
            if (size > bytes.length - offset)
                return;
            offset += size;
        }
        else
            offset += width;
    }
}

/** Guard decoded input too, before recursive copying or serialization. */
export function readCose(input: Uint8Array | CborValue, limits: Required<CoseParseLimits>): CborValue {
    if (input instanceof Uint8Array) {
        checkLimit(input.byteLength, limits.maxMessageBytes, 'message size');
        // The codec slices its input. Use a plain view even for Node Buffers,
        // whose own slice would keep the caller's backing buffer alive.
        const view = new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
        const { maxDepth, maxItems, maxStringBytes } = limits;
        checkWireItems(view, maxItems);
        const value = decode(view, { maxDepth, maxItems, maxStringBytes });
        rememberDecodedBody(value, view);
        return value;
    }

    let count = 0;
    let minimumBytes = 0;
    function inspect(item: CborValue, depth: number): void {
        checkLimit(depth, limits.maxDepth, 'nesting depth');
        checkLimit(++count, limits.maxItems, 'item count');
        minimumBytes += 1;
        if (item.type === 'bytes' || item.type === 'text') {
            // UTF-16 length is a lower bound. Refuse oversized values before
            // allocating anything, then count UTF-8 without a second buffer.
            let size = item.value.length;
            checkLimit(size, limits.maxStringBytes, 'string size');
            checkLimit(minimumBytes + size, limits.maxMessageBytes, 'message size');
            if (item.type === 'text') {
                size = 0;
                for (const character of item.value) {
                    const code = character.codePointAt(0)!;
                    size += code < 0x80 ? 1 : code < 0x800 ? 2 : code < 0x10000 ? 3 : 4;
                }
                checkLimit(size, limits.maxStringBytes, 'string size');
            }
            minimumBytes += size;
        }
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
