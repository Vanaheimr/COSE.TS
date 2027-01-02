/*
 * Copyright (c) 2026-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.TS>
 * SPDX-License-Identifier: Apache-2.0
 */

import type { CborEntry, CborValue } from './cbor.ts';

// These are the same owned buffers as in the getters. Internal synchronous
// operations can read them without first allocating a second, payload-sized
// copy. Never put this view in a public return value, including toCbor().
const bodies = new WeakMap<object, Uint8Array>();

// Only the internal decoder can transfer a fresh, unaliased byte string.
// Consume this permission once. Caller-supplied CBOR trees always get copied.
const decodedBodies = new WeakSet<Uint8Array>();

export function rememberDecodedBody(value: CborValue, input: Uint8Array): void {
    const message = value.type === 'tag' ? value.value : value;
    const body = message.type === 'array' ? message.items[2] : undefined;
    if (body?.type === 'bytes' && body.value.buffer !== input.buffer)
        decodedBodies.add(body.value);
}

export function bodyOf(message: { readonly payload: Uint8Array | null } |
                                { readonly ciphertext: Uint8Array | null }): Uint8Array | null {
    return bodies.get(message) ?? null;
}

/**
 * Finish a value object after its nested fields have been snapshotted.
 * A non-empty typed array cannot be frozen. Keep the owned bytes in the
 * getter closure and return a fresh, writable copy on each read. Constructing
 * a Uint8Array first also handles Node Buffers, whose slice aliases storage.
 * Keep the original enumerable fields for serialization and inspection.
 * A parser may supply a private buffer that it has already copied and will
 * never expose. Views into that buffer can be retained as they are.
 */
export function freezeRecord<T extends object>(record: T, ownedBuffer?: ArrayBufferLike): Readonly<T> {
    for (const name of Object.keys(record) as (keyof T)[]) {
        const value = record[name];
        if (ArrayBuffer.isView(value)) {
            const isBody = name === 'payload' || name === 'ciphertext';
            const bytes = value instanceof Uint8Array &&
                (value.buffer === ownedBuffer || (isBody && decodedBodies.delete(value)))
                ? value
                : new Uint8Array(value.buffer, value.byteOffset, value.byteLength).slice();
            if (isBody)
                bodies.set(record, bytes);
            Object.defineProperty(record, name, { get: () => bytes.slice() });
        }
        else if (value instanceof Date) {
            const time = value.getTime();
            Object.defineProperty(record, name, { get: () => new Date(time) });
        }
    }
    return Object.freeze(record);
}

/** Copy a header or key extension without re-encoding it or changing map order. */
export function snapshotCbor(value: CborValue): CborValue {
    switch (value.type) {
        case 'bytes': return freezeRecord({ ...value });
        case 'array': return Object.freeze({ ...value, items: Object.freeze(value.items.map(snapshotCbor)) });
        case 'map':   return Object.freeze({ ...value, entries: snapshotEntries(value.entries) });
        case 'tag':   return Object.freeze({ ...value, value: snapshotCbor(value.value) });
        default:      return Object.freeze({ ...value });
    }
}

export function snapshotEntries(entries: readonly CborEntry[]): readonly CborEntry[] {
    return Object.freeze(entries.map(([key, value]) =>
        Object.freeze([snapshotCbor(key), snapshotCbor(value)] as const)));
}
