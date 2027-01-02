/*
 * Copyright (c) 2026-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.TS>
 * SPDX-License-Identifier: Apache-2.0
 */

import { algorithmFromCbor, type CoseAlgorithm } from './algorithm.ts';
import { cbor, type CborEntry, type CborValue } from './cbor.ts';
import { CoseError } from './errors.ts';

/** Key type 7, a key pair belonging to an algorithm rather than a curve. */
export const KEY_TYPE_AKP = 7;

/** Key type 4, a shared secret [RFC 9053, Section 7.3]. */
export const KEY_TYPE_SYMMETRIC = 4;

/** Registered key operations, RFC 9052 Table 5. */
export const CoseKeyOperation = {
    Sign: 1, Verify: 2, Encrypt: 3, Decrypt: 4, WrapKey: 5, UnwrapKey: 6,
    DeriveKey: 7, DeriveBits: 8, MacCreate: 9, MacVerify: 10,
} as const;

export type CoseKeyOperation = typeof CoseKeyOperation[keyof typeof CoseKeyOperation];

/** Key type 3, an RSA key [RFC 8230, Section 4]. */
export const KEY_TYPE_RSA = 3;


/**
 * The labels of a COSE *key*, which are not the labels of a header bucket:
 * 3 is the algorithm here and the content type there, 4 is the key operations
 * here and the key identifier there.
 */
export const KeyLabel = {
    keyType:        1,
    keyIdentifier:  2,
    algorithm:      3,
    keyOperations:  4,

    // EC2 and OKP.
    curve:         -1,
    x:             -2,
    y:             -3,
    d:             -4,

    // AKP [RFC 9964] — note the collision with the two above.
    pub:           -1,
    priv:          -2,

    // Symmetric [RFC 9053, Section 7.3] — and that is label −1 meaning a
    // third thing: the curve on an EC2 or OKP key, the public key on an AKP
    // one, and here the shared secret itself.
    k:             -1,

    // RSA [RFC 8230, Section 4], where −1 means a fourth thing. Note −3 and
    // −4 especially: the private exponent of an RSA key sits where the y
    // coordinate of an EC2 key does, and its first prime factor where that
    // key's private scalar does.
    n:             -1,
    e:             -2,
    rsaD:          -3,
    p:             -4,
    q:             -5,
    dP:            -6,
    dQ:            -7,
    qInv:          -8,
    other:         -9,

    // The three labels of a prime after the second. They are registered as
    // key type parameters of RSA like the eight above [RFC 8230, Section
    // 5.3], and they are the only ones here that never appear at the top
    // level of a key: "each of the primes is represented as a map containing
    // the fields 'r_i', 'd_i', and 't_i'", and `other` is the array of those
    // maps.
    rI:            -10,
    dI:            -11,
    tI:            -12,
} as const;

/** Optional metadata shared by all key factories. */
export interface CoseKeyParts {
    readonly keyIdentifier?:  Uint8Array | null;
    readonly algorithm?:      CoseAlgorithm | null;
    /** Restrict the operations allowed on this key. Omit for unrestricted use. */
    readonly keyOperations?:  readonly CoseKeyOperation[];
}


export interface CoseKeyFields {
    keyType:        number;
    keyIdentifier:  Uint8Array | null;
    algorithm:      CoseAlgorithm | null;
    keyOperations:  CborValue | null;
    curveId:        number | null;
    x:              Uint8Array | null;
    y:              Uint8Array | null;
    d:              Uint8Array | null;
    pub:            Uint8Array | null;
    priv:           Uint8Array | null;
    k:              Uint8Array | null;
    n:              Uint8Array | null;
    e:              Uint8Array | null;
    p:              Uint8Array | null;
    q:              Uint8Array | null;
    dP:             Uint8Array | null;
    dQ:             Uint8Array | null;
    qInv:           Uint8Array | null;
    other:          CborValue | null;
    additional:     readonly CborEntry[];
}

/** The fields every key starts from, before its key type fills any in. */
export function empty(keyType: number, parts: CoseKeyParts): CoseKeyFields {
    return {
        keyType,
        keyIdentifier:  parts.keyIdentifier ?? null,
        algorithm:      parts.algorithm     ?? null,
        keyOperations:  parts.keyOperations === undefined ? null
                            : cbor.array(parts.keyOperations.map(op => cbor.int(op))),
        curveId:        null,
        x:              null,
        y:              null,
        d:              null,
        pub:            null,
        priv:           null,
        k:              null,
        n:              null,
        e:              null,
        p:              null,
        q:              null,
        dP:             null,
        dQ:             null,
        qInv:           null,
        other:          null,
        additional:     [],
    };
}

export function bytesOf(value: CborValue, what: string): Uint8Array {

    if (value.type !== 'bytes')
        throw new CoseError(`${what} must be a byte string!`);

    return value.value;

}

/** Consume known labels once and retain the other entries in wire order. */
export class KeyParameters {
    private readonly remaining = new Map<string | bigint, CborEntry>();

    public constructor(entries: readonly CborEntry[]) {
        for (const entry of entries) {
            const [label] = entry;
            if (label.type !== 'int' && label.type !== 'text')
                throw new CoseError('A COSE key label must be an integer or text!');
            if (this.remaining.has(label.value))
                throw new CoseError('A COSE key label must not appear more than once!');
            this.remaining.set(label.value, entry);
        }
    }

    public take(label: number): CborValue | null {
        const id = BigInt(label);
        const entry = this.remaining.get(id);
        this.remaining.delete(id);
        return entry?.[1] ?? null;
    }

    public bytes(label: number, what: string): Uint8Array | null {
        const item = this.take(label);
        return item === null ? null : bytesOf(item, what);
    }

    public common(): CoseKeyFields {
        const type = this.take(KeyLabel.keyType);
        if (type === null)
            throw new CoseError('A COSE key must have a key type!');
        if (type.type !== 'int')
            throw new CoseError('The key type of a COSE key must be an integer!');

        const fields = empty(Number(type.value), {});
        fields.keyIdentifier = this.bytes(KeyLabel.keyIdentifier, 'The key identifier of a COSE key');
        const algorithm = this.take(KeyLabel.algorithm);
        fields.algorithm = algorithm === null ? null : algorithmFromCbor(algorithm);
        fields.keyOperations = this.take(KeyLabel.keyOperations);
        return fields;
    }

    public additional(): CborEntry[] {
        return [...this.remaining.values()];
    }
}
