/*
 * Copyright (c) 2026-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.TS>
 * SPDX-License-Identifier: Apache-2.0
 */

import { cbor, type CborValue } from './cbor.ts';
import { CoseError } from './errors.ts';
import type { CoseKey } from './key.ts';
import { bytesOf, KeyLabel, type CoseKeyFields, type KeyParameters } from './key-fields.ts';
import type { RsaOtherPrime, RsaPrivateKey } from './rsa.ts';

export function readRsaKey(params: KeyParameters, fields: CoseKeyFields): void {
    function integer(label: number, name: string): Uint8Array | null {
        const value = params.take(label);
        return value === null ? null : rsaInteger(value, name);
    }

    fields.n = integer(KeyLabel.n, 'modulus n');
    fields.e = integer(KeyLabel.e, 'public exponent e');
    fields.d = integer(KeyLabel.rsaD, 'private exponent d');
    fields.p = integer(KeyLabel.p, 'prime factor p');
    fields.q = integer(KeyLabel.q, 'prime factor q');
    fields.dP = integer(KeyLabel.dP, 'CRT exponent dP');
    fields.dQ = integer(KeyLabel.dQ, 'CRT exponent dQ');
    fields.qInv = integer(KeyLabel.qInv, 'CRT coefficient qInv');
    fields.other = params.take(KeyLabel.other);
    if (fields.other !== null)
        otherPrimesOf(fields.other);

    if (fields.n === null || fields.e === null)
        throw new CoseError('A COSE key of key type RSA must carry its modulus n and its public exponent e [RFC 8230, Section 4]!');
}

/**
 * Read an RSA key parameter: a byte string holding an unsigned big-endian
 * integer in "the minimum number of octets needed to represent the value"
 * [RFC 8230, Section 4].
 *
 * This is the one encoding rule the parser enforces rather than leaving to the
 * point of use, and the thumbprint is the reason: it is computed over these
 * bytes as they stand, so a modulus with a leading zero and the same modulus
 * without it would be two identities for one key. A leading zero is therefore
 * refused here rather than stripped — unlike on the way in from a caller,
 * where {@link minimalInteger} does strip it, because there the canonical form
 * is this library's to produce.
 */
function rsaInteger(value: CborValue, what: string): Uint8Array {

    const bytes = bytesOf(value, `The ${what} of an RSA key`);

    if (bytes.length === 0 || bytes[0] === 0x00)
        throw new CoseError(`The ${what} of an RSA key must be encoded in the minimum number of octets, without leading zeroes [RFC 8230, Section 4]!`);

    return bytes;

}


/** An RSA parameter in the fewest octets that represent it, zero refused. */
export function minimalInteger(value: Uint8Array, what: string): Uint8Array {

    let first = 0;

    while (first < value.length && value[first] === 0x00)
        first++;

    if (first === value.length)
        throw new CoseError(`The ${what} of an RSA key must not be zero!`);

    return first === 0 ? value : value.slice(first);

}


/**
 * The primes after the second, out of the array they travel in.
 *
 * What this refuses is a key that claims the multi-prime form and does not
 * carry it. An empty array is such a key: RFC 8230 Section 4 lets a two-prime
 * key have no `other` field at all — "the fields 'other', 'r_i', 'd_i', and
 * 't_i' MUST be absent" — so an array of no primes is not the two-prime form
 * written differently. It is a key saying it has further primes and naming
 * none.
 */
function otherPrimesOf(value: CborValue): readonly RsaOtherPrime[] {

    if (value.type !== 'array')
        throw new CoseError('The further primes of a multi-prime RSA key must be an array of maps [RFC 8230, Section 4]!');

    if (value.items.length === 0)
        throw new CoseError('The further primes of a multi-prime RSA key must name at least one prime, or the field must be absent [RFC 8230, Section 4]!');

    return value.items.map((item, index) => {

        const which = `of prime ${String(3 + index)}`;

        if (item.type !== 'map')
            throw new CoseError(`The further primes of a multi-prime RSA key are maps, and the entry ${which} is not one [RFC 8230, Section 4]!`);

        const required = (label: number, what: string): Uint8Array => {

            const found = item.entries.find(([key]) => key.type === 'int' && Number(key.value) === label);

            if (found === undefined)
                throw new CoseError(`A prime of a multi-prime RSA key carries r_i, d_i and t_i [RFC 8230, Section 4], and the map ${which} carries no ${what}!`);

            return rsaInteger(found[1], `${what} ${which}`);

        };

        return {
            r:  required(KeyLabel.rI, 'prime factor r_i'),
            d:  required(KeyLabel.dI, 'exponent d_i'),
            t:  required(KeyLabel.tI, 'CRT coefficient t_i'),
        };

    });

}


/** The further primes of a caller's key, as the array they travel in. */
export function otherPrimesToCbor(primes: readonly RsaOtherPrime[] | undefined): CborValue | null {

    if (primes === undefined || primes.length === 0)
        return null;

    return cbor.array(primes.map(prime => cbor.map([
        [cbor.int(KeyLabel.rI), cbor.bytes(minimalInteger(prime.r, 'prime factor r_i'))],
        [cbor.int(KeyLabel.dI), cbor.bytes(minimalInteger(prime.d, 'exponent d_i'))],
        [cbor.int(KeyLabel.tI), cbor.bytes(minimalInteger(prime.t, 'CRT coefficient t_i'))],
    ])));

}


/** The eight parameters of an RSA private key and its further primes, or what is missing. */
export function rsaPrivateKeyOf(key: CoseKey): RsaPrivateKey {

    const named = [['modulus n',            key.n],
                   ['public exponent e',    key.e],
                   ['private exponent d',   key.d],
                   ['prime factor p',       key.p],
                   ['prime factor q',       key.q],
                   ['CRT exponent dP',      key.dP],
                   ['CRT exponent dQ',      key.dQ],
                   ['CRT coefficient qInv', key.qInv]] as const;

    const missing = named.filter(([, value]) => value === null).map(([name]) => name);

    if (missing.length > 0)
        throw new CoseError(`A COSE key of key type RSA signs with every parameter of a two-prime private key [RFC 8230, Section 4], and this one carries no ${missing.join(' and no ')}!`);

    return {
        n:     key.n!,
        e:     key.e!,
        d:     key.d!,
        p:     key.p!,
        q:     key.q!,
        dP:    key.dP!,
        dQ:    key.dQ!,
        qInv:  key.qInv!,
        other: key.other === null ? undefined : otherPrimesOf(key.other),
    };

}
