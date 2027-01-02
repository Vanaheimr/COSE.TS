/*
 * Copyright (c) 2026-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.TS>
 * SPDX-License-Identifier: Apache-2.0
 */

import type { CoseAlgorithm } from './algorithm.ts';
import { CoseError } from './errors.ts';
import { KeyLabel, type CoseKeyFields, type KeyParameters } from './key-fields.ts';
import { isMldsaParameterSet, MLDSA_SEED_SIZE,
         MLDSA_SIZES, mldsaPublicKeyFor }     from './mldsa.ts';
import { compositeByName,
         compositePublicKeyFor }              from './composite.ts';

export function readAkp(params: KeyParameters, fields: CoseKeyFields): void {
    fields.pub = params.bytes(KeyLabel.pub, 'The public key of an algorithm key pair');
    fields.priv = params.bytes(KeyLabel.priv, 'The private key of an algorithm key pair');
}

/**
 * The widths of the public and of the private key of an algorithm key pair
 * algorithm: ML-DSA's [RFC 9964], or a composite's [RFC 10073].
 */
export function akpSizes(algorithm: CoseAlgorithm): { publicKey: number; privateKey: number } {

    if (algorithm.family === 'composite' && algorithm.parameterSet !== null) {

        const composite = compositeByName(algorithm.parameterSet);

        if (composite !== null)
            return { publicKey: composite.publicKeySize, privateKey: composite.privateKeySize };

    }

    if (algorithm.family === 'mldsa' && algorithm.parameterSet !== null && isMldsaParameterSet(algorithm.parameterSet))
        return { publicKey: MLDSA_SIZES[algorithm.parameterSet].publicKey, privateKey: MLDSA_SEED_SIZE };

    throw new CoseError(`The COSE algorithm '${algorithm.name}' is not an algorithm key pair algorithm!`);

}


/** The public key an algorithm key pair's private key derives. */
export function akpPublicKeyFor(algorithm: CoseAlgorithm, privateKey: Uint8Array): Uint8Array {

    if (algorithm.parameterSet === null)
        throw new CoseError(`The COSE algorithm '${algorithm.name}' is not an algorithm key pair algorithm!`);

    return algorithm.family === 'composite'
               ? compositePublicKeyFor(algorithm.parameterSet, privateKey)
               : mldsaPublicKeyFor    (algorithm.parameterSet, privateKey);

}


export function privateKeyWidthError(algorithm: CoseAlgorithm, width: number): string {

    return algorithm.family === 'composite'
               ? `The private key of an '${algorithm.name}' algorithm key pair is the ML-DSA seed and the Ed25519 private key and must be ${String(akpSizes(algorithm).privateKey)} bytes long [RFC 10073, Section 4.2], but was ${String(width)} bytes long!`
               : `The private key of an algorithm key pair is the seed and must be ${String(MLDSA_SEED_SIZE)} bytes long [RFC 9964], but was ${String(width)} bytes long!`;

}
