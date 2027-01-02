/*
 * Copyright (c) 2026-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.TS>
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Composite signatures of ML-DSA and Ed25519 [RFC 10073], as COSE uses them
 * (draft-ietf-jose-pq-composite-sigs).
 *
 * One key that is two keys, one signature that is two signatures, and valid
 * only where both are. Should either scheme fall — ML-DSA, being young, or
 * Ed25519, to a quantum computer — the other still holds.
 *
 * Both components sign the same message representative
 *
 *     M' = Prefix ‖ Label ‖ len(ctx) ‖ ctx ‖ SHA-512(M)
 *
 * ML-DSA with the label as its FIPS 204 context, Ed25519 as it is. The prefix
 * and the label keep a composite signature from being taken for one of its
 * components, or for the signature of another composite. COSE uses the empty
 * context, so `ctx` is there for the vectors and not for messages.
 *
 * The keys are the components' keys one after the other: the public key is
 * the ML-DSA public key and then the Ed25519 one, the private key the 32-byte
 * ML-DSA seed and then the 32-byte Ed25519 private key, and the signature the
 * ML-DSA signature and then the Ed25519 one.
 *
 * Signing is deterministic: ML-DSA with the zero randomness of FIPS 204, as
 * everywhere else in this library, and Ed25519 by construction — so two
 * implementations that both do so produce identical bytes.
 *
 * The Ed25519 half is checked as RFC 8032 says, rejecting the non-canonical
 * encodings ZIP-215 would let through, as a composite verifier in another
 * language does.
 */

import { ed25519 }                       from '@noble/curves/ed25519.js';
import { sha512 }                        from '@noble/hashes/sha2.js';
import { ml_dsa44 }                      from '@noble/post-quantum/ml-dsa.js';

import { CoseError }                     from './errors.ts';
import { MLDSA_SEED_SIZE }               from './mldsa.ts';
import type { MldsaParameterSet }        from './mldsa.ts';


/** What this module needs from an ML-DSA implementation. */
interface MldsaScheme {
    keygen(seed: Uint8Array): { publicKey: Uint8Array; secretKey: Uint8Array };
    sign(message: Uint8Array, secretKey: Uint8Array,
         options?: { context?: Uint8Array; extraEntropy?: Uint8Array | false }): Uint8Array;
    verify(signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array,
           options?: { context?: Uint8Array }): boolean;
}


/** A composite of ML-DSA and Ed25519 [RFC 10073, Section 6]. */
export interface CompositeParameters {

    /** The name of the composite, e.g. `MLDSA44-Ed25519-SHA512`. */
    readonly name:                string;

    /** Its label, the domain separator both components sign: `COMPSIG-` and the name. */
    readonly label:               string;

    /** Its object identifier in X.509, for the key and for the signature alike. */
    readonly objectIdentifier:    string;

    /** The ML-DSA parameter set of its first component. */
    readonly mldsa:               MldsaParameterSet;

    /** The width of the ML-DSA public key [FIPS 204, Table 2]. */
    readonly mldsaPublicKeySize:  number;

    /** The width of the ML-DSA signature [FIPS 204, Table 2]. */
    readonly mldsaSignatureSize:  number;

    /** The width of a composite public key: ML-DSA's, then Ed25519's. */
    readonly publicKeySize:       number;

    /** The width of a composite private key: the ML-DSA seed, then the Ed25519 key. */
    readonly privateKeySize:      number;

    /** The width of a composite signature: ML-DSA's, then Ed25519's. */
    readonly signatureSize:       number;

}


/**
 * "CompositeAlgorithmSignatures2025" [RFC 10073, Section 2.2].
 *
 * Typed by hand: inferred with the Node types in scope, it would be declared
 * as a `NodeJS.NonSharedUint8Array`, which a browser project cannot resolve.
 */
export const COMPOSITE_PREFIX: Uint8Array<ArrayBuffer> = new TextEncoder().encode('CompositeAlgorithmSignatures2025');

// The exported byte string belongs to the caller. Signing uses its own copy.
const prefix = COMPOSITE_PREFIX.slice();

const ED25519_KEY_SIZE       = 32;
const ED25519_SIGNATURE_SIZE = 64;
const SHA512_SIZE            = 64;


const composite = (name: string, objectIdentifier: string, mldsa: MldsaParameterSet,
                   mldsaPublicKeySize: number, mldsaSignatureSize: number): CompositeParameters => ({
    name,
    label:              `COMPSIG-${name}`,
    objectIdentifier,
    mldsa,
    mldsaPublicKeySize,
    mldsaSignatureSize,
    publicKeySize:      mldsaPublicKeySize + ED25519_KEY_SIZE,
    privateKeySize:     MLDSA_SEED_SIZE    + ED25519_KEY_SIZE,
    signatureSize:      mldsaSignatureSize + ED25519_SIGNATURE_SIZE,
});


/**
 * The composites this implementation knows.
 *
 * Only ML-DSA-44 with Ed25519 has a COSE algorithm so far: it is the one
 * draft-ietf-jose-pq-composite-sigs asks a COSE identifier for.
 */
export const CompositeAlgorithms = {
    MLDSA44_Ed25519: composite('MLDSA44-Ed25519-SHA512', '1.3.6.1.5.5.7.6.39', 'ML-DSA-44', 1312, 2420),
} as const;


const IMPLEMENTED: Readonly<Record<string, { parameters: CompositeParameters; mldsa: MldsaScheme }>> = {
    [CompositeAlgorithms.MLDSA44_Ed25519.name]: { parameters: CompositeAlgorithms.MLDSA44_Ed25519, mldsa: ml_dsa44 },
};


/** The composite of the given name or object identifier, or null. */
export function compositeByName(nameOrObjectIdentifier: string): CompositeParameters | null {

    return Object.values(IMPLEMENTED)
                 .map(each => each.parameters)
                 .find(each => each.name             === nameOrObjectIdentifier ||
                               each.objectIdentifier === nameOrObjectIdentifier) ?? null;

}


function implementationOf(name: string): { parameters: CompositeParameters; mldsa: MldsaScheme } {

    const implementation = IMPLEMENTED[name];

    if (implementation === undefined)
        throw new CoseError(`'${name}' is not a composite signature algorithm this implementation supports!`);

    return implementation;

}


/**
 * The message representative both components sign [RFC 10073, Section 3.2]:
 * Prefix ‖ Label ‖ len(ctx) ‖ ctx ‖ SHA-512(M).
 */
export function compositeMessageRepresentative(name:    string,
                                               message: Uint8Array,
                                               context: Uint8Array = new Uint8Array(0)): Uint8Array {

    if (context.length > 255)
        throw new CoseError(`The context of a composite signature must be at most 255 bytes long, but was ${String(context.length)} bytes long!`);

    const label  = new TextEncoder().encode(implementationOf(name).parameters.label);
    const result = new Uint8Array(prefix.length + label.length + 1 + context.length + SHA512_SIZE);

    let offset = 0;

    result.set(prefix, offset); offset += prefix.length;
    result.set(label,            offset); offset += label.length;
    result[offset++] = context.length;
    result.set(context,          offset); offset += context.length;
    result.set(sha512(message),  offset);

    return result;

}


/**
 * The public key belonging to a composite private key: the ML-DSA public key
 * of the seed, then the Ed25519 public key of the Ed25519 private key.
 */
export function compositePublicKeyFor(name: string, privateKey: Uint8Array): Uint8Array {

    const { parameters, mldsa } = implementationOf(name);

    requirePrivateKey(parameters, privateKey);

    const result = new Uint8Array(parameters.publicKeySize);

    result.set(mldsa.keygen(privateKey.subarray(0, MLDSA_SEED_SIZE)).publicKey, 0);
    result.set(ed25519.getPublicKey(privateKey.subarray(MLDSA_SEED_SIZE)),      parameters.mldsaPublicKeySize);

    return result;

}


/**
 * Sign deterministically: mldsaSig ‖ ed25519Sig over the message
 * representative [RFC 10073, Section 3.2].
 */
export function compositeSign(name:       string,
                              message:    Uint8Array,
                              privateKey: Uint8Array,
                              context:    Uint8Array = new Uint8Array(0)): Uint8Array {

    const { parameters, mldsa } = implementationOf(name);

    requirePrivateKey(parameters, privateKey);

    const representative = compositeMessageRepresentative(name, message, context);
    const label          = new TextEncoder().encode(parameters.label);

    const result = new Uint8Array(parameters.signatureSize);

    result.set(mldsa.sign(representative,
                          mldsa.keygen(privateKey.subarray(0, MLDSA_SEED_SIZE)).secretKey,
                          { context: label, extraEntropy: false }), 0);
    result.set(ed25519.sign(representative, privateKey.subarray(MLDSA_SEED_SIZE)),
               parameters.mldsaSignatureSize);

    return result;

}


/**
 * Verify a composite signature: valid only if both components are
 * [RFC 10073, Section 3.3].
 */
export function compositeVerify(name:      string,
                                signature: Uint8Array,
                                message:   Uint8Array,
                                publicKey: Uint8Array,
                                context:   Uint8Array = new Uint8Array(0)): boolean {

    const { parameters, mldsa } = implementationOf(name);

    if (signature.length !== parameters.signatureSize)
        throw new CoseError(`A ${parameters.name} signature must be ${String(parameters.signatureSize)} bytes wide, but was ${String(signature.length)} bytes wide!`);

    if (publicKey.length !== parameters.publicKeySize)
        throw new CoseError(`A ${parameters.name} public key must be ${String(parameters.publicKeySize)} bytes long, but was ${String(publicKey.length)} bytes long!`);

    const representative = compositeMessageRepresentative(name, message, context);
    const label          = new TextEncoder().encode(parameters.label);

    try {

        return mldsa.verify(signature.subarray(0, parameters.mldsaSignatureSize),
                            representative,
                            publicKey.subarray(0, parameters.mldsaPublicKeySize),
                            { context: label })
            && ed25519.verify(signature.subarray(parameters.mldsaSignatureSize),
                              representative,
                              publicKey.subarray(parameters.mldsaPublicKeySize),
                              { zip215: false });

    }
    catch {
        // A public key that is not a valid point, or a malformed signature.
        return false;
    }

}


function requirePrivateKey(parameters: CompositeParameters, privateKey: Uint8Array): void {

    if (privateKey.length !== parameters.privateKeySize)
        throw new CoseError(`The private key of a ${parameters.name} COSE key is the ML-DSA seed and the Ed25519 private key and must be ${String(parameters.privateKeySize)} bytes long [RFC 10073, Section 4.2], but was ${String(privateKey.length)} bytes long!`);

}
