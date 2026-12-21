/*
 * Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.TS>
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * A COSE key: elliptic curve (EC2), octet key pair (OKP), algorithm key pair
 * (AKP), symmetric or RSA [RFC 9052 Section 7, RFC 9053, RFC 9964, RFC 8230].
 *
 * **The labels are not the same for all of them.** On an EC2 or OKP key, −1 is
 * the curve and −2 is the x coordinate; on an AKP key, −1 is the public key
 * and −2 is the private one; on an RSA key, −1 is the modulus and −2 the
 * public exponent. A parser that switches on the label alone reads an ML-DSA
 * public key as a curve identifier and says nothing. Everything here therefore
 * establishes the key type first and interprets the rest in its light.
 *
 * On EC2 and OKP keys, coordinates and private keys are fixed-width byte
 * strings whose **leading zeroes must be preserved** [RFC 9053, Section
 * 7.1.1]. A plain big-integer serialization shortens them roughly one time in
 * 256, and the resulting key is rejected by other implementations — a bug that
 * passes every test until the day it does not. Every width is therefore
 * checked on the way out of this module, and every value is padded on the way
 * in.
 */

import { readCose, resolveLimits, type CoseParseLimits } from './limits.ts';
import { freezeRecord, snapshotCbor, snapshotEntries } from './snapshot.ts';
import { algorithmToCbor, resolveCurve }      from './algorithm.ts';
import type { CoseAlgorithm }                 from './algorithm.ts';
import { bytesEqual, cbor, DETERMINISTIC,
         encode }                             from './cbor.ts';
import type { CborEntry, CborValue }          from './cbor.ts';
import { curveById, KEY_TYPE_EC2,
         KEY_TYPE_OKP }                       from './curve.ts';
import type { CoseCurve }                     from './curve.ts';
import { digest, isOnCurve, publicKeyFor }    from './ecdsa.ts';
import type { DigestAlgorithm }               from './ecdsa.ts';
import { eddsaPublicKeyFor, isEddsaCurve }                  from './eddsa.ts';
import { isEcdhCurve, montgomeryPublicKeyFor } from './ecdh.ts';
import { CoseError }                          from './errors.ts';
import { MLDSA_SEED_SIZE } from './mldsa.ts';
import type { RsaPrivateKey, RsaPublicKey } from './rsa.ts';
import { CoseKeyOperation, empty, KeyLabel, KeyParameters, KEY_TYPE_AKP, KEY_TYPE_RSA,
         KEY_TYPE_SYMMETRIC, type CoseKeyFields, type CoseKeyParts } from './key-fields.ts';
import { padded, readCurveKey } from './key-curve.ts';
import { akpPublicKeyFor, akpSizes, privateKeyWidthError, readAkp } from './key-akp.ts';
import { minimalInteger, otherPrimesToCbor, readRsaKey, rsaPrivateKeyOf } from './key-rsa.ts';
import { readSymmetricKey } from './key-symmetric.ts';

export { CoseKeyOperation, KeyLabel, KEY_TYPE_AKP, KEY_TYPE_RSA, KEY_TYPE_SYMMETRIC, type CoseKeyParts };

/** A COSE_Key and its key type, algorithm and operation restrictions. */
export class CoseKey {

    public readonly keyType:        number;
    public readonly keyIdentifier:  Uint8Array | null;
    public readonly algorithm:      CoseAlgorithm | null;
    public readonly keyOperations:  CborValue | null;

    /** The curve identifier as it travels, also when it is not registered. */
    public readonly curveId:        number | null;

    /** EC2 and OKP: the coordinates and the private scalar. */
    public readonly x:              Uint8Array | null;
    public readonly y:              Uint8Array | null;
    public readonly d:              Uint8Array | null;

    /** AKP: the public key, and the private key — which is always the seed. */
    public readonly pub:            Uint8Array | null;
    public readonly priv:           Uint8Array | null;

    /** Symmetric: the shared secret. There is no public half of one. */
    public readonly k:              Uint8Array | null;

    /**
     * RSA: the modulus, the public exponent and five of the seven parameters
     * of a two-prime private key. The sixth is `d` above, which an EC2 key
     * uses for its scalar — one field, two labels, told apart by the key type
     * like everything else here.
     */
    public readonly n:              Uint8Array | null;
    public readonly e:              Uint8Array | null;
    public readonly p:              Uint8Array | null;
    public readonly q:              Uint8Array | null;
    public readonly dP:             Uint8Array | null;
    public readonly dQ:             Uint8Array | null;
    public readonly qInv:           Uint8Array | null;

    /**
     * RSA: the primes after the second, as they travel — an array of maps,
     * kept whole rather than taken apart.
     *
     * Each map carries r_i, d_i and t_i, and may carry something this
     * implementation has never heard of, which keeping the array whole is
     * what preserves. The three it computes with are read where the signing
     * key is assembled, the way `keyOperations` above is kept as it came and
     * read where it is used.
     */
    public readonly other:          CborValue | null;

    /** Header parameters this implementation does not know, kept for the round trip. */
    public readonly additional:     readonly CborEntry[];


    private constructor(fields: CoseKeyFields) {
        const ops = fields.keyOperations;
        if (ops !== null) {
            if (ops.type !== 'array' || ops.items.some(op => op.type !== 'int' && op.type !== 'text'))
                throw new CoseError('COSE key_ops must be an array of integer or text labels!');
            if (!ops.items.length && (fields.d !== null || !hasAgreementCurve(fields)))
                throw new CoseError('Only a public key for key agreement may have empty key_ops!');
        }
        this.keyType        = fields.keyType;
        this.keyIdentifier  = fields.keyIdentifier;
        this.algorithm      = fields.algorithm;
        this.keyOperations  = ops === null ? null : snapshotCbor(ops);
        this.curveId        = fields.curveId;
        this.x              = fields.x;
        this.y              = fields.y;
        this.d              = fields.d;
        this.pub            = fields.pub;
        this.priv           = fields.priv;
        this.k              = fields.k;
        this.n              = fields.n;
        this.e              = fields.e;
        this.p              = fields.p;
        this.q              = fields.q;
        this.dP             = fields.dP;
        this.dQ             = fields.dQ;
        this.qInv           = fields.qInv;
        this.other          = fields.other === null ? null : snapshotCbor(fields.other);
        this.additional     = snapshotEntries(fields.additional);
        freezeRecord(this);
    }


    private get fields(): CoseKeyFields {
        return {
            keyType:        this.keyType,
            keyIdentifier:  this.keyIdentifier,
            algorithm:      this.algorithm,
            keyOperations:  this.keyOperations,
            curveId:        this.curveId,
            x:              this.x,
            y:              this.y,
            d:              this.d,
            pub:            this.pub,
            priv:           this.priv,
            k:              this.k,
            n:              this.n,
            e:              this.e,
            p:              this.p,
            q:              this.q,
            dP:             this.dP,
            dQ:             this.dQ,
            qInv:           this.qInv,
            other:          this.other,
            additional:     this.additional,
        };
    }

    private copy(overrides: Partial<CoseKeyFields>): CoseKey {
        return new CoseKey({ ...this.fields, ...overrides });
    }


    /** Whether key_ops permits this operation. Unregistered labels grant no permissions. */
    public allowsOperation(operation: CoseKeyOperation): boolean {
        const ops = this.keyOperations;
        return ops === null || (ops.type === 'array' &&
            ops.items.some(item => item.type === 'int' && item.value === BigInt(operation)));
    }

    /** Require one of the operations allowed by the algorithm for this use. */
    public requireOperation(...operations: CoseKeyOperation[]): void {
        if (!operations.some(operation => this.allowsOperation(operation)))
            throw new CoseError(`COSE key_ops does not permit the requested operation (${operations.join(' or ')})!`);
    }

    /** Enforce the key's algorithm restriction independently of application expectations. */
    public requireAlgorithm(algorithm: CoseAlgorithm): void {
        if (this.algorithm !== null && this.algorithm.id !== algorithm.id)
            throw new CoseError(`Requested '${algorithm.name}', but the key names '${this.algorithm.name}'!`);

        if (algorithm.signing) {
            const family = algorithm.family;
            if (family === 'rsapss' || family === 'rsapkcs1') {
                if (this.keyType !== KEY_TYPE_RSA)
                    throw new CoseError(`The COSE algorithm '${algorithm.name}' needs an RSA key!`);
                return;
            }
            if (this.keyType === KEY_TYPE_RSA)
                throw new CoseError(`The COSE algorithm '${algorithm.name}' cannot use the parameters of an RSA key!`);
            if (family === 'mldsa' || family === 'composite') {
                if (this.keyType !== KEY_TYPE_AKP || this.algorithm === null)
                    throw new CoseError('A signature with an algorithm key pair needs an AKP key with an algorithm!');
                return;
            }
            const curve = this.requireCurve();
            if (curve.keyType !== this.keyType || this.keyType !== (family === 'ecdsa' ? KEY_TYPE_EC2 : KEY_TYPE_OKP))
                throw new CoseError(`The key type does not match '${algorithm.name}' and '${curve.name}'!`);
            if (family === 'eddsa' && !isEddsaCurve(curve))
                throw new CoseError(`'${curve.name}' is not an EdDSA signature curve!`);
            resolveCurve(algorithm, curve);
        }
        else if (algorithm.family === 'ecdh-direct' || algorithm.family === 'ecdh-keywrap') {
            const curve = this.requireCurve();
            if (curve.keyType !== this.keyType || !isEcdhCurve(curve))
                throw new CoseError('ECDH requires a compatible EC2 or OKP key!');
        }
        else if (this.keyType !== KEY_TYPE_SYMMETRIC || algorithm.family === 'none')
            throw new CoseError(`Incompatible key type for '${algorithm.name}'!`);
    }

    /** The curve of this key, or null when it names none or an unregistered one. */
    public get curve(): CoseCurve | null {
        return this.curveId === null ? null : curveById(this.curveId);
    }

    /**
     * Whether this key carries secret key material.
     *
     * A symmetric key is *always* secret — it has nothing else — which is why
     * `k` counts here beside the two private halves.
     */
    public get isPrivate(): boolean {
        return this.d !== null || this.priv !== null || this.k !== null;
    }


    /**
     * An elliptic curve key pair from its private scalar.
     *
     * The public point is recomputed rather than asked for, which is what the
     * examples of RFC 9052 do as well: a private COSE key always carries the
     * full pair, and the two halves cannot disagree.
     */
    public static fromPrivateScalar(curve: CoseCurve,
                                    d:     Uint8Array,
                                    parts: CoseKeyParts = {}): CoseKey {

        if (curve.keyType === KEY_TYPE_OKP)
            return CoseKey.fromOkpPrivateKey(curve, d, parts);

        const scalar       = padded(d, curve.orderSize ?? d.length, 'private key');
        const uncompressed = publicKeyFor(curve, scalar);
        const fieldSize    = curve.fieldSize ?? 0;

        return new CoseKey({
            ...empty(curve.keyType, parts),
            curveId:  curve.id,
            x:        uncompressed.slice(1, 1 + fieldSize),
            y:        uncompressed.slice(1 + fieldSize),
            d:        scalar,
        });

    }


    /**
     * An octet key pair from its private key.
     *
     * There is no `y`: an EdDSA public key is the whole of `x`, and so is an
     * X25519 or X448 one. Which of the two computes it follows from the
     * curve — Ed25519 and X25519 share a field and not a public key.
     */
    public static fromOkpPrivateKey(curve: CoseCurve,
                                    d:     Uint8Array,
                                    parts: CoseKeyParts = {}): CoseKey {

        const width = curve.orderSize ?? d.length;

        if (d.length !== width)
            throw new CoseError(`The private key of a COSE key on the curve '${curve.name}' must be ${String(width)} bytes long, but was ${String(d.length)} bytes long!`);

        return new CoseKey({
            ...empty(KEY_TYPE_OKP, parts),
            curveId:  curve.id,
            x:        isEcdhCurve(curve) ? montgomeryPublicKeyFor(curve, d)
                                         : eddsaPublicKeyFor(curve, d),
            d,
        });

    }


    /**
     * An algorithm key pair from its seed.
     *
     * The private key of an ML-DSA COSE key is the 32-byte seed and nothing
     * else [RFC 9964] — not the expanded secret key, which is up to 4896 bytes
     * and derivable from it. The algorithm is not optional here: an ML-DSA
     * public key does not say which parameter set produced it, so a key that
     * did not name one could not be used, and could not even be identified,
     * since its thumbprint covers the algorithm.
     *
     * A composite of ML-DSA and Ed25519 [RFC 10073] is an algorithm key pair
     * as well, and its private key is the two seeds one after the other: the
     * 32-byte ML-DSA seed, then the 32-byte Ed25519 private key.
     */
    public static fromAkpSeed(algorithm: CoseAlgorithm,
                              seed:      Uint8Array,
                              parts:     CoseKeyParts = {}): CoseKey {

        const sizes = akpSizes(algorithm);

        if (seed.length !== sizes.privateKey)
            throw new CoseError(privateKeyWidthError(algorithm, seed.length));

        return new CoseKey({
            ...empty(KEY_TYPE_AKP, { ...parts, algorithm }),
            pub:   akpPublicKeyFor(algorithm, seed),
            priv:  seed,
        });

    }


    /**
     * A public algorithm key pair, from the public key alone.
     *
     * This is the form a certificate hands over: a `SubjectPublicKeyInfo`
     * carries the public key and names the parameter set in its algorithm
     * identifier, and there is no seed to be had. The algorithm is required
     * for the same reason as in {@link fromAkpSeed} — the bytes do not say
     * which parameter set produced them, and the thumbprint covers `alg`.
     */
    public static fromAkpPublicKey(algorithm: CoseAlgorithm,
                                   pub:       Uint8Array,
                                   parts:     CoseKeyParts = {}): CoseKey {

        const expected = akpSizes(algorithm).publicKey;

        if (pub.length !== expected)
            throw new CoseError(`The public key of an '${algorithm.name}' algorithm key pair must be ${String(expected)} bytes long, but was ${String(pub.length)} bytes long!`);

        return new CoseKey({
            ...empty(KEY_TYPE_AKP, { ...parts, algorithm }),
            pub,
        });

    }


    /**
     * A symmetric key, which is a shared secret and nothing else.
     *
     * No length is enforced. RFC 9053 says an HMAC key SHOULD be as wide as
     * the hash output, which is advice about key management rather than a rule
     * about the primitive — RFC 2104 accepts any width and the published test
     * vectors of RFC 4231 include a four-byte key. What a caller must not do
     * is derive one from a password, and no length check would catch that.
     */
    public static fromSymmetricKey(k:     Uint8Array,
                                   parts: CoseKeyParts = {}): CoseKey {

        if (k.length === 0)
            throw new CoseError('A symmetric COSE key must carry a key value!');

        return new CoseKey({
            ...empty(KEY_TYPE_SYMMETRIC, parts),
            k,
        });

    }


    /**
     * An RSA private key from the eight parameters of RFC 8230 Section 4, and
     * the primes after the second where there are any.
     *
     * All eight, because that is what a COSE key carries: "for private keys
     * with two primes ... all other fields MUST be present". A private key
     * without its CRT parameters is not a thing this format can hold, which is
     * why they are required here rather than recomputed. A key with further
     * primes carries all eight as well — "for private keys with more than two
     * primes, all fields MUST be present" — and the further primes beside
     * them, each in a map of its own.
     *
     * Every parameter is written in the fewest octets that represent it, and
     * leading zeroes a caller brought along — from a fixed-width buffer, as
     * most RSA interfaces hand them out — are dropped on the way in.
     */
    public static fromRsaPrivateKey(key:   RsaPrivateKey,
                                    parts: CoseKeyParts = {}): CoseKey {

        return new CoseKey({
            ...empty(KEY_TYPE_RSA, parts),
            n:     minimalInteger(key.n,    'modulus n'),
            e:     minimalInteger(key.e,    'public exponent e'),
            d:     minimalInteger(key.d,    'private exponent d'),
            p:     minimalInteger(key.p,    'prime factor p'),
            q:     minimalInteger(key.q,    'prime factor q'),
            dP:    minimalInteger(key.dP,   'CRT exponent dP'),
            dQ:    minimalInteger(key.dQ,   'CRT exponent dQ'),
            qInv:  minimalInteger(key.qInv, 'CRT coefficient qInv'),
            other: otherPrimesToCbor(key.other),
        });

    }


    /** An RSA public key: the modulus, the public exponent, and nothing else. */
    public static fromRsaPublicKey(n:     Uint8Array,
                                   e:     Uint8Array,
                                   parts: CoseKeyParts = {}): CoseKey {

        return new CoseKey({
            ...empty(KEY_TYPE_RSA, parts),
            n:  minimalInteger(n, 'modulus n'),
            e:  minimalInteger(e, 'public exponent e'),
        });

    }


    /** A public octet key pair, which is the whole of `x` and nothing else. */
    public static fromOkpPublicKey(curve: CoseCurve,
                                   x:     Uint8Array,
                                   parts: CoseKeyParts = {}): CoseKey {

        return new CoseKey({
            ...empty(KEY_TYPE_OKP, parts),
            curveId:  curve.id,
            x,
        });

    }


    /** A public elliptic curve key from its coordinates. */
    public static fromCoordinates(curve: CoseCurve,
                                  x:     Uint8Array,
                                  y:     Uint8Array,
                                  parts: CoseKeyParts = {}): CoseKey {

        const width = curve.fieldSize ?? x.length;

        return new CoseKey({
            ...empty(curve.keyType, parts),
            curveId:  curve.id,
            x:        padded(x, width, 'x coordinate'),
            y:        padded(y, width, 'y coordinate'),
        });

    }


    /**
     * Parse a COSE key.
     *
     * Widths are deliberately not checked here — only that the CBOR types are
     * what they claim to be. A key with a shortened coordinate is a real key
     * that a real implementation produced, and reading it is how one finds out
     * that it is wrong; the refusal belongs at the point where the key would
     * be used, where the error can say what was expected.
     *
     * Reject ambiguous keys before choosing a parser or applying restrictions.
     */
    public static parse(input: Uint8Array | CborValue, options?: CoseParseLimits): CoseKey {

        const limits = resolveLimits(options);
        const value = readCose(input, limits);

        if (value.type !== 'map')
            throw new CoseError(`A COSE key must be a CBOR map, but was a CBOR ${value.type}!`);

        const params = new KeyParameters(value.entries);
        const fields = params.common();
        switch (fields.keyType) {
            case KEY_TYPE_AKP:       readAkp(params, fields); break;
            case KEY_TYPE_SYMMETRIC: readSymmetricKey(params, fields); break;
            case KEY_TYPE_RSA:       readRsaKey(params, fields); break;
            default:                 readCurveKey(params, fields);
        }
        fields.additional = params.additional();
        return new CoseKey(fields);
    }

    /**
     * A CBOR map holding this key.
     *
     * The labels are written in ascending encoded order — 1, 2, 3, 4, −1, −2,
     * −3, −4 — which happens to be exactly the deterministic order of
     * RFC 8949 Section 4.2.1, so a canonical re-encoding moves nothing.
     *
     * A key whose y arrived as a sign bit does *not* round-trip byte for byte:
     * y is always written as the byte string form, which every implementation
     * understands.
     */
    public toCbor(): CborValue {

        const entries: CborEntry[] = [
            [cbor.int(KeyLabel.keyType), cbor.int(this.keyType)],
        ];

        if (this.keyIdentifier !== null)
            entries.push([cbor.int(KeyLabel.keyIdentifier), cbor.bytes(this.keyIdentifier)]);

        if (this.algorithm !== null)
            entries.push([cbor.int(KeyLabel.algorithm), algorithmToCbor(this.algorithm)]);

        if (this.keyOperations !== null)
            entries.push([cbor.int(KeyLabel.keyOperations), this.keyOperations]);

        if (this.keyType === KEY_TYPE_AKP) {

            if (this.pub !== null)
                entries.push([cbor.int(KeyLabel.pub), cbor.bytes(this.pub)]);

            if (this.priv !== null)
                entries.push([cbor.int(KeyLabel.priv), cbor.bytes(this.priv)]);

        }

        // Encoding a symmetric key writes the secret out, always: there is no
        // half of it that can be published. RFC 9053 says as much — "care must
        // be taken that it is never transmitted accidentally or insecurely".
        else if (this.keyType === KEY_TYPE_SYMMETRIC) {

            if (this.k !== null)
                entries.push([cbor.int(KeyLabel.k), cbor.bytes(this.k)]);

        }

        // The eight parameters of RFC 8230 Section 4 and the further primes
        // after them, in the order of their labels, which for negative
        // integers is also their encoded order.
        else if (this.keyType === KEY_TYPE_RSA) {

            if (this.n !== null)
                entries.push([cbor.int(KeyLabel.n), cbor.bytes(this.n)]);

            if (this.e !== null)
                entries.push([cbor.int(KeyLabel.e), cbor.bytes(this.e)]);

            if (this.d !== null)
                entries.push([cbor.int(KeyLabel.rsaD), cbor.bytes(this.d)]);

            if (this.p !== null)
                entries.push([cbor.int(KeyLabel.p), cbor.bytes(this.p)]);

            if (this.q !== null)
                entries.push([cbor.int(KeyLabel.q), cbor.bytes(this.q)]);

            if (this.dP !== null)
                entries.push([cbor.int(KeyLabel.dP), cbor.bytes(this.dP)]);

            if (this.dQ !== null)
                entries.push([cbor.int(KeyLabel.dQ), cbor.bytes(this.dQ)]);

            if (this.qInv !== null)
                entries.push([cbor.int(KeyLabel.qInv), cbor.bytes(this.qInv)]);

            if (this.other !== null)
                entries.push([cbor.int(KeyLabel.other), this.other]);

        }

        else {

            if (this.curveId !== null)
                entries.push([cbor.int(KeyLabel.curve), cbor.int(this.curveId)]);

            if (this.x !== null)
                entries.push([cbor.int(KeyLabel.x), cbor.bytes(this.x)]);

            if (this.y !== null)
                entries.push([cbor.int(KeyLabel.y), cbor.bytes(this.y)]);

            if (this.d !== null)
                entries.push([cbor.int(KeyLabel.d), cbor.bytes(this.d)]);

        }

        entries.push(...this.additional);

        return cbor.map(entries);

    }


    /** The CBOR encoding of this key. */
    public toBytes(): Uint8Array {
        return encode(this.toCbor());
    }


    /**
     * This key without its private half.
     *
     * A symmetric key has no such form, and saying so is the point rather than
     * a limitation: RFC 9053 states outright that the structure "does not have
     * a form that contains only public members". Returning the key unchanged
     * here — which is what stripping `d` and `priv` from it would do — would
     * hand a caller the shared secret under a name promising the opposite.
     *
     * An RSA key loses seven parameters rather than one, which is what RFC
     * 8230 Section 4 requires of a public key: "the fields 'n' and 'e' MUST be
     * present. All other fields defined in the following table below MUST be
     * absent." The seventh is the `other` array, which is in that table like
     * the rest and holds the most private thing in the key: a prime factor of
     * the modulus.
     */
    public publicKey(): CoseKey {

        if (this.keyType === KEY_TYPE_SYMMETRIC)
            throw new CoseError('A COSE key of key type Symmetric has no public half [RFC 9053, Section 7.3]!');

        // ECDH permits derivation only on the private half (RFC 9053 §6.3).
        const keyOperations = this.keyOperations?.type === 'array' &&
            hasAgreementCurve(this.fields) &&
            this.keyOperations.items.every(op => op.type === 'int' && (op.value === 7n || op.value === 8n))
                ? cbor.array([]) : this.keyOperations;
        return this.copy({ keyOperations, d: null, priv: null, p: null, q: null, dP: null, dQ: null, qInv: null, other: null });

    }


    /** A copy of this key carrying the given algorithm. */
    public withAlgorithm(algorithm: CoseAlgorithm): CoseKey {
        return this.copy({ algorithm });
    }


    private requireCurve(): CoseCurve {

        if (this.keyType !== KEY_TYPE_EC2 && this.keyType !== KEY_TYPE_OKP)
            throw new CoseError(`A COSE key of key type ${String(this.keyType)} has no elliptic curve!`);

        const curve = this.curve;

        if (curve === null)
            throw new CoseError(this.curveId === null
                ? 'This COSE key does not name an elliptic curve!'
                : `The elliptic curve ${String(this.curveId)} of this COSE key is not registered!`);

        return curve;

    }


    /**
     * The public key, in whatever form its key type gives it: `04 ‖ x ‖ y` for
     * EC2, the whole of `x` for OKP, `pub` for AKP.
     */
    public publicKeyBytes(): Uint8Array {

        if (this.keyType === KEY_TYPE_SYMMETRIC)
            throw new CoseError('A COSE key of key type Symmetric has no public key [RFC 9053, Section 7.3]!');

        if (this.keyType === KEY_TYPE_RSA)
            throw new CoseError('The public key of a COSE key of key type RSA is a modulus and an exponent rather than one byte string: ask it for its verificationKey()!');

        if (this.keyType === KEY_TYPE_AKP) {

            if (this.pub === null)
                throw new CoseError('This COSE key carries no public key!');

            return this.pub;

        }

        const curve     = this.requireCurve();
        const fieldSize = curve.fieldSize ?? 0;

        if (this.x === null)
            throw new CoseError(`A COSE key on the curve '${curve.name}' needs its public key!`);

        if (this.keyType === KEY_TYPE_OKP) {

            if (this.x.length !== fieldSize)
                throw new CoseError(`The public key of a COSE key on the curve '${curve.name}' must be ${String(fieldSize)} bytes long, but was ${String(this.x.length)} bytes long!`);

            return this.x;

        }

        if (this.y === null)
            throw new CoseError(`A COSE key on the curve '${curve.name}' needs both of its coordinates!`);

        if (this.x.length !== fieldSize || this.y.length !== fieldSize)
            throw new CoseError(`The coordinates of a COSE key on the curve '${curve.name}' must be ${String(fieldSize)} bytes wide, including leading zeroes, but were ${String(this.x.length)} and ${String(this.y.length)} bytes wide!`);

        const uncompressed = new Uint8Array(1 + 2 * fieldSize);

        uncompressed[0] = 0x04;
        uncompressed.set(this.x, 1);
        uncompressed.set(this.y, 1 + fieldSize);

        if (!isOnCurve(curve, uncompressed))
            throw new CoseError(`The public key of this COSE key does not lie on the curve '${curve.name}'!`);

        return uncompressed;

    }


    /**
     * The secret this key holds: the scalar for EC2 and OKP, the seed for AKP,
     * the shared key itself for a symmetric one.
     */
    public privateKeyBytes(): Uint8Array {

        if (this.keyType === KEY_TYPE_SYMMETRIC) {

            if (this.k === null)
                throw new CoseError('This COSE key carries no key value!');

            return this.k;

        }

        if (this.keyType === KEY_TYPE_AKP) {

            if (this.priv === null)
                throw new CoseError('This COSE key carries no private key material!');

            // Without an algorithm the key is read as ML-DSA, whose private
            // key is the seed, as it always was; an algorithm key pair that
            // names none cannot sign anyway.
            const expected = this.algorithm !== null && this.algorithm.family === 'composite'
                                 ? akpSizes(this.algorithm).privateKey
                                 : MLDSA_SEED_SIZE;

            if (this.priv.length !== expected)
                throw new CoseError(this.algorithm !== null && this.algorithm.family === 'composite'
                                        ? privateKeyWidthError(this.algorithm, this.priv.length)
                                        : `The private key of an algorithm key pair is the seed and must be ${String(MLDSA_SEED_SIZE)} bytes long [RFC 9964], but was ${String(this.priv.length)} bytes long!`);

            // The two halves of a composite private key have to belong to the
            // public key beside it, if there is one: a composite whose halves
            // came from two keys would sign as neither.
            if (this.algorithm !== null && this.algorithm.family === 'composite' && this.pub !== null &&
                !bytesEqual(akpPublicKeyFor(this.algorithm, this.priv), this.pub))
                throw new CoseError('The private key of this COSE key does not belong to its public key!');

            return this.priv;

        }

        if (this.keyType === KEY_TYPE_RSA)
            throw new CoseError('The private key of a COSE key of key type RSA is eight parameters rather than one byte string: ask it for its signingKey()!');

        const curve     = this.requireCurve();
        const orderSize = curve.orderSize ?? 0;

        if (this.d === null)
            throw new CoseError('This COSE key carries no private key material!');

        if (this.d.length !== orderSize)
            throw new CoseError(`The private key of a COSE key on the curve '${curve.name}' must be ${String(orderSize)} bytes wide, including leading zeroes, but was ${String(this.d.length)} bytes wide!`);

        if (this.keyType === KEY_TYPE_EC2 && this.d.every(each => each === 0))
            throw new CoseError(`The private key of this COSE key is not within the group order of the curve '${curve.name}'!`);

        return this.d;

    }


    /**
     * The private key material a signature algorithm is handed: one value for
     * EC2, OKP and AKP keys, and the eight parameters of RFC 8230 Section 4
     * for an RSA key.
     *
     * Two shapes rather than one, because an RSA signature needs the modulus
     * and the CRT parameters beside the private exponent — a scalar handed to
     * it would be a key only in the sense that it is a number.
     */
    public signingKey(algorithm = this.algorithm): Uint8Array | RsaPrivateKey {
        this.requireOperation(CoseKeyOperation.Sign);
        if (algorithm !== null) {
            if (!algorithm.signing)
                throw new CoseError(`'${algorithm.name}' is not a signature algorithm!`);
            this.requireAlgorithm(algorithm);
        }
        return this.keyType === KEY_TYPE_RSA
                   ? rsaPrivateKeyOf(this)
                   : this.privateKeyBytes();
    }


    /** The public key material a verification is handed, in the same two shapes. */
    public verificationKey(algorithm = this.algorithm): Uint8Array | RsaPublicKey {
        this.requireOperation(CoseKeyOperation.Verify);
        if (algorithm !== null) {
            if (!algorithm.signing)
                throw new CoseError(`'${algorithm.name}' is not a signature algorithm!`);
            this.requireAlgorithm(algorithm);
        }

        if (this.keyType !== KEY_TYPE_RSA)
            return this.publicKeyBytes();

        if (this.n === null || this.e === null)
            throw new CoseError('A COSE key of key type RSA verifies with its modulus n and its public exponent e [RFC 8230, Section 4]!');

        return { n: this.n, e: this.e };

    }


    /**
     * The input of the COSE Key Thumbprint [RFC 9679, Section 3]: the required
     * parameters of this key, and nothing else, in deterministic encoding.
     *
     * Leaving out the optional parameters is what makes the thumbprint an
     * identity rather than a checksum — the public and the private half of one
     * key pair produce the same value, and adding a key identifier does not
     * change it.
     *
     * An AKP key is the exception that proves the rule: its algorithm *is*
     * required [RFC 9964], because an ML-DSA public key does not say which
     * parameter set produced it, and two keys of different strengths must not
     * be able to share an identity.
     */
    public thumbprintInput(): Uint8Array {

        if (this.keyType === KEY_TYPE_EC2) {

            if (this.curveId === null || this.x === null || this.y === null)
                throw new CoseError('The thumbprint of a COSE key of key type EC2 needs its curve and both of its coordinates!');

            return encode(cbor.map([
                [cbor.int(KeyLabel.keyType), cbor.int(this.keyType)],
                [cbor.int(KeyLabel.curve),   cbor.int(this.curveId)],
                [cbor.int(KeyLabel.x),       cbor.bytes(this.x)],
                [cbor.int(KeyLabel.y),       cbor.bytes(this.y)],
            ]), DETERMINISTIC);

        }

        if (this.keyType === KEY_TYPE_OKP) {

            if (this.curveId === null || this.x === null)
                throw new CoseError('The thumbprint of a COSE key of key type OKP needs its curve and its public key!');

            return encode(cbor.map([
                [cbor.int(KeyLabel.keyType), cbor.int(this.keyType)],
                [cbor.int(KeyLabel.curve),   cbor.int(this.curveId)],
                [cbor.int(KeyLabel.x),       cbor.bytes(this.x)],
            ]), DETERMINISTIC);

        }

        if (this.keyType === KEY_TYPE_AKP) {

            if (this.algorithm === null || this.pub === null)
                throw new CoseError('The thumbprint of a COSE key of key type AKP needs its algorithm and its public key!');

            return encode(cbor.map([
                [cbor.int(KeyLabel.keyType),   cbor.int(this.keyType)],
                [cbor.int(KeyLabel.algorithm), algorithmToCbor(this.algorithm)],
                [cbor.int(KeyLabel.pub),       cbor.bytes(this.pub)],
            ]), DETERMINISTIC);

        }

        if (this.keyType === KEY_TYPE_RSA) {

            if (this.n === null || this.e === null)
                throw new CoseError('The thumbprint of a COSE key of key type RSA needs its modulus and its public exponent!');

            return encode(cbor.map([
                [cbor.int(KeyLabel.keyType), cbor.int(this.keyType)],
                [cbor.int(KeyLabel.n),       cbor.bytes(this.n)],
                [cbor.int(KeyLabel.e),       cbor.bytes(this.e)],
            ]), DETERMINISTIC);

        }

        if (this.keyType === KEY_TYPE_SYMMETRIC) {

            if (this.k === null)
                throw new CoseError('The thumbprint of a COSE key of key type Symmetric needs its key value!');

            // RFC 9679 Section 4.4 defines this, and Section 7 immediately
            // warns about it: the thumbprint of a symmetric key is a hash of
            // the secret, so a low-entropy one can simply be looked up in a
            // precomputed table. It is a usable identifier for a randomly
            // chosen key of at least 128 bits and MUST NOT be used for
            // passwords or anything like them.
            return encode(cbor.map([
                [cbor.int(KeyLabel.keyType), cbor.int(this.keyType)],
                [cbor.int(KeyLabel.k),       cbor.bytes(this.k)],
            ]), DETERMINISTIC);

        }

        throw new CoseError(`The thumbprint of a COSE key of key type ${String(this.keyType)} is not implemented!`);

    }


    /** The COSE Key Thumbprint [RFC 9679], untruncated. */
    public thumbprint(hash: DigestAlgorithm = 'sha256'): Uint8Array {
        return digest(hash, this.thumbprintInput());
    }


    /**
     * The leading bytes of the thumbprint, for use as a key identifier.
     *
     * Two properties make this worth preferring over a self-chosen prefix.
     * Everyone holding the public key can recompute it, so no registry is
     * needed beyond an agreement on its length. And because the thumbprint
     * covers the curve — or, for an algorithm key pair, the algorithm — a
     * signer who changes strength necessarily has a different key and
     * therefore a different identifier: a downgrade under an unchanged
     * identity is not expressible.
     */
    public thumbprintKeyIdentifier(length             = 8,
                                   hash:   DigestAlgorithm    = 'sha256'): Uint8Array {

        const value = this.thumbprint(hash);

        if (length < 1 || length > value.length)
            throw new CoseError(`A thumbprint key identifier must be between 1 and ${String(value.length)} bytes long, but ${String(length)} bytes were asked for!`);

        return value.slice(0, length);

    }


    /** A copy of this key whose key identifier is its own thumbprint. */
    public withThumbprintKeyIdentifier(length          = 8,
                                       hash:   DigestAlgorithm = 'sha256'): CoseKey {
        return this.copy({ keyIdentifier: this.thumbprintKeyIdentifier(length, hash) });
    }

}


/** Whether a key can have the empty public key_ops of ECDH. */
function hasAgreementCurve(fields: CoseKeyFields): boolean {
    const curve = fields.curveId === null ? null : curveById(fields.curveId);
    return curve !== null && fields.keyType === curve.keyType && isEcdhCurve(curve);
}
