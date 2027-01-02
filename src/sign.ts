/*
 * Copyright (c) 2026-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.TS>
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * A COSE_Sign message [RFC 9052, Section 4.1]: one payload, several signers,
 * tagged with CBOR tag 98.
 *
 * <code>
 * COSE_Sign = [
 *     protected   : bstr .cbor header_map,
 *     unprotected : header_map,
 *     payload     : bstr / nil,
 *     signatures  : [ + COSE_Signature ]
 * ]
 * </code>
 *
 * The signatures are independent: each covers the body, its own header bucket
 * and the payload, but never another signature. Adding one therefore leaves
 * the existing ones byte-for-byte valid, and the second party never needs the
 * first party's key.
 *
 * Which of the two mechanisms to reach for is decided by one question: does
 * the party have something of its own to say? Several parties asserting *the
 * same* payload is this. A party that vouches for somebody else's signature
 * without adding a claim wants the countersignature of RFC 9338, which lives
 * on COSE_Sign1. A party with metadata of its own signs a new payload that
 * nests the old message.
 *
 * Its Sig_structure has **five** elements rather than four, with the protected
 * bucket of the individual signature between the body and the external data.
 */

import { checkLimit, readCose, resolveLimits, type CoseParseLimits } from './limits.ts';
import { bodyOf, freezeRecord } from './snapshot.ts';
import { signWith }                          from './algorithm.ts';
import type { CoseAlgorithm }                from './algorithm.ts';
import { bytesEqual, cbor,
         encode, NO_BYTES }                  from './cbor.ts';
import type { CborValue }                    from './cbor.ts';
import { CoseError, notVerified, VERIFIED }  from './errors.ts';
import type { Verification }                 from './errors.ts';
import { canonicalizePayload }               from './payload.ts';
import { CoseHeaders,
         verifyCriticalHeaderParameters }    from './headers.ts';
import { KEY_TYPE_SYMMETRIC, type CoseKey }  from './key.ts';
import { resolveAlgorithm, resolvePayload }  from './resolve.ts';
import { CoseSignature }                     from './signature.ts';
import { HeaderLabel, label }                from './labels.ts';
import { verifyCertifiedSigner,
         verifySignature }                   from './sign1.ts';
import type { CertificateChainVerification,
              CertificateChainVerifyOptions,
              Sign1Options, VerifyOptions }  from './sign1.ts';
import type { CoseCertificateChain }         from './x5chain.ts';
import type { X509Certificate }              from './x509.ts';


/** The CBOR tag of a COSE_Sign message. */
export const COSE_SIGN_TAG = 98;

/** The context string of a COSE_Sign signature [RFC 9052, Section 4.4]. */
export const SIGNATURE_CONTEXT = 'Signature';


/** What one of several signers may choose beyond the payload and the key. */
export interface SignerOptions extends Sign1Options {

    /**
     * The certificates of this signer, end-entity first. They travel as
     * `x5chain` in the protected bucket of its signature, where nobody can
     * exchange them. The chain is written as given: whether it is valid and
     * certifies the signing key is for the verifier to find out.
     */
    readonly certificateChain?: CoseCertificateChain | null;

}


/** Verification settings shared by all signers, with optional per-signature AAD. */
export interface MultiVerifyOptions extends VerifyOptions {
    /** Maximum signatures times supplied keys, checked before any cryptographic work. Default 4096. */
    readonly maxVerificationPairs?: number;
    /** Overrides externalAad for each signature. The index follows wire order. */
    readonly externalAadForSignature?: (signature: CoseSignature, index: number) => Uint8Array | null;
}


/** Outcomes in wire order and caller key order. Contains no key material. */
export interface SignatureVerification {
    readonly signatureIndex: number;
    readonly results: readonly (Verification & { readonly keyIndex: number })[];
}


export class CoseSign {

    /** The serialized protected bucket of the body, exactly as signed. */
    public readonly protectedHeaderBytes:  Uint8Array;

    /** The protected header parameters of the body, which every signature covers. */
    public readonly protectedHeader:       CoseHeaders;

    /** The unprotected header parameters of the body, which none of them covers. */
    public readonly unprotectedHeader:     CoseHeaders;

    /** The signed payload, or null when it is detached. */
    public readonly payload:               Uint8Array | null;

    /** The signatures, in the order they travel. */
    public readonly signatures:            readonly CoseSignature[];

    /** Whether this message is wrapped within CBOR tag 98. */
    public readonly isTagged:              boolean;


    public constructor(protectedHeaderBytes: Uint8Array,
                       unprotectedHeader:    CoseHeaders | null,
                       payload:              Uint8Array | null,
                       signatures:           readonly CoseSignature[],
                       isTagged              = true) {

        if (signatures.length === 0)
            throw new CoseError('A COSE_Sign message must carry at least one signature!');

        this.protectedHeaderBytes  = protectedHeaderBytes;
        this.protectedHeader       = CoseHeaders.parseProtected(protectedHeaderBytes);
        this.unprotectedHeader     = unprotectedHeader ?? CoseHeaders.empty;
        this.payload               = payload;
        this.signatures            = Object.freeze([...signatures]);
        this.isTagged              = isTagged;
        freezeRecord(this);

    }


    /** Whether the payload is detached. */
    public get isDetached(): boolean {
        return bodyOf(this) === null;
    }


    /**
     * The encoded Sig_structure of one signature of a COSE_Sign message
     * [RFC 9052, Section 4.4]:
     *
     * <code>
     * Sig_structure = [
     *     context        : "Signature",
     *     body_protected : empty_or_serialized_map,
     *     sign_protected : empty_or_serialized_map,
     *     external_aad   : bstr,
     *     payload        : bstr
     * ]
     * </code>
     */
    public static toBeSigned(bodyProtectedHeaderBytes:      Uint8Array,
                             signatureProtectedHeaderBytes: Uint8Array,
                             payload:                       Uint8Array,
                             externalAad:                   Uint8Array | null = null): Uint8Array {

        return encode(cbor.array([
            cbor.text(SIGNATURE_CONTEXT),
            cbor.bytes(bodyProtectedHeaderBytes),
            cbor.bytes(signatureProtectedHeaderBytes),
            cbor.bytes(externalAad ?? NO_BYTES),
            cbor.bytes(payload),
        ]));

    }


    /** The encoded Sig_structure of one signature of this message. */
    public toBeSigned(signature: CoseSignature,
                      options: { externalAad?:     Uint8Array | null;
                                 detachedPayload?: Uint8Array | null } = {}): Uint8Array {

        const payload = resolvePayload(bodyOf(this),
                                       options.detachedPayload ?? null,
                                       'this COSE_Sign message');

        if (!payload.ok)
            throw new CoseError(payload.reason);

        return CoseSign.toBeSigned(this.protectedHeaderBytes,
                                   signature.protectedHeaderBytes,
                                   payload.value,
                                   options.externalAad ?? null);

    }


    /**
     * Sign a payload, producing a message with one signature.
     *
     * The body's protected bucket stays empty: what a signer has to say about
     * its own signature — its algorithm, its key identifier — belongs to that
     * signature rather than to the body every other signer shares.
     */
    public static sign(payload: Uint8Array,
                       key:     CoseKey,
                       options: SignerOptions = {}): CoseSign {

        const signed = options.canonicalizePayload === false
                           ? payload
                           : canonicalizePayload(payload);

        // A detached payload is the caller's to transmit, and every further
        // signer added later signs those very same bytes. Rewriting them here
        // would sign a spelling nobody else has.
        if (options.detachPayload === true && !bytesEqual(signed, payload))
            throw new CoseError('The payload of this COSE_Sign message is detached, so canonicalizing it here would sign bytes that nobody holds: canonicalize the payload yourself (canonicalizePayload), sign and transmit those, or pass canonicalizePayload: false to sign the payload exactly as it is!');

        return new CoseSign(NO_BYTES,
                            CoseHeaders.empty,
                            options.detachPayload === true ? null : signed,
                            [signatureOver(NO_BYTES, signed, key, options)],
                            options.tagged ?? true);

    }


    /**
     * Return a copy of this message with one more signature.
     *
     * The existing signatures are untouched and stay valid, because no
     * signature ever covers another.
     */
    public addSignature(key: CoseKey,
                        options: SignerOptions & {
                            detachedPayload?: Uint8Array | null } = {}): CoseSign {

        const payload = resolvePayload(bodyOf(this),
                                       options.detachedPayload ?? null,
                                       'this COSE_Sign message');

        if (!payload.ok)
            throw new CoseError(payload.reason);

        return new CoseSign(this.protectedHeaderBytes,
                            this.unprotectedHeader,
                            this.payload,
                            [...this.signatures,
                             signatureOver(this.protectedHeaderBytes, payload.value, key, options)],
                            this.isTagged);

    }


    /** Verify one signature of this message. */
    public verify(signature: CoseSignature,
                  key:       CoseKey,
                  options:   VerifyOptions = {}): Verification {

        if (!this.signatures.includes(signature))
            return notVerified('The given signature is not one of the signatures of this COSE_Sign message!');

        return this.verifierFor(signature, options)(key);

    }


    /**
     * Verify one signature of this message against the certificate chain that
     * signature carries: the chain is walked to one of the given trust anchors,
     * and the signature has to verify with the key of its end-entity certificate.
     *
     * Every signer brings its own chain. One that travels in the header of the
     * message body names no signer and is not looked at.
     *
     * A success vouches for this one signature. To count signers, collect the
     * keys certified this way and pass them to {@link verifyThreshold} or
     * {@link verifyAll}, which count every key once.
     */
    public verifyWithCertificateChain(signature:    CoseSignature,
                                      trustAnchors: readonly X509Certificate[],
                                      options:      CertificateChainVerifyOptions = {}): CertificateChainVerification {

        if (!this.signatures.includes(signature))
            return notVerified('The given signature is not one of the signatures of this COSE_Sign message!');

        return verifyCertifiedSigner(signature, trustAnchors, options, 'This signature of a COSE_Sign message',
                                     (key, understood) =>
                                         this.verifierFor(signature, options, signature.signature, understood)(key));

    }


    /**
     * Prepare the common checks once and encode Sig_structure at most once per
     * signature. Header parameters understood on behalf of the signature alone
     * do not satisfy a `crit` of the body.
     */
    private verifierFor(signature: CoseSignature, options: VerifyOptions,
                        bytes = signature.signature,
                        understood = options.alsoUnderstood ?? []): (key: CoseKey) => Verification {

        const bodyCritical = verifyCriticalHeaderParameters(this.protectedHeader,
                                                            this.unprotectedHeader,
                                                            options.alsoUnderstood ?? []);

        if (!bodyCritical.verified)
            return () => bodyCritical;

        const signatureCritical = verifyCriticalHeaderParameters(signature.protectedHeader,
                                                                 signature.unprotectedHeader,
                                                                 understood);

        if (!signatureCritical.verified)
            return () => signatureCritical;

        const payload = resolvePayload(bodyOf(this),
                                       options.detachedPayload ?? null,
                                       'this COSE_Sign message');

        if (!payload.ok)
            return () => notVerified(payload.reason);

        let signed: Uint8Array | undefined;
        return key => {
            const algorithm = resolveAlgorithm(signature.protectedHeader,
                                               signature.unprotectedHeader,
                                               options.expectedAlgorithm ?? key.algorithm,
                                               'This signature of a COSE_Sign message');

            if (!algorithm.ok)
                return notVerified(algorithm.reason);

            signed ??= CoseSign.toBeSigned(this.protectedHeaderBytes,
                                           signature.protectedHeaderBytes,
                                           payload.value,
                                           options.externalAad ?? null);
            return verifySignature(algorithm.value, key, signed, bytes);
        };

    }


    /**
     * The first signature this key verifies, or null.
     *
     * Signatures are tried in wire order. A signature that states its
     * algorithm in the unprotected bucket only still needs an expected
     * algorithm to be accepted, here as everywhere else — which the key
     * supplies when it carries one, and otherwise nobody does.
     */
    public verifyAny(key:     CoseKey,
                     options: VerifyOptions = {}): CoseSignature | null {

        for (const signature of this.signatures) {
            if (this.verify(signature, key, options).verified)
                return signature;
        }

        return null;

    }


    private checkPairs(keys: readonly CoseKey[], options: MultiVerifyOptions): string | null {
        const maximum = options.maxVerificationPairs ?? 4096;
        if (!Number.isSafeInteger(maximum) || maximum < 0)
            return 'maxVerificationPairs must be a non-negative safe integer!';
        return this.signatures.length * keys.length > maximum
            ? 'The number of signature and key pairs exceeds maxVerificationPairs!'
            : null;
    }


    private signerOptions(signature: CoseSignature, index: number, options: MultiVerifyOptions): VerifyOptions {
        return options.externalAadForSignature === undefined
            ? options
            : { ...options, externalAad: options.externalAadForSignature(signature, index) };
    }


    /**
     * Check every signature against every supplied key. Aliases retain their
     * own results. Use verifyThreshold to count distinct signers.
     * Throws CoseError if the requested matrix exceeds maxVerificationPairs.
     */
    public verifySignatures(keys: readonly CoseKey[], options: MultiVerifyOptions = {}): readonly SignatureVerification[] {
        const error = this.checkPairs(keys, options);
        if (error !== null)
            throw new CoseError(error);

        return this.signatures.map((signature, signatureIndex) => {
            const verify = this.verifierFor(signature, this.signerOptions(signature, signatureIndex, options));
            return {
                signatureIndex,
                results: keys.map((key, keyIndex) => ({ keyIndex, ...verify(key) })),
            };
        });
    }


    /**
     * Require exactly one valid signature per expected public key, in any order.
     * Missing, extra or repeated signers fail this check.
     */
    public verifyAll(keys: readonly CoseKey[], options: MultiVerifyOptions = {}): Verification {

        if (keys.length !== this.signatures.length)
            return notVerified('Expected exactly one signature per supplied key!');

        return this.verifyThreshold(keys, keys.length, options);

    }


    /**
     * Require at least threshold distinct public keys to verify distinct signatures.
     * Extra signatures may fail. Neither the order nor a kid establishes identity.
     */
    public verifyThreshold(keys: readonly CoseKey[], threshold: number,
                           options: MultiVerifyOptions = {}): Verification {

        if (!Number.isSafeInteger(threshold) || threshold < 1)
            return notVerified('The signature threshold must be a positive integer!');

        if (threshold > keys.length || threshold > this.signatures.length)
            return notVerified('The signature threshold exceeds the available keys or signatures!');

        const error = this.checkPairs(keys, options);
        if (error !== null)
            return notVerified(error);

        // Keep the supplied policy on each key, including aliases with different
        // algorithm or key_ops restrictions. Count their public material only once.
        const candidates = new Map<string, CoseKey[]>();
        for (const key of keys) {
            if (key.keyType === KEY_TYPE_SYMMETRIC)
                continue;
            try {
                const id = cbor.bytesToHex(key.thumbprint());
                const aliases = candidates.get(id);
                if (aliases === undefined)
                    candidates.set(id, [key]);
                else
                    aliases.push(key);
            }
            catch (error) {
                if (!(error instanceof CoseError))
                    throw error;
                // A key without a usable public thumbprint cannot count.
            }
        }

        if (threshold > candidates.size)
            return notVerified('Too few distinct public keys for the signature threshold!');

        const counted = new Set<string>();
        const signatures = new Set<string>();
        for (const [index, signature] of this.signatures.entries()) {
            const bytes = signature.signature;
            const fingerprint = cbor.bytesToHex(bytes);
            if (signatures.has(fingerprint))
                continue;

            const verify = this.verifierFor(signature, this.signerOptions(signature, index, options), bytes);
            for (const [id, aliases] of candidates) {
                if (counted.has(id) || !aliases.some(key => verify(key).verified))
                    continue;

                counted.add(id);
                signatures.add(fingerprint);
                if (counted.size === threshold)
                    return VERIFIED;
                break;
            }
        }

        return notVerified(`Only ${String(counted.size)} distinct signers verified, need ${String(threshold)}!`);

    }


    /** Parse a COSE_Sign message, tagged or untagged. */
    public static parse(input: Uint8Array | CborValue, options?: CoseParseLimits): CoseSign {

        const limits = resolveLimits(options);
        const value = readCose(input, limits);

        let isTagged = false;
        let message  = value;

        if (message.type === 'tag') {

            if (message.tag !== BigInt(COSE_SIGN_TAG))
                throw new CoseError(`A COSE_Sign message must be tagged with CBOR tag ${String(COSE_SIGN_TAG)}, but was tagged with CBOR tag ${String(message.tag)}!`);

            isTagged = true;
            message  = message.value;

        }

        if (message.type !== 'array')
            throw new CoseError(`A COSE_Sign message must be a CBOR array, but was a CBOR ${message.type}!`);

        if (message.items.length !== 4)
            throw new CoseError(`A COSE_Sign message must be a CBOR array of 4 elements, but had ${String(message.items.length)} element(s)!`);

        const [protectedBytes, unprotected, payload, signatures] = message.items;

        if (protectedBytes?.type !== 'bytes')
            throw new CoseError('The protected header bucket of a COSE_Sign message must be a byte string!');

        if (unprotected === undefined)
            throw new CoseError('A COSE_Sign message must carry an unprotected header bucket!');

        if (payload === undefined || (payload.type !== 'null' && payload.type !== 'bytes'))
            throw new CoseError('The payload of a COSE_Sign message must be a byte string, or null when it is detached!');

        if (signatures?.type !== 'array')
            throw new CoseError('The signatures of a COSE_Sign message must be a CBOR array!');

        checkLimit(signatures.items.length, limits.maxSignatures, 'signature count');
        return new CoseSign(protectedBytes.value,
                            CoseHeaders.parse(unprotected),
                            payload.type === 'bytes' ? payload.value : null,
                            signatures.items.map(each => CoseSignature.parse(each)),
                            isTagged);

    }


    /** A CBOR representation of this message. */
    public toCbor(): CborValue {
        return this.#asCbor(this.payload);
    }

    #asCbor(payload: Uint8Array | null): CborValue {
        const message = cbor.array([
            cbor.bytes(this.protectedHeaderBytes),
            this.unprotectedHeader.toCbor(),
            payload !== null ? cbor.bytes(payload) : cbor.nullValue,
            cbor.array(this.signatures.map(each => each.toCbor())),
        ]);

        return this.isTagged ? cbor.tag(COSE_SIGN_TAG, message) : message;

    }


    /** The CBOR encoding of this message. */
    public toBytes(): Uint8Array {
        return encode(this.#asCbor(bodyOf(this)));
    }

}


/** Sign one signature slot of a COSE_Sign message. */
function signatureOver(bodyProtectedHeaderBytes: Uint8Array,
                       payload:                  Uint8Array,
                       key:                      CoseKey,
                       options:                  SignerOptions): CoseSignature {

    const algorithm: CoseAlgorithm | null = key.algorithm;

    if (algorithm === null)
        throw new CoseError('The COSE key does not name the signature algorithm to use!');

    const keyIdentifier = options.keyIdentifier === undefined
                              ? key.keyIdentifier
                              : options.keyIdentifier;

    const chain = options.certificateChain ?? null;

    const named = CoseHeaders.create(algorithm);

    const protectedBytes = (chain === null
                                ? named
                                : named.set(label(HeaderLabel.x5Chain), chain.toCbor())).toProtectedBytes();

    const signature = signWith(algorithm,
                               key.curve,
                               CoseSign.toBeSigned(bodyProtectedHeaderBytes,
                                                   protectedBytes,
                                                   payload,
                                                   options.externalAad ?? null),
                               key.signingKey(algorithm),
                               options.salt ?? null);

    return new CoseSignature(protectedBytes,
                             keyIdentifier !== null
                                 ? CoseHeaders.create(null, keyIdentifier)
                                 : CoseHeaders.empty,
                             signature);

}
