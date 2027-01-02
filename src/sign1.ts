/*
 * Copyright (c) 2026-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.TS>
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * A COSE_Sign1 message [RFC 9052, Section 4.2]: a payload signed by a single
 * signer, tagged with CBOR tag 18.
 *
 * <code>
 * COSE_Sign1 = [
 *     protected   : bstr .cbor header_map,   ; covered by the signature
 *     unprotected : header_map,              ; NOT covered by the signature
 *     payload     : bstr / nil,              ; nil = detached
 *     signature   : bstr
 * ]
 * </code>
 *
 * What is actually signed is never the message, but the Sig_structure
 * `["Signature1", protected, external_aad, payload]` [RFC 9052, Section 4.4].
 * The CBOR tag is therefore *not* covered by the signature, and the same
 * message with and without tag 18 carries the very same signature bytes.
 *
 * The serialized protected bucket is kept verbatim, because a re-serialization
 * differing in a single byte — a non-preferred integer head, a different map
 * order — would invalidate every signature made over the original bytes.
 */

import { checkLimit, readCose, resolveLimits, type CoseParseLimits } from './limits.ts';
import { bodyOf, freezeRecord } from './snapshot.ts';
import { signWith, verifyWith }              from './algorithm.ts';
import type { RsaPublicKey }                from './rsa.ts';
import type { CoseAlgorithm }                from './algorithm.ts';
import { bytesEqual, cbor, encode,
         NO_BYTES }                          from './cbor.ts';
import type { CborValue }                    from './cbor.ts';
import { CoseError, notVerified, VERIFIED }  from './errors.ts';
import type { NotVerified, Verification }    from './errors.ts';
import { CoseHeaders,
         verifyCriticalHeaderParameters }    from './headers.ts';
import type { CoseKey }                      from './key.ts';
import { HeaderLabel, label }                from './labels.ts';
import { canonicalizePayload }               from './payload.ts';
import { resolveAlgorithm, resolvePayload }  from './resolve.ts';
import { CoseSignature }                     from './signature.ts';
import { checkChainLength, CoseCertificateChain,
         CoseCertificateHash, x5chainOf,
         x5tOf }                             from './x5chain.ts';
import type { ChainValidationOptions }       from './x5chain.ts';
import type { X509Certificate }              from './x509.ts';


/** The CBOR tag of a COSE_Sign1 message. */
export const COSE_SIGN1_TAG = 18;

/** The context string of a COSE_Sign1 signature [RFC 9052, Section 4.4]. */
export const SIGNATURE_CONTEXT = 'Signature1';

/**
 * The context string of a countersignature that also covers the signature it
 * countersigns [RFC 9338, Section 3.3].
 */
export const COUNTERSIGNATURE_CONTEXT = 'CounterSignatureV2';

/**
 * The context string of the countersignature of RFC 8152 (header parameter
 * 7), which RFC 9338 deprecated: it covers the payload but not the signature
 * it countersigns [RFC 8152, Section 4.4].
 */
export const RFC8152_COUNTERSIGNATURE_CONTEXT = 'CounterSignature';


/** What a signer may choose beyond the payload and the key. */
export interface Sign1Options {

    /** A key identifier for the unprotected bucket, defaulting to the key's own. */
    readonly keyIdentifier?:  Uint8Array | null;

    /** Data signed along with the payload without travelling in the message. */
    readonly externalAad?:    Uint8Array | null;

    /** Whether to omit the payload from the message. */
    readonly detachPayload?:  boolean;

    /** Whether to wrap the message within CBOR tag 18. Defaults to true. */
    readonly tagged?:         boolean;

    /**
     * Whether to rewrite a CBOR payload in the deterministic encoding of
     * RFC 8949 Section 4.2.1 before signing it, so that a receiver who parses
     * and re-serializes the record arrives at the very bytes the signature
     * covers. Defaults to true. A payload that is not CBOR is signed as it is.
     */
    readonly canonicalizePayload?:  boolean;

    /**
     * The salt of an RSASSA-PSS signature, as wide as the algorithm's hash
     * [RFC 8230, Section 2]. Ignored by every other algorithm.
     *
     * It defaults to zeroes, because this package draws no randomness of its
     * own anywhere — `rsa.ts` has the argument for why a fixed PSS salt costs
     * nothing, and a caller who wants a random one passes it here.
     */
    readonly salt?:                 Uint8Array | null;

}


/** What a verifier may have to supply. */
export interface VerifyOptions {

    /** The data that was signed along with the payload. */
    readonly externalAad?:        Uint8Array | null;

    /** The payload, when the message carries a detached one. */
    readonly detachedPayload?:    Uint8Array | null;

    /**
     * The algorithm the caller expects, required whenever the message states
     * its algorithm within the unprotected bucket only.
     */
    readonly expectedAlgorithm?:  CoseAlgorithm | null;

    /**
     * Header parameters the caller processes itself, and which a `crit`
     * header parameter may therefore demand.
     */
    readonly alsoUnderstood?:     readonly CborValue[];

}


/** What a verifier working from a certificate chain may supply beyond that. */
export type CertificateChainVerifyOptions = VerifyOptions & ChainValidationOptions & {

    /**
     * Refuse a signer whose protected header holds neither the `x5chain` nor
     * an `x5t`. Default false.
     *
     * RFC 9360, Section 2 requires the end-entity certificate to be integrity
     * protected. Without that, somebody on the path can replace it with
     * another certificate for the same key, issued to another name by a CA that
     * does not ask for proof of possession. The default accepts such a message
     * because the certificate may be protected through `externalAad` instead,
     * which only the application knows.
     */
    readonly requireProtectedCertificate?: boolean;

};


/**
 * The outcome of verifying against a certificate chain.
 *
 * A success names the certificate whose key verified, because "it verified" is
 * only half of what the caller asked: the other half is *who*, and a chain
 * exists precisely to answer that.
 */
export type CertificateChainVerification =
    | { readonly verified: true; readonly signer: X509Certificate }
    | NotVerified;


export class CoseSign1 {

    /**
     * The serialized protected bucket, exactly as signed and as received: a
     * zero-length byte string when there are no protected header parameters.
     */
    public readonly protectedHeaderBytes:  Uint8Array;

    /** The protected header parameters, which the signature covers. */
    public readonly protectedHeader:       CoseHeaders;

    /**
     * The unprotected header parameters, which the signature does not cover
     * and which therefore must not be trusted after a successful verification.
     */
    public readonly unprotectedHeader:     CoseHeaders;

    /** The signed payload, or null when it is detached. */
    public readonly payload:               Uint8Array | null;

    /** The signature: `r ‖ s`, each half zero-padded, never DER. */
    public readonly signature:             Uint8Array;

    /**
     * Whether the message carries CBOR tag 18. Serialization preserves tag
     * presence and uses its shortest encoding. The tag is outside the signature.
     */
    public readonly isTagged:              boolean;


    public constructor(protectedHeaderBytes: Uint8Array,
                       unprotectedHeader:    CoseHeaders | null,
                       payload:              Uint8Array | null,
                       signature:            Uint8Array,
                       isTagged              = true) {

        this.protectedHeaderBytes  = protectedHeaderBytes;
        this.protectedHeader       = CoseHeaders.parseProtected(protectedHeaderBytes);
        this.unprotectedHeader     = unprotectedHeader ?? CoseHeaders.empty;
        this.payload               = payload;
        this.signature             = signature;
        this.isTagged              = isTagged;
        freezeRecord(this);

    }


    /** Whether the payload is detached. */
    public get isDetached(): boolean {
        return bodyOf(this) === null;
    }

    /**
     * The signature algorithm, taken from the protected bucket and only
     * otherwise from the unprotected one.
     */
    public get algorithm(): CoseAlgorithm | null {
        return this.protectedHeader.algorithm ?? this.unprotectedHeader.algorithm;
    }

    /** The key identifier, protected bucket first. */
    public get keyIdentifier(): Uint8Array | null {
        return this.protectedHeader.keyIdentifier ?? this.unprotectedHeader.keyIdentifier;
    }


    // ---------------------------------------------------------------- signing

    /**
     * The encoded Sig_structure of a COSE_Sign1 message
     * [RFC 9052, Section 4.4], which is the byte string an ECDSA signer
     * actually signs:
     *
     * <code>
     * Sig_structure = [
     *     context      : "Signature1",
     *     protected    : empty_or_serialized_map,
     *     external_aad : bstr,
     *     payload      : bstr
     * ]
     * </code>
     *
     * This is public on purpose. Whenever the signing key does not live in
     * this process — a meter, a smart card, a hardware security module — this
     * is the input to hand over.
     */
    public static toBeSigned(protectedHeaderBytes: Uint8Array,
                             payload:              Uint8Array,
                             externalAad:          Uint8Array | null = null): Uint8Array {

        return encode(cbor.array([
            cbor.text(SIGNATURE_CONTEXT),
            cbor.bytes(protectedHeaderBytes),
            cbor.bytes(externalAad ?? NO_BYTES),
            cbor.bytes(payload),
        ]));

    }


    /** The encoded Sig_structure of this message. */
    public toBeSigned(options: { externalAad?:     Uint8Array | null;
                                 detachedPayload?: Uint8Array | null } = {}): Uint8Array {

        const payload = resolvePayload(bodyOf(this),
                                       options.detachedPayload ?? null,
                                       'this COSE_Sign1 message');

        if (!payload.ok)
            throw new CoseError(payload.reason);

        return CoseSign1.toBeSigned(this.protectedHeaderBytes,
                                    payload.value,
                                    options.externalAad ?? null);

    }


    /**
     * Sign a payload, placing the algorithm within the protected bucket and
     * the key identifier within the unprotected one — the layout of the
     * examples of RFC 9052 and of virtually every deployed COSE message.
     */
    public static sign(payload: Uint8Array,
                       key:     CoseKey,
                       options: Sign1Options = {}): CoseSign1 {

        const algorithm = key.algorithm;

        if (algorithm === null)
            throw new CoseError('The COSE key does not name the signature algorithm to use!');

        const keyIdentifier = options.keyIdentifier === undefined
                                  ? key.keyIdentifier
                                  : options.keyIdentifier;

        return CoseSign1.signWithHeaders(payload,
                                         key,
                                         CoseHeaders.create(algorithm),
                                         keyIdentifier !== null
                                             ? CoseHeaders.create(null, keyIdentifier)
                                             : CoseHeaders.empty,
                                         options);

    }


    /**
     * Sign a payload with the algorithm taken from the application context
     * rather than from the message: the protected bucket stays empty and only
     * the key identifier travels.
     *
     * This is the leanest signed COSE message there is, and for a protocol
     * that already agrees on its algorithm it is also the safest arrangement:
     * an algorithm that is not in the message cannot be tampered with on the
     * way, whereas one within the unprotected bucket can. The price is that
     * agility becomes a property of the profile rather than of the message.
     */
    public static signWithApplicationAlgorithm(payload: Uint8Array,
                                               key:     CoseKey,
                                               options: Sign1Options = {}): CoseSign1 {

        const algorithm = key.algorithm;

        if (algorithm === null)
            throw new CoseError('The COSE key does not name the signature algorithm to use!');

        const keyIdentifier = options.keyIdentifier === undefined
                                  ? key.keyIdentifier
                                  : options.keyIdentifier;

        return CoseSign1.signWithHeaders(payload,
                                         key,
                                         CoseHeaders.empty,
                                         keyIdentifier !== null
                                             ? CoseHeaders.create(null, keyIdentifier)
                                             : CoseHeaders.empty,
                                         options,
                                         algorithm);

    }


    /**
     * Sign a payload with full control over both header buckets.
     *
     * The signature algorithm is taken from the protected bucket, because an
     * algorithm that is not covered by the signature could be changed by
     * anyone on the way.
     */
    public static signWithHeaders(payload:               Uint8Array,
                                  key:                   CoseKey,
                                  protectedHeader:       CoseHeaders,
                                  unprotectedHeader:     CoseHeaders | null = null,
                                  options:               Sign1Options       = {},
                                  applicationAlgorithm:  CoseAlgorithm | null = null): CoseSign1 {

        const stated = protectedHeader.algorithm;

        if (applicationAlgorithm !== null && stated !== null && stated.id !== applicationAlgorithm.id)
            throw new CoseError(`The protected header bucket names the algorithm '${stated.name}', but the application context names '${applicationAlgorithm.name}'!`);

        const algorithm = stated ?? applicationAlgorithm;

        if (algorithm === null)
            throw new CoseError('Neither the protected header bucket nor the application context names the signature algorithm!');

        if (!protectedHeader.permitsAlgorithm(algorithm) || unprotectedHeader?.permitsAlgorithm(algorithm) === false)
            throw new CoseError('Conflicting or unsupported alg header!');

        const protectedBytes = protectedHeader.toProtectedBytes();

        const signed         = options.canonicalizePayload === false
                                   ? payload
                                   : canonicalizePayload(payload);

        // A detached payload is the caller's to transmit, so it is the
        // caller's bytes a verifier will be handed. Quietly signing a
        // different spelling of them would produce a message that can never
        // verify, and the only hint would be a failed check somewhere else.
        if (options.detachPayload === true && !bytesEqual(signed, payload))
            throw new CoseError('The payload of this COSE_Sign1 message is detached, so canonicalizing it here would sign bytes that nobody holds: canonicalize the payload yourself (canonicalizePayload), sign and transmit those, or pass canonicalizePayload: false to sign the payload exactly as it is!');

        const signature = signWith(algorithm,
                                   key.curve,
                                   CoseSign1.toBeSigned(protectedBytes, signed, options.externalAad ?? null),
                                   key.signingKey(algorithm),
                                   options.salt ?? null);

        return new CoseSign1(protectedBytes,
                             unprotectedHeader,
                             options.detachPayload === true ? null : signed,
                             signature,
                             options.tagged ?? true);

    }


    // ----------------------------------------------------------- verification

    /**
     * Verify the signature of this message.
     *
     * A failed verification is not an exception — it is the expected outcome
     * of checking untrusted data — so the reason travels in the result.
     */
    public verify(key: CoseKey, options: VerifyOptions = {}): Verification {

        const critical = verifyCriticalHeaderParameters(this.protectedHeader,
                                                        this.unprotectedHeader,
                                                        options.alsoUnderstood ?? []);

        if (!critical.verified)
            return critical;

        const algorithm = resolveAlgorithm(this.protectedHeader,
                                           this.unprotectedHeader,
                                           options.expectedAlgorithm ?? key.algorithm,
                                           'This COSE_Sign1 message');

        if (!algorithm.ok)
            return notVerified(algorithm.reason);

        const payload = resolvePayload(bodyOf(this),
                                       options.detachedPayload ?? null,
                                       'this COSE_Sign1 message');

        if (!payload.ok)
            return notVerified(payload.reason);

        return verifySignature(algorithm.value,
                               key,
                               CoseSign1.toBeSigned(this.protectedHeaderBytes,
                                                    payload.value,
                                                    options.externalAad ?? null),
                               this.signature);

    }


    // -------------------------------------------------- X.509 [RFC 9360]

    /**
     * The certificate chain of this message, from either header bucket.
     *
     * A chain that travels in a message is untrusted input, and reading one
     * says nothing at all about it — {@link verifyWithCertificateChain} has to
     * walk it to an anchor first. Throws when the parameter is present but is
     * not a `COSE_X509`, rather than pretending there is none.
     */
    public get certificateChain(): CoseCertificateChain | null {

        const value = x5chainOf(this.protectedHeader, this.unprotectedHeader);

        return value === null ? null : CoseCertificateChain.fromCbor(value);

    }


    /**
     * The certificate thumbprint of this message, from either header bucket.
     *
     * Throws when the parameter is present but is not a `COSE_CertHash`.
     */
    public get certificateThumbprint(): CoseCertificateHash | null {

        const value = x5tOf(this.protectedHeader, this.unprotectedHeader);

        return value === null ? null : CoseCertificateHash.fromCbor(value);

    }


    /**
     * Verify this message against a certificate chain rather than against a
     * public key somebody handed over: the chain travels within the message,
     * is walked to one of the given trust anchors, and the key of its
     * end-entity certificate is then the key the signature has to verify with.
     *
     * That last step is what turns a chain into an answer. A chain that
     * validates beautifully says nothing whatsoever about the message it
     * arrived with unless the key it ends in is the key that signed, so the
     * two are never checked apart from one another here.
     *
     * The X.509 header parameters become understood *by this call* rather than
     * by the library, which is why a `crit` demanding `x5chain` is accepted
     * here and refused by {@link verify}: whoever verifies with a bare public
     * key has not looked at any certificate and must not claim otherwise.
     */
    public verifyWithCertificateChain(trustAnchors: readonly X509Certificate[],
                                      options:      CertificateChainVerifyOptions = {}): CertificateChainVerification {

        return verifyCertifiedSigner(this, trustAnchors, options, 'This COSE_Sign1 message', (key, alsoUnderstood) =>
            this.verify(key, { ...options, alsoUnderstood }));

    }


    // ------------------------------------------------------- countersignatures

    /**
     * The countersignatures of this message [RFC 9338], which live in the
     * unprotected bucket under label 11.
     *
     * A message carrying one holds it bare; a message carrying several holds
     * an array of them. The two shapes are told apart by the kind of the first
     * element, because a bare countersignature starts with its protected
     * bucket, a byte string, whereas an array of them starts with an array.
     */
    public get countersignatures(): readonly CoseSignature[] {

        return this.countersignaturesAt(HeaderLabel.counterSignatureV2,
                                        'The countersignature header parameter must be a COSE_Countersignature or an array of them!');

    }


    /**
     * The countersignatures of RFC 8152 on this message, which live in the
     * unprotected bucket under label 7: a COSE_Signature, or an array of
     * them, in the same two shapes as label 11 [RFC 8152, Section 3.1].
     *
     * RFC 9338 deprecated this header parameter, because its signature covers
     * the payload and the body's protected bucket but *not* the signature it
     * countersigns. Such a countersignature therefore says "I signed the same
     * thing", and not "I vouch for that signature". It is read all the same,
     * because RFC 9052, Section 3.1 says it "must be understood by new
     * implementations, to remain compatible with senders that adhere to" RFC
     * 8152. This library does not write one: `addCountersignature` writes
     * version 2.
     *
     * Throws when the header parameter is present but not a countersignature,
     * rather than pretending there is none.
     */
    public get rfc8152Countersignatures(): readonly CoseSignature[] {

        return this.countersignaturesAt(HeaderLabel.counterSignature,
                                        'The RFC 8152 counter signature header parameter must be a COSE_Signature or an array of them!');

    }


    /**
     * The countersignatures within one header parameter of the unprotected
     * bucket. Labels 7 and 11 share their two shapes: a single one written
     * bare, several written as an array of them.
     */
    private countersignaturesAt(headerLabel: number, notAnArray: string): readonly CoseSignature[] {

        const value = this.unprotectedHeader.get(label(headerLabel));

        if (value === null)
            return [];

        if (value.type !== 'array')
            throw new CoseError(notAnArray);

        if (value.items.length > 0 && value.items[0]!.type === 'array')
            return value.items.map(each => CoseSignature.parse(each));

        return [CoseSignature.parse(value)];

    }


    /**
     * The encoded Countersign_structure [RFC 9338, Section 3.3].
     *
     * Six elements rather than four, and the difference is not cosmetic. It
     * names the body's protected bucket *and* the countersigner's, and its
     * last element carries the signature being countersigned — which is what
     * makes this "I vouch for that signature" rather than "I signed the same
     * thing". The countersignature of RFC 8152 covered the payload but not the
     * signature, so it never actually attested to having seen it.
     *
     * `other_fields` is an array holding the one signature, not a bare byte
     * string.
     */
    public static toBeCountersigned(bodyProtectedHeaderBytes:             Uint8Array,
                                    countersignatureProtectedHeaderBytes: Uint8Array,
                                    payload:                              Uint8Array,
                                    signature:                            Uint8Array,
                                    externalAad:                          Uint8Array | null = null): Uint8Array {

        return encode(cbor.array([
            cbor.text(COUNTERSIGNATURE_CONTEXT),
            cbor.bytes(bodyProtectedHeaderBytes),
            cbor.bytes(countersignatureProtectedHeaderBytes),
            cbor.bytes(externalAad ?? NO_BYTES),
            cbor.bytes(payload),
            cbor.array([cbor.bytes(signature)]),
        ]));

    }


    /**
     * The encoded Sig_structure of an RFC 8152 countersignature on a
     * COSE_Sign1 message [RFC 8152, Section 4.4]: the context
     * "CounterSignature", the body's protected bucket, the countersignature's
     * own, the external data and the payload.
     *
     * Five elements, and the signature being countersigned is not one of
     * them. That is the flaw RFC 9338 replaced it for.
     */
    public static toBeRfc8152Countersigned(bodyProtectedHeaderBytes:             Uint8Array,
                                           countersignatureProtectedHeaderBytes: Uint8Array,
                                           payload:                              Uint8Array,
                                           externalAad:                          Uint8Array | null = null): Uint8Array {

        return encode(cbor.array([
            cbor.text(RFC8152_COUNTERSIGNATURE_CONTEXT),
            cbor.bytes(bodyProtectedHeaderBytes),
            cbor.bytes(countersignatureProtectedHeaderBytes),
            cbor.bytes(externalAad ?? NO_BYTES),
            cbor.bytes(payload),
        ]));

    }


    /** The encoded Countersign_structure of one countersignature of this message. */
    public toBeCountersigned(countersignature: CoseSignature,
                             options: { externalAad?:     Uint8Array | null;
                                        detachedPayload?: Uint8Array | null } = {}): Uint8Array {

        const payload = resolvePayload(bodyOf(this),
                                       options.detachedPayload ?? null,
                                       'this COSE_Sign1 message');

        if (!payload.ok)
            throw new CoseError(payload.reason);

        return CoseSign1.toBeCountersigned(this.protectedHeaderBytes,
                                           countersignature.protectedHeaderBytes,
                                           payload.value,
                                           this.signature,
                                           options.externalAad ?? null);

    }


    /**
     * Return a copy of this message with one more countersignature.
     *
     * Countersignatures live in the unprotected bucket, which no signature
     * covers, so this leaves the body signature, the protected bucket and the
     * payload byte-identical: the message stays valid for everybody, including
     * readers that ignore label 11 entirely.
     */
    public addCountersignature(key: CoseKey,
                               options: Sign1Options & {
                                   detachedPayload?: Uint8Array | null } = {}): CoseSign1 {

        const algorithm = key.algorithm;

        if (algorithm === null)
            throw new CoseError('The COSE key does not name the signature algorithm to use!');

        const keyIdentifier = options.keyIdentifier === undefined
                                  ? key.keyIdentifier
                                  : options.keyIdentifier;

        const protectedBytes = CoseHeaders.create(algorithm).toProtectedBytes();

        const payload = resolvePayload(bodyOf(this),
                                       options.detachedPayload ?? null,
                                       'this COSE_Sign1 message');

        if (!payload.ok)
            throw new CoseError(payload.reason);

        const signature = signWith(algorithm,
                                   key.curve,
                                   CoseSign1.toBeCountersigned(this.protectedHeaderBytes,
                                                               protectedBytes,
                                                               payload.value,
                                                               this.signature,
                                                               options.externalAad ?? null),
                                   key.signingKey(algorithm),
                                   options.salt ?? null);

        const added = new CoseSignature(protectedBytes,
                                        keyIdentifier !== null
                                            ? CoseHeaders.create(null, keyIdentifier)
                                            : CoseHeaders.empty,
                                        signature);

        const all = [...this.countersignatures, added];

        return new CoseSign1(this.protectedHeaderBytes,
                             this.unprotectedHeader.set(
                                 label(HeaderLabel.counterSignatureV2),
                                 all.length === 1
                                     ? all[0]!.toCbor()
                                     : cbor.array(all.map(each => each.toCbor()))),
                             this.payload,
                             this.signature,
                             this.isTagged);

    }


    /**
     * Verify one countersignature of this message.
     *
     * This says nothing about whether the body signature itself is valid —
     * that is a separate question with a separate key, and answering both at
     * once would hide which of the two failed.
     */
    public verifyCountersignature(countersignature: CoseSignature,
                                  key:              CoseKey,
                                  options:          VerifyOptions = {}): Verification {

        return this.verifyAnyCountersignature(countersignature, key, options,
                                              payload => CoseSign1.toBeCountersigned(this.protectedHeaderBytes,
                                                                                     countersignature.protectedHeaderBytes,
                                                                                     payload,
                                                                                     this.signature,
                                                                                     options.externalAad ?? null));

    }


    /**
     * Verify one RFC 8152 countersignature of this message (label 7), over
     * the Sig_structure with the context "CounterSignature" [RFC 8152,
     * Section 4.4].
     *
     * Mind what a valid one says. Its signer signed this payload under this
     * message's protected bucket. It does *not* say that its signer saw the
     * body signature, which it does not cover: the body signature can be
     * replaced by another one and this countersignature still verifies. Nor
     * does it say whether the body signature is valid, which `verify`
     * answers.
     */
    public verifyRfc8152Countersignature(countersignature: CoseSignature,
                                         key:              CoseKey,
                                         options:          VerifyOptions = {}): Verification {

        return this.verifyAnyCountersignature(countersignature, key, options,
                                              payload => CoseSign1.toBeRfc8152Countersigned(this.protectedHeaderBytes,
                                                                                            countersignature.protectedHeaderBytes,
                                                                                            payload,
                                                                                            options.externalAad ?? null));

    }


    /**
     * What the two kinds of countersignature have in common: the `crit` of
     * the countersignature, the algorithm it states or the caller expects,
     * and the payload. They differ in the structure that was signed, which
     * `toBeSigned` builds from the payload.
     */
    private verifyAnyCountersignature(countersignature: CoseSignature,
                                      key:              CoseKey,
                                      options:          VerifyOptions,
                                      toBeSigned:       (payload: Uint8Array) => Uint8Array): Verification {

        const critical = verifyCriticalHeaderParameters(countersignature.protectedHeader,
                                                        countersignature.unprotectedHeader,
                                                        options.alsoUnderstood ?? []);

        if (!critical.verified)
            return critical;

        const algorithm = resolveAlgorithm(countersignature.protectedHeader,
                                           countersignature.unprotectedHeader,
                                           options.expectedAlgorithm ?? key.algorithm,
                                           'This countersignature');

        if (!algorithm.ok)
            return notVerified(algorithm.reason);

        const payload = resolvePayload(bodyOf(this),
                                       options.detachedPayload ?? null,
                                       'this COSE_Sign1 message');

        if (!payload.ok)
            return notVerified(payload.reason);

        return verifySignature(algorithm.value,
                               key,
                               toBeSigned(payload.value),
                               countersignature.signature);

    }


    // ------------------------------------------------------ reading & writing

    /**
     * Parse a COSE_Sign1 message.
     *
     * Both the tagged and the untagged form are accepted; which one it was is
     * remembered, as the CBOR tag is not covered by the signature but is part
     * of the bytes on the wire.
     */
    public static parse(input: Uint8Array | CborValue, options?: CoseParseLimits): CoseSign1 {

        const limits = resolveLimits(options);
        const value = readCose(input, limits);

        let isTagged = false;
        let message  = value;

        if (message.type === 'tag') {

            if (message.tag !== BigInt(COSE_SIGN1_TAG))
                throw new CoseError(`A COSE_Sign1 message must be tagged with CBOR tag ${String(COSE_SIGN1_TAG)}, but was tagged with CBOR tag ${String(message.tag)}!`);

            isTagged = true;
            message  = message.value;

        }

        if (message.type !== 'array')
            throw new CoseError(`A COSE_Sign1 message must be a CBOR array, but was a CBOR ${message.type}!`);

        if (message.items.length !== 4)
            throw new CoseError(`A COSE_Sign1 message must be a CBOR array of 4 elements, but had ${String(message.items.length)} element(s)!`);

        const [protectedBytes, unprotected, payload, signature] = message.items;

        if (protectedBytes?.type !== 'bytes')
            throw new CoseError('The protected header bucket of a COSE_Sign1 message must be a byte string!');

        if (unprotected === undefined)
            throw new CoseError('A COSE_Sign1 message must carry an unprotected header bucket!');

        if (payload === undefined || (payload.type !== 'null' && payload.type !== 'bytes'))
            throw new CoseError('The payload of a COSE_Sign1 message must be a byte string, or null when it is detached!');

        if (signature?.type !== 'bytes')
            throw new CoseError('The signature of a COSE_Sign1 message must be a byte string!');

        const headers = CoseHeaders.parse(unprotected);
        let count = 1;
        for (const id of [HeaderLabel.counterSignature, HeaderLabel.counterSignatureV2]) {
            const counter = headers.get(label(id));
            if (counter !== null)
                count += counter.type === 'array' && counter.items[0]?.type === 'array' ? counter.items.length : 1;
        }
        checkLimit(count, limits.maxSignatures, 'signature count');
        return new CoseSign1(protectedBytes.value,
                             headers,
                             payload.type === 'bytes' ? payload.value : null,
                             signature.value,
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
            cbor.bytes(this.signature),
        ]);

        return this.isTagged ? cbor.tag(COSE_SIGN1_TAG, message) : message;

    }


    /** The CBOR encoding of this message. */
    public toBytes(): Uint8Array {
        return encode(this.#asCbor(bodyOf(this)));
    }


    /**
     * A copy of this message without its payload, e.g. because the payload
     * travels elsewhere.
     *
     * The signature stays valid: it never covered the message, only the
     * Sig_structure.
     */
    public detach(): CoseSign1 {
        return new CoseSign1(this.protectedHeaderBytes, this.unprotectedHeader,
                             null, this.signature, this.isTagged);
    }


    /** A copy of this message carrying the given payload again. */
    public attach(payload: Uint8Array): CoseSign1 {

        const carried = bodyOf(this);
        if (carried !== null && !bytesEqual(carried, payload))
            throw new CoseError('This COSE_Sign1 message already carries a different payload!');

        return new CoseSign1(this.protectedHeaderBytes, this.unprotectedHeader,
                             payload, this.signature, this.isTagged);

    }

}


/**
 * The last step every verification shares: the arithmetic, and the two ways of
 * failing that are not a wrong signature.
 */
function verifySignature(algorithm:  CoseAlgorithm,
                         key:        CoseKey,
                         toBeSigned: Uint8Array,
                         signature:  Uint8Array): Verification {

    let publicKey: Uint8Array | RsaPublicKey;

    try {
        publicKey = key.verificationKey(algorithm);
    }
    catch (cause) {
        return notVerified(cause instanceof Error ? cause.message : String(cause));
    }

    try {
        return verifyWith(algorithm, key.curve, toBeSigned, signature, publicKey)
                   ? VERIFIED
                   : notVerified('The signature is not valid for this payload and this key!');
    }
    catch (cause) {
        return notVerified(cause instanceof Error ? cause.message : String(cause));
    }

}


export { verifySignature };


/** One signer: a COSE_Sign1 message, or one signature of a COSE_Sign message. */
interface CertifiedSigner {
    readonly protectedHeader:        CoseHeaders;
    readonly unprotectedHeader:      CoseHeaders;
    readonly certificateChain:       CoseCertificateChain | null;
    readonly certificateThumbprint:  CoseCertificateHash  | null;
}


/**
 * Walk the chain a signer carries to a trust anchor and verify with the key it
 * ends in. `verify` checks the signature itself, and is told which header
 * parameters have been processed here on behalf of a `crit`.
 */
export function verifyCertifiedSigner(signer:        CertifiedSigner,
                                      trustAnchors:  readonly X509Certificate[],
                                      options:       CertificateChainVerifyOptions,
                                      what:          string,
                                      verify:        (key: CoseKey, understood: readonly CborValue[]) => Verification): CertificateChainVerification {

    const understood = [...(options.alsoUnderstood ?? []),
                        label(HeaderLabel.x5Chain),
                        label(HeaderLabel.x5T)];

    const critical = verifyCriticalHeaderParameters(signer.protectedHeader,
                                                    signer.unprotectedHeader,
                                                    understood);

    if (!critical.verified)
        return critical;

    // Count before reading: the DER of every certificate is parsed below.
    const carried = x5chainOf(signer.protectedHeader, signer.unprotectedHeader);

    if (carried?.type === 'array') {

        const excess = checkChainLength(carried.items.length, options);

        if (!excess.verified)
            return excess;

    }

    let chain:      CoseCertificateChain | null;
    let thumbprint: CoseCertificateHash  | null;

    try {
        chain       = signer.certificateChain;
        thumbprint  = signer.certificateThumbprint;
    }
    catch (exception) {
        return notVerified(exception instanceof Error ? exception.message : String(exception));
    }

    if (chain === null)
        return notVerified(`${what} carries no certificate chain!`);

    if (thumbprint !== null) {

        const names = thumbprint.matches(chain.endEntity);

        if (!names.verified)
            return names;

    }

    // A thumbprint in the protected header has just been matched, so it
    // protects a chain in the unprotected one.
    if ((options.requireProtectedCertificate ?? false) &&
        !signer.protectedHeader.has(label(HeaderLabel.x5Chain)) &&
        !signer.protectedHeader.has(label(HeaderLabel.x5T)))
        return notVerified(`${what} does not protect its end-entity certificate: neither "x5chain" nor "x5t" is in its protected header [RFC 9360, Section 2]!`);

    const validated = chain.validate(trustAnchors, options);

    if (!validated.verified)
        return validated;

    // An id-RSASSA-PSS key is for RSASSA-PSS and nothing else, whether
    // or not its parameters name a hash [RFC 4055, Section 3.1]. Where
    // they do, the key carries that PS* as well and `verify` holds the
    // message to its hash below; where they do not, only the certificate
    // knows. The scheme is asked first either way, so a message in the
    // other scheme is refused for that and not for its hash.
    if (chain.endEntity.restrictedToRsassaPss) {

        const algorithm = resolveAlgorithm(signer.protectedHeader,
                                           signer.unprotectedHeader,
                                           options.expectedAlgorithm ?? null,
                                           what);

        if (algorithm.ok && algorithm.value.family !== 'rsapss')
            return notVerified(`The end-entity certificate '${chain.endEntity.subject.toString()}' restricts its key to RSASSA-PSS, and this message is signed with '${algorithm.value.name}', which is not RSASSA-PSS [RFC 4055, Section 3.1]!`);

    }

    // Whether the certified key is one this algorithm can verify with is
    // the algorithm's question and not this one's: an EdDSA or an ML-DSA
    // certificate is as good a binding as an elliptic curve one.
    const signed = verify(chain.publicKey(), understood);

    if (!signed.verified)
        return signed;

    return { verified: true, signer: chain.endEntity };

}
