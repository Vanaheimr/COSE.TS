/*
 * Copyright (c) 2026-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.TS>
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The X.509 header parameters of COSE [RFC 9360].
 *
 * Two of them are implemented here: `x5chain` (label 33), which carries a
 * chain of certificates, and `x5t` (label 34), which carries the hash of one.
 * `x5bag` and `x5u` are not — a bag is an unordered heap with no path to
 * follow, and a URI is a fetch, which a signature library has no business
 * performing.
 *
 * The distinction that matters most is between the two implemented ones. A
 * chain is evidence; a thumbprint is a *name*. `x5t` says which certificate
 * the sender meant, so that a recipient who already holds it can find it — it
 * is never a reason to trust one, and a recipient who does not have the
 * certificate learns nothing from its hash.
 */

import { freezeRecord } from './snapshot.ts';
import { algorithmById, CoseAlgorithms }               from './algorithm.ts';
import type { CoseAlgorithm }                          from './algorithm.ts';
import { cbor }                                        from './cbor.ts';
import type { CborValue }                              from './cbor.ts';
import { CoseError, notVerified, VERIFIED }            from './errors.ts';
import type { Verification }                           from './errors.ts';
import type { DigestAlgorithm }                        from './ecdsa.ts';
import type { CoseHeaders }                            from './headers.ts';
import type { CoseKey }                                from './key.ts';
import { HeaderLabel, label }                          from './labels.ts';
import { permitsNames } from './x509-extensions.ts';
import { KeyUsage, X509Certificate }                   from './x509.ts';


/** How a chain is to be validated. */
export interface ChainValidationOptions {

    /**
     * The instant to check the validity periods at, now by default.
     *
     * Worth passing whenever the answer has to be reproducible — a conformance
     * vector, an archived message, a signature being re-checked years later —
     * because "now" makes the same input give different answers on different
     * days.
     */
    readonly at?:  Date;

    /** Require this explicit extendedKeyUsage OID on the signer and respect issuer restrictions. */
    readonly requiredExtendedKeyUsage?: string;

    /** Require the same explicit policy OID on the signer and each intermediate. */
    readonly requiredCertificatePolicy?: string;

    /** Local, synchronous check on each non-anchor. Only an explicit good status passes. */
    readonly checkRevocation?: (certificate: X509Certificate, issuer: X509Certificate,
                                at: Date) => 'good' | 'revoked' | 'unknown';

    /**
     * Maximum certificates in the chain, checked before any signature.
     * A trust anchor counts only when the chain includes it. Default 16.
     */
    readonly maxCertificates?: number;

}


/** Refuse an oversized chain. Internal, so that a message can ask before it reads any DER. */
export function checkChainLength(count: number, options: ChainValidationOptions): Verification {

    const maximum = options.maxCertificates ?? 16;

    if (!Number.isSafeInteger(maximum) || maximum < 0)
        return notVerified('maxCertificates must be a non-negative safe integer!');

    return count > maximum
               ? notVerified(`The certificate chain holds ${String(count)} certificates, which exceeds maxCertificates (${String(maximum)})!`)
               : VERIFIED;

}


/** The raw `x5chain` of one signer's header buckets, the protected one first. */
export function x5chainOf(protectedHeader: CoseHeaders, unprotectedHeader: CoseHeaders): CborValue | null {
    return protectedHeader.get(label(HeaderLabel.x5Chain)) ??
           unprotectedHeader.get(label(HeaderLabel.x5Chain));
}


/** The raw `x5t` of one signer's header buckets, the protected one first. */
export function x5tOf(protectedHeader: CoseHeaders, unprotectedHeader: CoseHeaders): CborValue | null {
    return protectedHeader.get(label(HeaderLabel.x5T)) ??
           unprotectedHeader.get(label(HeaderLabel.x5T));
}


// ------------------------------------------------------------------ chain ---

/**
 * A `COSE_X509` [RFC 9360, Section 2] — a chain of X.509 certificates.
 *
 * ```
 * COSE_X509 = bstr / [ 2*certs: bstr ]
 * ```
 *
 * A single certificate is a bare byte string; two or more form an array. The
 * order is end-entity first, then whoever signed it, and so on. The trust
 * anchor need not be present — the recipient is expected to have it already,
 * which is what makes it an anchor.
 *
 * A chain proves nothing on its own. It becomes an answer only once
 * {@link validate} has walked it to an anchor the recipient configured, and
 * once the key of its end-entity certificate turns out to be the key that
 * verified the signature — which is
 * {@link CoseSign1.verifyWithCertificateChain}'s half of the job.
 */
export class CoseCertificateChain {

    /** The certificates, end-entity first. */
    public readonly certificates: readonly X509Certificate[];


    public constructor(certificates: readonly X509Certificate[]) {

        if (certificates.length === 0)
            throw new CoseError('A certificate chain must hold at least one certificate!');

        this.certificates = Object.freeze([...certificates]);
        Object.freeze(this);

    }


    /** The certificate holding the key that is expected to have signed. */
    public get endEntity(): X509Certificate {
        return this.certificates[0]!;
    }


    /** The public key of the end-entity certificate. */
    public publicKey(): CoseKey {
        return this.endEntity.publicKey;
    }


    // ------------------------------------------------------------- parsing

    /** Read a `COSE_X509` from its CBOR form. */
    public static fromCbor(value: CborValue): CoseCertificateChain {

        const encoded: Uint8Array[] = [];

        if (value.type === 'bytes')
            encoded.push(value.value);

        else if (value.type === 'array') {

            // RFC 9360 spells the array as "2*certs": a chain of exactly one
            // certificate is a bare byte string, never an array of one.
            if (value.items.length < 2)
                throw new CoseError('A COSE_X509 of fewer than two certificates must be a bare byte string, not an array!');

            for (const item of value.items) {

                if (item.type !== 'bytes')
                    throw new CoseError('Every certificate of a COSE_X509 must be a byte string!');

                encoded.push(item.value);

            }

        }

        else
            throw new CoseError(`A COSE_X509 must be a byte string or an array of them, but was a CBOR ${value.type}!`);

        return new CoseCertificateChain(encoded.map((each, index) => {

            try {
                return X509Certificate.parse(each);
            }
            catch (exception) {
                throw new CoseError(`The certificate at position ${String(index)} of the COSE_X509 could not be read: ${exception instanceof Error ? exception.message : String(exception)}`,
                                    { cause: exception });
            }

        }));

    }


    /** The CBOR form: a bare byte string for one certificate, an array for several. */
    public toCbor(): CborValue {

        return this.certificates.length === 1
                   ? cbor.bytes(this.certificates[0]!.encoded)
                   : cbor.array(this.certificates.map(each => cbor.bytes(each.encoded)));

    }


    // ---------------------------------------------------------- validation

    /**
     * Walk this chain to one of the given trust anchors.
     *
     * Every certificate within its validity period, every certificate signed
     * by the next one, every issuing certificate actually allowed to issue,
     * the last one either an anchor or issued by one, and the end-entity
     * certificate allowed to sign.
     *
     * This answers "does this chain lead somewhere I trust". It does *not*
     * answer whether the key of the end-entity certificate is the key that
     * signed the message — without that binding a perfectly valid chain says
     * nothing about the message it travelled with.
     *
     * The walk starts at the anchor, so that a chain leading nowhere costs
     * no more than one signature check per anchor of a matching name.
     *
     * Path length and name constraints apply to every issuer, including
     * configured anchors. Applications supply their intended usage and policy
     * and may consult local revocation data through the options.
     */
    public validate(trustAnchors: readonly X509Certificate[],
                    options:      ChainValidationOptions = {}): Verification {

        const excess = checkChainLength(this.certificates.length, options);

        if (!excess.verified)
            return excess;

        const at = options.at ?? new Date();

        if (trustAnchors.length === 0)
            return notVerified('A certificate chain can not be validated without at least one trust anchor!');

        for (const certificate of this.certificates) {

            const valid = certificate.isValidAt(at);

            if (!valid.verified)
                return valid;

        }

        if (!this.endEntity.allows(KeyUsage.digitalSignature))
            return notVerified(`The end-entity certificate '${this.endEntity.subject.toString()}' is not allowed to create digital signatures!`);

        const last = this.certificates[this.certificates.length - 1]!;

        if (trustAnchors.some(anchor => anchor.equals(last))) {
            const links = this.verifyLinks();
            return links.verified ? validatePath(this.certificates, at, options) : links;
        }

        // Key rollover can leave multiple anchors with the same subject.
        // A matching name is a candidate until the entire path checks out.
        // The links below do not depend on the candidate, so check them once.
        let links: Verification | null = null;
        let failure = notVerified(`The certificate chain ends at '${last.subject.toString()}', which is neither a trust anchor nor issued by one!`);
        for (const issuer of trustAnchors) {
            if (!last.issuer.equivalentTo(issuer.subject))
                continue;
            const issued = last.verifySignedBy(issuer);
            if (!issued.verified) {
                failure = issued;
                continue;
            }
            links ??= this.verifyLinks();
            if (!links.verified)
                return links;
            const valid = issuer.isValidAt(at);
            const allowed = mayIssue(issuer);
            const result = !valid.verified ? valid : !allowed.verified ? allowed
                         : validatePath([...this.certificates, issuer], at, options);
            if (result.verified)
                return result;
            failure = result;
        }
        return failure;

    }


    /**
     * Check that each certificate was issued by the next one, from the anchor's
     * end downwards. An issuer is authenticated before its key checks anything,
     * so a sender without a certified key cannot make this verify a long chain
     * of its own certificates.
     */
    private verifyLinks(): Verification {

        for (let index = this.certificates.length - 2; index >= 0; index--) {

            const issuer   = this.certificates[index + 1]!;
            const allowed  = mayIssue(issuer);

            if (!allowed.verified)
                return allowed;

            const issued   = this.certificates[index]!.verifySignedBy(issuer);

            if (!issued.verified)
                return issued;

        }

        return VERIFIED;

    }


    public toString(): string {
        return this.certificates.map(each => each.subject.toString()).join(' <- ');
    }

}


/** A complete, signature-checked path in leaf-first order including its anchor. */
function validatePath(path: readonly X509Certificate[], at: Date, options: ChainValidationOptions): Verification {
    const purpose = options.requiredExtendedKeyUsage;
    const policy = options.requiredCertificatePolicy;
    if (policy === '2.5.29.32.0' || purpose === '2.5.29.37.0')
        return notVerified('An application must request a specific policy or purpose OID!');

    let intermediates = 0;
    for (const [index, certificate] of path.entries()) {
        const subject = certificate.subject.toString();
        if (certificate.unsupportedExtensions.length)
            return notVerified(`Unsupported X.509 extension on '${subject}': ${certificate.unsupportedExtensions.join(', ')}!`);

        const usage = certificate.extendedKeyUsage;
        if (purpose !== undefined) {
            if ((index === 0 && !usage?.includes(purpose)) ||
                (usage && !usage.includes(purpose) && !usage.includes('2.5.29.37.0')))
                return notVerified(`Certificate '${subject}' does not permit extendedKeyUsage '${purpose}'!`);
        }
        else if (usage && !usage.includes('2.5.29.37.0'))
            return notVerified(`Certificate '${subject}' restricts extendedKeyUsage. Specify requiredExtendedKeyUsage!`);

        if (policy !== undefined && (index === 0 || index < path.length - 1) &&
            !certificate.certificatePolicies?.includes(policy))
            return notVerified(`Certificate '${subject}' does not assert certificate policy '${policy}'!`);

        const limit = certificate.basicConstraints?.pathLength;
        if (limit !== null && limit !== undefined && intermediates > limit)
            return notVerified(`Certificate '${subject}' exceeds its pathLenConstraint of ${String(limit)}!`);

        if (certificate.nameConstraints) {
            if (!certificate.isCertificateAuthority)
                return notVerified('Only a CA may impose name constraints!');
            for (let child = 0; child < index; child++) {
                const below = path[child]!;
                if (child !== 0 && below.issuer.equivalentTo(below.subject))
                    continue;
                if (!permitsNames(certificate.nameConstraints, below))
                    return notVerified(`Certificate '${below.subject.toString()}' violates name constraints of '${subject}'!`);
            }
        }
        if (index > 0 && !certificate.issuer.equivalentTo(certificate.subject))
            intermediates++;
    }

    if (options.checkRevocation) {
        for (let index = 0; index < path.length - 1; index++) {
            const certificate = path[index]!;
            try {
                const status = options.checkRevocation(certificate, path[index + 1]!, new Date(at));
                if (status !== 'good')
                    return notVerified(`Revocation status for '${certificate.subject.toString()}' is ${status === 'revoked' ? 'revoked' : 'unknown'}!`);
            }
            catch {
                return notVerified(`Revocation check failed for '${certificate.subject.toString()}'!`);
            }
        }
    }
    return VERIFIED;
}


/** Whether a certificate was allowed to issue the one below it. */
function mayIssue(certificate: X509Certificate): Verification {

    if (!certificate.isCertificateAuthority)
        return notVerified(`The certificate '${certificate.subject.toString()}' issued another one although it is not a certification authority!`);

    if (!certificate.allows(KeyUsage.keyCertSign))
        return notVerified(`The certificate '${certificate.subject.toString()}' issued another one although it is not allowed to sign certificates!`);

    return VERIFIED;

}


// ------------------------------------------------------------- thumbprint ---

/**
 * A `COSE_CertHash` [RFC 9360, Section 2] — the hash of a DER encoded
 * certificate, as `x5t` carries it.
 *
 * ```
 * COSE_CertHash = [ hashAlg: (int / tstr), hashValue: bstr ]
 * ```
 */
export class CoseCertificateHash {

    /** The hash algorithm the thumbprint was computed with. */
    public readonly algorithm:  CoseAlgorithm;

    /** The hash of the certificate's DER encoding. */
    public readonly value:      Uint8Array;


    public constructor(algorithm: CoseAlgorithm, value: Uint8Array) {
        this.algorithm  = algorithm;
        this.value      = value;
        freezeRecord(this);
    }


    /** Compute the thumbprint of a certificate, with SHA-256 unless told otherwise. */
    public static from(certificate: X509Certificate,
                       algorithm:   CoseAlgorithm = CoseAlgorithms.SHA256): CoseCertificateHash {

        const hash = hashAlgorithmOf(algorithm);

        if (hash === null)
            throw new CoseError(notAUsableHash(algorithm, ''));

        return new CoseCertificateHash(algorithm, certificate.thumbprint(hash));

    }


    /** Read a `COSE_CertHash` from its CBOR form. */
    public static fromCbor(value: CborValue): CoseCertificateHash {

        if (value.type !== 'array')
            throw new CoseError(`A COSE_CertHash must be a CBOR array, but was a CBOR ${value.type}!`);

        if (value.items.length !== 2)
            throw new CoseError(`A COSE_CertHash must hold exactly two elements, but held ${String(value.items.length)}!`);

        const [algorithmValue, hashValue] = value.items as [CborValue, CborValue];

        if (hashValue.type !== 'bytes')
            throw new CoseError('The hash value of a COSE_CertHash must be a byte string!');

        if (algorithmValue.type !== 'int')
            throw new CoseError('The hash algorithm of a COSE_CertHash must be an integer, as no name is registered for one!');

        const algorithm = algorithmById(Number(algorithmValue.value));

        if (algorithm === null)
            throw new CoseError(`The COSE algorithm ${String(algorithmValue.value)} of the COSE_CertHash is not registered!`);

        if (hashAlgorithmOf(algorithm) === null)
            throw new CoseError(notAUsableHash(algorithm, ' of the COSE_CertHash'));

        return new CoseCertificateHash(algorithm, hashValue.value);

    }


    /** The CBOR form. */
    public toCbor(): CborValue {
        return cbor.array([cbor.int(BigInt(this.algorithm.id)), cbor.bytes(this.value)]);
    }


    /**
     * Whether this thumbprint names the given certificate.
     *
     * A thumbprint that names a *different* certificate than the one that
     * travelled is not a detail to shrug at: the message states which
     * certificate it means, and the chain offers another. One of the two is
     * wrong and there is no way to tell which.
     */
    public matches(certificate: X509Certificate): Verification {

        const hash = hashAlgorithmOf(this.algorithm);

        if (hash === null)
            return notVerified(notAUsableHash(this.algorithm, ' of the certificate thumbprint'));

        const computed = certificate.thumbprint(hash);

        if (computed.length !== this.value.length ||
            !computed.every((each, index) => each === this.value[index]))
            return notVerified(`The certificate thumbprint of this message does not name the certificate '${certificate.subject.toString()}' that travelled with it!`);

        return VERIFIED;

    }

}


/**
 * The digest a hash algorithm names, or null when the algorithm is not one.
 *
 * Not every algorithm with a digest is a hash algorithm. `ES256` names
 * SHA-256 for the signature it makes, `HMAC 256/256` for its tag and
 * `ECDH-ES + HKDF-256` for its key derivation — and a thumbprint that named
 * any of them would claim a computation nobody performed: `x5t` carries a
 * hash, and only the hash algorithms of RFC 9054 compute one. They are the
 * entries of family `none` that name a digest.
 *
 * And not every hash algorithm has a digest *here*. SHA-1 is one — RFC 9054
 * Section 3.1 registers it for exactly this field and recommends it "Filter
 * Only", which is not for anything needing collision resistance — and this
 * package does not compute it, so a thumbprint labelled SHA-1 is refused as
 * well. Same verdict, different reason, and {@link notAUsableHash} is what
 * says which: this refused SHA-1 by calling it not a hash algorithm until
 * 2026-11-03, which was simply untrue.
 */
function hashAlgorithmOf(algorithm: CoseAlgorithm): DigestAlgorithm | null {
    return algorithm.family === 'none' ? algorithm.hash : null;
}


/**
 * Why a thumbprint can be neither computed nor checked with this algorithm.
 *
 * `where` names the place the algorithm was read from, so each caller keeps
 * the wording it had for an algorithm that is no hash algorithm at all.
 */
function notAUsableHash(algorithm: CoseAlgorithm, where: string): string {
    return algorithm.family === 'none'
               ? `The COSE algorithm '${algorithm.name}'${where} is a hash algorithm this implementation does not compute!`
               : `The COSE algorithm '${algorithm.name}'${where} is not a hash algorithm!`;
}
