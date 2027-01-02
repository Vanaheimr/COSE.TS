/*
 * Copyright (c) 2026-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.TS>
 * SPDX-License-Identifier: Apache-2.0
 */

import { createPrivateKey, createPublicKey, sign } from 'node:crypto';
import { describe, expect, it, vi } from 'vitest';
import { cbor, CoseAlgorithms, CoseCertificateChain, CoseCurves, CoseError, CoseHeaders, CoseKey,
         CoseSign1, HeaderLabel, label, X509Certificate } from '../src/index.ts';
import { CONTENT, unhex } from './vectors.ts';

// Deterministic test certificates. Sign each extension combination with Node's
// Ed25519 so that failures exercise path validation with intact signatures.
function der(tag: number, ...parts: Uint8Array[]): Buffer {
    const body = Buffer.concat(parts);
    const n = body.length;
    const length = n < 128 ? [n] : n < 256 ? [129, n] : [130, n >> 8, n & 255];
    return Buffer.concat([Buffer.from([tag, ...length]), body]);
}

const seq = (...parts: Uint8Array[]) => der(0x30, ...parts);
const text = (tag: number, value: string) => der(tag, Buffer.from(value));
const name = (cn: string) => seq(der(0x31, seq(unhex('0603550403'), text(12, cn))));
const ext = (oid: number, value: Uint8Array) =>
    seq(unhex('0603551D'), Buffer.from([oid]), unhex('0101FF'), der(4, value));
const ca = (limit: number) => ext(19, seq(unhex('0101FF0201'), Buffer.from([limit])));
const usage = ext(37, seq(unhex('06082B06010505070303'))); // codeSigning
const policy = ext(32, seq(seq(unhex('06032A0304')))); // 1.2.3.4
const at = new Date('2026-01-01T00:00:00Z');
const required = { at, requiredExtendedKeyUsage: '1.3.6.1.5.5.7.3.3', requiredCertificatePolicy: '1.2.3.4' };

function party(cn: string, id: number) {
    const seed = Buffer.alloc(32, id);
    const key = createPrivateKey({ format: 'der', type: 'pkcs8',
                                   key: Buffer.concat([unhex('302E020100300506032B657004220420'), seed]) });
    return { cn, id, key, seed };
}

const root = party('Root', 1);
const issuer = party('Manufacturer', 2);
const meter = party('Meter', 3);

function issue(subject: ReturnType<typeof party>, parent: ReturnType<typeof party>, ...extensions: Uint8Array[]) {
    const algorithm = unhex('300506032B6570');
    const tbs = seq(unhex('A003020102'), der(2, Buffer.from([subject.id])), algorithm, name(parent.cn),
                    seq(text(23, '250101000000Z'), text(23, '350101000000Z')), name(subject.cn),
                    createPublicKey(subject.key).export({ type: 'spki', format: 'der' }),
                    der(0xa3, seq(...extensions)));
    return X509Certificate.parse(seq(tbs, algorithm, der(3, Buffer.of(0), sign(null, tbs, parent.key))));
}

const anchor = issue(root, root, ca(1));
const intermediate = issue(issuer, root, ca(0), policy);
const leaf = issue(meter, issuer, usage, policy);
const chain = new CoseCertificateChain([leaf, intermediate]);

describe('certificate path restrictions', () => {

    it('applies pathLenConstraint to included and external trust anchors', () => {
        const limited = issue(root, root, ca(0));
        expect(chain.validate([anchor], required).verified).toBe(true);
        expect(chain.validate([limited], required).verified).toBe(false);
        expect(new CoseCertificateChain([leaf, intermediate, limited]).validate([limited], required).verified).toBe(false);
        expect(() => issue(root, root, ca(255))).toThrow(CoseError);
    });

    it('exempts a self-issued CA during rollover from path length counting', () => {
        const replacement = party(root.cn, 7);
        const rollover = issue(replacement, root, ca(0));
        const renewed = issue(meter, replacement, usage);
        const path = new CoseCertificateChain([renewed, rollover]);
        expect(path.validate([issue(root, root, ca(0))], { at, requiredExtendedKeyUsage: required.requiredExtendedKeyUsage })
                   .verified).toBe(true);
    });

    it('tries all matching subjects and only accepts a valid issuer', () => {
        const other = party(root.cn, 4);
        const wrong = issue(other, other, ca(1));
        expect(chain.validate([wrong], required).verified).toBe(false);
        expect(chain.validate([wrong, anchor], required).verified).toBe(true);
        expect(chain.validate([anchor, wrong], required).verified).toBe(true);
    });

    it('requires an explicit purpose and a continuous policy through the intermediate', () => {
        expect(leaf.certificatePolicies).toEqual(['1.2.3.4']);
        expect(leaf.extendedKeyUsage).toEqual([required.requiredExtendedKeyUsage]);
        expect(chain.validate([anchor], { at }).verified).toBe(false);
        expect(chain.validate([anchor], { ...required, requiredExtendedKeyUsage: '1.3.6.1.5.5.7.3.1' }).verified).toBe(false);
        expect(chain.validate([anchor], { ...required, requiredCertificatePolicy: '1.2.3.5' }).verified).toBe(false);
        const missing = new CoseCertificateChain([leaf, issue(issuer, root, ca(0))]);
        expect(missing.validate([anchor], required).verified).toBe(false);
        const unknown = issue(meter, issuer, usage, policy, ext(100, seq()));
        expect(new CoseCertificateChain([unknown, intermediate]).validate([anchor], required).verified).toBe(false);
    });

    it('requires an exact policy and purpose and checks issuer restrictions', () => {
        const anyPolicy = ext(32, seq(seq(unhex('0604551D2000'))));
        const serverAuth = ext(37, seq(unhex('06082B06010505070301')));
        const restricted = issue(issuer, root, ca(0), policy, serverAuth);
        const wildcard = issue(meter, issuer, usage, anyPolicy);
        expect(new CoseCertificateChain([leaf, restricted]).validate([anchor], required).verified).toBe(false);
        expect(new CoseCertificateChain([wildcard, intermediate]).validate([anchor], required).verified).toBe(false);
        expect(chain.validate([anchor], { ...required, requiredCertificatePolicy: '2.5.29.32.0' }).verified).toBe(false);
        expect(chain.validate([anchor], { ...required, requiredExtendedKeyUsage: '2.5.29.37.0' }).verified).toBe(false);
        expect(chain.validate([anchor], { ...required, at: new Date(NaN) }).verified).toBe(false);
    });

    it('refuses unsupported policy processing and duplicate policy identifiers', () => {
        const oid = unhex('06032A0304');
        const mappings = ext(33, seq(seq(oid, unhex('06032A0305'))));
        const mapped = issue(issuer, root, ca(0), policy, mappings);
        expect(new CoseCertificateChain([leaf, mapped]).validate([anchor], required).verified).toBe(false);
        expect(() => issue(meter, issuer, ext(32, seq(seq(oid), seq(oid))))).toThrow(CoseError);
    });

    it('checks status for each issued certificate and passes the options through Sign1', () => {
        const key = CoseKey.fromOkpPrivateKey(CoseCurves.Ed25519, meter.seed, { algorithm: CoseAlgorithms.Ed25519 });
        const headers = CoseHeaders.create(key.algorithm).set(label(HeaderLabel.x5Chain), chain.toCbor());
        const message = CoseSign1.signWithHeaders(CONTENT, key, headers);
        const visited: bigint[] = [];
        const result = message.verifyWithCertificateChain([anchor], {
            ...required,
            checkRevocation: (cert, parent, time) => {
                visited.push(cert.serialNumber);
                expect(time).toEqual(at);
                expect(cert.issuer.equivalentTo(parent.subject)).toBe(true);
                return 'good';
            },
        });
        expect(result.verified).toBe(true);
        expect(visited).toEqual([3n, 2n]);
        for (const status of ['unknown', 'revoked'] as const)
            expect(message.verifyWithCertificateChain([anchor], {
                ...required, checkRevocation: cert => cert.serialNumber === 2n ? status : 'good',
            }).verified).toBe(false);
        expect(chain.validate([anchor], { ...required, checkRevocation: () => { throw new Error('offline'); } })
                    .verified).toBe(false);
    });
});

describe('work spent on an untrusted chain', () => {

    // Every link of a repeated self-signed certificate is a valid one.
    const stranger = party('Stranger', 5);
    const selfSigned = issue(stranger, stranger, ca(9));
    const repeated = (count: number, ...top: X509Certificate[]) =>
        new CoseCertificateChain([...Array.from({ length: count }, () => selfSigned), ...top]);

    function signatureChecks(run: () => void): number {
        const spy = vi.spyOn(X509Certificate.prototype, 'verifySignedBy');
        try {
            run();
            return spy.mock.calls.length;
        }
        finally {
            spy.mockRestore();
        }
    }

    it('accepts maxCertificates and refuses one more before any signature check', () => {
        expect(chain.validate([anchor], { ...required, maxCertificates: 2 }).verified).toBe(true);
        for (const [path, options] of [[chain, { ...required, maxCertificates: 1 }],
                                       [chain, { ...required, maxCertificates: 0 }],
                                       [repeated(17), { at }]] as const)
            expect(signatureChecks(() => {
                expect(path.validate([anchor, selfSigned], options)).toMatchObject({
                    verified: false, reason: expect.stringContaining('exceeds maxCertificates') as string });
            })).toBe(0);
        // Sixteen pass the default. This path ends at a trusted certificate.
        expect(repeated(16).validate([selfSigned], { at }).verified).toBe(true);
        expect(repeated(17).validate([selfSigned], { at, maxCertificates: 17 }).verified).toBe(true);
        for (const maxCertificates of [-1, 1.5, NaN, Infinity])
            expect(chain.validate([anchor], { ...required, maxCertificates })).toMatchObject({
                verified: false, reason: 'maxCertificates must be a non-negative safe integer!' });
    });

    it('authenticates from the anchor down and stops at the first forged link', () => {
        // No anchor of that name: nothing to verify against.
        expect(signatureChecks(() => {
            expect(repeated(16).validate([anchor], { at }).verified).toBe(false);
        })).toBe(0);
        // The public anchor certificate appended to a chain it never issued.
        const impostor = issue(stranger, { ...stranger, cn: root.cn }, ca(9));
        expect(signatureChecks(() => {
            expect(new CoseCertificateChain([...repeated(14).certificates, impostor, anchor])
                       .validate([anchor], { at }).verified).toBe(false);
        })).toBe(1);
        // The same without the anchor, which only shares its issuer's name.
        expect(signatureChecks(() => {
            expect(repeated(15, impostor).validate([anchor], { at }).verified).toBe(false);
        })).toBe(1);
    });

    it('checks the links once when several anchors share the name', () => {
        const renewed = issue(root, root, ca(0));
        expect(signatureChecks(() => {
            expect(chain.validate([renewed, renewed, anchor], required).verified).toBe(true);
        })).toBe(4);
    });

    it('counts the certificates of a message in either bucket before reading them', () => {
        const oversized = cbor.array(Array.from({ length: 17 }, () => cbor.bytes(Uint8Array.of(0xff))));
        const carrying = CoseHeaders.create(CoseAlgorithms.Ed25519).set(label(HeaderLabel.x5Chain), oversized);
        for (const message of [
            new CoseSign1(carrying.toProtectedBytes(), null, CONTENT, new Uint8Array(64)),
            new CoseSign1(new Uint8Array(), carrying, CONTENT, new Uint8Array(64)),
        ]) {
            const reason = (options: object) => message.verifyWithCertificateChain([anchor], { at, ...options });
            expect(reason({})).toMatchObject({ reason: expect.stringContaining('exceeds maxCertificates') as string });
            expect(reason({ maxCertificates: 17 })).toMatchObject({
                verified: false, reason: expect.stringContaining('could not be read') as string });
        }
    });
});

describe('permitted and excluded name subtrees', () => {
    const dns = (value: string) => text(0x82, value);
    const email = (value: string) => text(0x81, value);
    const uri = (value: string) => text(0x86, value);
    const directory = (value: string) => der(0xa4, name(value));
    const ip = (hex: string) => der(0x87, unhex(hex));

    function permitted(base: Buffer, ...names: Buffer[]): boolean {
        const constraint = ext(30, seq(der(0xa0, seq(base))));
        const caCert = issue(issuer, root, ca(0), constraint);
        const signed = issue(meter, issuer, ext(17, seq(...names)));
        return new CoseCertificateChain([signed, caCert]).validate([anchor], { at }).verified;
    }

    it('checks every DNS name, label boundaries and excluded subtrees from an external anchor', () => {
        expect(permitted(dns('example.org'), dns('A.Example.org'))).toBe(true);
        expect(permitted(dns('example.org'), dns('a.example.org'), dns('badexample.org'))).toBe(false);
        const constraint = ext(30, seq(der(0xa1, seq(dns('blocked.example.org')))));
        const blocked = issue(meter, issuer, ext(17, seq(dns('x.blocked.example.org'))));
        const path = new CoseCertificateChain([blocked, intermediate]);
        expect(path.validate([anchor], { at }).verified).toBe(true);
        expect(path.validate([issue(root, root, ca(1), constraint)], { at }).verified).toBe(false);
    });

    it('matches the subject DN, mailboxes, URI hosts and masked IP addresses', () => {
        expect(permitted(directory('Meter'), dns('example.org'))).toBe(true);
        expect(permitted(directory('Other'), dns('example.org'))).toBe(false);
        expect(permitted(email('.example.org'), email('a@sub.example.org'))).toBe(true);
        expect(permitted(email('example.org'), email('a@sub.example.org'))).toBe(false);
        expect(permitted(uri('example.org'), uri('https://example.org/a'))).toBe(true);
        expect(permitted(uri('example.org'), uri('https://example.org@other.org/a'))).toBe(false);
        expect(permitted(uri('example.org'), uri('urn:example:123'))).toBe(false);
        expect(permitted(ip('C0000200FFFFFF00'), ip('C0000201'))).toBe(true);
        expect(permitted(ip('C0000200FFFFFF00'), ip('C0000301'))).toBe(false);
        expect(permitted(ip('20010DB8000000000000000000000000FFFFFFFF000000000000000000000000'),
                         ip('20010DB8000000000000000000000001'))).toBe(true);
    });

    it('refuses malformed and unsupported constraints', () => {
        expect(() => permitted(ip('FF'), dns('example.org'))).toThrow(CoseError);
        expect(() => permitted(der(0x88, unhex('2A03')), dns('example.org'))).toThrow(CoseError);
        expect(() => issue(issuer, root, ca(0), ext(30, seq()))).toThrow(CoseError);
        expect(permitted(uri('example.org'), uri('invalid'))).toBe(false);
        expect(permitted(email('a@example.org'), email('a@example.org'))).toBe(true);
        expect(permitted(email('a@example.org'), email('b@example.org'))).toBe(false);
        expect(permitted(email('example.org'), email('invalid'))).toBe(false);
        const constraint = ext(30, seq(der(0xa0, seq(dns('example.org')))));
        const invalid = issue(meter, issuer, constraint);
        expect(new CoseCertificateChain([invalid, intermediate]).validate([anchor], { at }).verified).toBe(false);
    });
});
