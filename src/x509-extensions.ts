/*
 * Copyright (c) 2026-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.TS>
 * SPDX-License-Identifier: Apache-2.0
 */

import { freezeRecord } from './snapshot.ts';
import { derContents, contextTag, derObjectIdentifier, Tag } from './asn1.ts';
import type { Asn1Node } from './asn1.ts';
import { CoseError } from './errors.ts';
import type { X509Certificate, X509Name } from './x509.ts';

/** GeneralName forms supported for RFC 5280 subtree matching. */
export type GeneralName =
    | { readonly kind: 'dns' | 'email' | 'uri'; readonly value: string }
    | { readonly kind: 'ip'; readonly value: Uint8Array }
    | { readonly kind: 'directory'; readonly value: X509Name };

/** A CA's permitted and excluded subtrees. Each name form is constrained separately. */
export interface NameConstraints {
    readonly permitted: readonly GeneralName[];
    readonly excluded:  readonly GeneralName[];
}

export interface PathExtensions {
    extendedKeyUsage: readonly string[] | null;
    certificatePolicies: readonly string[] | null;
    subjectAltNames: readonly GeneralName[];
    hasSubjectAltName: boolean;
    nameConstraints: NameConstraints | null;
    unsupportedExtensions: string[];
}

export function emptyExtensions(): PathExtensions {
    return { extendedKeyUsage: null, certificatePolicies: null, subjectAltNames: Object.freeze([]), hasSubjectAltName: false,
             nameConstraints: null, unsupportedExtensions: [] };
}

type NameParser = (node: Asn1Node, what: string) => X509Name;

const asciiDecoder = new TextDecoder();

function generalName(node: Asn1Node, constraint: boolean, parseName: NameParser): GeneralName | null {
    if (node.tag === contextTag(4)) {
        const name = derContents(node, 'directoryName');
        const value = parseName(name.read(Tag.sequence), 'directoryName');
        name.expectEnd();
        return { kind: 'directory', value };
    }
    if (node.tag === 0x87) {
        const size = node.content.length;
        if (constraint ? size !== 8 && size !== 32 : size !== 4 && size !== 16)
            throw new CoseError('Invalid iPAddress length in GeneralName!');
        return freezeRecord({ kind: 'ip' as const, value: node.content });
    }
    if (node.tag !== 0x81 && node.tag !== 0x82 && node.tag !== 0x86)
        return null;
    if (!node.content.length || node.content.some(octet => octet < 33 || octet > 126))
        throw new CoseError('Expected a non-empty ASCII GeneralName!');
    const value = asciiDecoder.decode(node.content);
    return { kind: node.tag === 0x81 ? 'email' : node.tag === 0x82 ? 'dns' : 'uri', value };
}

function subtrees(node: Asn1Node | null, parseName: NameParser): GeneralName[] {
    if (node === null)
        return [];
    const sequence = derContents(node, 'GeneralSubtrees');
    const names: GeneralName[] = [];
    do {
        const subtree = derContents(sequence.read(Tag.sequence), 'GeneralSubtree');
        const name = generalName(subtree.read(), true, parseName);
        if (!name)
            throw new CoseError('Unsupported GeneralName in name constraints!');
        // RFC 5280 fixes minimum at its DER default of zero and omits maximum.
        subtree.expectEnd();
        names.push(Object.freeze(name));
    } while (!sequence.atEnd);
    return names;
}

/** Decode the extension value inside extnValue and track critical fields we cannot process. */
export function readPathExtension(result: PathExtensions, oid: string, value: Asn1Node,
                                  critical: boolean, parseName: NameParser): void {
    if (!['2.5.29.37', '2.5.29.32', '2.5.29.17', '2.5.29.30'].includes(oid)) {
        // Policy mappings, policy constraints and inhibitAnyPolicy require a policy tree.
        if (critical || ['2.5.29.33', '2.5.29.36', '2.5.29.54'].includes(oid))
            result.unsupportedExtensions.push(oid);
        return;
    }
    const outer = derContents(value, oid);
    const sequence = derContents(outer.read(Tag.sequence), oid);
    outer.expectEnd();
    if (sequence.remaining.length === 0)
        throw new CoseError(`Empty X.509 extension '${oid}'!`);

    if (oid === '2.5.29.30') {
        result.nameConstraints = Object.freeze({
            permitted: Object.freeze(subtrees(sequence.readOptional(contextTag(0)), parseName)),
            excluded:  Object.freeze(subtrees(sequence.readOptional(contextTag(1)), parseName)),
        });
        sequence.expectEnd();
        return;
    }
    if (oid === '2.5.29.17') {
        const names: GeneralName[] = [];
        while (!sequence.atEnd) {
            const name = generalName(sequence.read(), false, parseName);
            if (name)
                names.push(Object.freeze(name));
            else if (critical)
                result.unsupportedExtensions.push(oid);
        }
        result.subjectAltNames = Object.freeze(names);
        result.hasSubjectAltName = true;
        return;
    }

    const identifiers = new Set<string>();
    while (!sequence.atEnd) {
        const policy = oid === '2.5.29.32' ? derContents(sequence.read(Tag.sequence), oid) : null;
        const id = derObjectIdentifier((policy ?? sequence).read(Tag.objectIdentifier), oid);
        if (identifiers.has(id))
            throw new CoseError(`Duplicate identifier '${id}' in '${oid}'!`);
        identifiers.add(id);
        if (policy !== null && !policy.atEnd) {
            policy.read(Tag.sequence);
            policy.expectEnd();
            if (critical)
                result.unsupportedExtensions.push(oid);
        }
    }
    if (oid === '2.5.29.32')
        result.certificatePolicies = [...identifiers];
    else
        result.extendedKeyUsage = [...identifiers];
}

function matches(name: GeneralName, base: GeneralName): boolean {
    if (name.kind === 'directory' && base.kind === 'directory')
        return name.value.isWithin(base.value);
    if (name.kind === 'ip' && base.kind === 'ip') {
        const size = name.value.length;
        return base.value.length === size * 2 && name.value.every((byte, i) =>
            ((byte ^ base.value[i]!) & base.value[size + i]!) === 0);
    }
    if (name.kind !== base.kind || typeof name.value !== 'string' || typeof base.value !== 'string')
        return false;
    const constraint = base.value.toLowerCase();
    let host = name.value.toLowerCase();
    if (name.kind === 'email') {
        const at = host.lastIndexOf('@');
        if (constraint.includes('@'))
            return name.value.slice(0, at) === base.value.slice(0, base.value.lastIndexOf('@')) &&
                   host.slice(at) === constraint.slice(constraint.lastIndexOf('@'));
        host = host.slice(at + 1);
    }
    if (name.kind === 'uri')
        host = new URL(name.value).hostname.toLowerCase();
    host = host.replace(/\.$/u, '');
    if (constraint.startsWith('.'))
        return host.endsWith(constraint);
    return host === constraint || (name.kind === 'dns' && host.endsWith('.' + constraint));
}

/** Apply one issuer's constraints. Multiple issuers must each accept every name. */
export function permitsNames(constraints: NameConstraints, certificate: X509Certificate): boolean {
    const names: GeneralName[] = [...certificate.subjectAltNames];
    if (certificate.subject.attributes.length)
        names.push({ kind: 'directory', value: certificate.subject });
    if (!certificate.hasSubjectAltName) {
        for (const attribute of certificate.subject.attributes)
            if (attribute.oid === '1.2.840.113549.1.9.1')
                names.push({ kind: 'email', value: attribute.value });
    }
    for (const name of names) {
        const permitted = constraints.permitted.filter(base => base.kind === name.kind);
        const excluded = constraints.excluded.filter(base => base.kind === name.kind);
        if (!permitted.length && !excluded.length)
            continue;
        if (name.kind === 'uri') {
            try {
                const host = new URL(name.value).hostname;
                if (!host || host.startsWith('[') || /^[\d.]+$/u.test(host))
                    return false;
            }
            catch {
                return false;
            }
        }
        if (name.kind === 'email' && !/^[^@]+@[^@]+$/u.test(name.value))
            return false;
        if (excluded.some(base => matches(name, base)) ||
            (permitted.length && !permitted.some(base => matches(name, base))))
            return false;
    }
    return true;
}
