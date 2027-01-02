/*
 * Copyright (c) 2026-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.TS>
 * SPDX-License-Identifier: Apache-2.0
 */

import { CHACHA_NONCE_SIZE, CoseAlgorithms, CoseCurves, GCM_NONCE_SIZE,
         KEY_TYPE_EC2, KEY_TYPE_OKP, MLDSA_SIZES, RSA_MINIMUM_MODULUS_BITS,
         compositeByName, eddsaSignatureSize, isEcdhCurve, isEddsaCurve,
         isImplemented, isMldsaParameterSet, type CoseAlgorithm } from '../src/index.ts';

type Cell = string | number;

function table(columns: string[], rows: Cell[][]): string {
    const line = (cells: Cell[]) => '| ' + cells.join(' | ') + ' |';
    return [line(columns), line(columns.map(() => '---')), ...rows.map(line)].join('\n');
}

const code = (name: string) => '`' + name + '`';
const hashName = (a: CoseAlgorithm) => a.hash?.replace('sha', 'SHA-') ?? '—';

function signature(a: CoseAlgorithm): Cell[] {
    const curve = a.curve;
    switch (a.family) {
        case 'ecdsa':
            return [curve?.name ?? 'EC2 from key', hashName(a),
                    curve?.orderSize ? 2 * curve.orderSize : 'By curve'];
        case 'eddsa':
            return [curve?.name ?? 'EdDSA curve from key', 'Pure', curve ? eddsaSignatureSize(curve) : 'By curve'];
        case 'mldsa':
            if (!a.parameterSet || !isMldsaParameterSet(a.parameterSet))
                throw new Error(`Unknown parameter set for ${a.name}`);
            return ['AKP', 'Pure', MLDSA_SIZES[a.parameterSet].signature];
        case 'composite': {
            const parameters = compositeByName(a.parameterSet ?? '');
            if (!parameters)
                throw new Error(`Unknown composite for ${a.name}`);
            return ['AKP', 'SHA-512 internally', parameters.signatureSize];
        }
        case 'rsapss':
        case 'rsapkcs1':
            return [a.family === 'rsapss' ? 'RSA-PSS' : 'RSA PKCS#1 v1.5', hashName(a), 'Modulus width'];
        default:
            throw new Error(`Missing signature details for ${a.name}`);
    }
}

// These qualifications are specific to this implementation's registry.
// The deprecated flag alone does not distinguish provisional IDs or legacy RSA.
function status(a: CoseAlgorithm): string {
    if (a.deprecated)
        return 'Deprecated';
    if (a === CoseAlgorithms.MLDSA44_Ed25519)
        return 'Provisional ID';
    return a.family === 'rsapkcs1' ? 'Not recommended' : '—';
}

export function algorithmOverview() {
    const signatures: Cell[][] = [];
    const macs: Cell[][] = [];
    const encryption: Cell[][] = [];
    const recipients: Cell[][] = [];
    const digests: Cell[][] = [];
    const recognized: Cell[][] = [];

    for (const [member, a] of Object.entries(CoseAlgorithms)) {
        const id = [a.id, code(a.name), code(member)];
        if (a.signing) {
            signatures.push([...id, ...signature(a), status(a)]);
            continue;
        }
        switch (a.family) {
            case 'hmac':
                macs.push([...id, hashName(a), a.tagSize!]);
                break;
            case 'aesgcm':
            case 'chacha20poly1305':
                encryption.push([...id, a.keySize!, a.family === 'aesgcm' ? GCM_NONCE_SIZE : CHACHA_NONCE_SIZE, a.tagSize!]);
                break;
            case 'direct':
            case 'keywrap':
            case 'ecdh-direct':
            case 'ecdh-keywrap':
                recipients.push([...id, hashName(a), a.keySize ?? '—']);
                break;
            case 'none':
                if (a.hash)
                    digests.push([...id, code(a.hash)]);
                else
                    recognized.push([...id, status(a)]);
                break;
            default:
                throw new Error(`Missing operation for ${a.name}`);
        }
    }

    const curves = Object.entries(CoseCurves).map(([member, curve]) => {
        const type = curve.keyType === KEY_TYPE_EC2 ? 'EC2' : curve.keyType === KEY_TYPE_OKP ? 'OKP' : '—';
        const signing = isImplemented(curve) ? 'ECDSA' : isEddsaCurve(curve) ? 'EdDSA' : '—';
        return [curve.id, code(curve.name), code(member), type, signing, isEcdhCurve(curve) ? 'Yes' : '—'];
    });

    const columns = ['ID', 'COSE name', 'CoseAlgorithms member'];
    const sections = [
        ['Signatures', signatures, ['Key or curve', 'Digest', 'Signature (B)', 'Notes'],
         `Use \`CoseSign1\` or \`CoseSign\` to sign and verify. Pure schemes take the entire signature input.
RSA requires a modulus of at least ${String(RSA_MINIMUM_MODULUS_BITS)} bits. Deprecated identifiers remain usable.`],
        ['Message authentication', macs, ['Digest', 'Tag (B)'],
         'Use `CoseMac0` or `CoseMac` with a shared secret. The algorithm fixes the tag length.'],
        ['Content encryption', encryption, ['Key (B)', 'Nonce (B)', 'Tag (B)'],
         'Use `CoseEncrypt0` or `CoseEncrypt` to encrypt and decrypt content.'],
        ['Recipients', recipients, ['HKDF digest', 'Wrapping key (B)'],
         'Use `CoseRecipient` with `CoseEncrypt` or `CoseMac`. Direct modes use the content key without wrapping it.'],
        ['Digests', digests, ['Argument to digest()'],
         'These hashes are available for thumbprints and through `digest()`.'],
        ['Recognized only', recognized, ['Notes'],
         'The registry resolves these identifiers, but the library does not compute them.'],
    ] as const;

    const overview = 'https://github.com/Vanaheimr/COSE.TS/blob/master/docs/algorithms.md';
    const summary = sections.map(([title, rows]) => [
        `[${title}](${overview}#${title.toLowerCase().replaceAll(' ', '-')})`,
        rows.length, rows.map(row => row[1]).join(', '),
    ]);
    const readme = table(['Operation', 'Count', 'COSE names'], summary);
    const document = [
        '# Supported COSE algorithms',
        '<!-- Generated by npm run docs:algorithms. Edit the registry or generator instead. -->',
        'Use the numeric ID with `algorithmById()` or the case-sensitive COSE name with `algorithmByName()`. ' +
        'The member column gives the TypeScript spelling, for example `CoseAlgorithms.HMAC256_64`. ' +
        'Sizes marked **B** are in bytes.',
        [...sections.map(([title]) => `[${title}](#${title.toLowerCase().replaceAll(' ', '-')})`),
         '[Curves](#curves)'].join(' · '),
        ...sections.flatMap(([title, rows, extra, description]) =>
            [`## ${title}`, description, table([...columns, ...extra], rows)]),
        '## Curves',
        'Curve IDs belong to the `crv` key parameter. A fully specified signature algorithm requires its named curve.',
        table(['ID', 'Curve', 'CoseCurves member', 'Key type', 'Signing', 'ECDH-ES'], curves),
    ].join('\n\n') + '\n';
    return { document, readme };
}

export function updateReadme(source: string, summary: string): string {
    const start = '<!-- algorithms:start -->';
    const end = '<!-- algorithms:end -->';
    const before = source.indexOf(start);
    const after = source.indexOf(end);
    if (before < 0 || after <= before || before !== source.lastIndexOf(start) || after !== source.lastIndexOf(end))
        throw new Error('Expected one pair of algorithm markers in README.md');
    return source.slice(0, before + start.length) + '\n\n' + summary + '\n\n' + source.slice(after);
}
