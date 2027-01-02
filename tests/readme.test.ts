/*
 * Copyright (c) 2026-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.TS>
 * SPDX-License-Identifier: Apache-2.0
 */

import { execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import ts from 'typescript';
import { expect, it } from 'vitest';
import corpus from './certificate-corpus.json' with { type: 'json' };

// Keep secret material and the sender's setup out of the usage snippets.
// These deterministic values are test fixtures only.
const fixtures = `
import * as cose from '@vanaheimr/cose';
const privateScalar = new Uint8Array(32).fill(1);
const payload = new TextEncoder().encode('measurement');
const keyFor = (id: number) => cose.CoseKey.fromPrivateScalar(
    cose.CoseCurves.P256, new Uint8Array(32).fill(id),
    { algorithm: cose.CoseAlgorithms.ESP256 });
`;
const signed = `
const meter = keyFor(1), station = keyFor(2), operator = keyFor(3);
const bytes = cose.CoseSign.sign(payload, meter).addSignature(station).addSignature(operator).toBytes();
const meterPublicKey = meter.publicKey(), stationPublicKey = station.publicKey(), operatorPublicKey = operator.publicKey();
`;
const { meter, manufacturerCA, metrologyRoot, edwardsMeter, edwardsRoot } = corpus.certificates;
const certified = `
const hex = (text: string) => Uint8Array.from(text.match(/../gu)!, pair => parseInt(pair, 16));
const certificate = (text: string) => cose.X509Certificate.parse(hex(text));
const at = new Date('${corpus.validateAt}');
const trustAnchors = [certificate('${metrologyRoot}'), certificate('${edwardsRoot}')];
const bytes = cose.CoseSign
    .sign(payload, cose.CoseKey.fromPrivateScalar(cose.curveByName('${corpus.privateKeys.meter.curve}')!,
              hex('${corpus.privateKeys.meter.keyD}'), { algorithm: cose.algorithmByName('${corpus.privateKeys.meter.algorithm}')! }),
          { certificateChain: new cose.CoseCertificateChain([certificate('${meter}'), certificate('${manufacturerCA}')]) })
    .addSignature(cose.CoseKey.fromPrivateScalar(cose.curveByName('${corpus.privateKeys.edwardsMeter.curve}')!,
              hex('${corpus.privateKeys.edwardsMeter.keyD}'), { algorithm: cose.algorithmByName('${corpus.privateKeys.edwardsMeter.algorithm}')! }),
          { certificateChain: new cose.CoseCertificateChain([certificate('${edwardsMeter}')]) })
    .toBytes();
`;
const examples = new Map([
    ['certified-quorum', { setup: certified, check: 'certified.length === 2 && quorum.verified' }],
    ['quickstart', { setup: '', check: "result.verified && cose.CoseSign1.parse(bytes).keyIdentifier?.length === 7" }],
    ['key-usage', { setup: '', check: 'key.allowsOperation(CoseKeyOperation.Sign) && !key.allowsOperation(CoseKeyOperation.Encrypt)' }],
    ['ecdh', {
        setup: `
const theirPrivateKey = cose.CoseKey.fromPrivateScalar(cose.CoseCurves.P256, privateScalar);
const theirPublicKey = theirPrivateKey.publicKey();
const ephemeralKey = cose.CoseKey.fromPrivateScalar(cose.CoseCurves.P256, new Uint8Array(32).fill(2));
const plaintext = payload, iv = new Uint8Array(12).fill(3);`,
        check: 'opened.decrypted && cose.bytesEqual(opened.plaintext, plaintext)',
    }],
    ['sign1', { setup: '', check: 'result.verified' }],
    ['quorum', { setup: signed, check: 'unanimous.verified && quorum.verified' }],
    ['diagnostics', {
        setup: signed + 'const keys = [meterPublicKey, stationPublicKey, operatorPublicKey];',
        check: `rows.length === 3 && rows.every(({ signatureIndex, results }, i) =>
            signatureIndex === i && results.length === 3 && results.every((r, j) =>
                r.keyIndex === j && r.verified === (i === j)))`,
    }],
]);

it.runIf(existsSync('dist/index.js'))('type-checks and executes every README TypeScript example against the public package', () => {
    const readme = readFileSync('README.md', 'utf8').replaceAll('\r\n', '\n');
    const snippets = [...readme.matchAll(/<!-- example: ([\w-]+) -->\n```typescript\n([\s\S]*?)\n```/gu)];
    expect(snippets).toHaveLength(readme.match(/^```typescript$/gmu)?.length ?? 0);
    expect(snippets.map(match => match[1]).sort()).toEqual([...examples.keys()].sort());

    const folder = mkdtempSync(join('tests', 'readme-'));
    try {
        const paths = snippets.map(([, id, source]) => {
            const { setup, check } = examples.get(id!)!;
            const path = join(folder, `${id!}.mts`);
            writeFileSync(path, `${fixtures}\n${setup}\n${source}\nif (!(${check})) throw new Error('Example failed: ${id!}');\n`);
            return path;
        });
        const program = ts.createProgram(paths, {
            module: ts.ModuleKind.NodeNext, target: ts.ScriptTarget.ES2023, strict: true,
            noUncheckedIndexedAccess: true, types: [], lib: ['lib.es2023.d.ts', 'lib.dom.d.ts'],
        });
        const diagnostics = ts.getPreEmitDiagnostics(program);
        expect(ts.formatDiagnostics(diagnostics, {
            getCanonicalFileName: name => name,
            getCurrentDirectory: () => process.cwd(),
            getNewLine: () => '\n',
        })).toBe('');
        expect(program.emit().emitSkipped).toBe(false);
        for (const path of paths)
            execFileSync(process.execPath, [path.replace(/\.mts$/u, '.mjs')], { stdio: 'pipe' });
    }
    finally {
        rmSync(folder, { recursive: true, force: true });
    }
});
