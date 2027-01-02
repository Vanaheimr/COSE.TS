/*
 * Copyright (c) 2026-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.TS>
 * SPDX-License-Identifier: Apache-2.0
 */

import assert from 'node:assert/strict';
import { cbor, CoseCertificateChain, CoseSign1, PRESERVE, X509Certificate } from '../src/index.ts';
import { KEY_11, unhex } from '../tests/vectors.ts';
import corpus from '../tests/certificate-corpus.json' with { type: 'json' };
import { batch, median } from './timing.ts';

// Compare neighbouring batches on the same host. Alternate which operation
// goes first so that warm-up and clock changes do not always favour one side.
let failures = 0;
function compare(name: string, operation: () => void, reference: () => void, limit: number): void {
    batch(operation);
    batch(reference);
    const ratios = [];
    const samples = [];
    for (let round = 0; round < 7; round++) {
        const first = batch(round % 2 === 0 ? operation : reference);
        const second = batch(round % 2 === 0 ? reference : operation);
        const [elapsed, baseline] = round % 2 === 0 ? [first, second] : [second, first];
        ratios.push(elapsed / baseline);
        samples.push(elapsed);
    }
    const ratio = median(ratios);
    console.log(name, median(samples).toFixed(4), 'ms/op, ratio', ratio.toFixed(4), 'limit', limit);
    if (!Number.isFinite(ratio) || ratio > limit) {
        console.error(name, 'exceeded its performance budget. Paired ratios:', ratios);
        failures++;
    }
}

console.log(process.version, process.platform, process.arch);
const cert = (name: keyof typeof corpus.certificates) => X509Certificate.parse(unhex(corpus.certificates[name]));
const chain = new CoseCertificateChain([cert('meter'), cert('manufacturerCA')]);
const anchors = [cert('metrologyRoot')];
const at = new Date(corpus.validateAt);
const validate = () => { assert.ok(chain.validate(anchors, { at }).verified); };

// Keep the cost of each parse small relative to verifying two EC signatures.
// RSA-PSS has additional nested parameter records and the PQ fixture is 5 KiB.
for (const [name, budget] of [['meter', 0.015], ['rsaPssMeter', 0.023], ['pqMeter', 0.017]] as const) {
    const der = unhex(corpus.certificates[name]);
    compare('X.509 ' + name, () => { X509Certificate.parse(der); }, validate, budget);
}

// A 1 MiB body dominates the cost. The raw codec provides a local reference
// for memory bandwidth, allocation and garbage collection on this runner.
const message = CoseSign1.sign(new Uint8Array(1024 * 1024).fill(42), KEY_11, { canonicalizePayload: false });
const tree = message.toCbor();
const wire = message.toBytes();
compare('Sign1 parse / CBOR decode', () => { CoseSign1.parse(wire); },
        () => { cbor.decode(wire, { strict: false }); }, 1.8);
compare('Sign1 serialize / CBOR encode', () => { message.toBytes(); },
        () => { cbor.encode(tree, PRESERVE); }, 1.6);

if (failures > 0)
    process.exitCode = 1;
