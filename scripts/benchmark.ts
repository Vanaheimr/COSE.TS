/*
 * Copyright (c) 2026-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.TS>
 * SPDX-License-Identifier: Apache-2.0
 */

import assert from 'node:assert/strict';
import { batch, median } from './timing.ts';
import { CoseAlgorithms, CoseCertificateChain, CoseKey, CoseSign, CoseSign1, X509Certificate } from '../src/index.ts';
import { CONTENT, KEY_11, unhex } from '../tests/vectors.ts';
import corpus from '../tests/certificate-corpus.json' with { type: 'json' };

// Median of five timed batches after warm-up. Exclude fixture setup and key generation.
function measure(name: string, operation: () => void): void {
    for (let i = 0; i < 5; i++)
        operation();

    const elapsed = median(Array.from({ length: 5 }, () => batch(operation)));
    console.log(name.padEnd(27), elapsed.toFixed(4), 'ms/op', Math.round(1000 / elapsed), 'ops/s');
}

console.log(process.version, process.platform, process.arch);
for (const key of [KEY_11, CoseKey.fromAkpSeed(CoseAlgorithms.MLDSA44, new Uint8Array(32)),
                   CoseKey.fromAkpSeed(CoseAlgorithms.MLDSA44_Ed25519, new Uint8Array(64))]) {
    const signed = CoseSign1.sign(CONTENT, key);
    const verifier = key.publicKey();
    const name = key.algorithm!.name;
    const encodedKey = verifier.toBytes();
    measure(name + ' key parse', () => { CoseKey.parse(encodedKey); });
    measure(name + ' key export', () => { verifier.publicKeyBytes(); });
    measure(name + ' sign', () => { CoseSign1.sign(CONTENT, key); });
    measure(name + ' verify', () => { assert.ok(signed.verify(verifier).verified); });
}

for (const size of [1024, 1024 * 1024, 8 * 1024 * 1024]) {
    const payload = new Uint8Array(size).fill(42);
    const message = CoseSign1.sign(payload, KEY_11, { canonicalizePayload: false });
    const bytes = message.toBytes();
    const prefix = String(size / 1024) + ' KiB ';
    measure(prefix + 'detached check', () => { assert.equal(message.isDetached, false); });
    measure(prefix + 'payload read', () => { assert.equal(message.payload!.length, size); });
    measure(prefix + 'Sign1 parse', () => { CoseSign1.parse(bytes); });
    measure(prefix + 'Sign1 serialize', () => { message.toBytes(); });
}

const signers = [1, 2, 3].map(n => CoseKey.fromPrivateScalar(
    KEY_11.curve!, new Uint8Array(32).fill(n), { algorithm: CoseAlgorithms.ES256 }));
const multi = CoseSign.sign(CONTENT, signers[0]!).addSignature(signers[1]!).addSignature(signers[2]!);
const keys = signers.map(key => key.publicKey());
if (typeof multi.verifySignatures === 'function') {
    measure('3x3 detailed', () => { assert.equal(multi.verifySignatures(keys).length, 3); });
    measure('2 of 3 quorum', () => { assert.ok(multi.verifyThreshold(keys, 2).verified); });
}

const cert = (name: keyof typeof corpus.certificates) => X509Certificate.parse(unhex(corpus.certificates[name]));
const chain = new CoseCertificateChain([cert('meter'), cert('manufacturerCA')]);
const anchors = [cert('metrologyRoot')];
const at = new Date(corpus.validateAt);
for (const name of ['meter', 'rsaPssMeter', 'pqMeter'] as const) {
    const encoded = unhex(corpus.certificates[name]);
    measure('X.509 parse ' + name, () => { X509Certificate.parse(encoded); });
}
measure('X.509 validate chain', () => { assert.ok(chain.validate(anchors, { at }).verified); });
