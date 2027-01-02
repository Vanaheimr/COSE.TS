/*
 * Copyright (c) 2026-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.TS>
 * SPDX-License-Identifier: Apache-2.0
 */

import type * as Library from '../src/index.ts';
import assert                          from 'node:assert/strict';
import { build }                       from 'esbuild';
import { chromium, firefox, webkit }    from 'playwright';
import { CONTENT, KEY_11, hex }         from '../tests/vectors.ts';
import { CoseSign1 }                    from '../src/index.ts';
import corpus from '../tests/certificate-corpus.json' with { type: 'json' };

// Bundle the public entry a consumer installs. CI builds dist before this step.
const bundle = await build({
    entryPoints: ['dist/index.js'], bundle: true, write: false,
    format: 'iife', globalName: 'cose', platform: 'browser', target: 'es2023',
});
const expected = hex(CoseSign1.sign(CONTENT, KEY_11).toBytes());

for (const engine of [chromium, firefox, webkit]) {
    const browser = await engine.launch();
    try {
        const page = await browser.newPage();
        await page.addScriptTag({ content: bundle.outputFiles[0]!.text });
        const actual = await page.evaluate(({ encodedKey, content, certificate }) => {
            const { cbor, CoseKey, CoseSign1, CoseEncrypt, CoseRecipient, CoseAlgorithms, X509Certificate } =
                (globalThis as typeof globalThis & { cose: typeof Library }).cose;
            const der = cbor.hexToBytes(certificate);
            const parsed = X509Certificate.parse(der);
            der.fill(0);
            parsed.tbsBytes.fill(0);
            parsed.signatureValue.fill(0);
            if (cbor.bytesToHex(parsed.encoded).toUpperCase() !== certificate.toUpperCase())
                throw new Error('A certificate byte view exposed mutable state');
            const key = CoseKey.parse(cbor.hexToBytes(encodedKey));
            const signed = CoseSign1.sign(cbor.hexToBytes(content), key);
            const secret = CoseKey.fromSymmetricKey(new Uint8Array(16), { algorithm: CoseAlgorithms.A128GCM });
            const message = CoseEncrypt.encrypt(signed.toBytes(), secret, [CoseRecipient.direct(secret)],
                                                 { iv: new Uint8Array(12) });
            const opened = CoseEncrypt.parse(message.toBytes()).decrypt(secret);
            if (!opened.decrypted)
                throw new Error(opened.reason);
            const received = CoseSign1.parse(opened.plaintext);
            if (!received.verify(key.publicKey()).verified)
                throw new Error('Signature verification failed');
            const original = cbor.bytesToHex(received.toBytes()).toUpperCase();
            received.signature[0] = received.signature[0]! ^ 1;
            if (!received.verify(key.publicKey()).verified)
                throw new Error('A signature getter exposed mutable state');
            const damaged = received.toBytes();
            damaged[damaged.length - 1] = damaged[damaged.length - 1]! ^ 1;
            if (CoseSign1.parse(damaged).verify(key.publicKey()).verified)
                throw new Error('A damaged signature verified');
            return original;
        }, { encodedKey: hex(KEY_11.toBytes()), content: hex(CONTENT), certificate: corpus.certificates.rsaPssMeter });

        assert.equal(actual, expected, engine.name());
        console.log(engine.name(), browser.version(), 'passed');
    }
    finally {
        await browser.close();
    }
}
