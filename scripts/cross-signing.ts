/*
 * Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.TS>
 * SPDX-License-Identifier: Apache-2.0
 */

import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { CoseEncrypt, CoseSign } from '../src/index.ts';
import { KEYS, SIGNED_RECORD, backend, contentKey, envelope, metered, open, readings,
         signTransaction } from '../tests/charging-record.ts';
import { CONTENT, hex, unhex } from '../tests/vectors.ts';

// The C# side independently generates both messages and validates our wire bytes.
const { meter, station, operator } = KEYS;
const signers = [meter, station, operator];
const aad = [1, 2, 3].map(n => Uint8Array.of(n));
const options = signers.map((key, index) => ({
    keyIdentifier: key.thumbprintKeyIdentifier(8), externalAad: aad[index]
}));
const multi = CoseSign.sign(CONTENT, meter, { ...options[0], detachPayload: true })
    .addSignature(station, { ...options[1], detachedPayload: CONTENT })
    .addSignature(operator, { ...options[2], detachedPayload: CONTENT });
const sealed = envelope(signTransaction(metered), 1);
const input = {
    meter: hex(meter.toBytes()), station: hex(station.toBytes()), operator: hex(operator.toBytes()),
    payload: hex(CONTENT), start: hex(metered[0]!.payload!), end: hex(metered[1]!.payload!),
    content: hex(contentKey.toBytes()), backend: hex(backend.toBytes()), iv: '000000000000000000000001',
    multi: hex(multi.toBytes()), envelope: hex(sealed.toBytes())
};

const output = execFileSync('dotnet', ['scripts/cross-signing/artifacts/bin/Interop/debug/Interop.dll'],
                            { input: JSON.stringify(input), encoding: 'utf8' });
const styx = JSON.parse(output) as { multi: string; envelope: string };
const parsed = CoseSign.parse(unhex(styx.multi));
const keys = signers.map(key => key.publicKey());
assert.ok(parsed.verifyAll(keys, {
    detachedPayload: CONTENT, externalAadForSignature: (_, index) => aad[index]!
}).verified);
assert.ok(!parsed.verifyThreshold(keys, 2, { detachedPayload: CONTENT, externalAad: aad[0] }).verified);
assert.equal(styx.multi, input.multi);
console.log('COSE_Sign: three detached signatures, individual AAD, both directions, identical bytes');

const encrypted = CoseEncrypt.parse(unhex(styx.envelope));
assert.ok(!encrypted.decrypt(backend, { externalAad: Uint8Array.of(0) }).decrypted);
const signed = open(encrypted);
assert.ok(signed.verify(station.publicKey()).verified);
assert.equal(signed.countersignatures.length, 1);
assert.ok(signed.verifyCountersignature(signed.countersignatures[0]!, operator.publicKey()).verified);
const values = readings(signed);
assert.equal(values.length, 2);
for (const value of values)
    assert.ok(value.verify(meter.publicKey()).verified);
assert.equal(hex(signed.toBytes()), SIGNED_RECORD);
assert.equal(styx.envelope, input.envelope);
console.log('COSE_Encrypt: two readings, station, operator, AES key wrap, both directions, identical bytes');
