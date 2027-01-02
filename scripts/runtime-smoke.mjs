/*
 * Copyright (c) 2026-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.TS>
 * SPDX-License-Identifier: Apache-2.0
 */

import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { cbor, CborError, CoseAlgorithms, CoseCurves, CoseError, CoseKey, CoseSign, CoseSign1 } from '@vanaheimr/cose';

const require = createRequire(import.meta.url);
if (process.argv.includes('--minimum'))
    assert.equal(require('@vanaheimr/cose/package.json').engines.node, `>=${process.versions.node}`,
                 'Run this check on the exact Node.js minimum declared in package.json');
assert.equal(require('@vanaheimr/cose').CoseSign1, CoseSign1);
// One codec for both ways of loading it, or `instanceof CborError` fails across them.
const shared = require('@vanaheimr/metrological-cbor');
assert.equal(shared.CborError, CborError);
assert.equal(shared.cbor, cbor);
const inexact = Number('9007199254740993');
for (const make of [() => cbor.int(inexact), () => cbor.tag(inexact, cbor.nullValue)])
    assert.throws(make, error => error instanceof CborError && error.code === 'ERR_CBOR_UNENCODABLE');
const exact = cbor.tag(9007199254740993n, cbor.int(9007199254740993n));
assert.deepEqual(shared.cbor.decode(cbor.encode(exact)), exact);

const key = CoseKey.fromPrivateScalar(CoseCurves.P256, new Uint8Array(32).fill(1),
                                      { algorithm: CoseAlgorithms.ESP256 });
const bytes = CoseSign1.sign(new TextEncoder().encode('measurement'), key).toBytes();
assert.ok(CoseSign1.parse(bytes).verify(key.publicKey()).verified);

const peer = CoseKey.fromPrivateScalar(CoseCurves.P256, new Uint8Array(32).fill(2),
                                       { algorithm: CoseAlgorithms.ESP256 });
const message = CoseSign.parse(CoseSign.sign(bytes, key).addSignature(peer).toBytes());
message.signatures[0].signature.fill(0);
assert.ok(message.verifyAll([peer.publicKey(), key.publicKey()]).verified);
assert.ok(message.verifyThreshold([key.publicKey()], 1).verified);
const rows = message.verifySignatures([key.publicKey(), peer.publicKey()]);
assert.deepEqual(rows.map(row => row.results.map(r => r.verified)), [[true, false], [false, true]]);
assert.throws(() => CoseSign.parse(message.toBytes(), { maxSignatures: 1 }), CoseError);
assert.throws(() => CoseSign.parse(Uint8Array.of(0xff)),
              error => error instanceof CoseError && error.cause instanceof CborError);
