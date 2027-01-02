/*
 * Copyright (c) 2026-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.TS>
 * SPDX-License-Identifier: Apache-2.0
 */

// Preserve this existing consumer's contract when adding new API.
import { CoseAlgorithms, CoseCurves, CoseKey, CoseSign, CoseSign1,
         type CoseParseLimits, type SignatureVerification, type Verification } from '@vanaheimr/cose';

const limits: CoseParseLimits = { maxMessageBytes: 4096, maxSignatures: 2 };
const signer = (id: number) => CoseKey.fromPrivateScalar(CoseCurves.P256, new Uint8Array(32).fill(id),
                                                        { algorithm: CoseAlgorithms.ESP256 });
const alice = signer(1), bob = signer(2);
const keys = [alice.publicKey(), bob.publicKey()];
const payload = new TextEncoder().encode('measurement');
const inner = CoseSign1.sign(payload, alice).toBytes();
const envelope = CoseSign.sign(inner, alice).addSignature(bob);
const message = CoseSign.parse(envelope.toBytes(), limits);
const result: Verification = message.verifyAll(keys);
if (!result.verified)
    throw new Error(result.reason);
const rows: readonly SignatureVerification[] = message.verifySignatures(keys);
if (rows.length !== 2 || !message.verifyThreshold(keys, 2).verified ||
    !message.payload || !CoseSign1.parse(message.payload, limits).verify(alice.publicKey()).verified)
    throw new Error('The v0.17 consumer failed to verify the nested message');
