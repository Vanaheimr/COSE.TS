/*
 * Copyright (c) 2026-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.TS>
 * SPDX-License-Identifier: Apache-2.0
 */

import { Buffer } from 'node:buffer';
import { describe, expect, it } from 'vitest';

import { cbor, COMPOSITE_PREFIX, CompositeAlgorithms, compositeMessageRepresentative,
         CoseAlgorithms as A, CoseCertificateHash, CoseCurves,
         CoseEncrypt, CoseEncrypt0, CoseHeaders, CoseKey, CoseMac, CoseMac0,
         CoseRecipient, CoseSign, CoseSign1, DerReader, X509Certificate } from '../src/index.ts';
import corpus from './certificate-corpus.json' with { type: 'json' };
import { CONTENT, KEY_11, unhex } from './vectors.ts';


describe('ownership of COSE values', () => {

    it('isolates input views, exported key material and key identifiers', () => {
        const input = Buffer.concat([Buffer.of(1), KEY_11.d!, Buffer.of(2)]);
        const kid = Buffer.of(3, 4);
        const key = CoseKey.fromPrivateScalar(CoseCurves.P256, input.subarray(1, -1), {
            algorithm: A.ESP256, keyIdentifier: kid
        });
        const original = key.toBytes();
        input.fill(0);
        kid.fill(0);
        key.keyIdentifier!.fill(0);
        key.d!.fill(0);
        key.x!.fill(0);
        key.y!.fill(0);
        key.privateKeyBytes().fill(0);
        expect(key.toBytes()).toEqual(original);
        expect(key.publicKeyBytes()).toEqual(KEY_11.publicKeyBytes());
    });

    it('isolates nested CBOR values shared by headers and key extensions', () => {
        const bytes = Buffer.of(1, 2, 3);
        const items = [cbor.bytes(bytes)];
        const label = cbor.int(1001);
        const nested = cbor.tag(42, cbor.map([[label, cbor.array(items)]]));
        const headers = new CoseHeaders([[label, nested]]);
        const key = CoseKey.parse(cbor.map([
            [cbor.int(1), cbor.int(4)], [cbor.int(-1), cbor.bytes(bytes)], [label, nested]
        ]));
        const original = headers.toProtectedBytes();
        const encoded = key.toBytes();
        bytes.fill(0);
        items.length = 0;
        for (const value of [headers.get(label), key.additional[0]![1]]) {
            if (value?.type !== 'tag' || value.value.type !== 'map')
                throw new Error('Expected tagged map');
            const array = value.value.entries[0]![1];
            if (array.type !== 'array' || array.items[0]?.type !== 'bytes')
                throw new Error('Expected nested bytes');
            expect(Object.isFrozen(array.items)).toBe(true);
            array.items[0].value.fill(0);
        }
        expect(headers.toProtectedBytes()).toEqual(original);
        expect(key.toBytes()).toEqual(encoded);
    });

    it('keeps parsed and constructed Sign1 bytes consistent with verification', () => {
        const signed = CoseSign1.sign(CONTENT, KEY_11);
        const wire = Buffer.from(signed.toBytes());
        const parsed = CoseSign1.parse(wire);
        const header = signed.protectedHeaderBytes;
        const payload = signed.payload!;
        const signature = signed.signature;
        const built = new CoseSign1(header, signed.unprotectedHeader, payload, signature);
        for (const bytes of [wire, header, payload, signature])
            bytes.fill(0);
        for (const message of [parsed, built]) {
            message.protectedHeaderBytes.fill(0);
            message.payload!.fill(0);
            message.signature.fill(0);
            message.keyIdentifier!.fill(0);
            expect(message.toBytes()).toEqual(signed.toBytes());
            expect(message.verify(KEY_11.publicKey()).verified).toBe(true);
        }
    });

    it('takes ownership only of freshly decoded bodies, including offset input views', () => {
        const original = CoseSign1.sign(CONTENT, KEY_11).toBytes();
        const wire = Buffer.concat([Buffer.of(0), original, Buffer.of(0)]);
        const value = cbor.decode(original, { strict: false });
        const fromBytes = CoseSign1.parse(wire.subarray(1, -1));
        const fromValue = CoseSign1.parse(value);
        wire.fill(0);
        cbor.walk(value, item => {
            if (item.type === 'bytes')
                item.value.fill(0);
        });
        expect(fromBytes.toBytes()).toEqual(original);
        expect(fromValue.toBytes()).toEqual(original);
    });

    it('keeps the original signer list and signature bytes', () => {
        const signed = CoseSign.sign(CONTENT, KEY_11);
        const signatures = [...signed.signatures];
        const copy = new CoseSign(signed.protectedHeaderBytes, null, signed.payload, signatures);
        signatures.pop();
        copy.signatures[0]!.signature.fill(0);
        copy.signatures[0]!.protectedHeaderBytes.fill(0);
        expect(Object.isFrozen(copy.signatures)).toBe(true);
        expect(copy.toBytes()).toEqual(signed.toBytes());
        expect(copy.verifyAll([KEY_11.publicKey()]).verified).toBe(true);
    });

    it('protects ciphertext, IVs, recipients and the shared key', () => {
        const secret = Buffer.alloc(16, 5);
        const key = CoseKey.fromSymmetricKey(secret, { algorithm: A.A128GCM });
        const iv = new Uint8Array(12).fill(6);
        const recipients = [CoseRecipient.direct(key)];
        const encrypted = CoseEncrypt.encrypt(CONTENT, key, recipients, { iv });
        const single = CoseEncrypt0.encrypt(CONTENT, key, { iv: new Uint8Array(12).fill(7) });
        secret.fill(0);
        iv.fill(0);
        recipients.pop();
        key.k!.fill(0);
        expect(Object.isFrozen(encrypted.recipients)).toBe(true);
        for (const message of [single, encrypted]) {
            message.ciphertext!.fill(0);
            message.protectedHeaderBytes.fill(0);
            expect(message.decrypt(key)).toEqual({ decrypted: true, plaintext: CONTENT });
        }
        const wrapped = Buffer.of(7, 8);
        const recipient = new CoseRecipient(new Uint8Array(), null, wrapped);
        wrapped.fill(0);
        recipient.ciphertext.fill(0);
        expect(recipient.ciphertext).toEqual(Uint8Array.of(7, 8));
    });

    it('keeps MAC tags and payloads intact', () => {
        const key = CoseKey.fromSymmetricKey(new Uint8Array(32).fill(5), { algorithm: A.HMAC256_256 });
        for (const message of [CoseMac0.create(CONTENT, key), CoseMac.create(CONTENT, key, [CoseRecipient.direct(key)])]) {
            message.tag.fill(0);
            message.payload!.fill(0);
            expect(message.verify(key).verified).toBe(true);
        }
    });

    it('uses the original domain prefix even when its exported copy changes', () => {
        const name = CompositeAlgorithms.MLDSA44_Ed25519.name;
        const expected = compositeMessageRepresentative(name, CONTENT);
        const original = COMPOSITE_PREFIX.slice();
        try {
            COMPOSITE_PREFIX.fill(0);
            expect(compositeMessageRepresentative(name, CONTENT)).toEqual(expected);
        }
        finally {
            COMPOSITE_PREFIX.set(original);
        }
    });

    it('keeps internal serialization buffers out of every public CBOR tree', () => {
        const aes = CoseKey.fromSymmetricKey(new Uint8Array(16).fill(5), { algorithm: A.A128GCM });
        const mac = CoseKey.fromSymmetricKey(new Uint8Array(32).fill(7), { algorithm: A.HMAC256_256 });
        for (const message of [
            CoseSign.sign(CONTENT, KEY_11), CoseSign1.sign(CONTENT, KEY_11),
            CoseEncrypt0.encrypt(CONTENT, aes, { iv: new Uint8Array(12) }),
            CoseEncrypt.encrypt(CONTENT, aes, [CoseRecipient.direct(aes)], { iv: new Uint8Array(12).fill(1) }),
            CoseMac0.create(CONTENT, mac), CoseMac.create(CONTENT, mac, [CoseRecipient.direct(mac)])
        ]) {
            const original = message.toBytes();
            expect(message.isDetached).toBe(false);
            cbor.walk(message.toCbor(), value => {
                if (value.type === 'bytes')
                    value.value.fill(0);
            });
            expect(message.toBytes()).toEqual(original);
        }
    });

    it('isolates DER records from the input, unread bytes and returned views', () => {
        const data = Buffer.of(4, 1, 42);
        const reader = new DerReader(data, 'test');
        data.fill(0);
        reader.remaining.fill(0);
        const node = reader.read();
        node.content.fill(0);
        node.encoded.fill(0);
        expect(node.encoded).toEqual(Uint8Array.of(4, 1, 42));
        expect(node.content).toEqual(Uint8Array.of(42));
    });

    it('isolates the certificate, its validity dates and its thumbprint', () => {
        const data = unhex(corpus.certificates.meter);
        const cert = X509Certificate.parse(data);
        const hash = CoseCertificateHash.from(cert);
        const start = cert.notBefore.getTime();
        const tbs = cert.tbsBytes;
        const signature = cert.signatureValue;
        data.fill(0);
        cert.encoded.fill(0);
        cert.tbsBytes.fill(0);
        cert.signatureValue.fill(0);
        cert.notBefore.setTime(0);
        hash.value.fill(0);
        expect(hash.matches(cert).verified).toBe(true);
        expect(cert.notBefore.getTime()).toBe(start);
        expect(cert.tbsBytes).toEqual(tbs);
        expect(cert.signatureValue).toEqual(signature);
    });

});
