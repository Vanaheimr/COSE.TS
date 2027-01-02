/*
 * Copyright (c) 2026-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.TS>
 * SPDX-License-Identifier: Apache-2.0
 */

import { describe, expect, it } from 'vitest';
import { cbor, CoseAlgorithms as A, CoseCurves, CoseEncrypt, CoseEncrypt0, CoseError,
         CoseHeaders, CoseKey, CoseKeyOperation as Op, CoseMac, CoseMac0,
         CoseRecipient, CoseSign, CoseSign1 } from '../src/index.ts';
import { CONTENT, KEY_11, KEY_BILBO } from './vectors.ts';

// Hold the bytes constant. Only the permissions on the imported key change.
function restricted(key: CoseKey, ...operations: Op[]): CoseKey {
    const map = key.toCbor();
    if (map.type !== 'map')
        throw new Error('Expected COSE_Key');
    return CoseKey.parse(cbor.encode(cbor.map([
        ...map.entries, [cbor.int(4), cbor.array(operations.map(value => cbor.int(value)))],
    ])));
}

const secret = new Uint8Array(32).fill(42);
const mac = CoseKey.fromSymmetricKey(secret, { algorithm: A.HMAC256_256 });
const aes = CoseKey.fromSymmetricKey(secret, { algorithm: A.A256GCM });
const kek = CoseKey.fromSymmetricKey(new Uint8Array(32).fill(9), { algorithm: A.A256KW });

describe('COSE key usage restrictions', () => {

    it('round-trips operation labels without changing the thumbprint', () => {
        const key = CoseKey.fromSymmetricKey(secret, { keyOperations: [Op.Encrypt, Op.Decrypt] });
        const parsed = CoseKey.parse(key.toBytes());
        expect(parsed.allowsOperation(Op.Encrypt)).toBe(true);
        expect(parsed.allowsOperation(Op.Decrypt)).toBe(true);
        expect(parsed.allowsOperation(Op.WrapKey)).toBe(false);
        expect(parsed.thumbprint()).toEqual(aes.thumbprint());
    });

    it('refuses ambiguous or malformed restrictions and grants nothing for unknown operations', () => {
        const type = [cbor.int(1), cbor.int(4)] as const;
        const material = [cbor.int(-1), cbor.bytes(secret)] as const;
        const ops = [cbor.int(4), cbor.array([cbor.int(1234), cbor.text('private')])] as const;
        expect(() => CoseKey.parse(cbor.map([type, material, ops, ops]))).toThrow(CoseError);
        expect(() => CoseKey.parse(cbor.map([type, material, [cbor.int(4), cbor.array([cbor.nullValue])]])))
            .toThrow(CoseError);
        expect(CoseKey.parse(cbor.map([type, material, ops])).allowsOperation(Op.Encrypt)).toBe(false);
    });

    it('separates signing from verification on Sign1, Sign and countersignatures', () => {
        const signer = restricted(KEY_11, Op.Sign);
        const verifier = restricted(KEY_11, Op.Verify);
        const single = CoseSign1.sign(CONTENT, signer);
        const multiple = CoseSign.sign(CONTENT, KEY_BILBO).addSignature(signer);
        const counter = CoseSign1.sign(CONTENT, KEY_BILBO).addCountersignature(signer);
        expect(single.verify(verifier.publicKey()).verified).toBe(true);
        expect(single.verify(signer.publicKey()).verified).toBe(false);
        expect(multiple.verifyAny(signer.publicKey())).toBeNull();
        expect(multiple.verifyAny(verifier.publicKey())).toBe(multiple.signatures[1]);
        expect(counter.verifyCountersignature(counter.countersignatures[0]!, signer.publicKey()).verified).toBe(false);
        expect(counter.verifyCountersignature(counter.countersignatures[0]!, verifier.publicKey()).verified).toBe(true);
        expect(() => CoseSign1.sign(CONTENT, verifier)).toThrow(/key_ops/u);
        expect(() => CoseSign.sign(CONTENT, verifier)).toThrow(/key_ops/u);
        expect(() => multiple.addSignature(verifier)).toThrow(/key_ops/u);
        expect(() => single.addCountersignature(verifier)).toThrow(/key_ops/u);
    });

    it('checks the key even when caller and protected header agree', () => {
        const expectedAlgorithm = A.ES256;
        const wrong = KEY_11.withAlgorithm(A.ESP256);
        expect(() => CoseSign1.signWithHeaders(CONTENT, wrong, CoseHeaders.create(expectedAlgorithm)))
            .toThrow(/key names/u);
        expect(CoseSign1.sign(CONTENT, KEY_11).verify(wrong.publicKey(), { expectedAlgorithm }).verified).toBe(false);
        expect(CoseSign.sign(CONTENT, KEY_11).verifyAny(wrong.publicKey(), { expectedAlgorithm })).toBeNull();
        expect(() => CoseSign1.signWithHeaders(CONTENT, CoseKey.fromSymmetricKey(secret),
                                                CoseHeaders.create(A.ESP256))).toThrow(CoseError);
        expect(() => CoseSign1.sign(CONTENT, KEY_11.withAlgorithm(A.ESP384))).toThrow(CoseError);
    });

    it('rejects conflicting and unsupported algorithm headers even with an explicit expectation', () => {
        const signed = CoseSign1.sign(CONTENT, KEY_11);
        const headers = CoseHeaders.create(A.ESP256);
        const changed = new CoseSign1(signed.protectedHeaderBytes, headers, signed.payload, signed.signature);
        expect(changed.verify(KEY_11.publicKey(), { expectedAlgorithm: A.ES256 }).verified).toBe(false);
        expect(() => CoseSign1.signWithHeaders(CONTENT, KEY_11, signed.protectedHeader, headers)).toThrow(CoseError);
        const unsupported = new CoseHeaders([[cbor.int(1), cbor.text('private')]]);
        expect(() => CoseMac0.createWithHeaders(CONTENT, mac, unsupported)).toThrow(CoseError);
        expect(() => CoseEncrypt0.encryptWithHeaders(CONTENT, aes, unsupported, null, { iv: new Uint8Array(12) }))
            .toThrow(CoseError);
        expect(() => restricted(aes)).toThrow(CoseError);
    });

    it('checks signature permissions for OKP, ML-DSA and composite keys', () => {
        for (const key of [CoseKey.fromOkpPrivateKey(CoseCurves.Ed25519, secret, { algorithm: A.Ed25519 }),
                           CoseKey.fromAkpSeed(A.MLDSA44, secret),
                           CoseKey.fromAkpSeed(A.MLDSA44_Ed25519, new Uint8Array(64))]) {
            const message = CoseSign1.sign(CONTENT, restricted(key, Op.Sign));
            expect(message.verify(restricted(key.publicKey(), Op.Verify)).verified).toBe(true);
            expect(message.verify(restricted(key.publicKey(), Op.Sign)).verified).toBe(false);
            expect(() => CoseSign1.sign(CONTENT, restricted(key, Op.Verify))).toThrow(/key_ops/u);
        }
    });

    it('checks both HMAC directions and refuses a different tag width', () => {
        const create = restricted(mac, Op.MacCreate);
        const verify = restricted(mac, Op.MacVerify);
        const direct = [CoseRecipient.direct(mac)];
        expect(() => CoseMac0.create(CONTENT, verify)).toThrow(/key_ops/u);
        expect(() => CoseMac.create(CONTENT, verify, direct)).toThrow(/key_ops/u);
        for (const message of [CoseMac0.create(CONTENT, create), CoseMac.create(CONTENT, create, direct)]) {
            expect(message.verify(verify).verified).toBe(true);
            expect(message.verify(create).verified).toBe(false);
            expect(message.verify(mac.withAlgorithm(A.HMAC256_64), { expectedAlgorithm: A.HMAC256_256 }).verified)
                .toBe(false);
        }
    });

    it('enforces content key restrictions on Encrypt0 and direct recipients', () => {
        const encrypt = restricted(aes, Op.Encrypt);
        const decrypt = restricted(aes, Op.Decrypt);
        const direct = [CoseRecipient.direct(aes)];
        const iv = new Uint8Array(12);
        expect(() => CoseEncrypt0.encrypt(CONTENT, decrypt, { iv })).toThrow(/key_ops/u);
        expect(() => CoseEncrypt.encrypt(CONTENT, decrypt, direct, { iv })).toThrow(/key_ops/u);
        for (const message of [CoseEncrypt0.encrypt(CONTENT, encrypt, { iv }),
                               CoseEncrypt.encrypt(CONTENT, encrypt, direct, { iv: new Uint8Array(12).fill(1) })]) {
            expect(message.decrypt(decrypt).decrypted).toBe(true);
            expect(message.decrypt(encrypt).decrypted).toBe(false);
            expect(message.decrypt(mac, { expectedAlgorithm: A.A256GCM }).decrypted).toBe(false);
        }
    });

    it('checks the wrapping key separately from the content key', () => {
        const wrap = restricted(kek, Op.WrapKey);
        const unwrap = restricted(kek, Op.UnwrapKey);
        const recipient = CoseRecipient.keyWrap(secret, wrap);
        expect(() => CoseRecipient.keyWrap(secret, unwrap)).toThrow(/key_ops/u);
        expect(() => CoseRecipient.keyWrap(secret, mac)).toThrow(/key names/u);
        expect(recipient.contentKey(wrap)).toBeNull();
        expect(recipient.contentKey(kek.withAlgorithm(A.A256GCM))).toBeNull();
        expect(recipient.contentKey(unwrap)).toEqual(secret);
        expect(CoseMac.create(CONTENT, mac, [recipient]).verify(unwrap).verified).toBe(true);
    });

    it('continues past an incompatible direct recipient to an authorized wrapping key', () => {
        const recipients = [CoseRecipient.direct(aes), CoseRecipient.keyWrap(secret, kek)];
        const message = CoseEncrypt.encrypt(CONTENT, aes, recipients, { iv: new Uint8Array(12).fill(2) });
        const parsed = CoseEncrypt.parse(message.toBytes());
        expect(parsed.decrypt(restricted(kek, Op.WrapKey)).decrypted).toBe(false);
        expect(parsed.decrypt(restricted(kek, Op.UnwrapKey))).toEqual({ decrypted: true, plaintext: CONTENT });
        expect(parsed.decrypt(restricted(aes, Op.Decrypt)).decrypted).toBe(true);
    });

    it('honours both permitted AES operation pairs on import', () => {
        const iv = new Uint8Array(12).fill(3);
        const message = CoseEncrypt0.encrypt(CONTENT, restricted(aes, Op.WrapKey), { iv });
        expect(message.decrypt(restricted(aes, Op.UnwrapKey)).decrypted).toBe(true);
        const recipient = CoseRecipient.keyWrap(secret, restricted(kek, Op.Encrypt));
        expect(recipient.contentKey(restricted(kek, Op.Decrypt))).toEqual(secret);
    });

    it('enforces algorithm and role on both sides of ECDH', () => {
        const pair = (byte: number) => CoseKey.fromPrivateScalar(CoseCurves.P256, new Uint8Array(32).fill(byte),
                                                                  { algorithm: A.ECDH_ES_HKDF_256 });
        const receiver = restricted(pair(1), Op.DeriveBits);
        const sender = restricted(pair(2), Op.DeriveKey);
        const { recipient, contentKey } = CoseRecipient.ecdhDirect(receiver.publicKey(), sender, A.A128GCM);
        expect(recipient.contentKey(receiver, A.A128GCM)).toEqual(contentKey.privateKeyBytes());
        expect(recipient.contentKey(restricted(pair(1), Op.Sign), A.A128GCM)).toBeNull();
        expect(recipient.contentKey(receiver.withAlgorithm(A.ECDH_ES_HKDF_512), A.A128GCM)).toBeNull();
        expect(() => CoseRecipient.ecdhDirect(restricted(pair(1), Op.Verify).publicKey(), sender, A.A128GCM))
            .toThrow(/key_ops/u);
        expect(() => CoseRecipient.ecdhDirect(receiver.publicKey(), restricted(pair(2), Op.Sign), A.A128GCM))
            .toThrow(/key_ops/u);
        expect(() => CoseRecipient.ecdhKeyWrap(secret, receiver.publicKey(), sender, A.ECDH_ES_A128KW))
            .toThrow(/key names/u);
    });
});
