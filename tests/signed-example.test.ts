/*
 * Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.TS>
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The worked signed record of the specification, end to end.
 *
 * These bytes were produced by the C# reference implementation and published
 * in `MetrologicalCBOR/tag-44252-signed-example.md`: one charging transaction,
 * two meter readings with their GUM uncertainties signed by the meter, bundled
 * and signed by the charging station, countersigned by the operator. This
 * implementation never saw them being made.
 *
 * It is the test that ties the two halves of this repository together. A
 * metrological reading encodes to a pure function of its value, unit, prefix
 * and uncertainty, so the same reading always produces the same bytes — and
 * therefore the same signature. If the TypeScript and the C# codecs disagreed
 * about one byte of one reading, the meter's signature would fail here, and it
 * would fail in a way no amount of unit testing on either side would find.
 *
 * The example keys are the specification's own. They secure nothing.
 */

import { describe, expect, it }              from 'vitest';

import { cbor, CoseAlgorithms, CoseCurves,
         CoseEncrypt, CoseKey,
         CoseSign1, HeaderLabel, signWith }  from '../src/index.ts';
import { hex, unhex }                        from './vectors.ts';

import { formatMetrologicalValue,
         METROLOGICAL_VALUE_TAG,
         metrologicalValueFromCbor }         from '@vanaheimr/metrological-cbor';


import { KEYS, KEY_IDENTIFIERS, SIGNED_RECORD, backend, envelope, externalAad, metered,
         open, readings, record, signTransaction, transaction } from './charging-record.ts';


describe('the signed record of the specification', () => {

    it('is a 713-byte COSE_Sign1 signed by the charging station', () => {

        expect(unhex(SIGNED_RECORD)).toHaveLength(713);
        expect(record.isTagged).toBe(true);
        expect(record.algorithm?.name).toBe('ES256');
        expect(hex(record.keyIdentifier!)).toBe(KEY_IDENTIFIERS.station);

    });

    it('verifies against the station key', () => {
        expect(record.verify(KEYS.station.publicKey())).toStrictEqual({ verified: true });
    });

    it('is reproduced byte for byte by signing the structure this library builds', () => {

        // The stronger claim. RFC 6979 makes the signature a function of what
        // it signs, so if this library assembled a Sig_structure differing from
        // the signer's by a single byte, this signature would differ entirely.
        const again = signWith(CoseAlgorithms.ES256,
                               CoseCurves.P256,
                               record.toBeSigned(),
                               KEYS.station.privateKeyBytes());

        expect(hex(again)).toBe(hex(record.signature));

    });

    it('re-encodes to the very bytes it was read from', () => {
        expect(hex(record.toBytes())).toBe(SIGNED_RECORD.toUpperCase());
    });

});


describe('the meter readings inside it', () => {

    const meterReadings = readings();

    it('are two COSE_Sign1 messages on brainpoolP256r1', () => {

        expect(meterReadings).toHaveLength(2);

        for (const reading of meterReadings) {
            expect(reading.algorithm?.name).toBe('ESB256');
            expect(hex(reading.keyIdentifier!)).toBe(KEY_IDENTIFIERS.meter);
        }

    });

    it('each verify against the meter key', () => {

        for (const reading of meterReadings)
            expect(reading.verify(KEYS.meter.publicKey())).toStrictEqual({ verified: true });

    });

    it('are each reproduced byte for byte', () => {

        for (const reading of meterReadings) {

            const again = signWith(CoseAlgorithms.ESB256,
                                   CoseCurves.brainpoolP256r1,
                                   reading.toBeSigned(),
                                   KEYS.meter.privateKeyBytes());

            expect(hex(again)).toBe(hex(reading.signature));

        }

    });

    it('carry the metrological values the specification prints', () => {

        const stated: string[] = [];

        for (const reading of meterReadings) {

            cbor.walk(cbor.decode(reading.payload!, { strict: false }), value => {
                if (cbor.isTagged(value, METROLOGICAL_VALUE_TAG))
                    stated.push(formatMetrologicalValue(metrologicalValueFromCbor(value, { strict: false })));
            });

        }

        // Read by this library out of the very bytes the meter's signature
        // covers — which is the whole point of signing a metrological value.
        // Section 4 of the example document prints the same two readings.
        expect(stated).toStrictEqual([
            '(1234.567 ±12.3) kWh, k=2, p=0.95, dist=normal',
            '(1259.869 ±12.6) kWh, k=2, p=0.95, dist=normal',
        ]);

    });

});


describe('the operator countersignature', () => {

    it('vouches for the station signature without changing it', () => {

        expect(record.countersignatures).toHaveLength(1);

        const countersignature = record.countersignatures[0]!;

        expect(countersignature.algorithm?.name).toBe('ES384');
        expect(hex(countersignature.keyIdentifier!)).toBe(KEY_IDENTIFIERS.operator);

        expect(record.verifyCountersignature(countersignature,
                                             KEYS.operator.publicKey())).toStrictEqual({ verified: true });

    });

    it('is not accepted with the wrong party\'s key', () => {

        expect(record.verifyCountersignature(record.countersignatures[0]!,
                                             KEYS.station.publicKey()).verified).toBe(false);

    });

});


describe('the key identifiers of the record', () => {

    it('are the leading bytes of each key\'s RFC 9679 thumbprint', () => {

        // Everyone holding the public key can recompute the identifier, so no
        // registry is needed beyond an agreement on its length.
        for (const [party, stated] of Object.entries(KEY_IDENTIFIERS))
            expect(hex(KEYS[party as keyof typeof KEYS].thumbprintKeyIdentifier(8))).toBe(stated);

    });

    it('are the same for the public and the private half of a key', () => {

        for (const key of Object.values(KEYS))
            expect(hex(key.thumbprint())).toBe(hex(key.publicKey().thumbprint()));

    });

});


function damageSignature(message: CoseSign1): CoseSign1 {
    const bytes = message.toBytes();
    bytes[bytes.length - 1] = bytes[bytes.length - 1]! ^ 1;
    return CoseSign1.parse(bytes);
}


describe('the charging transaction inside COSE_Encrypt', () => {

    function verifyLayers(station: CoseSign1) {
        expect(station.countersignatures).toHaveLength(1);
        return {
            readings: readings(station).map(value => value.verify(KEYS.meter.publicKey()).verified),
            station:  station.verify(KEYS.station.publicKey()).verified,
            operator: station.verifyCountersignature(station.countersignatures[0]!, KEYS.operator.publicKey()).verified,
        };
    }

    const signed = signTransaction(metered);
    const sealed = envelope(signed, 1);

    it('reproduces the published record and verifies every layer after decryption', () => {

        expect(hex(signed.toBytes())).toBe(SIGNED_RECORD);
        expect(sealed.isTagged).toBe(true);
        expect(sealed.recipients[0]!.algorithm).toBe(CoseAlgorithms.A128KW);

        const recovered = open(sealed);
        expect(hex(recovered.toBytes())).toBe(SIGNED_RECORD);
        expect(verifyLayers(recovered)).toEqual({ readings: [true, true], station: true, operator: true });

    });

    it('withholds the record for a different recipient, external data or ciphertext', () => {

        const other      = CoseKey.fromSymmetricKey(new Uint8Array(16), { algorithm: CoseAlgorithms.A128KW });
        const ciphertext = sealed.ciphertext!;
        ciphertext[0] = ciphertext[0]! ^ 1;
        const damaged = new CoseEncrypt(sealed.protectedHeaderBytes, sealed.unprotectedHeader,
                                        ciphertext, sealed.recipients);

        for (const result of [sealed.decrypt(other, { externalAad }),
                              sealed.decrypt(backend, { externalAad: externalAad.slice(1) }),
                              damaged.decrypt(backend, { externalAad })]) {
            expect(result.decrypted).toBe(false);
            expect(result).not.toHaveProperty('plaintext');
        }

    });

    it('detects an invalid end reading even when both outer signers signed it', () => {

        const end = damageSignature(metered[1]!);

        const recovered = open(envelope(signTransaction([metered[0]!, end]), 2));
        expect(verifyLayers(recovered)).toEqual({ readings: [true, false], station: true, operator: true });

    });

    it('binds the station and operator to the transaction metadata while the readings stand alone', () => {

        const changed = new CoseSign1(signed.protectedHeaderBytes, signed.unprotectedHeader,
                                      transaction(metered, 'DE*GEF*E12345678*2'), signed.signature);

        expect(verifyLayers(open(envelope(changed, 3))))
            .toEqual({ readings: [true, true], station: false, operator: false });

    });

    it('detects a reversal of the start and end readings even though each still verifies', () => {

        const swapped = new CoseSign1(signed.protectedHeaderBytes, signed.unprotectedHeader,
                                      transaction([...metered].reverse()), signed.signature);

        expect(verifyLayers(open(envelope(swapped, 4))))
            .toEqual({ readings: [true, true], station: false, operator: false });

    });

    it('invalidates the operator countersignature when the station signature changes', () => {

        const changed = damageSignature(signed);

        expect(verifyLayers(open(envelope(changed, 5))))
            .toEqual({ readings: [true, true], station: false, operator: false });

    });

    it('keeps all three underlying signatures valid when only the countersignature changes', () => {

        const counter = signed.countersignatures[0]!;
        const bytes   = counter.toBytes();
        bytes[bytes.length - 1] = bytes[bytes.length - 1]! ^ 1;
        const headers = signed.unprotectedHeader.set(cbor.int(HeaderLabel.counterSignatureV2), cbor.decode(bytes));
        const changed = new CoseSign1(signed.protectedHeaderBytes, headers, signed.payload, signed.signature);

        expect(verifyLayers(open(envelope(changed, 6))))
            .toEqual({ readings: [true, true], station: true, operator: false });

    });

});
