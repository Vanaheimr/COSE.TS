/*
 * Copyright (c) 2026-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.TS>
 * SPDX-License-Identifier: Apache-2.0
 */

import { cbor, CoseAlgorithms, CoseCurves, CoseEncrypt, CoseKey, CoseRecipient, CoseSign1 } from '../src/index.ts';
import { unhex } from './vectors.ts';


/** Section 6 of `tag-44252-signed-example.md`. */
export const SIGNED_RECORD =
    'D28443A10126A204484F4E4267CBA434400B8344A1013822A104486B1F337BA0EC88BB58' +
    '6061C12A64FC1DB9E8943FCB43F8D9786D2FF7F8FF4EB6BD11AA175068F6DCA81EDC7EF9' +
    '38E169461927DF33CC63E2DD90A9247CB85B5D5D95FAC1B24C5E775482E817D331E84878' +
    '416C8A43F7C7486692A3CA5F6D8FF8A182D6008BC72B092C595901FFA36872656164696E' +
    '67738258DDD28445A101390108A10448C6738177A6E6D04B5886A56474696D65C0743230' +
    '32362D30382D31355430383A31343A30305A656D657465726E3149534130303030303030' +
    '30343266656E65726779D9ACDC84C482221A0012D6870203A401C48220187B020203C482' +
    '21185F040167636F6E74657874715472616E73616374696F6E2E426567696E6B7472616E' +
    '73616374696F6E6861346631633965325840A8C6B9738D3A312248D78467C688147EA583' +
    '170D25E8F2D14475BA2404C8DE62369749AE5425975F50886C3C7C957A154DA788EF46C4' +
    '5276B1BEC4FCE2A00FA558DBD28445A101390108A10448C6738177A6E6D04B5884A56474' +
    '696D65C074323032362D30382D31355430393A30323A30305A656D657465726E31495341' +
    '3030303030303030343266656E65726779D9ACDC84C482221A0013395D0203A401C48220' +
    '187E020203C48221185F040167636F6E746578746F5472616E73616374696F6E2E456E64' +
    '6B7472616E73616374696F6E6861346631633965325840008A537E8890CEF6D909BC8324' +
    '94718173315CC01E48FD779D6897FCC081E83270FCBE16A5E6939D5F8B1D5B80C1C4EC56' +
    '9335D5B175B3B49EB0DEFD994C0A6C6B7472616E73616374696F6E686134663163396532' +
    '6F6368617267696E6753746174696F6E7244452A4745462A4531323334353637382A3158' +
    '40EE16FB2B5B12407D00DFDC582601AE543AFE062D797CE222A1411A00C92EEEB6D68E3E' +
    'B9F259C02531AB438D6CC65BC7CC888C4DC5DE27DE106AF82AD13E89A7';


/** Section 7 of the specification. */
export const KEYS = {
    meter: CoseKey.fromPrivateScalar(
        CoseCurves.brainpoolP256r1,
        unhex('08F001BB03BEF4FBD1C59F10B50555CD37D2B53421331DBFA98815A581326FB3'),
        { algorithm: CoseAlgorithms.ESB256 }),
    station: CoseKey.fromPrivateScalar(
        CoseCurves.P256,
        unhex('875E51ECF18073E8B970E6DCC5A115433456E13DF966034A5A782945D2B684D3'),
        { algorithm: CoseAlgorithms.ES256 }),
    operator: CoseKey.fromPrivateScalar(
        CoseCurves.P384,
        unhex('6952487A0A16EACE6E9A69EFD062D7671D68D23FF68722326348827C3A94E2A1' +
              '743A1DF8901B948412CCA26CA4372CED'),
        { algorithm: CoseAlgorithms.ES384 }),
} as const;

/** The key identifiers the record names, which are RFC 9679 thumbprints. */
export const KEY_IDENTIFIERS = {
    meter:    'C6738177A6E6D04B',
    station:  '4F4E4267CBA43440',
    operator: '6B1F337BA0EC88BB',
} as const;


export const record = CoseSign1.parse(unhex(SIGNED_RECORD));


/** The meter's readings, each a COSE_Sign1 of its own. */
export function readings(station: CoseSign1 = record): CoseSign1[] {

    const payload = cbor.decode(station.payload!, { strict: false });

    if (payload.type !== 'map')
        throw new Error('the station payload is not a map');

    const found = payload.entries.find(([key]) => key.type === 'text' && key.value === 'readings')?.[1];

    if (found?.type !== 'array')
        throw new Error('the station payload has no readings');

    return found.items.map(item => {

        if (item.type !== 'bytes')
            throw new Error('a reading is not a byte string');

        return CoseSign1.parse(item.value);

    });

}


export const contentKey  = CoseKey.fromSymmetricKey(unhex('849B57219DAE48DE646D07DBB533566E'),
                                              { algorithm: CoseAlgorithms.A128GCM });
export const backend     = CoseKey.fromSymmetricKey(unhex('000102030405060708090A0B0C0D0E0F'),
                                              { algorithm: CoseAlgorithms.A128KW });
const recipient   = CoseRecipient.keyWrap(contentKey.privateKeyBytes(), backend);
export const externalAad = cbor.encode(cbor.text('charging-transactions'));

// Use the two published measurement payloads as input. Rebuild all four
// signatures and the station's transaction metadata through the public API.
export const metered = readings().map(reading =>
    CoseSign1.sign(reading.payload!, KEYS.meter, { keyIdentifier: unhex(KEY_IDENTIFIERS.meter) }));

export function transaction(values: readonly CoseSign1[], station = 'DE*GEF*E12345678*1'): Uint8Array {
    return cbor.encode(cbor.map([
        [cbor.text('readings'),        cbor.array(values.map(value => cbor.bytes(value.toBytes())))],
        [cbor.text('transaction'),     cbor.text('a4f1c9e2')],
        [cbor.text('chargingStation'), cbor.text(station)],
    ]));
}

export function signTransaction(values: readonly CoseSign1[]): CoseSign1 {
    return CoseSign1.sign(transaction(values), KEYS.station, { keyIdentifier: unhex(KEY_IDENTIFIERS.station) })
                    .addCountersignature(KEYS.operator, { keyIdentifier: unhex(KEY_IDENTIFIERS.operator) });
}

// Each distinct test plaintext gets its own nonce under the fixture key.
export function envelope(signed: CoseSign1, sequence: number): CoseEncrypt {
    const iv = new Uint8Array(12);
    iv[11] = sequence;
    const encrypted = CoseEncrypt.encrypt(signed.toBytes(), contentKey, [recipient], { iv, externalAad });
    return CoseEncrypt.parse(encrypted.toBytes());
}

export function open(message: CoseEncrypt): CoseSign1 {
    const result = message.decrypt(backend, { externalAad });
    if (!result.decrypted)
        throw new Error(result.reason);
    return CoseSign1.parse(result.plaintext);
}
