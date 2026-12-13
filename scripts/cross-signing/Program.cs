/*
 * Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.TS>
 * SPDX-License-Identifier: Apache-2.0
 */

using System.Text.Json;
using org.GraphDefined.Vanaheimr.Illias;

// Input contains only the published example keys and fixed test data.
using var input = JsonDocument.Parse(Console.In.ReadToEnd());
byte[] Read(string property) => Convert.FromHexString(input.RootElement.GetProperty(property).GetString()!);
COSEKey Key(string property) => COSEKey.Parse(Read(property));

var signers = new[] { Key("meter"), Key("station"), Key("operator") };
var payload = Read("payload");
var aad = new byte[][] { [1], [2], [3] };
var first = signers[0];
var multi = COSESign.Sign(payload, first.ToPrivateKey(), first.Algorithm!.Value, first.Thumbprint()[..8],
                          aad[0], DetachPayload: true, Deterministic: true);
for (var i = 1; i < signers.Length; i++)
{
    var signer = signers[i];
    multi = multi.AddSignature(signer.ToPrivateKey(), signer.Algorithm!.Value, signer.Thumbprint()[..8],
                               aad[i], payload, null, true);
}

var received = COSESign.Parse(Read("multi"));
var signatures = received.Signatures.ToArray();
if (signatures.Length != 3 || received.Payload is not null)
    throw new Exception("Expected three detached signatures");
for (var i = 0; i < signatures.Length; i++)
{
    var key = signers[i].ToPublicKey();
    if (!received.Verify(signatures[i], key, out var error, aad[i], payload, signers[i].Algorithm))
        throw new Exception($"Signature {i}: {error}");
    if (received.Verify(signatures[i], key, out _, aad[(i + 1) % 3], payload))
        throw new Exception("Wrong signer AAD verified");
}

COSESign1 Sign(byte[] bytes, COSEKey key) =>
    COSESign1.Sign(bytes, key.ToPrivateKey(), key.Algorithm!.Value, key.Thumbprint()[..8], Deterministic: true);

var readings = new[] { Read("start"), Read("end") };
var bundle = CBORValue.FromMap([
    new(CBORValue.FromText("readings"), CBORValue.FromArray(readings.Select(bytes =>
        CBORValue.FromBytes(Sign(bytes, first).ToByteArray())))),
    new(CBORValue.FromText("transaction"), CBORValue.FromText("a4f1c9e2")),
    new(CBORValue.FromText("chargingStation"), CBORValue.FromText("DE*GEF*E12345678*1"))
]);
var release = Sign(bundle.ToByteArray(), signers[1])
    .AddCountersignature(signers[2].ToPrivateKey(), signers[2].Algorithm!.Value, signers[2].Thumbprint()[..8],
                         null, null, null, true);
var content = Key("content");
var backend = Key("backend");
var external = CBORValue.FromText("charging-transactions").ToByteArray();
var envelope = COSEEncrypt.Encrypt(release.ToByteArray(), content,
    [COSERecipient.KeyWrap(content.K!, backend)], Read("iv"), external);

if (!COSEEncrypt.TryParse(Read("envelope"), out var incoming, out var parseError))
    throw new Exception(parseError);
if (incoming.Decrypt(backend, out _, out _, [0]))
    throw new Exception("Incorrect envelope AAD accepted");
if (!incoming.Decrypt(backend, out var plaintext, out var decryptError, external))
    throw new Exception(decryptError);
var station = COSESign1.Parse(plaintext);
if (!station.Verify(signers[1].ToPublicKey(), out var stationError))
    throw new Exception(stationError);
if (!station.VerifyCountersignature(station.Countersignatures.Single(), signers[2].ToPublicKey(), out var operatorError))
    throw new Exception(operatorError);
var values = CBORValue.Parse(station.Payload!).GetValue("readings").AsArray();
if (values.Count != readings.Length)
    throw new Exception("Expected two readings");
for (var i = 0; i < values.Count; i++)
{
    var reading = COSESign1.Parse(values[i].AsBytes());
    if (!reading.Verify(first.ToPublicKey(), out var error) || !readings[i].SequenceEqual(reading.Payload!))
        throw new Exception($"Reading {i}: {error ?? "unexpected payload"}");
}
Console.WriteLine(JsonSerializer.Serialize(new {
    multi = Convert.ToHexString(multi.ToByteArray()),
    envelope = Convert.ToHexString(envelope.ToByteArray())
}));
