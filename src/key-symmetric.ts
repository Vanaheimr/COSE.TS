/*
 * Copyright (c) 2026-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.TS>
 * SPDX-License-Identifier: Apache-2.0
 */

import { CoseError } from './errors.ts';
import { KeyLabel, type CoseKeyFields, type KeyParameters } from './key-fields.ts';

export function readSymmetricKey(params: KeyParameters, fields: CoseKeyFields): void {
    fields.k = params.bytes(KeyLabel.k, 'The key value of a symmetric COSE key');
    if (fields.k === null)
        throw new CoseError('A COSE key of key type Symmetric must carry its key value [RFC 9053, Section 7.3]!');
}
