/*
 * Copyright (c) 2026-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.TS>
 * SPDX-License-Identifier: Apache-2.0
 */

import { readFileSync, writeFileSync } from 'node:fs';
import { algorithmOverview, updateReadme } from './algorithms.ts';

const { document, readme } = algorithmOverview();
const updated = updateReadme(readFileSync('README.md', 'utf8'), readme);
writeFileSync('docs/algorithms.md', document);
writeFileSync('README.md', updated);
