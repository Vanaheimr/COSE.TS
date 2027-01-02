/*
 * Copyright (c) 2026-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.TS>
 * SPDX-License-Identifier: Apache-2.0
 */

import { readFileSync } from 'node:fs';
import { expect, it } from 'vitest';
import { algorithmOverview, updateReadme } from '../scripts/algorithms.ts';
import { ALL_ALGORITHMS, ALL_CURVES } from '../src/index.ts';

const { document, readme } = algorithmOverview();

it('keeps both algorithm tables current', () => {
    const hint = 'Run npm run docs:algorithms and commit both Markdown files';
    const source = readFileSync('README.md', 'utf8');
    expect(readFileSync('docs/algorithms.md', 'utf8'), hint).toBe(document);
    expect(source, hint).toBe(updateReadme(source, readme));
});

it('lists every algorithm and curve exactly once in its own ID space', () => {
    const [algorithms, curves] = document.split('## Curves\n');
    const ids = (section: string) => [...section.matchAll(/^\| (-?\d+) \| `([^`]+)` \|/gmu)]
        .map(([, id, name]) => [Number(id), name]);
    expect(ids(algorithms!)).toEqual(expect.arrayContaining(ALL_ALGORITHMS.map(a => [a.id, a.name])));
    expect(ids(algorithms!)).toHaveLength(ALL_ALGORITHMS.length);
    expect(ids(curves!)).toEqual(ALL_CURVES.map(c => [c.id, c.name]));
});

it('distinguishes deprecated signatures from recognition without computation', () => {
    const [supported, recognized] = document.split('## Recognized only\n');
    expect(supported).toContain('| -8 | `EdDSA`');
    expect(supported).not.toContain(' `SHA-1` ');
    expect(recognized).toContain('| -14 | `SHA-1` | `SHA1` | Deprecated |');
});

it('refuses missing, duplicate or reversed README markers without replacing unrelated content', () => {
    const start = '<!-- algorithms:start -->';
    const end = '<!-- algorithms:end -->';
    for (const invalid of ['', start, end, end + start, start + start + end, start + end + end])
        expect(() => updateReadme(invalid, readme)).toThrow(/markers/u);
    expect(updateReadme('before' + start + 'old' + end + 'after', readme))
        .toBe('before' + start + '\n\n' + readme + '\n\n' + end + 'after');
});
