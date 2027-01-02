/*
 * Copyright (c) 2026-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.TS>
 * SPDX-License-Identifier: Apache-2.0
 */

import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { copyFileSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const npm = process.env.npm_execpath;
assert.ok(npm, 'Run via npm run test:package');
const node = (cwd, ...args) => execFileSync(process.execPath, args, { cwd, stdio: 'inherit' });
const root = process.cwd();
// An optional second tarball exercises the exact codec candidate before its npm release.
const codec = process.argv[2];
assert.ok(process.argv.length <= 3, 'Usage: npm run test:package -- [codec.tgz]');
if (codec) {
    const lock = JSON.parse(readFileSync('package-lock.json', 'utf8'));
    const expected = lock.packages['node_modules/@vanaheimr/metrological-cbor'];
    const digest = createHash('sha512').update(readFileSync(codec)).digest('base64');
    assert.equal('sha512-' + digest, expected.integrity, 'Codec archive differs from package-lock.json');
}

const consumer = mkdtempSync(join(tmpdir(), 'cose-consumer-'));
try {
    // Pack exactly what would ship. The consumer has no workspace links or dev dependencies.
    node(root, npm, 'pack', '--ignore-scripts', '--pack-destination', consumer);
    const [archive] = readdirSync(consumer);
    assert.ok(archive?.endsWith('.tgz'));
    writeFileSync(join(consumer, 'package.json'), JSON.stringify({ private: true, type: 'module' }));
    node(consumer, npm, 'install', '--ignore-scripts', '--no-audit', '--no-fund', '--prefer-offline',
         join(consumer, archive), ...(codec ? [resolve(codec)] : []));

    const installed = join(consumer, 'node_modules', '@vanaheimr', 'cose');
    assert.equal(JSON.parse(readFileSync(join(installed, 'package.json'), 'utf8')).version,
                 JSON.parse(readFileSync('package.json', 'utf8')).version);
    for (const file of ['README.md', 'CHANGELOG.md', 'LICENSE', 'NOTICE'])
        assert.deepEqual(readFileSync(join(installed, file)), readFileSync(file));

    copyFileSync('scripts/runtime-smoke.mjs', join(consumer, 'runtime-smoke.mjs'));
    node(consumer, 'runtime-smoke.mjs');
    copyFileSync('tests/consumers/v0.17.mts', join(consumer, 'consumer.mts'));
    // Check compatibility with both the classic API and the native compiler.
    for (const compiler of ['typescript', '@typescript/native']) {
        node(consumer, resolve('node_modules', compiler, 'bin/tsc'), '--strict', '--module', 'nodenext',
             '--target', 'es2023', '--lib', 'es2023,dom', '--ignoreConfig', 'consumer.mts');
        node(consumer, 'consumer.mjs');
    }
}
finally {
    rmSync(consumer, { recursive: true, force: true });
}
