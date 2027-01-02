/*
 * Copyright (c) 2026-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.TS>
 * SPDX-License-Identifier: Apache-2.0
 */

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const tag = process.argv[2];
const { version } = JSON.parse(readFileSync('package.json', 'utf8'));
const lock = JSON.parse(readFileSync('package-lock.json', 'utf8'));
const changes = readFileSync('CHANGELOG.md', 'utf8');
const latest = /^## \[(\d[^\]]*)\]/mu.exec(changes)?.[1];

assert.equal(tag, `v${version}`, 'Pass the release tag matching package.json, including the v prefix');
assert.equal(lock.version, version, 'package-lock.json version mismatch');
assert.equal(lock.packages[''].version, version, 'Root package version mismatch in package-lock.json');
assert.equal(latest, version, 'The newest release in CHANGELOG.md must match package.json');
