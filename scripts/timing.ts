/*
 * Copyright (c) 2026-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.TS>
 * SPDX-License-Identifier: Apache-2.0
 */

/** Mean milliseconds per operation in one timed batch. */
export function batch(operation: () => void): number {
    const start = performance.now();
    let count = 0;
    do {
        operation();
        count++;
    } while (performance.now() - start < 100);
    return (performance.now() - start) / count;
}

/** All callers collect an odd number of batches. */
export function median(samples: number[]): number {
    return [...samples].sort((a, b) => a - b)[Math.floor(samples.length / 2)]!;
}
