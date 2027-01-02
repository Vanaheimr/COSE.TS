/*
 * Copyright (c) 2026-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.TS>
 * SPDX-License-Identifier: Apache-2.0
 */

import { existsSync } from 'node:fs';
import { resolve } from 'node:path';
import ts from 'typescript';
import { expect, it } from 'vitest';

// Follow re-exports so moving a declaration between internal modules is harmless.
// Keep constructor visibility, but ignore implementation details of classes.
function publicDeclaration(node: ts.Declaration): ts.Node {
    if (!ts.isClassDeclaration(node))
        return node;
    const members = node.members.filter(member =>
        ts.isConstructorDeclaration(member) ||
        !(ts.getCombinedModifierFlags(member) & ts.ModifierFlags.Private));
    return ts.factory.updateClassDeclaration(node, node.modifiers, node.name,
                                             node.typeParameters, node.heritageClauses, members);
}

it.runIf(existsSync('dist/index.d.ts'))('keeps the reviewed public declarations of the built package', async () => {
    const path = resolve('dist/index.d.ts');
    const program = ts.createProgram([path], {
        module: ts.ModuleKind.NodeNext, types: [], noEmit: true,
    });
    const checker = program.getTypeChecker();
    const entry = checker.getSymbolAtLocation(program.getSourceFile(path)!)!;
    const printer = ts.createPrinter({ removeComments: true, newLine: ts.NewLineKind.LineFeed });
    const api = checker.getExportsOfModule(entry).map(symbol => {
        const target = symbol.flags & ts.SymbolFlags.Alias ? checker.getAliasedSymbol(symbol) : symbol;
        const declarations = target.getDeclarations() ?? [];
        if (!declarations.length)
            throw new Error(`Unresolved public symbol ${symbol.name}`);
        const body = declarations.map(node => {
            const file = node.getSourceFile();
            if (program.isSourceFileFromExternalLibrary(file))
                return `from @vanaheimr/metrological-cbor: ${ts.isSourceFile(node) ? symbol.name : target.name}`;
            return printer.printNode(ts.EmitHint.Unspecified, publicDeclaration(node), file);
        }).join('\n');
        const typeOnly = symbol.declarations?.some(decl =>
            ts.isExportSpecifier(decl) && (decl.isTypeOnly || decl.parent.parent.isTypeOnly));
        const kind = typeOnly ? 'type' : 'export';
        return `${kind} ${symbol.name}\n${body}`;
    });
    expect(api.length).toBeGreaterThan(0);
    await expect(api.sort().join('\n\n') + '\n').toMatchFileSnapshot('./public-api.txt');
});
