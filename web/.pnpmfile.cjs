// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

// The workspace compiles with TypeScript 7 (the native compiler), but TS 7's
// package no longer exports the classic compiler API. Two tools still load
// that API: typescript-eslint's parser (its peer range stops at <6.1.0) and
// @hey-api/openapi-ts (the api-client generator). Give each of them its own
// private TypeScript 6 instead of the workspace's TS 7 peer. Remove this
// once both support TypeScript 7 (#731).
const CLASSIC_TYPESCRIPT = "6.0.3";
const NEEDS_CLASSIC_API = new Set([
  "@typescript-eslint/parser",
  "@typescript-eslint/typescript-estree",
  "@typescript-eslint/project-service",
  "@typescript-eslint/tsconfig-utils",
  "@typescript-eslint/type-utils",
  "@hey-api/openapi-ts",
]);

module.exports = {
  hooks: {
    readPackage(pkg) {
      if (NEEDS_CLASSIC_API.has(pkg.name) && pkg.peerDependencies?.typescript) {
        delete pkg.peerDependencies.typescript;
        if (pkg.peerDependenciesMeta) delete pkg.peerDependenciesMeta.typescript;
        pkg.dependencies = { ...pkg.dependencies, typescript: CLASSIC_TYPESCRIPT };
      }
      return pkg;
    },
  },
};
