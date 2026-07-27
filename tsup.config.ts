import { defineConfig } from 'tsup';

// ENT-78a: dual ESM/CJS build for @qwentrix/sigil.
// Emits dist/index.js (CJS), dist/index.mjs (ESM), and dist/index.d.ts.
// The package is commonjs-typed (no "type":"module"), so .js = CJS and .mjs = ESM.
// esbuild is safe here: the SDK uses no reflect-metadata / @-decorators
// (instrumentedTool/instrumentedLlm are higher-order functions), so
// emitDecoratorMetadata is not required.
export default defineConfig({
  entry: ['src/index.ts'],
  format: ['cjs', 'esm'],
  dts: true,
  sourcemap: true,
  clean: true,
  target: 'node18',
  treeshake: true,
  minify: false,
});
