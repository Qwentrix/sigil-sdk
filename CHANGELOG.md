# Changelog

All notable changes to `@qwentrix/sigil` are documented here. This project adheres
to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed
- Build now emits a proper **dual ESM + CJS** bundle via `tsup`
  (`dist/index.js` CJS, `dist/index.mjs` ESM, `dist/index.d.ts` types); the
  `package.json` `exports`/`main`/`module` map is corrected so both `import` and
  `require` resolve to the right format. (ENT-78a)

### Added
- ESLint configuration (`@typescript-eslint/recommended` + Prettier). (ENT-78a)
- `publishConfig`, `prepublishOnly`, and `sideEffects: false` for a safe,
  tree-shakeable public publish. (ENT-78a)

## [0.1.0] - 2026-05-29

- Initial alpha of the `@qwentrix/sigil` TypeScript/Node.js SDK: preflight tool
  gating, DRM biscuit local verification, DLP redaction, buffered audit with
  overflow, revocation subscriber, and fail-open/closed governance.
