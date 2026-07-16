/**
 * ESLint config for @qwentrix/sigil (ENT-78a).
 *
 * Uses the non-type-checked @typescript-eslint recommended set so both src/ and
 * test/ lint cleanly without wiring a full type-aware project graph (tsconfig
 * excludes test/). eslint-config-prettier (extends 'prettier') turns off stylistic
 * rules that Prettier owns. ESLint 8 (eslintrc format).
 */
module.exports = {
  root: true,
  parser: '@typescript-eslint/parser',
  parserOptions: {
    ecmaVersion: 2022,
    sourceType: 'module',
  },
  env: {
    node: true,
    es2022: true,
  },
  plugins: ['@typescript-eslint'],
  extends: [
    'eslint:recommended',
    'plugin:@typescript-eslint/recommended',
    'prettier',
  ],
  ignorePatterns: ['dist', 'node_modules', 'coverage', '*.config.ts', '*.config.js'],
  rules: {
    // The SDK prefers `unknown`; allow a warn-level escape hatch for `any` rather
    // than blocking the build on the occasional justified use.
    '@typescript-eslint/no-explicit-any': 'warn',
    '@typescript-eslint/no-unused-vars': [
      'error',
      { argsIgnorePattern: '^_', varsIgnorePattern: '^_' },
    ],
  },
};
