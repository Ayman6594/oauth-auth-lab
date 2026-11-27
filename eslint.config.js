import js from '@eslint/js';
import globals from 'globals';

export default [
  js.configs.recommended,
  {
    languageOptions: { globals: globals.node },
    // `_name` = intentionally unused (Express error handlers need 4 params to be recognized).
    rules: { 'no-unused-vars': ['error', { argsIgnorePattern: '^_' }] },
  },
  { files: ['tests/**'], languageOptions: { globals: globals.jest } },
  { files: ['public/**'], languageOptions: { globals: globals.browser } },
  { files: ['docker/mongo-init.js'], languageOptions: { globals: { db: 'readonly' } } }, // runs inside mongosh
  { ignores: ['node_modules/', 'coverage/', 'logs/'] },
];
