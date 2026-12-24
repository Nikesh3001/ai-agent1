import assert from 'node:assert/strict';
import test from 'node:test';
import {
  normalizeEnvSecret,
  resolveGeminiApiKey,
  resolveNvidiaApiKey,
} from './envKeys.ts';

test('normalizeEnvSecret trims whitespace, strips matching quotes, and ignores placeholders', () => {
  assert.equal(normalizeEnvSecret(undefined), null);
  assert.equal(normalizeEnvSecret('   '), null);
  assert.equal(normalizeEnvSecret('MY_GEMINI_API_KEY'), null);
  assert.equal(normalizeEnvSecret('"MY_GEMINI_API_KEY"'), null);
  assert.equal(normalizeEnvSecret('  "real-key-123"  '), 'real-key-123');
  assert.equal(normalizeEnvSecret("  'real-key-456'  "), 'real-key-456');
  assert.equal(normalizeEnvSecret('unmatched"quote'), 'unmatched"quote');
});

test('resolveGeminiApiKey checks GEMINI_API_KEY then standard Google aliases and ignores VITE_* keys', () => {
  assert.equal(
    resolveGeminiApiKey({
      GEMINI_API_KEY: '  "gem-primary"  ',
      GOOGLE_API_KEY: 'google-alt',
    }),
    'gem-primary'
  );
  assert.equal(
    resolveGeminiApiKey({
      GEMINI_API_KEY: 'MY_GEMINI_API_KEY',
      GOOGLE_API_KEY: 'google-alt',
    }),
    'google-alt'
  );
  assert.equal(
    resolveGeminiApiKey({
      GOOGLE_GENAI_API_KEY: "'genai-alt'",
    }),
    'genai-alt'
  );
  assert.equal(
    resolveGeminiApiKey({
      VITE_GEMINI_API_KEY: 'should-never-be-read',
    }),
    null
  );
});

test('resolveNvidiaApiKey strips quotes and ignores placeholder values', () => {
  assert.equal(resolveNvidiaApiKey({ NVIDIA_API_KEY: 'MY_NVIDIA_API_KEY' }), null);
  assert.equal(resolveNvidiaApiKey({ NVIDIA_API_KEY: '"nvapi-test-123"' }), 'nvapi-test-123');
  assert.equal(resolveNvidiaApiKey({ VITE_NVIDIA_API_KEY: 'ignored' }), null);
});
