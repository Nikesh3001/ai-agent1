import test from 'node:test';
import assert from 'node:assert/strict';
import {
  MAX_EMBEDDING_DIMS,
  computeLocalVector,
  cosineSimilarity,
  isValidEmbeddingVector,
  retrieveRelevantMemories,
  validateEmbeddingVector,
} from './memoryEngine';
import type { MemoryItem } from '../types';

test('isValidEmbeddingVector accepts valid bounded finite number arrays', () => {
  assert.equal(isValidEmbeddingVector([0.1, -0.5, 0, 1.25]), true);
  assert.equal(isValidEmbeddingVector(new Array(MAX_EMBEDDING_DIMS).fill(0.01)), true);
  assert.equal(isValidEmbeddingVector(computeLocalVector('hello world')), true);
});

test('isValidEmbeddingVector rejects mid-array non-numbers, NaN, Infinity, empty, and oversized arrays', () => {
  assert.equal(isValidEmbeddingVector([0.1, 'corrupted', 0.2]), false);
  assert.equal(isValidEmbeddingVector([0.1, null, 0.2]), false);
  assert.equal(isValidEmbeddingVector([0.1, undefined, 0.2]), false);
  assert.equal(isValidEmbeddingVector([0.1, {}, 0.2]), false);
  assert.equal(isValidEmbeddingVector([0.1, Number.NaN, 0.2]), false);
  assert.equal(isValidEmbeddingVector([0.1, Number.POSITIVE_INFINITY, 0.2]), false);
  assert.equal(isValidEmbeddingVector([0.1, Number.NEGATIVE_INFINITY, 0.2]), false);
  assert.equal(isValidEmbeddingVector([]), false);
  assert.equal(isValidEmbeddingVector(new Array(MAX_EMBEDDING_DIMS + 1).fill(0.1)), false);
  assert.equal(isValidEmbeddingVector('not-an-array'), false);
});

test('validateEmbeddingVector returns a clean copy or undefined without shifting indices', () => {
  const input = [0.25, 0.5, 0.75];
  const copy = validateEmbeddingVector(input);
  assert.deepEqual(copy, [0.25, 0.5, 0.75]);
  assert.notEqual(copy, input);

  // Must reject entire corrupted vector instead of stripping the middle element
  assert.equal(validateEmbeddingVector([0.25, 'bad', 0.75]), undefined);
  assert.equal(validateEmbeddingVector([0.25, Number.NaN, 0.75]), undefined);
});

test('cosineSimilarity returns 0 instead of NaN when any middle element is invalid', () => {
  const bad = [1, 'evil' as unknown as number, 0];
  const good = [1, 0, 0];
  assert.equal(cosineSimilarity(bad, good), 0);
  assert.equal(cosineSimilarity(good, bad), 0);
  assert.equal(cosineSimilarity([1, Number.NaN, 0], good), 0);
  assert.ok(cosineSimilarity(good, good) > 0.99);
});

test('retrieveRelevantMemories safely falls back when stored memory has a corrupted middle element', () => {
  const corruptedVec = computeLocalVector('typescript testing') as unknown[];
  corruptedVec[Math.floor(corruptedVec.length / 2)] = 'injected_string';

  const memories: MemoryItem[] = [
    {
      id: 'm1',
      category: 'preferences',
      title: 'TypeScript testing preference',
      content: 'Prefer node:test with strict assertions for TypeScript modules.',
      priority: 4,
      embedding: corruptedVec as number[],
      updatedAt: 'now',
    },
    {
      id: 'm2',
      category: 'saved_facts',
      title: 'Coffee order',
      content: 'Oat milk flat white.',
      priority: 2,
      embedding: computeLocalVector('coffee order oat milk'),
      updatedAt: 'now',
    },
  ];

  const ranked = retrieveRelevantMemories('typescript testing', memories);
  assert.ok(ranked.length >= 1);
  assert.equal(Number.isFinite(ranked[0].score), true);
  assert.equal(ranked[0].memory.id, 'm1');
});
