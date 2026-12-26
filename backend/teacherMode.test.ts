import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildTeacherSystemDirective,
  detectAdaptiveSignal,
  detectLearningLevel,
  detectTeachingMode,
  isProgrammingLesson,
  isTeluguRequested,
  normalizeTeachingMode,
  shouldTeacherSearchPublicData,
} from './teacherMode.ts';

test('normalizeTeachingMode validates allowlisted modes only', () => {
  assert.equal(normalizeTeachingMode('learn'), 'learn');
  assert.equal(normalizeTeachingMode('EXAM'), 'exam');
  assert.equal(normalizeTeachingMode('  Debug  '), 'debug');
  assert.equal(normalizeTeachingMode('invalid_mode'), null);
  assert.equal(normalizeTeachingMode(null), null);
});

test('detectTeachingMode detects all 9 teaching modes from text', () => {
  assert.equal(detectTeachingMode('Teach me from scratch about HTTP'), 'learn');
  assert.equal(detectTeachingMode('Give me a coding problem on arrays'), 'practice');
  assert.equal(detectTeachingMode('Quiz me on DBMS normalization'), 'quiz');
  assert.equal(detectTeachingMode('Revise what we learned'), 'revision');
  assert.equal(detectTeachingMode('Analyze this research paper on transformers'), 'research');
  assert.equal(detectTeachingMode('Project mode: build a todo app step by step'), 'project');
  assert.equal(detectTeachingMode('Give me 5 mark and 10 mark answers on OS deadlocks'), 'exam');
  assert.equal(detectTeachingMode('Interview mode for backend engineer'), 'interview');
  assert.equal(detectTeachingMode('Debug this error in my Python code'), 'debug');
  // Falls back to explicit UI mode when no text override exists
  assert.equal(detectTeachingMode('Binary search trees', 'interview'), 'interview');
  assert.equal(detectTeachingMode('Explain DNS', 'invalid'), 'learn');
});

test('detectAdaptiveSignal detects all 7 adaptive triggers', () => {
  assert.equal(detectAdaptiveSignal("I don't understand pointers"), 'dont_understand');
  assert.equal(detectAdaptiveSignal('Explain simply please'), 'explain_simply');
  assert.equal(detectAdaptiveSignal('Give an example of closures'), 'give_example');
  assert.equal(detectAdaptiveSignal('Go deeper into memory alignment'), 'go_deeper');
  assert.equal(detectAdaptiveSignal('Test me on recursion'), 'test_me');
  assert.equal(detectAdaptiveSignal('Revise previous concepts'), 'revise');
  assert.equal(detectAdaptiveSignal('Continue'), 'continue');
  assert.equal(detectAdaptiveSignal('What is TCP?'), null);
});

test('detectLearningLevel defaults to beginner and detects higher levels', () => {
  assert.equal(detectLearningLevel('Explain recursion'), 'beginner');
  assert.equal(detectLearningLevel('I already know the basics of SQL'), 'intermediate');
  assert.equal(detectLearningLevel('Explain architecture trade-offs at advanced level'), 'advanced');
  assert.equal(detectLearningLevel('Discuss this at expert level for a PhD level review'), 'expert');
  assert.equal(detectLearningLevel('Next topic', 'User is intermediate level in Python'), 'intermediate');
});

test('isTeluguRequested detects explicit requests, Telugu script, and toggle', () => {
  assert.equal(isTeluguRequested('Explain recursion in Telugu'), true);
  assert.equal(isTeluguRequested('recursion telugu lo cheppu'), true);
  assert.equal(isTeluguRequested('రికర్షన్ అంటే ఏమిటి?'), true);
  assert.equal(isTeluguRequested('Explain recursion', true), true);
  assert.equal(isTeluguRequested('Explain recursion in English', false), false);
});

test('isProgrammingLesson and shouldTeacherSearchPublicData work accurately', () => {
  assert.equal(isProgrammingLesson('Teach me Python loops'), true);
  assert.equal(isProgrammingLesson('Explain photosynthesis'), false);
  assert.equal(shouldTeacherSearchPublicData('Explain recursion', 'learn'), false);
  assert.equal(shouldTeacherSearchPublicData('Explain attention mechanism', 'research'), true);
  assert.equal(shouldTeacherSearchPublicData('Latest 2026 LLM papers on arXiv', 'learn'), true);
});

test('buildTeacherSystemDirective includes core rules, single-question cycle, and honest memory policy', () => {
  const noMem = buildTeacherSystemDirective({
    userText: 'Explain Python recursion simply',
    explicitMode: 'learn',
  });
  assert.match(noMem, /LEARN MODE/);
  assert.match(noMem, /BEGINNER/);
  assert.match(noMem, /exactly ONE check-in question/);
  assert.match(noMem, /PROGRAMMING LESSON STRUCTURE/);
  assert.match(noMem, /ADAPTIVE SIGNAL — "Explain simply"/);
  assert.match(noMem, /No persistent cross-session learning record is loaded/);

  const withMemAndTelugu = buildTeacherSystemDirective({
    userText: 'Explain normalization in Telugu',
    explicitMode: 'exam',
    memoryContext: 'Completed 1NF and 2NF; struggled with transitive dependency.',
    hasResearchSources: true,
  });
  assert.match(withMemAndTelugu, /EXAM MODE/);
  assert.match(withMemAndTelugu, /LANGUAGE PREFERENCE — TELUGU/);
  assert.match(withMemAndTelugu, /Saved memory context is available/);
  assert.match(withMemAndTelugu, /public_records/);
});
