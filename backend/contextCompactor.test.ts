import assert from 'node:assert/strict';
import test from 'node:test';
import {
  compactConversationHistory,
  compactWhitespace,
  resolveCompactionOptions,
  trimPreserveEnds,
  type CompactableMessage,
} from './contextCompactor.ts';

test('compactWhitespace collapses extra blank lines without altering fenced code blocks', () => {
  const raw = 'Intro line   \n\n\n\nBody line\n\n```ts\nconst a = 1;\n\n\nconst b = 2;\n```\n\n\n\nOutro';
  const out = compactWhitespace(raw);
  assert.match(out, /Intro line\n\nBody line/);
  assert.match(out, /const a = 1;\n\n\nconst b = 2;/);
  assert.match(out, /```\n\nOutro$/);
});

test('trimPreserveEnds preserves opening and closing text when exceeding limit', () => {
  const longText = `OPENING_CONTEXT ${'middle '.repeat(80)}CLOSING_CONCLUSION`;
  const trimmed = trimPreserveEnds(longText, 180);
  assert.ok(trimmed.length <= 185);
  assert.match(trimmed, /OPENING_CONTEXT/);
  assert.match(trimmed, /CLOSING_CONCLUSION/);
});

test('compactConversationHistory keeps latest turn verbatim, digests older turns, and strips stale base64 blobs', () => {
  const messages: CompactableMessage[] = [];
  for (let i = 0; i < 16; i++) {
    messages.push({
      role: i % 2 === 0 ? 'user' : 'assistant',
      content: `Turn ${i}: ` + 'Detailed explanation content for long conversation. '.repeat(20),
      ...(i === 0
        ? {
            attachments: [
              {
                name: 'old-screenshot.png',
                mimeType: 'image/png',
                dataBase64: 'A'.repeat(2000),
              },
            ],
          }
        : {}),
    });
  }
  const latestContent = 'Final user question that must remain completely untouched.';
  messages.push({
    role: 'user',
    content: latestContent,
    attachments: [
      {
        name: 'current.png',
        mimeType: 'image/png',
        dataBase64: 'B'.repeat(400),
      },
    ],
  });

  const opts = resolveCompactionOptions('balanced', null);
  const res = compactConversationHistory(messages, opts);

  assert.equal(res.messages[res.messages.length - 1].content, latestContent);
  assert.equal(res.messages[res.messages.length - 1].attachments?.[0]?.name, 'current.png');
  assert.ok(res.savedCharsEstimate > 5000);
  assert.ok(res.strippedBinaryCount >= 1);
  assert.ok(res.compactedTurnCount >= 1);
  assert.ok(res.messages.every((m, idx) => idx === res.messages.length - 1 || !m.attachments?.[0]?.dataBase64 || idx >= res.messages.length - opts.keepBinaryAttachmentsCount));
});

test('compactConversationHistory uses tighter budget for Voice Mode than Research Mode', () => {
  const voice = resolveCompactionOptions('balanced', 'Voice Mode');
  const research = resolveCompactionOptions('research', 'Deep Research');
  assert.ok(voice.totalCharBudget < research.totalCharBudget);
  assert.ok(voice.recentVerbatimCount < research.recentVerbatimCount);
});
