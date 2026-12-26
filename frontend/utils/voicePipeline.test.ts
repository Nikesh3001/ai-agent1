import assert from 'node:assert/strict';
import test from 'node:test';
import {
  computeAdaptiveSilenceMs,
  CONTINUATION_SILENCE_MS,
  DEFAULT_SILENCE_MS,
  extractReadySpeechChunk,
  MAX_TTS_CHUNK_CHARS,
  mergeTranscriptSegments,
  MIN_SILENCE_MS,
  sanitizeTextForSpeech,
  selectBestVoiceMatch,
  selectFastestVoice,
  SHORT_QUESTION_SILENCE_MS,
  splitIntoSpeakableChunks,
} from './voicePipeline.ts';

test('adaptive silence timing extends mid-sentence pauses and shortens finished questions', () => {
  assert.equal(computeAdaptiveSilenceMs('What time is it?'), MIN_SILENCE_MS);
  assert.equal(computeAdaptiveSilenceMs('Tell me a quick joke.'), MIN_SILENCE_MS);
  assert.equal(computeAdaptiveSilenceMs('I wanted to ask about the server and'), CONTINUATION_SILENCE_MS);
  assert.equal(computeAdaptiveSilenceMs('Wait let me think because'), CONTINUATION_SILENCE_MS);
  assert.equal(computeAdaptiveSilenceMs('Please explain distributed caching in Redis'), DEFAULT_SILENCE_MS);
  assert.equal(computeAdaptiveSilenceMs('What is React'), SHORT_QUESTION_SILENCE_MS);
  assert.equal(computeAdaptiveSilenceMs('Search for Nikesh Reddy'), SHORT_QUESTION_SILENCE_MS);
});

test('mergeTranscriptSegments prevents duplicate words across browser auto-restarts', () => {
  assert.equal(
    mergeTranscriptSegments('Hello I want to check', 'want to check my schedule for tomorrow'),
    'Hello I want to check my schedule for tomorrow'
  );
  assert.equal(
    mergeTranscriptSegments('Good morning nexus', 'good morning nexus'),
    'Good morning nexus'
  );
  assert.equal(
    mergeTranscriptSegments('First sentence here.', 'Second sentence starts.'),
    'First sentence here. Second sentence starts.'
  );
});

test('extractReadySpeechChunk flushes eagerly on first clause and skips abbreviations', () => {
  const firstClause = 'When designing a fast voice assistant, keeping first chunk latency low matters';
  const res1 = extractReadySpeechChunk(firstClause, 0, true);
  assert.ok(res1, 'Expected eager clause flush on first chunk');
  assert.ok(res1.chunk.includes('When designing a fast voice assistant,'));

  // Subsequent chunks wait for full sentence boundary rather than splitting on commas
  const res2 = extractReadySpeechChunk(firstClause, 0, false);
  assert.equal(res2, null);

  // Do not split on Dr. abbreviation
  const abbrText = 'Dr. Smith recommends drinking water before speaking.';
  const res3 = extractReadySpeechChunk(abbrText, 0, true);
  assert.ok(res3);
  assert.equal(res3.chunk.trim(), 'Dr. Smith recommends drinking water before speaking.');
});

test('extractReadySpeechChunk respects unclosed code fences', () => {
  const text = 'Here is an example: ```js\nconsole.log(1);';
  const first = extractReadySpeechChunk(text, 0, true);
  assert.ok(first);
  const insideFence = extractReadySpeechChunk(text, first.nextCursor, false);
  assert.equal(insideFence, null);

  const closed = text + '\n``` Done.';
  const afterFence = extractReadySpeechChunk(closed, first.nextCursor, false);
  assert.ok(afterFence);
  assert.equal(afterFence.chunk, 'code snippet omitted.');
});

test('sanitizeTextForSpeech and splitIntoSpeakableChunks strip noise and bound chunk size', () => {
  const raw = '## Summary\n- Check [docs](https://example.com) and https://foo.bar/baz\n```ts\nconst x=1;\n```';
  const clean = sanitizeTextForSpeech(raw);
  assert.ok(!clean.includes('https://'));
  assert.ok(!clean.includes('##'));
  assert.ok(clean.includes('code snippet omitted.'));

  const longSentence = Array(50).fill('speaking').join(' ') + '.';
  const chunks = splitIntoSpeakableChunks(longSentence);
  assert.ok(chunks.length >= 2);
  for (const chunk of chunks) {
    assert.ok(chunk.length <= MAX_TTS_CHUNK_CHARS);
  }
});

test('selectFastestVoice prefers local natural voice matching requested gender and language', () => {
  const voices = [
    { name: 'Google UK English Male', lang: 'en-GB', localService: false, default: true },
    { name: 'Daniel', lang: 'en-GB', localService: true, default: false },
    { name: 'Samantha', lang: 'en-US', localService: true, default: false },
    { name: 'Shruti', lang: 'te-IN', localService: true, default: false },
    { name: 'Zarvox', lang: 'en-US', localService: true, default: false },
    { name: 'Amelie', lang: 'fr-FR', localService: true, default: false },
  ];
  assert.equal(selectFastestVoice(voices, { preferredGender: 'female' })?.name, 'Samantha');
  assert.equal(selectFastestVoice(voices, { preferredGender: 'male' })?.name, 'Daniel');
  assert.equal(selectFastestVoice(voices, { preferredGender: 'female', lang: 'te-IN' })?.name, 'Shruti');
});

test('selectBestVoiceMatch strictly rejects opposite-gender default local voices', () => {
  const maleOnlyVoices = [
    { name: 'Microsoft David Desktop - English (United States)', lang: 'en-US', localService: true, default: true },
    { name: 'Daniel', lang: 'en-GB', localService: true, default: false },
    { name: 'Rishi', lang: 'en-IN', localService: true, default: false },
  ];
  const femaleAttempt = selectBestVoiceMatch(maleOnlyVoices, { preferredGender: 'female', lang: 'en-US' });
  assert.equal(femaleAttempt.voice, null);
  assert.equal(femaleAttempt.genderConfirmed, false);

  const femaleOnlyVoices = [
    { name: 'Microsoft Zira Desktop - English (United States)', lang: 'en-US', localService: true, default: true },
    { name: 'Samantha', lang: 'en-US', localService: true, default: false },
  ];
  const maleAttempt = selectBestVoiceMatch(femaleOnlyVoices, { preferredGender: 'male', lang: 'en-US' });
  assert.equal(maleAttempt.voice, null);
  assert.equal(maleAttempt.genderConfirmed, false);

  const unknownOnly = [{ name: 'English Default', lang: 'en-US', localService: true, default: true }];
  const neutralAttempt = selectBestVoiceMatch(unknownOnly, { preferredGender: 'female', lang: 'en-US' });
  assert.equal(neutralAttempt.voice?.name, 'English Default');
  assert.equal(neutralAttempt.genderConfirmed, false);

  const withGoogleFemale = [
    { name: 'Microsoft David Desktop - English (United States)', lang: 'en-US', localService: true, default: true },
    { name: 'Google US English', lang: 'en-US', localService: false, default: false },
  ];
  const koreMatch = selectBestVoiceMatch(withGoogleFemale, { preferredGender: 'female', lang: 'en-US' });
  assert.equal(koreMatch.voice?.name, 'Google US English');
  assert.equal(koreMatch.genderConfirmed, true);
});
