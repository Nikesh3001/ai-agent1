import assert from 'node:assert/strict';
import test from 'node:test';
import {
  createPcmRingBuffer,
  DEFAULT_GEMINI_VOICE,
  getGeminiVoiceGender,
  int16LeBytesToFloat32,
  isSpeakableTtsText,
  markRingBufferEnd,
  normalizeGeminiVoice,
  pullResampledFromRingBuffer,
  pushRingBuffer,
} from './pcmAudioBuffer.ts';

test('int16LeBytesToFloat32 decodes signed 16-bit LE samples and preserves odd-byte carry across TCP splits', () => {
  const buf = new ArrayBuffer(6);
  const view = new DataView(buf);
  view.setInt16(0, 0, true);
  view.setInt16(2, 16384, true); // +0.5
  view.setInt16(4, -16384, true); // -0.5
  const fullBytes = new Uint8Array(buf);

  // Split in the middle of the second sample (odd boundary: [3 bytes], [3 bytes])
  const part1 = int16LeBytesToFloat32(fullBytes.slice(0, 3), null);
  assert.equal(part1.samples.length, 1);
  assert.equal(part1.samples[0], 0);
  assert.equal(part1.carryByte, fullBytes[2]);

  const part2 = int16LeBytesToFloat32(fullBytes.slice(3), part1.carryByte);
  assert.equal(part2.samples.length, 2);
  assert.equal(part2.carryByte, null);
  assert.ok(Math.abs(part2.samples[0] - 0.5) < 1e-4);
  assert.ok(Math.abs(part2.samples[1] + 0.5) < 1e-4);

  // Single-byte packet waits cleanly without losing data
  const tiny = int16LeBytesToFloat32(fullBytes.slice(0, 1), null);
  assert.equal(tiny.samples.length, 0);
  assert.equal(tiny.carryByte, fullBytes[0]);
});

test('PCM ring buffer prebuffers, grows without dropping, resamples 24kHz->48kHz, and drains fully before ended', () => {
  const state = createPcmRingBuffer(24000, 0.05, 50); // small initial capacity forces grow
  assert.equal(state.isBuffering, true);

  // Push small chunk below prebuffer threshold: stays buffering to prevent choppy mid-word playback
  pushRingBuffer(state, new Float32Array(500).fill(0.25));
  const out = new Float32Array(256);
  const firstPull = pullResampledFromRingBuffer(state, out, 48000, 1.0);
  assert.equal(firstPull.drainedEnded, false);
  assert.equal(out[0], 0);

  // Push past prebuffer threshold & initial capacity (triggers automatic grow)
  const remaining = new Float32Array(1200).fill(0.5);
  pushRingBuffer(state, remaining);
  assert.equal(state.isBuffering, false);
  assert.equal(state.available, 1700);

  // Mark end of stream; must NOT report drainedEnded until every sample is consumed
  markRingBufferEnd(state);
  let totalRead = 0;
  let ended = false;
  for (let i = 0; i < 40; i++) {
    const res = pullResampledFromRingBuffer(state, out, 48000, 1.0);
    totalRead += out.length;
    if (res.drainedEnded) {
      ended = true;
      break;
    }
  }
  assert.equal(ended, true);
  assert.equal(state.available, 0);
  // At 24kHz -> 48kHz (2x), 1700 input samples produce ~3400 output frames
  assert.ok(totalRead >= 3328 && totalRead <= 3840);
});

test('normalizeGeminiVoice and isSpeakableTtsText handle allowlist and empty punctuation', () => {
  assert.equal(normalizeGeminiVoice('kore'), 'Kore');
  assert.equal(normalizeGeminiVoice('unknown-voice'), DEFAULT_GEMINI_VOICE);
  assert.equal(isSpeakableTtsText('... — !'), false);
  assert.equal(isSpeakableTtsText('Hello there.'), true);
});

test('getGeminiVoiceGender maps all presets accurately and defaults unknown voices to female', () => {
  assert.equal(getGeminiVoiceGender('Kore'), 'female');
  assert.equal(getGeminiVoiceGender('Zephyr'), 'female');
  assert.equal(getGeminiVoiceGender('Puck'), 'male');
  assert.equal(getGeminiVoiceGender('Charon'), 'male');
  assert.equal(getGeminiVoiceGender('Fenrir'), 'male');
  assert.equal(getGeminiVoiceGender('unknown-voice'), 'female');
});
