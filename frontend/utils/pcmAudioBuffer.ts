/**
 * Pure PCM decoding, odd-byte carry handling, ring-buffer utilities, and Gemini TTS voice presets.
 * Decoupled from browser audio APIs so streaming invariants are deterministic and unit-testable.
 */

export const GEMINI_TTS_SAMPLE_RATE = 24000;

export const GEMINI_VOICE_PRESETS = ['Zephyr', 'Kore', 'Puck', 'Charon', 'Fenrir'] as const;
export type GeminiVoiceName = (typeof GEMINI_VOICE_PRESETS)[number];
export type VoiceGender = 'female' | 'male';

export const GEMINI_VOICE_META: Record<
  GeminiVoiceName,
  { gender: VoiceGender; shortTag: 'F' | 'M'; tone: string }
> = {
  Zephyr: { gender: 'female', shortTag: 'F', tone: 'Warm' },
  Kore: { gender: 'female', shortTag: 'F', tone: 'Clear' },
  Puck: { gender: 'male', shortTag: 'M', tone: 'Upbeat' },
  Charon: { gender: 'male', shortTag: 'M', tone: 'Calm' },
  Fenrir: { gender: 'male', shortTag: 'M', tone: 'Deep' },
};

export const DEFAULT_GEMINI_VOICE: GeminiVoiceName = 'Zephyr';

export function normalizeGeminiVoice(raw?: string | null): GeminiVoiceName {
  if (!raw) return DEFAULT_GEMINI_VOICE;
  const trimmed = raw.trim().toLowerCase();
  const match = GEMINI_VOICE_PRESETS.find((v) => v.toLowerCase() === trimmed);
  return match || DEFAULT_GEMINI_VOICE;
}

export function getGeminiVoiceGender(raw?: string | null): VoiceGender {
  return GEMINI_VOICE_META[normalizeGeminiVoice(raw)].gender;
}

/**
 * Converts arbitrary byte chunks of 16-bit signed little-endian mono PCM (audio/l16)
 * into normalized Float32 samples in [-1, 1], carrying over a trailing odd byte across
 * TCP/HTTP chunk boundaries so samples never shift or corrupt into static.
 */
export function int16LeBytesToFloat32(
  chunk: Uint8Array,
  carryByte: number | null = null
): { samples: Float32Array; carryByte: number | null } {
  const hasCarry = carryByte !== null;
  const totalLen = chunk.length + (hasCarry ? 1 : 0);
  if (totalLen < 2) {
    return {
      samples: new Float32Array(0),
      carryByte: totalLen === 1 ? (hasCarry ? carryByte : chunk[0]) : null,
    };
  }

  const sampleCount = Math.floor(totalLen / 2);
  const hasTrailing = totalLen % 2 === 1;
  const samples = new Float32Array(sampleCount);

  let readOffset = 0;
  let sampleIdx = 0;

  if (hasCarry) {
    const low = carryByte!;
    const high = chunk[0];
    let val = low | (high << 8);
    if (val >= 0x8000) val -= 0x10000;
    samples[sampleIdx++] = val / 32768;
    readOffset = 1;
  }

  while (sampleIdx < sampleCount) {
    const low = chunk[readOffset];
    const high = chunk[readOffset + 1];
    let val = low | (high << 8);
    if (val >= 0x8000) val -= 0x10000;
    samples[sampleIdx++] = val / 32768;
    readOffset += 2;
  }

  return {
    samples,
    carryByte: hasTrailing ? chunk[chunk.length - 1] : null,
  };
}

export interface PcmRingBufferState {
  buffer: Float32Array;
  readIndex: number;
  writeIndex: number;
  available: number;
  fractionalPos: number;
  inputSampleRate: number;
  prebufferSamples: number;
  isBuffering: boolean;
  endOfStream: boolean;
}

export function createPcmRingBuffer(
  inputSampleRate = GEMINI_TTS_SAMPLE_RATE,
  initialSeconds = 4,
  prebufferMs = 120
): PcmRingBufferState {
  return {
    buffer: new Float32Array(Math.max(512, Math.floor(inputSampleRate * initialSeconds))),
    readIndex: 0,
    writeIndex: 0,
    available: 0,
    fractionalPos: 0,
    inputSampleRate,
    prebufferSamples: Math.max(256, Math.floor((inputSampleRate * prebufferMs) / 1000)),
    isBuffering: true,
    endOfStream: false,
  };
}

export function pushRingBuffer(state: PcmRingBufferState, samples: Float32Array): void {
  if (samples.length === 0) return;
  const required = state.available + samples.length;
  if (required > state.buffer.length) {
    const nextCap = Math.max(state.buffer.length * 2, required + state.inputSampleRate);
    const nextBuf = new Float32Array(nextCap);
    for (let i = 0; i < state.available; i++) {
      nextBuf[i] = state.buffer[(state.readIndex + i) % state.buffer.length];
    }
    state.buffer = nextBuf;
    state.readIndex = 0;
    state.writeIndex = state.available;
  }

  const cap = state.buffer.length;
  for (let i = 0; i < samples.length; i++) {
    state.buffer[state.writeIndex] = samples[i];
    state.writeIndex = (state.writeIndex + 1) % cap;
  }
  state.available += samples.length;

  if (state.isBuffering && state.available >= state.prebufferSamples) {
    state.isBuffering = false;
  }
}

export function markRingBufferEnd(state: PcmRingBufferState): void {
  state.endOfStream = true;
  if (state.available > 0) {
    state.isBuffering = false;
  }
}

export function pullResampledFromRingBuffer(
  state: PcmRingBufferState,
  output: Float32Array,
  outputSampleRate: number,
  playbackRate = 1.0
): { drainedEnded: boolean; underrun: boolean } {
  const step = (state.inputSampleRate * Math.max(0.7, Math.min(2.0, playbackRate))) / outputSampleRate;
  const cap = state.buffer.length;
  let underrun = false;

  for (let i = 0; i < output.length; i++) {
    if (state.isBuffering || state.available === 0) {
      output[i] = 0;
      if (!state.endOfStream && state.available === 0) {
        underrun = true;
        state.isBuffering = true;
      }
      continue;
    }

    const s0 = state.buffer[state.readIndex];
    const s1 = state.available > 1 ? state.buffer[(state.readIndex + 1) % cap] : s0;
    output[i] = s0 + (s1 - s0) * state.fractionalPos;

    state.fractionalPos += step;
    const adv = Math.floor(state.fractionalPos);
    if (adv > 0) {
      const clamped = Math.min(adv, state.available);
      state.readIndex = (state.readIndex + clamped) % cap;
      state.available -= clamped;
      state.fractionalPos -= adv;
    }
  }

  return {
    drainedEnded: state.endOfStream && state.available === 0,
    underrun,
  };
}

/**
 * Estimates whether a text chunk is safe & meaningful to synthesize via TTS.
 * Rejects pure punctuation/whitespace so we never waste a network round-trip on empty cues.
 */
export function isSpeakableTtsText(text: string): boolean {
  return /[a-zA-Z0-9]/.test(text);
}
