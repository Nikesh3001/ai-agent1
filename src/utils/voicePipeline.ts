/**
 * Pure Web Speech API & synthesis buffering helpers.
 * Decoupled from React so timing, chunking, deduplication, and text cleanup
 * are deterministic and unit-testable.
 */

export const MIN_SILENCE_MS = 1550;
export const DEFAULT_SILENCE_MS = 2400;
export const CONTINUATION_SILENCE_MS = 3200;
export const MAX_TTS_CHUNK_CHARS = 180;
export const FIRST_CLAUSE_MIN_CHARS = 38;
export const NEXT_SENTENCE_MIN_CHARS = 14;

/** Words that strongly suggest the speaker paused mid-thought rather than finishing. */
const TRAILING_CONTINUATION_RE =
  /\b(?:and|or|but|because|so|that|which|who|when|while|if|unless|although|however|like|about|with|for|to|of|in|on|at|the|a|an|my|your|our|um|uh|well|actually|basically|maybe)\s*[,;:\u2014-]*$/i;

/** Abbreviations that end with a period but should NOT trigger a premature sentence split. */
const ABBREVIATION_END_RE =
  /\b(?:mr|mrs|ms|dr|prof|sr|jr|st|vs|etc|e\.g|i\.e|no|vol|fig|approx|dept|inc|ltd)\.\s*$/i;

/**
 * Clean markdown, code fences, links, and raw URLs into crisp natural prose for TTS.
 */
export function sanitizeTextForSpeech(raw: string): string {
  if (!raw || typeof raw !== 'string') return '';
  return raw
    .replace(/```[\s\S]*?```/g, ' code snippet omitted. ')
    .replace(/\[([^\]]+)\]\((?:[^()]*|\([^()]*\))*\)/g, '$1')
    .replace(/https?:\/\/[^\s)]+/gi, ' link ')
    .replace(/`([^`]+)`/g, '$1')
    .replace(/^\s*[-*•]\s+/gm, '')
    .replace(/^\s*\d+\.\s+/gm, '')
    .replace(/[#*_~>|]/g, '')
    .replace(/\s+/g, ' ')
    .trim();
}

/**
 * Computes an adaptive silence timeout after the speaker's latest recognized words:
 * - Short/snappy (1.55s) for clearly finished questions or statements with terminal punctuation.
 * - Extended (3.2s) when trailing off on a conjunction/filler/preposition so mid-sentence pauses never cut off.
 * - Balanced default (2.4s) otherwise.
 */
export function computeAdaptiveSilenceMs(transcript: string): number {
  const clean = transcript.trim();
  if (!clean) return DEFAULT_SILENCE_MS;

  if (TRAILING_CONTINUATION_RE.test(clean)) {
    return CONTINUATION_SILENCE_MS;
  }

  const wordCount = clean.split(/\s+/).filter(Boolean).length;
  const hasTerminalPunct = /[.!?]$/.test(clean) && !ABBREVIATION_END_RE.test(clean);
  if (hasTerminalPunct) {
    return MIN_SILENCE_MS;
  }

  if (wordCount <= 6 && /^(?:what|who|when|where|why|how|is|are|can|could|do|does|tell|show)\b/i.test(clean)) {
    return 1850;
  }

  return DEFAULT_SILENCE_MS;
}

/**
 * Joins previously committed recognition segments with the current active utterance buffer
 * without duplicating overlapping boundary phrases emitted across browser auto-restarts.
 */
export function mergeTranscriptSegments(committed: string, activeSegment: string): string {
  const prev = committed.replace(/\s+/g, ' ').trim();
  const next = activeSegment.replace(/\s+/g, ' ').trim();
  if (!prev) return next;
  if (!next) return prev;

  const prevLower = prev.toLowerCase();
  const nextLower = next.toLowerCase();

  if (prevLower.endsWith(nextLower)) {
    return prev;
  }

  // Detect overlapping suffix/prefix words (up to 6 words) across restarted SpeechRecognition sessions
  const prevWords = prev.split(' ');
  const nextWords = next.split(' ');
  const maxOverlap = Math.min(6, prevWords.length, nextWords.length);

  for (let overlap = maxOverlap; overlap >= 1; overlap--) {
    const tail = prevWords.slice(-overlap).join(' ').toLowerCase();
    const head = nextWords.slice(0, overlap).join(' ').toLowerCase();
    if (tail === head) {
      return [...prevWords, ...nextWords.slice(overlap)].join(' ').trim();
    }
  }

  return `${prev} ${next}`;
}

/**
 * Extracts the next speakable prefix from streamed model output:
 * - For the very first chunk (`isFirstChunk = true`), flushes eagerly on a natural clause boundary
 *   (`,`, `;`, `:`, `—`) once at least 38 chars arrive so speech begins immediately.
 * - For subsequent chunks, prefers complete sentence boundaries (`.`, `!`, `?`, `\n`) while
 *   avoiding splitting on abbreviations like `Dr.` or `e.g.`.
 */
export function extractReadySpeechChunk(
  fullStreamedText: string,
  spokenCursor: number,
  isFirstChunk: boolean
): { chunk: string; nextCursor: number } | null {
  if (!fullStreamedText || fullStreamedText.length <= spokenCursor) {
    return null;
  }

  const unseen = fullStreamedText.slice(spokenCursor);

  // Do not cut inside or read raw fenced code block syntax
  const openFenceCount = (fullStreamedText.slice(0, spokenCursor).match(/```/g) || []).length;
  if (openFenceCount % 2 === 1) {
    const closeIdx = unseen.indexOf('```');
    if (closeIdx === -1) return null;
    return { chunk: 'code snippet omitted.', nextCursor: spokenCursor + closeIdx + 3 };
  }

  const nextOpenFence = unseen.indexOf('```');
  if (nextOpenFence === 0) {
    const closeIdx = unseen.indexOf('```', 3);
    if (closeIdx === -1) return null;
    return { chunk: 'code snippet omitted.', nextCursor: spokenCursor + closeIdx + 3 };
  }
  if (nextOpenFence > 0) {
    const proseBeforeFence = unseen.slice(0, nextOpenFence);
    if (proseBeforeFence.trim().length > 0) {
      return { chunk: proseBeforeFence, nextCursor: spokenCursor + nextOpenFence };
    }
  }

  // 1. Check complete sentence boundaries first
  const sentenceRegex = /([.!?\n]+)(?=\s|$)/g;
  let match: RegExpExecArray | null;
  while ((match = sentenceRegex.exec(unseen)) !== null) {
    const endIdx = match.index + match[0].length;
    const candidate = unseen.slice(0, endIdx);
    if (ABBREVIATION_END_RE.test(candidate)) {
      continue;
    }
    const minChars = isFirstChunk ? 10 : NEXT_SENTENCE_MIN_CHARS;
    if (candidate.trim().length >= minChars || candidate.includes('\n')) {
      return { chunk: candidate, nextCursor: spokenCursor + endIdx };
    }
  }

  // 2. For the first utterance only, allow eager flush on a natural clause boundary for fast startup
  if (isFirstChunk && unseen.length >= FIRST_CLAUSE_MIN_CHARS) {
    const clauseRegex = /([,;:\u2014]+)\s+/g;
    while ((match = clauseRegex.exec(unseen)) !== null) {
      const endIdx = match.index + match[0].length;
      const candidate = unseen.slice(0, endIdx);
      if (candidate.trim().length >= FIRST_CLAUSE_MIN_CHARS) {
        return { chunk: candidate, nextCursor: spokenCursor + endIdx };
      }
    }
  }

  // 3. Safety valve for very long unpunctuated streams so speech never stalls indefinitely
  if (unseen.length >= MAX_TTS_CHUNK_CHARS) {
    const softBreak = unseen.lastIndexOf(' ', MAX_TTS_CHUNK_CHARS);
    const cutIdx = softBreak > 40 ? softBreak + 1 : MAX_TTS_CHUNK_CHARS;
    return { chunk: unseen.slice(0, cutIdx), nextCursor: spokenCursor + cutIdx };
  }

  return null;
}

/**
 * Splits a completed text segment into natural utterance chunks (<= MAX_TTS_CHUNK_CHARS)
 * so Web Speech synthesis stays responsive and never stalls on long paragraphs.
 */
export function splitIntoSpeakableChunks(raw: string): string[] {
  const cleaned = sanitizeTextForSpeech(raw);
  if (!cleaned) return [];

  const sentences = cleaned.match(/[^.!?]+[.!?]*/g) || [cleaned];
  const chunks: string[] = [];

  for (const sentence of sentences) {
    const trimmed = sentence.trim();
    if (!trimmed) continue;

    if (trimmed.length <= MAX_TTS_CHUNK_CHARS) {
      chunks.push(trimmed);
      continue;
    }

    const words = trimmed.split(/\s+/);
    let current = '';
    for (const word of words) {
      const candidate = current ? `${current} ${word}` : word;
      if (candidate.length > MAX_TTS_CHUNK_CHARS && current) {
        chunks.push(current.trim());
        current = word;
      } else {
        current = candidate;
      }
    }
    if (current.trim()) {
      chunks.push(current.trim());
    }
  }

  return chunks;
}

/**
 * Ranks available SpeechSynthesisVoice objects to prefer fast local natural English voices
 * over slower remote cloud synthesis voices.
 */
export function scoreSpeechVoice(voice: {
  name: string;
  lang: string;
  localService: boolean;
  default?: boolean;
}): number {
  const lang = (voice.lang || '').toLowerCase();
  const name = (voice.name || '').toLowerCase();
  if (!lang.startsWith('en')) return -10;

  let score = 0;
  if (voice.localService) score += 50; // Zero network round-trip latency
  if (lang === 'en-us') score += 15;
  else if (lang.startsWith('en-gb') || lang.startsWith('en-au') || lang.startsWith('en-in')) score += 10;
  if (voice.default) score += 5;
  if (/natural|neural|samantha|daniel|aaron|aria|serena|alex|karen/.test(name)) score += 12;
  if (/novelty|whisper|trinoids|zarvox|boing|albert|bubbles/.test(name)) score -= 40;
  return score;
}

export function selectFastestVoice<
  T extends { name: string; lang: string; localService: boolean; default?: boolean },
>(voices: readonly T[]): T | null {
  let best: T | null = null;
  let bestScore = -1;
  for (const voice of voices) {
    const score = scoreSpeechVoice(voice);
    if (score > bestScore) {
      bestScore = score;
      best = voice;
    }
  }
  return best;
}
