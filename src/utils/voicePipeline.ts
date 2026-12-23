/**
 * Pure Web Speech API & synthesis buffering helpers.
 * Decoupled from React so timing, chunking, deduplication, and text cleanup
 * are deterministic and unit-testable.
 */

export const MIN_SILENCE_MS = 520;
export const DEFAULT_SILENCE_MS = 880;
export const CONTINUATION_SILENCE_MS = 1500;
export const SHORT_QUESTION_SILENCE_MS = 620;
export const MAX_TTS_CHUNK_CHARS = 220;
export const FIRST_CLAUSE_MIN_CHARS = 16;
export const NEXT_SENTENCE_MIN_CHARS = 12;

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
 * - Short/snappy (0.75s) for clearly finished questions or statements with terminal punctuation.
 * - Quick (0.85s) for short direct questions.
 * - Extended (2.1s) when trailing off on a conjunction/filler/preposition so mid-sentence pauses never cut off.
 * - Balanced default (1.25s) otherwise.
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

  if (wordCount <= 6 && /^(?:what|who|when|where|why|how|is|are|can|could|do|does|tell|show|search|find|check)\b/i.test(clean)) {
    return SHORT_QUESTION_SILENCE_MS;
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
    const minChars = isFirstChunk ? 6 : NEXT_SENTENCE_MIN_CHARS;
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

const FEMALE_VOICE_RE =
  /\b(?:female|woman|samantha|karen|serena|aria|zira|victoria|moira|tessa|fiona|ava|allison|susan|veena|heera|shruti|neerja|jenny|michelle|emma|sonia|libby|natasha|sara|maya|nora|kathy|melinda|hazel|kate|catherine|joanna|ivy|salli|kendra|kimberly|raveena|aditi|lekha|kalpana|priya|ananya|sangeeta|swara|kavya|meera|martha|stephanie|claire|emily|jessica|hannah|ashley|nicole|google\s+us\s+english(?!\s+male)|google\s+uk\s+english\s+female|en-in-x-enc|en-in-x-ene|en-us-x-sfg|en-us-x-tpf|en-us-x-iob|en-us-x-iog|en-gb-x-gba|en-gb-x-gbc)\b/i;

const MALE_VOICE_RE =
  /\b(?:male|man|daniel|aaron|alex|david|mark|fred|arthur|oliver|george|james|ryan|guy|christopher|eric|andrew|brian|steffan|matthew|joey|justin|rishi|prabhat|mohan|ravi|suresh|arjun|vikram|liam|noah|lucas|henry|thomas|edward|google\s+uk\s+english\s+male|google\s+us\s+english\s+male|en-in-x-end|en-in-x-ene-male|en-us-x-iom|en-us-x-iol|en-gb-x-rjs)\b/i;

export interface VoiceSelectionOptions {
  preferredGender?: 'female' | 'male';
  lang?: string;
}

export interface VoiceMatchResult<T> {
  voice: T | null;
  genderConfirmed: boolean;
}

/**
 * Ranks available SpeechSynthesisVoice objects to prefer fast local natural voices
 * matching the requested language and gender. Strictly rejects opposite-gender voices
 * so female presets like Kore never fall back to a male voice (e.g. David/Daniel/Rishi).
 */
export function scoreSpeechVoice(
  voice: {
    name: string;
    lang: string;
    localService: boolean;
    default?: boolean;
  },
  options: VoiceSelectionOptions = {}
): number {
  const lang = (voice.lang || '').toLowerCase();
  const name = (voice.name || '').toLowerCase();
  const wantLang = (options.lang || 'en').toLowerCase();
  const isTeluguWanted = wantLang.startsWith('te');

  if (isTeluguWanted) {
    if (!lang.startsWith('te') && !lang.startsWith('en-in')) return -1000;
  } else if (!lang.startsWith('en')) {
    return -1000;
  }

  const isFemale = FEMALE_VOICE_RE.test(name);
  const isMale = MALE_VOICE_RE.test(name) && !/female/i.test(name);

  // Never allow an explicit opposite-gender voice to win just because localService/default boosted it
  if (options.preferredGender === 'female' && isMale && !isFemale) {
    return -1000;
  }
  if (options.preferredGender === 'male' && isFemale && !isMale) {
    return -1000;
  }

  let score = 0;
  if (isTeluguWanted && lang.startsWith('te')) score += 60;
  if (voice.localService) score += 35; // Zero network round-trip latency
  if (lang === 'en-us') score += 12;
  else if (lang.startsWith('en-gb') || lang.startsWith('en-au') || lang.startsWith('en-in')) score += 9;
  if (voice.default) score += 4;
  if (/natural|neural|online/.test(name)) score += 10;

  if (options.preferredGender === 'female' && isFemale) {
    score += 120;
  } else if (options.preferredGender === 'male' && isMale) {
    score += 120;
  } else if (isFemale || isMale) {
    score += 10;
  }

  if (/novelty|whisper|trinoids|zarvox|boing|albert|bubbles|espeak/.test(name)) score -= 60;
  return score;
}

export function selectBestVoiceMatch<
  T extends { name: string; lang: string; localService: boolean; default?: boolean },
>(voices: readonly T[], options: VoiceSelectionOptions = {}): VoiceMatchResult<T> {
  let best: T | null = null;
  let bestScore = -Infinity;
  for (const voice of voices) {
    const score = scoreSpeechVoice(voice, options);
    if (score > bestScore) {
      bestScore = score;
      best = voice;
    }
  }
  if (!best || bestScore <= -40) {
    return { voice: null, genderConfirmed: false };
  }
  const name = (best.name || '').toLowerCase();
  const isFemale = FEMALE_VOICE_RE.test(name);
  const isMale = MALE_VOICE_RE.test(name) && !/female/i.test(name);
  const genderConfirmed =
    options.preferredGender === 'female'
      ? isFemale
      : options.preferredGender === 'male'
      ? isMale
      : isFemale || isMale;
  return { voice: best, genderConfirmed };
}

export function selectFastestVoice<
  T extends { name: string; lang: string; localService: boolean; default?: boolean },
>(voices: readonly T[], options: VoiceSelectionOptions = {}): T | null {
  return selectBestVoiceMatch(voices, options).voice;
}
