/**
 * Pure speech-to-text (voice typing) helpers.
 * Separate from Voice Mode (orb) and MediaRecorder audio recording.
 */

import { mergeTranscriptSegments } from './voicePipeline';

/**
 * Combines the text already in the composer when dictation started,
 * the finalized speech segments, and any live interim speech preview
 * without duplicating boundary words or overwriting existing text.
 */
export function buildDictationValue(
  baseText: string,
  committedFinal: string,
  interimText: string
): string {
  const combinedSpeech = mergeTranscriptSegments(committedFinal, interimText);
  const trimmedBase = baseText.trimEnd();
  if (!combinedSpeech) return baseText;
  if (!trimmedBase) return combinedSpeech;
  const separator = /\s$/.test(baseText) ? '' : ' ';
  return `${baseText}${separator}${combinedSpeech}`;
}

/**
 * Maps Web Speech API SpeechRecognitionErrorEvent codes to clear user-facing messages.
 * Returns null for benign events (such as intentional abort or silence).
 */
export function mapSpeechErrorToMessage(code: string): string | null {
  switch (code) {
    case 'not-allowed':
    case 'service-not-allowed':
      return 'Microphone permission was denied. Allow microphone access in your browser settings and try again.';
    case 'audio-capture':
      return 'No microphone was detected. Connect a microphone and try again.';
    case 'network':
      return 'Speech recognition needs a working network connection. Check your internet and retry.';
    case 'no-speech':
      return 'No speech was detected. Speak clearly closer to your microphone and try again.';
    case 'aborted':
      return null;
    case 'language-not-supported':
      return 'Your browser does not support speech recognition for the selected language.';
    default:
      return 'Voice typing stopped unexpectedly. Click the microphone button to try again.';
  }
}
