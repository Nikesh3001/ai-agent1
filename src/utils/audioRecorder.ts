/**
 * Pure MediaRecorder audio recording helpers.
 * Separate from Web Speech API voice typing and Voice Mode.
 */

export const AUDIO_MIME_CANDIDATES = [
  'audio/webm;codecs=opus',
  'audio/webm',
  'audio/mp4',
  'audio/ogg;codecs=opus',
  'audio/ogg',
] as const;

export function selectSupportedAudioMimeType(
  isTypeSupported?: (mime: string) => boolean
): string {
  if (typeof isTypeSupported !== 'function') return '';
  for (const candidate of AUDIO_MIME_CANDIDATES) {
    try {
      if (isTypeSupported(candidate)) return candidate;
    } catch {
      // Ignore candidate check errors on older browsers
    }
  }
  return '';
}

export function normalizeAudioMimeBase(rawMime: string): string {
  const base = (rawMime || 'audio/webm').split(';')[0].trim().toLowerCase();
  if (base === 'audio/x-m4a' || base === 'audio/m4a') return 'audio/mp4';
  if (base === 'audio/wave' || base === 'audio/x-wav') return 'audio/wav';
  return base || 'audio/webm';
}

export function getAudioFileExtension(mimeType: string): string {
  const base = normalizeAudioMimeBase(mimeType);
  switch (base) {
    case 'audio/mp4':
      return 'm4a';
    case 'audio/ogg':
      return 'ogg';
    case 'audio/wav':
      return 'wav';
    case 'audio/mpeg':
      return 'mp3';
    default:
      return 'webm';
  }
}

export function formatRecordingDuration(totalSeconds: number): string {
  const safe = Math.max(0, Math.floor(Number.isFinite(totalSeconds) ? totalSeconds : 0));
  const mins = Math.floor(safe / 60);
  const secs = safe % 60;
  return `${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}`;
}

export function mapMediaErrorToMessage(err: unknown): string {
  const name =
    err && typeof err === 'object' && 'name' in err
      ? String((err as { name?: unknown }).name || '')
      : '';
  switch (name) {
    case 'NotAllowedError':
    case 'PermissionDeniedError':
      return 'Microphone permission was denied. Allow microphone access in your browser settings to record audio.';
    case 'NotFoundError':
    case 'DevicesNotFoundError':
      return 'No microphone was found. Connect a microphone and try recording again.';
    case 'NotReadableError':
    case 'TrackStartError':
      return 'Your microphone is already in use by another app or tab. Close it and try again.';
    case 'SecurityError':
      return 'Audio recording requires a secure (HTTPS or localhost) connection.';
    case 'NotSupportedError':
      return 'Audio recording is not supported in this browser.';
    default:
      return 'Could not start audio recording. Check your microphone permissions and try again.';
  }
}
