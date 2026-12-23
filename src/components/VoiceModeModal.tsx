import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  DEFAULT_GEMINI_VOICE,
  GEMINI_VOICE_META,
  GEMINI_VOICE_PRESETS,
  type GeminiVoiceName,
  normalizeGeminiVoice,
} from '../utils/pcmAudioBuffer';
import { PcmStreamPlayer } from '../utils/pcmStreamPlayer';
import {
  computeAdaptiveSilenceMs,
  extractReadySpeechChunk,
  mergeTranscriptSegments,
} from '../utils/voicePipeline';

interface VoiceModeModalProps {
  isOpen: boolean;
  autoSpeak: boolean;
  voiceRate: number;
  voiceName?: string;
  getAuthHeaders?: () => Promise<Record<string, string>>;
  onClose: () => void;
  onInterrupt?: () => void;
  onChangeVoiceRate?: (rate: number) => void;
  onChangeVoiceName?: (voice: string) => void;
  onSendVoicePrompt: (text: string, onDelta?: (partialText: string) => void) => Promise<string>;
}

/** Backoff caps for seamless SpeechRecognition restart after premature browser stop. */
const RESTART_BACKOFF_STEPS_MS = [40, 100, 200, 380];
/** Short acoustic tail after hardware AudioWorklet buffer drains so speaker reverb doesn't re-trigger the mic. */
const RESUME_LISTENING_DELAY_MS = 120;
/** Quick speaking-speed presets inspired by low-latency voice assistants. */
const SPEED_PRESETS = [1.0, 1.15, 1.3, 1.5] as const;

type VoiceState = 'listening' | 'thinking' | 'speaking' | 'error';

export const VoiceModeModal: React.FC<VoiceModeModalProps> = ({
  isOpen,
  autoSpeak,
  voiceRate,
  voiceName,
  getAuthHeaders,
  onClose,
  onInterrupt,
  onChangeVoiceRate,
  onChangeVoiceName,
  onSendVoicePrompt,
}) => {
  const [status, setStatus] = useState<VoiceState>('listening');
  const [errorHint, setErrorHint] = useState<string | null>(null);
  const [liveCaption, setLiveCaption] = useState<string>('');
  const [localRate, setLocalRate] = useState<number>(voiceRate || 1.12);
  const [localVoice, setLocalVoice] = useState<GeminiVoiceName>(normalizeGeminiVoice(voiceName));
  const [audioLevel, setAudioLevel] = useState<number>(0);

  // Store dynamic props in refs so parent re-renders while streaming NEVER tear down the voice session
  const isOpenRef = useRef(isOpen);
  const autoSpeakRef = useRef(autoSpeak);
  const voiceRateRef = useRef(voiceRate || 1.12);
  const localVoiceRef = useRef<GeminiVoiceName>(normalizeGeminiVoice(voiceName));
  const getAuthHeadersRef = useRef(getAuthHeaders);
  const onCloseRef = useRef(onClose);
  const onInterruptRef = useRef(onInterrupt);
  const onSendVoicePromptRef = useRef(onSendVoicePrompt);

  // Off-thread AudioWorklet PCM stream player (shared across turns for zero cold-start lag)
  const playerRef = useRef<PcmStreamPlayer | null>(null);

  useEffect(() => {
    const nextRate = voiceRate || 1.12;
    setLocalRate(nextRate);
    voiceRateRef.current = nextRate;
    playerRef.current?.setPlaybackRate(nextRate);
  }, [voiceRate]);

  useEffect(() => {
    const nextVoice = normalizeGeminiVoice(voiceName);
    setLocalVoice(nextVoice);
    localVoiceRef.current = nextVoice;
    playerRef.current?.setVoice(nextVoice);
  }, [voiceName]);

  useEffect(() => {
    isOpenRef.current = isOpen;
    autoSpeakRef.current = autoSpeak;
    getAuthHeadersRef.current = getAuthHeaders;
    onCloseRef.current = onClose;
    onInterruptRef.current = onInterrupt;
    onSendVoicePromptRef.current = onSendVoicePrompt;
  });

  // Continuous, duplicate-free SpeechRecognition state refs
  const recognitionRef = useRef<any>(null);
  const shouldKeepListeningRef = useRef(false);
  const committedTextRef = useRef('');
  const sessionFinalRef = useRef('');
  const sessionInterimRef = useRef('');
  const silenceTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const restartTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const resumeTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const restartAttemptRef = useRef(0);
  const hasSubmittedCurrentUtteranceRef = useRef(false);
  const startSessionFnRef = useRef<(() => void) | null>(null);
  const beginListeningLoopFnRef = useRef<(() => void) | null>(null);

  // Active turn cursor & session token (monotonic counter invalidates stale async streams on interrupt)
  const voiceSessionRef = useRef(0);
  const activePlayerTurnIdRef = useRef(0);
  const streamedSpokenCursorRef = useRef(0);
  const hasQueuedFirstChunkRef = useRef(false);

  const ensurePlayer = useCallback(() => {
    if (!playerRef.current) {
      playerRef.current = new PcmStreamPlayer({
        getAuthHeaders: () => (getAuthHeadersRef.current ? getAuthHeadersRef.current() : Promise.resolve({})),
        playbackRate: voiceRateRef.current,
        voice: localVoiceRef.current || DEFAULT_GEMINI_VOICE,
      });
    }
    return playerRef.current;
  }, []);

  const clearTimers = useCallback(() => {
    if (silenceTimerRef.current) {
      clearTimeout(silenceTimerRef.current);
      silenceTimerRef.current = null;
    }
    if (restartTimerRef.current) {
      clearTimeout(restartTimerRef.current);
      restartTimerRef.current = null;
    }
    if (resumeTimerRef.current) {
      clearTimeout(resumeTimerRef.current);
      resumeTimerRef.current = null;
    }
  }, []);

  const stopSpeechOutput = useCallback(() => {
    voiceSessionRef.current += 1;
    hasQueuedFirstChunkRef.current = false;
    activePlayerTurnIdRef.current = 0;
    setAudioLevel(0);
    playerRef.current?.stop();
  }, []);

  const stopRecognition = useCallback(() => {
    shouldKeepListeningRef.current = false;
    restartAttemptRef.current = 0;
    clearTimers();
    const rec = recognitionRef.current;
    recognitionRef.current = null;
    if (rec) {
      try {
        rec.onresult = null;
        rec.onend = null;
        rec.onerror = null;
        rec.onstart = null;
        rec.abort?.();
      } catch {
        try {
          rec.stop();
        } catch {
          // ignore
        }
      }
    }
  }, [clearTimers]);

  const scheduleResumeListening = useCallback((delayMs = RESUME_LISTENING_DELAY_MS) => {
    if (!isOpenRef.current) return;
    if (resumeTimerRef.current) clearTimeout(resumeTimerRef.current);
    resumeTimerRef.current = setTimeout(() => {
      if (!isOpenRef.current) return;
      beginListeningLoopFnRef.current?.();
    }, delayMs);
  }, []);

  const getFullLiveTranscript = useCallback(() => {
    const active = `${sessionFinalRef.current} ${sessionInterimRef.current}`
      .replace(/\s+/g, ' ')
      .trim();
    return mergeTranscriptSegments(committedTextRef.current, active);
  }, []);

  const resetSilenceTimer = useCallback(
    (transcript: string, onExpire: () => void) => {
      if (silenceTimerRef.current) {
        clearTimeout(silenceTimerRef.current);
        silenceTimerRef.current = null;
      }
      if (!transcript) return;
      const waitMs = computeAdaptiveSilenceMs(transcript);
      silenceTimerRef.current = setTimeout(() => {
        if (shouldKeepListeningRef.current) {
          onExpire();
        }
      }, waitMs);
    },
    []
  );

  const submitVoiceText = useCallback(
    async (text: string) => {
      const clean = text.trim();
      if (!clean || !isOpenRef.current) {
        scheduleResumeListening(140);
        return;
      }

      stopRecognition();
      stopSpeechOutput();

      const mySession = voiceSessionRef.current;
      streamedSpokenCursorRef.current = 0;
      hasQueuedFirstChunkRef.current = false;

      setErrorHint(null);
      setLiveCaption(clean);
      setStatus('thinking');

      const player = ensurePlayer();
      const playerTurnId = autoSpeakRef.current
        ? player.beginTurn({
            onStarted: () => {
              if (mySession === voiceSessionRef.current && isOpenRef.current) {
                setStatus('speaking');
              }
            },
            onLevel: (rms) => {
              if (mySession === voiceSessionRef.current && isOpenRef.current) {
                // Smooth clamped amplitude boost for subtle alive orb reactivity
                setAudioLevel(Math.min(1, rms * 4.5));
              }
            },
            onEnded: () => {
              if (mySession === voiceSessionRef.current && isOpenRef.current) {
                setAudioLevel(0);
                scheduleResumeListening();
              }
            },
          })
        : 0;
      activePlayerTurnIdRef.current = playerTurnId;

      const flushReadyChunks = (partialRaw: string) => {
        if (!autoSpeakRef.current || mySession !== voiceSessionRef.current) return;

        if (partialRaw.length < streamedSpokenCursorRef.current) {
          streamedSpokenCursorRef.current = partialRaw.length;
          return;
        }

        while (mySession === voiceSessionRef.current) {
          const ready = extractReadySpeechChunk(
            partialRaw,
            streamedSpokenCursorRef.current,
            !hasQueuedFirstChunkRef.current
          );
          if (!ready) break;
          streamedSpokenCursorRef.current = ready.nextCursor;
          hasQueuedFirstChunkRef.current = true;
          player.enqueueText(ready.chunk, playerTurnId);
        }
      };

      let reply = '';
      try {
        reply = await onSendVoicePromptRef.current(clean, (partialText) => {
          if (mySession !== voiceSessionRef.current || !isOpenRef.current) return;
          const preview = partialText.replace(/[#*_`>]/g, '').replace(/\s+/g, ' ').trim();
          if (preview) {
            setLiveCaption(preview.length > 200 ? `…${preview.slice(-199).trim()}` : preview);
          }
          flushReadyChunks(partialText);
        });
      } catch {
        reply = '';
      }

      if (mySession !== voiceSessionRef.current || !isOpenRef.current) return;

      if (autoSpeakRef.current && reply) {
        const remaining = reply.slice(streamedSpokenCursorRef.current).trim();
        if (remaining) {
          streamedSpokenCursorRef.current = reply.length;
          player.enqueueText(remaining, playerTurnId);
        }
        player.finishTurn(playerTurnId);
      } else if (!reply) {
        setAudioLevel(0);
        setErrorHint('No response received. Listening again…');
        scheduleResumeListening(1200);
      } else {
        setAudioLevel(0);
        scheduleResumeListening(250);
      }
    },
    [ensurePlayer, scheduleResumeListening, stopRecognition, stopSpeechOutput]
  );

  const finalizeAndSubmitListening = useCallback(() => {
    if (hasSubmittedCurrentUtteranceRef.current) return;
    const full = getFullLiveTranscript();
    hasSubmittedCurrentUtteranceRef.current = true;
    stopRecognition();
    committedTextRef.current = '';
    sessionFinalRef.current = '';
    sessionInterimRef.current = '';
    if (full) {
      void submitVoiceText(full);
    } else {
      scheduleResumeListening(120);
    }
  }, [getFullLiveTranscript, scheduleResumeListening, stopRecognition, submitVoiceText]);

  const startRecognitionSession = useCallback(() => {
    if (!shouldKeepListeningRef.current || !isOpenRef.current) return;

    const SR = (window as any).SpeechRecognition || (window as any).webkitSpeechRecognition;
    if (!SR) {
      shouldKeepListeningRef.current = false;
      setStatus('error');
      setErrorHint('Speech recognition is unavailable in this browser.');
      return;
    }

    const prev = recognitionRef.current;
    if (prev) {
      try {
        prev.onresult = null;
        prev.onend = null;
        prev.onerror = null;
        prev.onstart = null;
        prev.abort?.();
      } catch {
        // ignore
      }
    }

    sessionFinalRef.current = '';
    sessionInterimRef.current = '';

    const recognition = new SR();
    recognition.lang = 'en-US';
    recognition.interimResults = true;
    recognition.continuous = true;
    recognition.maxAlternatives = 1;

    recognition.onstart = () => {
      restartAttemptRef.current = 0;
      if (isOpenRef.current) {
        setErrorHint(null);
        setStatus('listening');
      }
    };

    recognition.onresult = (event: any) => {
      if (!shouldKeepListeningRef.current || recognitionRef.current !== recognition) return;

      let finalBuf = '';
      let interimBuf = '';

      for (let i = 0; i < event.results.length; i++) {
        const res = event.results[i];
        const piece = res[0]?.transcript || '';
        if (res.isFinal) {
          finalBuf += ` ${piece}`;
        } else {
          interimBuf += ` ${piece}`;
        }
      }

      sessionFinalRef.current = finalBuf.replace(/\s+/g, ' ').trim();
      sessionInterimRef.current = interimBuf.replace(/\s+/g, ' ').trim();

      const combined = getFullLiveTranscript();
      setLiveCaption(combined);

      resetSilenceTimer(combined, finalizeAndSubmitListening);
    };

    recognition.onerror = (event: any) => {
      const code = event?.error;
      if (code === 'no-speech' || code === 'aborted') {
        return;
      }
      if (code === 'not-allowed' || code === 'service-not-allowed' || code === 'audio-capture') {
        shouldKeepListeningRef.current = false;
        clearTimers();
        setStatus('error');
        setErrorHint('Allow microphone access to talk.');
      }
    };

    recognition.onend = () => {
      if (!shouldKeepListeningRef.current || !isOpenRef.current || recognitionRef.current !== recognition) {
        return;
      }

      // Preserve any in-flight final or interim words across Chrome's automatic session restarts
      const active = `${sessionFinalRef.current} ${sessionInterimRef.current}`
        .replace(/\s+/g, ' ')
        .trim();
      if (active) {
        committedTextRef.current = mergeTranscriptSegments(committedTextRef.current, active);
      }
      sessionFinalRef.current = '';
      sessionInterimRef.current = '';

      const delay =
        RESTART_BACKOFF_STEPS_MS[
          Math.min(restartAttemptRef.current, RESTART_BACKOFF_STEPS_MS.length - 1)
        ];
      restartAttemptRef.current += 1;

      if (restartTimerRef.current) clearTimeout(restartTimerRef.current);
      restartTimerRef.current = setTimeout(() => {
        if (shouldKeepListeningRef.current && isOpenRef.current) {
          startSessionFnRef.current?.();
        }
      }, delay);
    };

    recognitionRef.current = recognition;
    try {
      recognition.start();
    } catch {
      const delay =
        RESTART_BACKOFF_STEPS_MS[
          Math.min(restartAttemptRef.current, RESTART_BACKOFF_STEPS_MS.length - 1)
        ];
      restartAttemptRef.current += 1;
      restartTimerRef.current = setTimeout(() => {
        if (shouldKeepListeningRef.current && isOpenRef.current) {
          startSessionFnRef.current?.();
        }
      }, delay);
    }
  }, [clearTimers, finalizeAndSubmitListening, getFullLiveTranscript, resetSilenceTimer]);

  const beginListeningLoop = useCallback(() => {
    if (!isOpenRef.current) return;
    stopSpeechOutput();
    committedTextRef.current = '';
    sessionFinalRef.current = '';
    sessionInterimRef.current = '';
    hasSubmittedCurrentUtteranceRef.current = false;
    restartAttemptRef.current = 0;
    shouldKeepListeningRef.current = true;
    setErrorHint(null);
    setLiveCaption('');
    setStatus('listening');
    startRecognitionSession();
  }, [startRecognitionSession, stopSpeechOutput]);

  startSessionFnRef.current = startRecognitionSession;
  beginListeningLoopFnRef.current = beginListeningLoop;

  // Depend ONLY on [isOpen] so parent state updates while streaming NEVER abort the active reply or AudioWorklet!
  useEffect(() => {
    if (!isOpen) {
      stopRecognition();
      stopSpeechOutput();
      setErrorHint(null);
      return;
    }

    // Warm up AudioContext + AudioWorklet immediately when Voice Mode opens for zero cold-start delay
    void ensurePlayer().warmup();
    beginListeningLoopFnRef.current?.();

    return () => {
      stopRecognition();
      stopSpeechOutput();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [isOpen]);

  // Cleanly dispose AudioContext only when modal unmounts completely
  useEffect(() => {
    return () => {
      playerRef.current?.dispose();
      playerRef.current = null;
    };
  }, []);

  useEffect(() => {
    if (!isOpen) return;
    const handleKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        stopSpeechOutput();
        stopRecognition();
        onInterruptRef.current?.();
        onCloseRef.current();
      } else if (e.key === ' ' && !e.repeat) {
        const tag = (e.target as HTMLElement | null)?.tagName;
        if (tag === 'BUTTON' || tag === 'INPUT' || tag === 'TEXTAREA') return;
        e.preventDefault();
        if (status === 'speaking' || status === 'thinking' || status === 'error') {
          onInterruptRef.current?.();
          beginListeningLoop();
        } else if (status === 'listening' && getFullLiveTranscript()) {
          finalizeAndSubmitListening();
        }
      }
    };
    window.addEventListener('keydown', handleKey);
    return () => window.removeEventListener('keydown', handleKey);
  }, [beginListeningLoop, finalizeAndSubmitListening, getFullLiveTranscript, isOpen, status, stopRecognition, stopSpeechOutput]);

  if (!isOpen) return null;

  const handleOrbTap = () => {
    // User gesture ensures AudioContext stays unlocked on strict mobile browsers
    void ensurePlayer().warmup();
    if (status === 'speaking' || status === 'thinking' || status === 'error') {
      onInterruptRef.current?.();
      beginListeningLoop();
    } else if (status === 'listening' && getFullLiveTranscript()) {
      finalizeAndSubmitListening();
    }
  };

  const handleCycleSpeed = () => {
    const idx = SPEED_PRESETS.findIndex((s) => Math.abs(s - localRate) < 0.06);
    const next = SPEED_PRESETS[(idx + 1) % SPEED_PRESETS.length];
    setLocalRate(next);
    voiceRateRef.current = next;
    playerRef.current?.setPlaybackRate(next);
    onChangeVoiceRate?.(next);
  };

  const handleCycleVoice = () => {
    const idx = GEMINI_VOICE_PRESETS.indexOf(localVoice);
    const next = GEMINI_VOICE_PRESETS[(idx + 1) % GEMINI_VOICE_PRESETS.length];
    setLocalVoice(next);
    localVoiceRef.current = next;
    playerRef.current?.setVoice(next);
    onChangeVoiceName?.(next);
  };

  const currentVoiceMeta = GEMINI_VOICE_META[localVoice];
  const stateLabel =
    status === 'listening'
      ? 'Listening'
      : status === 'thinking'
      ? 'Thinking'
      : status === 'speaking'
      ? 'Speaking'
      : 'Voice unavailable';

  const orbScale =
    status === 'speaking'
      ? 1 + audioLevel * 0.14
      : status === 'thinking'
      ? 0.96
      : status === 'error'
      ? 0.94
      : 1;

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Voice mode"
      className="fixed inset-0 z-50 bg-surface-container-lowest flex flex-col items-center justify-between py-10 px-6 select-none"
    >
      {/* Top minimal label */}
      <div className="h-6 flex items-center justify-center">
        <span className="font-label text-xs tracking-widest uppercase text-on-surface-variant">
          {stateLabel}
        </span>
      </div>

      {/* Centerpiece Audio-Reactive Voice Orb */}
      <div className="flex flex-col items-center justify-center gap-6 w-full max-w-md">
        <button
          type="button"
          onClick={handleOrbTap}
          aria-label={
            status === 'speaking' || status === 'thinking'
              ? 'Interrupt and listen'
              : status === 'listening'
              ? 'Tap to send or keep speaking'
              : 'Retry microphone'
          }
          className="relative flex items-center justify-center focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary rounded-full"
        >
          <span
            aria-hidden="true"
            style={{
              transform: `scale(${status === 'speaking' ? 1.04 + audioLevel * 0.24 : 1})`,
            }}
            className={`absolute w-56 h-56 sm:w-72 sm:h-72 rounded-full transition-transform duration-100 ${
              status === 'listening'
                ? 'bg-primary/15 animate-pulse'
                : status === 'speaking'
                ? 'bg-primary/25'
                : status === 'thinking'
                ? 'bg-secondary/15 animate-pulse'
                : 'bg-error/10'
            }`}
          />
          <span
            aria-hidden="true"
            style={{ transform: `scale(${orbScale})` }}
            className={`relative w-40 h-40 sm:w-52 sm:h-52 rounded-full transition-transform duration-100 shadow-2xl ${
              status === 'listening'
                ? 'bg-gradient-to-br from-primary via-primary-container to-secondary'
                : status === 'speaking'
                ? 'bg-gradient-to-tr from-on-surface via-primary to-secondary'
                : status === 'thinking'
                ? 'bg-gradient-to-br from-secondary/80 via-primary-container to-surface-container-highest animate-pulse'
                : 'bg-surface-container-high border border-error/40'
            }`}
          />
        </button>

        <div className="min-h-14 w-full flex flex-col items-center justify-center px-2">
          {errorHint ? (
            <p className="font-body text-xs text-on-surface-variant text-center">{errorHint}</p>
          ) : liveCaption ? (
            <p className="font-body text-sm text-on-surface/90 text-center leading-relaxed line-clamp-3">
              {liveCaption}
            </p>
          ) : (
            <p className="font-body text-xs text-on-surface-variant/70 text-center">
              {status === 'listening'
                ? 'Speak anytime — tap orb to send'
                : status === 'thinking'
                ? 'Tap orb to interrupt'
                : 'Tap orb to interrupt and speak'}
            </p>
          )}
        </div>
      </div>

      {/* Bottom controls: voice selector, speech speed toggle, and close */}
      <div className="flex items-center gap-3">
        <button
          type="button"
          onClick={handleCycleVoice}
          aria-label={`Voice ${localVoice} (${currentVoiceMeta.gender}, ${currentVoiceMeta.tone}), tap to switch`}
          className="h-14 px-4 rounded-full bg-surface-container-high border border-outline-variant text-on-surface hover:bg-surface-container-highest transition-colors font-label text-xs flex items-center justify-center gap-1.5 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
        >
          <span className="material-symbols-outlined text-base" aria-hidden="true">
            graphic_eq
          </span>
          <span>{localVoice}</span>
          <span className="text-on-surface-variant font-mono text-[10px]">
            {currentVoiceMeta.shortTag}
          </span>
        </button>
        <button
          type="button"
          onClick={handleCycleSpeed}
          aria-label={`Speech speed ${Number(localRate.toFixed(2))}x, tap to change`}
          className="h-14 min-w-16 px-4 rounded-full bg-surface-container-high border border-outline-variant text-on-surface hover:bg-surface-container-highest transition-colors font-mono text-xs tabular-nums flex items-center justify-center focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
        >
          {Number(localRate.toFixed(2))}x
        </button>
        <button
          type="button"
          onClick={() => {
            stopSpeechOutput();
            stopRecognition();
            onInterruptRef.current?.();
            onCloseRef.current();
          }}
          aria-label="Close voice mode"
          className="w-14 h-14 rounded-full bg-surface-container-high border border-outline-variant text-on-surface hover:bg-error-container hover:text-error hover:border-error/40 transition-colors flex items-center justify-center focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
        >
          <span className="material-symbols-outlined text-2xl" aria-hidden="true">
            close
          </span>
        </button>
      </div>
    </div>
  );
};
