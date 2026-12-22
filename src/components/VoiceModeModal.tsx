import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  computeAdaptiveSilenceMs,
  extractReadySpeechChunk,
  mergeTranscriptSegments,
  selectFastestVoice,
  splitIntoSpeakableChunks,
} from '../utils/voicePipeline';

interface VoiceModeModalProps {
  isOpen: boolean;
  autoSpeak: boolean;
  voiceRate: number;
  onClose: () => void;
  onSendVoicePrompt: (text: string, onDelta?: (partialText: string) => void) => Promise<string>;
}

/** Keep up to 2 utterances queued natively in SpeechSynthesis for gapless sentence transitions. */
const MAX_INFLIGHT_UTTERANCES = 2;
/** Watchdog tick to prevent Chrome's silent pause bug during long speech playback. */
const TTS_WATCHDOG_MS = 10_000;
/** Backoff caps for seamless SpeechRecognition restart after premature browser stop. */
const RESTART_BACKOFF_STEPS_MS = [60, 140, 280, 500];
/** Short tail delay after AI finishes speaking so room/speaker echo doesn't trigger the mic. */
const RESUME_LISTENING_DELAY_MS = 220;

type VoiceState = 'listening' | 'thinking' | 'speaking' | 'error';

export const VoiceModeModal: React.FC<VoiceModeModalProps> = ({
  isOpen,
  autoSpeak,
  voiceRate,
  onClose,
  onSendVoicePrompt,
}) => {
  const [status, setStatus] = useState<VoiceState>('listening');
  const [errorHint, setErrorHint] = useState<string | null>(null);

  // Store dynamic props in refs so parent re-renders while streaming NEVER tear down the voice session
  const isOpenRef = useRef(isOpen);
  const autoSpeakRef = useRef(autoSpeak);
  const voiceRateRef = useRef(voiceRate);
  const onCloseRef = useRef(onClose);
  const onSendVoicePromptRef = useRef(onSendVoicePrompt);

  useEffect(() => {
    isOpenRef.current = isOpen;
    autoSpeakRef.current = autoSpeak;
    voiceRateRef.current = voiceRate;
    onCloseRef.current = onClose;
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

  // Double-buffered streaming SpeechSynthesis queue refs
  const speechSessionRef = useRef(0);
  const ttsQueueRef = useRef<string[]>([]);
  const inFlightUtterancesRef = useRef(0);
  /** Strong references so Chromium never garbage-collects active utterances before onend fires. */
  const activeUtterancesRef = useRef<Set<SpeechSynthesisUtterance>>(new Set());
  const chunkFallbackTimersRef = useRef<Map<SpeechSynthesisUtterance, ReturnType<typeof setTimeout>>>(
    new Map()
  );
  const streamedSpokenCursorRef = useRef(0);
  const hasQueuedFirstChunkRef = useRef(false);
  const cachedVoiceRef = useRef<SpeechSynthesisVoice | null>(null);
  const streamDoneRef = useRef(false);
  const watchdogRef = useRef<ReturnType<typeof setInterval> | null>(null);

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

  const clearFallbackTimers = useCallback(() => {
    for (const timer of chunkFallbackTimersRef.current.values()) {
      clearTimeout(timer);
    }
    chunkFallbackTimersRef.current.clear();
  }, []);

  const stopWatchdog = useCallback(() => {
    if (watchdogRef.current) {
      clearInterval(watchdogRef.current);
      watchdogRef.current = null;
    }
  }, []);

  const startWatchdog = useCallback(() => {
    if (watchdogRef.current || typeof navigator === 'undefined') return;
    // Only apply Chrome's silent-pause keepalive on non-Safari browsers
    const isSafari = /^((?!chrome|android).)*safari/i.test(navigator.userAgent);
    if (isSafari) return;

    watchdogRef.current = setInterval(() => {
      if (typeof window === 'undefined' || !('speechSynthesis' in window)) return;
      const synth = window.speechSynthesis;
      if (synth.speaking && !synth.paused) {
        try {
          synth.pause();
          synth.resume();
        } catch {
          // Safe no-op on browsers that disallow nudge
        }
      }
    }, TTS_WATCHDOG_MS);
  }, []);

  const stopSpeechOutput = useCallback(() => {
    speechSessionRef.current += 1;
    ttsQueueRef.current = [];
    inFlightUtterancesRef.current = 0;
    streamDoneRef.current = true;
    hasQueuedFirstChunkRef.current = false;
    clearFallbackTimers();
    activeUtterancesRef.current.clear();
    stopWatchdog();
    try {
      const synth = window.speechSynthesis;
      // Only cancel when actually speaking/pending to avoid Chromium locking the next speak() call
      if (synth && (synth.speaking || synth.pending)) {
        synth.cancel();
      }
    } catch {
      // ignore cancel errors
    }
  }, [clearFallbackTimers, stopWatchdog]);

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

  const pumpTtsQueue = useCallback(
    (sessionId: number) => {
      if (sessionId !== speechSessionRef.current || !isOpenRef.current) return;
      if (typeof window === 'undefined' || !('speechSynthesis' in window)) return;

      const synth = window.speechSynthesis;

      const speakChunk = (chunkText: string, allowCustomVoice: boolean) => {
        if (sessionId !== speechSessionRef.current || !isOpenRef.current) return;

        const rate = Math.max(0.7, Math.min(2.0, voiceRateRef.current || 1.0));
        const utterance = new SpeechSynthesisUtterance(chunkText);
        utterance.lang = 'en-US';
        utterance.volume = 1.0;
        utterance.rate = rate;
        utterance.pitch = 1.0;

        let usedCustomVoice = false;
        if (allowCustomVoice) {
          const voice = cachedVoiceRef.current || selectFastestVoice(synth.getVoices());
          if (voice) {
            cachedVoiceRef.current = voice;
            utterance.voice = voice;
            usedCustomVoice = true;
          }
        }

        let settled = false;
        const cleanupUtterance = () => {
          const timer = chunkFallbackTimersRef.current.get(utterance);
          if (timer) {
            clearTimeout(timer);
            chunkFallbackTimersRef.current.delete(utterance);
          }
          activeUtterancesRef.current.delete(utterance);
        };

        const advanceQueue = () => {
          if (settled || sessionId !== speechSessionRef.current) return;
          settled = true;
          cleanupUtterance();
          inFlightUtterancesRef.current = Math.max(0, inFlightUtterancesRef.current - 1);
          if (ttsQueueRef.current.length > 0) {
            pumpTtsQueue(sessionId);
          } else if (inFlightUtterancesRef.current === 0 && streamDoneRef.current) {
            stopWatchdog();
            scheduleResumeListening();
          }
        };

        utterance.onstart = () => {
          if (sessionId !== speechSessionRef.current) return;
          setStatus('speaking');
        };

        utterance.onend = () => {
          advanceQueue();
        };

        utterance.onerror = () => {
          if (settled || sessionId !== speechSessionRef.current) return;
          // Retry once with default system voice if custom voice failed silently
          if (usedCustomVoice) {
            settled = true;
            cleanupUtterance();
            speakChunk(chunkText, false);
            return;
          }
          advanceQueue();
        };

        // Safety timer in case a browser silently drops the onend callback
        const estimatedMs = Math.max(4500, Math.ceil((chunkText.length * 105) / rate) + 3000);
        const fallbackTimer = setTimeout(() => {
          advanceQueue();
        }, estimatedMs);
        chunkFallbackTimersRef.current.set(utterance, fallbackTimer);
        activeUtterancesRef.current.add(utterance);

        try {
          if (synth.paused) synth.resume();
          synth.speak(utterance);
        } catch {
          advanceQueue();
        }
      };

      while (
        inFlightUtterancesRef.current < MAX_INFLIGHT_UTTERANCES &&
        ttsQueueRef.current.length > 0
      ) {
        const nextChunk = ttsQueueRef.current.shift();
        if (!nextChunk) break;

        inFlightUtterancesRef.current += 1;
        setStatus('speaking');
        startWatchdog();
        speakChunk(nextChunk, true);
      }
    },
    [scheduleResumeListening, startWatchdog, stopWatchdog]
  );

  const enqueueSpeechText = useCallback(
    (text: string, sessionId: number) => {
      if (
        !autoSpeakRef.current ||
        sessionId !== speechSessionRef.current ||
        typeof window === 'undefined' ||
        !('speechSynthesis' in window)
      ) {
        return;
      }
      const chunks = splitIntoSpeakableChunks(text);
      if (chunks.length === 0) return;
      ttsQueueRef.current.push(...chunks);
      pumpTtsQueue(sessionId);
    },
    [pumpTtsQueue]
  );

  const submitVoiceText = useCallback(
    async (text: string) => {
      const clean = text.trim();
      if (!clean || !isOpenRef.current) {
        scheduleResumeListening(120);
        return;
      }

      stopRecognition();
      stopSpeechOutput();

      const mySession = speechSessionRef.current;
      streamedSpokenCursorRef.current = 0;
      hasQueuedFirstChunkRef.current = false;
      streamDoneRef.current = false;

      setErrorHint(null);
      setStatus('thinking');

      const flushReadyChunks = (partialRaw: string) => {
        if (!autoSpeakRef.current || mySession !== speechSessionRef.current) return;

        if (partialRaw.length < streamedSpokenCursorRef.current) {
          streamedSpokenCursorRef.current = partialRaw.length;
          return;
        }

        while (mySession === speechSessionRef.current) {
          const ready = extractReadySpeechChunk(
            partialRaw,
            streamedSpokenCursorRef.current,
            !hasQueuedFirstChunkRef.current
          );
          if (!ready) break;
          streamedSpokenCursorRef.current = ready.nextCursor;
          hasQueuedFirstChunkRef.current = true;
          enqueueSpeechText(ready.chunk, mySession);
        }
      };

      let reply = '';
      try {
        reply = await onSendVoicePromptRef.current(clean, (partialText) => {
          if (mySession !== speechSessionRef.current || !isOpenRef.current) return;
          flushReadyChunks(partialText);
        });
      } catch {
        reply = '';
      }

      if (mySession !== speechSessionRef.current || !isOpenRef.current) return;

      streamDoneRef.current = true;

      if (autoSpeakRef.current && reply && typeof window !== 'undefined' && 'speechSynthesis' in window) {
        const remaining = reply.slice(streamedSpokenCursorRef.current).trim();
        if (remaining) {
          streamedSpokenCursorRef.current = reply.length;
          enqueueSpeechText(remaining, mySession);
        } else if (inFlightUtterancesRef.current === 0 && ttsQueueRef.current.length === 0) {
          stopWatchdog();
          scheduleResumeListening();
        }
      } else if (!reply) {
        stopWatchdog();
        setErrorHint('No response received. Listening again…');
        scheduleResumeListening(1200);
      } else {
        stopWatchdog();
        scheduleResumeListening(300);
      }
    },
    [enqueueSpeechText, scheduleResumeListening, stopRecognition, stopSpeechOutput, stopWatchdog]
  );

  const getFullLiveTranscript = useCallback(() => {
    const active = `${sessionFinalRef.current} ${sessionInterimRef.current}`
      .replace(/\s+/g, ' ')
      .trim();
    return mergeTranscriptSegments(committedTextRef.current, active);
  }, []);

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

      if (silenceTimerRef.current) {
        clearTimeout(silenceTimerRef.current);
        silenceTimerRef.current = null;
      }

      if (combined) {
        const waitMs = computeAdaptiveSilenceMs(combined);
        silenceTimerRef.current = setTimeout(() => {
          if (shouldKeepListeningRef.current) {
            finalizeAndSubmitListening();
          }
        }, waitMs);
      }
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
  }, [clearTimers, finalizeAndSubmitListening, getFullLiveTranscript]);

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
    setStatus('listening');
    startRecognitionSession();
  }, [startRecognitionSession, stopSpeechOutput]);

  startSessionFnRef.current = startRecognitionSession;
  beginListeningLoopFnRef.current = beginListeningLoop;

  // Depend ONLY on [isOpen] so parent state updates while streaming NEVER abort the active reply or TTS!
  useEffect(() => {
    if (!isOpen) {
      stopRecognition();
      stopSpeechOutput();
      setErrorHint(null);
      return;
    }

    let cleanupVoices: (() => void) | undefined;
    if (typeof window !== 'undefined' && 'speechSynthesis' in window) {
      const synth = window.speechSynthesis;
      cachedVoiceRef.current = selectFastestVoice(synth.getVoices());
      const handleVoicesChanged = () => {
        cachedVoiceRef.current = selectFastestVoice(synth.getVoices());
      };
      synth.addEventListener?.('voiceschanged', handleVoicesChanged);
      cleanupVoices = () => synth.removeEventListener?.('voiceschanged', handleVoicesChanged);
    }

    beginListeningLoopFnRef.current?.();

    return () => {
      cleanupVoices?.();
      stopRecognition();
      stopSpeechOutput();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [isOpen]);

  useEffect(() => {
    if (!isOpen) return;
    const handleKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        stopSpeechOutput();
        stopRecognition();
        onCloseRef.current();
      }
    };
    window.addEventListener('keydown', handleKey);
    return () => window.removeEventListener('keydown', handleKey);
  }, [isOpen, stopRecognition, stopSpeechOutput]);

  if (!isOpen) return null;

  const handleOrbTap = () => {
    if (status === 'speaking' || status === 'error') {
      beginListeningLoop();
    } else if (status === 'listening' && getFullLiveTranscript()) {
      finalizeAndSubmitListening();
    }
  };

  const stateLabel =
    status === 'listening'
      ? 'Listening'
      : status === 'thinking'
      ? 'Thinking'
      : status === 'speaking'
      ? 'Speaking'
      : 'Voice unavailable';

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

      {/* Centerpiece Voice Orb (ChatGPT-style hands-free interface) */}
      <div className="flex flex-col items-center justify-center gap-6">
        <button
          type="button"
          onClick={handleOrbTap}
          aria-label={
            status === 'speaking'
              ? 'Interrupt and listen'
              : status === 'listening'
              ? 'Listening continuously'
              : status === 'thinking'
              ? 'Thinking'
              : 'Retry microphone'
          }
          className="relative flex items-center justify-center focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary rounded-full"
        >
          <span
            aria-hidden="true"
            className={`absolute w-60 h-60 sm:w-72 sm:h-72 rounded-full transition-all duration-500 ${
              status === 'listening'
                ? 'bg-primary/15 scale-100 animate-pulse'
                : status === 'speaking'
                ? 'bg-on-surface/20 scale-110 animate-pulse'
                : status === 'thinking'
                ? 'bg-secondary/15 scale-95 animate-pulse'
                : 'bg-error/10 scale-90'
            }`}
          />
          <span
            aria-hidden="true"
            className={`relative w-44 h-44 sm:w-52 sm:h-52 rounded-full transition-all duration-300 shadow-2xl ${
              status === 'listening'
                ? 'bg-gradient-to-br from-primary via-primary-container to-secondary scale-100'
                : status === 'speaking'
                ? 'bg-gradient-to-tr from-on-surface via-primary to-secondary scale-105 animate-pulse'
                : status === 'thinking'
                ? 'bg-gradient-to-br from-secondary/80 via-primary-container to-surface-container-highest scale-95 animate-pulse'
                : 'bg-surface-container-high border border-error/40 scale-95'
            }`}
          />
        </button>

        {errorHint && (
          <p className="font-body text-xs text-on-surface-variant text-center">{errorHint}</p>
        )}
      </div>

      {/* Single bottom close button */}
      <button
        type="button"
        onClick={() => {
          stopSpeechOutput();
          stopRecognition();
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
  );
};
