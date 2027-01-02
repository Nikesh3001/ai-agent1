import React, { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react';
import { AI_TOOLS, MODEL_MODES, TEACHER_QUICK_ACTIONS, TEACHING_MODES } from '../data/seedData';
import { AttachmentItem, ModelMode, TeachingMode, ToolId } from '../types';
import { mergeTranscriptSegments } from '../utils/voicePipeline';
import { buildDictationValue, mapSpeechErrorToMessage } from '../utils/voiceTyping';
import {
  formatRecordingDuration,
  getAudioFileExtension,
  mapMediaErrorToMessage,
  normalizeAudioMimeBase,
  selectSupportedAudioMimeType,
} from '../utils/audioRecorder';

interface ComposerProps {
  value: string;
  activeTool: ToolId | null;
  modelMode: ModelMode;
  attachments: AttachmentItem[];
  attachmentError?: string | null;
  isStreaming: boolean;
  inputRef: React.RefObject<HTMLTextAreaElement | null>;
  onChange: (value: string) => void;
  onSelectTool: (tool: ToolId | null) => void;
  onSelectModel: (mode: ModelMode) => void;
  onAddAttachments: (files: FileList) => void;
  onAttachRecordedAudio?: (file: File) => void;
  onRemoveAttachment: (id: string) => void;
  onDismissAttachmentError?: () => void;
  onPreviewAttachment: (att: AttachmentItem) => void;
  onSend: () => void;
  onStopStreaming: () => void;
  onOpenVoiceMode: () => void;
  onOpenAgentMode: () => void;
  teachingMode?: TeachingMode;
  teluguExplanation?: boolean;
  onSelectTeachingMode?: (mode: TeachingMode) => void;
  onToggleTeluguExplanation?: () => void;
  onQuickTeacherAction?: (prompt: string) => void;
}

export const Composer: React.FC<ComposerProps> = ({
  value,
  activeTool,
  modelMode,
  attachments,
  attachmentError,
  isStreaming,
  inputRef,
  onChange,
  onSelectTool,
  onSelectModel,
  onAddAttachments,
  onAttachRecordedAudio,
  onRemoveAttachment,
  onDismissAttachmentError,
  onPreviewAttachment,
  onSend,
  onStopStreaming,
  onOpenVoiceMode,
  onOpenAgentMode,
  teachingMode = 'learn',
  teluguExplanation = false,
  onSelectTeachingMode,
  onToggleTeluguExplanation,
  onQuickTeacherAction,
}) => {
  const [toolsOpen, setToolsOpen] = useState(false);
  const [modelPopoverOpen, setModelPopoverOpen] = useState(false);
  const [isDragging, setIsDragging] = useState(false);

  // Voice Typing (Speech-to-Text) state — strictly separate from Voice Mode & Audio Recording
  const [isDictating, setIsDictating] = useState(false);
  const [dictationError, setDictationError] = useState<string | null>(null);
  const [dictationInterim, setDictationInterim] = useState('');

  // Audio Recording (MediaRecorder) state — strictly separate from Voice Typing & Voice Mode
  type RecordingState = 'idle' | 'requesting' | 'recording' | 'paused' | 'recorded';
  const [recordingState, setRecordingState] = useState<RecordingState>('idle');
  const [recordingSeconds, setRecordingSeconds] = useState(0);
  const [canPauseRecording, setCanPauseRecording] = useState(false);
  const [recordingError, setRecordingError] = useState<string | null>(null);
  const [recordedClip, setRecordedClip] = useState<{
    blob: Blob;
    url: string;
    mimeType: string;
    durationSec: number;
  } | null>(null);

  const popoverRootRef = useRef<HTMLDivElement>(null);
  const docFileInputRef = useRef<HTMLInputElement>(null);
  const imgFileInputRef = useRef<HTMLInputElement>(null);

  // Voice typing refs (avoid stale closures & overlapping instances)
  const recognitionRef = useRef<any>(null);
  const isDictationActiveRef = useRef(false);
  const dictationBaseTextRef = useRef('');
  const dictationCommittedRef = useRef('');
  const latestValueRef = useRef(value);
  const onChangeRef = useRef(onChange);
  latestValueRef.current = value;
  onChangeRef.current = onChange;

  // Audio recorder refs (strict track/timer/URL cleanup)
  const mediaRecorderRef = useRef<MediaRecorder | null>(null);
  const mediaStreamRef = useRef<MediaStream | null>(null);
  const audioChunksRef = useRef<Blob[]>([]);
  const recordingTimerRef = useRef<ReturnType<typeof setInterval> | null>(null);
  const recordingSecondsRef = useRef(0);
  const recordedClipUrlRef = useRef<string | null>(null);
  const discardOnStopRef = useRef(false);

  const stopRecordingTimer = useCallback(() => {
    if (recordingTimerRef.current) {
      clearInterval(recordingTimerRef.current);
      recordingTimerRef.current = null;
    }
  }, []);

  const stopMediaTracks = useCallback(() => {
    const stream = mediaStreamRef.current;
    if (stream) {
      stream.getTracks().forEach((track) => {
        track.onended = null;
        try {
          track.stop();
        } catch {
          // Ignore track stop errors
        }
      });
      mediaStreamRef.current = null;
    }
  }, []);

  const revokeRecordedClip = useCallback(() => {
    if (recordedClipUrlRef.current) {
      URL.revokeObjectURL(recordedClipUrlRef.current);
      recordedClipUrlRef.current = null;
    }
    setRecordedClip(null);
  }, []);

  const cleanupRecognition = useCallback((abort = true) => {
    isDictationActiveRef.current = false;
    const rec = recognitionRef.current;
    recognitionRef.current = null;
    if (rec) {
      rec.onresult = null;
      rec.onerror = null;
      rec.onend = null;
      rec.onstart = null;
      try {
        if (abort) rec.abort();
        else rec.stop();
      } catch {
        // Ignore already-stopped recognition errors
      }
    }
  }, []);

  useEffect(() => {
    const handleClickOutside = (e: MouseEvent) => {
      if (popoverRootRef.current && !popoverRootRef.current.contains(e.target as Node)) {
        setToolsOpen(false);
        setModelPopoverOpen(false);
      }
    };
    const handleEscape = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setToolsOpen(false);
        setModelPopoverOpen(false);
      }
    };
    document.addEventListener('click', handleClickOutside);
    window.addEventListener('keydown', handleEscape);
    return () => {
      document.removeEventListener('click', handleClickOutside);
      window.removeEventListener('keydown', handleEscape);
    };
  }, []);

  // Full cleanup on unmount for both voice typing and audio recording
  useEffect(() => {
    return () => {
      cleanupRecognition(true);
      stopRecordingTimer();
      discardOnStopRef.current = true;
      const recorder = mediaRecorderRef.current;
      mediaRecorderRef.current = null;
      if (recorder) {
        recorder.ondataavailable = null;
        recorder.onstop = null;
        recorder.onerror = null;
        try {
          if (recorder.state !== 'inactive') recorder.stop();
        } catch {
          // Ignore recorder teardown errors
        }
      }
      stopMediaTracks();
      if (recordedClipUrlRef.current) {
        URL.revokeObjectURL(recordedClipUrlRef.current);
        recordedClipUrlRef.current = null;
      }
    };
  }, [cleanupRecognition, stopMediaTracks, stopRecordingTimer]);

  useLayoutEffect(() => {
    const el = inputRef.current;
    if (!el) return;
    if (!value) {
      el.style.height = '';
      el.style.overflowY = 'hidden';
      return;
    }
    el.style.height = 'auto';
    const measured = el.scrollHeight;
    if (measured <= 0) {
      el.style.height = '';
      el.style.overflowY = 'hidden';
      return;
    }
    const nextHeight = Math.min(Math.max(measured, 52), 180);
    el.style.height = `${nextHeight}px`;
    el.style.overflowY = measured > 180 ? 'auto' : 'hidden';
  }, [value, inputRef]);

  // --- Voice Typing (Web Speech API) ---
  const stopDictation = useCallback(() => {
    isDictationActiveRef.current = false;
    setDictationInterim('');
    const rec = recognitionRef.current;
    if (rec) {
      try {
        rec.stop();
      } catch {
        cleanupRecognition(true);
      }
    }
    setIsDictating(false);
  }, [cleanupRecognition]);

  const toggleDictation = async () => {
    setDictationError(null);

    if (isDictating || isDictationActiveRef.current) {
      stopDictation();
      return;
    }

    const SpeechRecognition =
      (window as any).SpeechRecognition || (window as any).webkitSpeechRecognition;

    if (!SpeechRecognition) {
      setDictationError(
        'Voice typing is not supported in this browser. Try Chrome, Edge, or Safari, or type your message directly.'
      );
      return;
    }

    // Prevent microphone conflict with active audio recording
    if (recordingState === 'recording' || recordingState === 'paused' || recordingState === 'requesting') {
      setDictationError('Stop the active audio recording before starting voice typing.');
      return;
    }

    // Ensure no duplicate recognition instance is left alive
    cleanupRecognition(true);

    // Explicitly snapshot the existing input text BEFORE dictation begins
    dictationBaseTextRef.current = latestValueRef.current;
    dictationCommittedRef.current = '';
    setDictationInterim('');

    try {
      const recognition = new SpeechRecognition();
      recognition.lang = navigator.language || 'en-US';
      recognition.interimResults = true;
      recognition.continuous = true;
      recognition.maxAlternatives = 1;

      recognition.onstart = () => {
        if (recognitionRef.current !== recognition) return;
        isDictationActiveRef.current = true;
        setIsDictating(true);
        setDictationError(null);
      };

      recognition.onresult = (event: any) => {
        if (recognitionRef.current !== recognition || !isDictationActiveRef.current) return;
        let interimBatch = '';
        let committedChanged = false;

        for (let i = event.resultIndex; i < event.results.length; i++) {
          const result = event.results[i];
          const text = String(result?.[0]?.transcript || '').trim();
          if (!text) continue;
          if (result.isFinal) {
            dictationCommittedRef.current = mergeTranscriptSegments(
              dictationCommittedRef.current,
              text
            );
            committedChanged = true;
          } else {
            interimBatch = interimBatch ? `${interimBatch} ${text}` : text;
          }
        }

        setDictationInterim(interimBatch);
        const updatedValue = buildDictationValue(
          dictationBaseTextRef.current,
          dictationCommittedRef.current,
          interimBatch
        );
        if (committedChanged || interimBatch) {
          onChangeRef.current(updatedValue);
        }
      };

      recognition.onerror = (event: any) => {
        if (recognitionRef.current !== recognition) return;
        const code = String(event?.error || '');
        const msg = mapSpeechErrorToMessage(code);
        if (msg) setDictationError(msg);
        if (code === 'not-allowed' || code === 'service-not-allowed' || code === 'audio-capture' || code === 'network' || code === 'language-not-supported') {
          isDictationActiveRef.current = false;
          setIsDictating(false);
          setDictationInterim('');
        }
      };

      recognition.onend = () => {
        if (recognitionRef.current !== recognition) return;
        // Commit any final text cleanly without losing it and release handle
        if (dictationCommittedRef.current) {
          const finalText = buildDictationValue(
            dictationBaseTextRef.current,
            dictationCommittedRef.current,
            ''
          );
          onChangeRef.current(finalText);
        }
        recognitionRef.current = null;
        isDictationActiveRef.current = false;
        setDictationInterim('');
        setIsDictating(false);
      };

      recognitionRef.current = recognition;
      isDictationActiveRef.current = true;
      setIsDictating(true);
      recognition.start();
    } catch (err) {
      cleanupRecognition(true);
      setIsDictating(false);
      setDictationInterim('');
      setDictationError(mapMediaErrorToMessage(err));
    }
  };

  // --- Audio Recording (MediaRecorder + getUserMedia) ---
  const startDurationTimer = useCallback(() => {
    stopRecordingTimer();
    recordingTimerRef.current = setInterval(() => {
      recordingSecondsRef.current += 1;
      setRecordingSeconds(recordingSecondsRef.current);
    }, 1000);
  }, [stopRecordingTimer]);

  const startAudioRecording = async () => {
    setRecordingError(null);

    if (
      mediaRecorderRef.current &&
      mediaRecorderRef.current.state !== 'inactive'
    ) {
      return;
    }

    if (isDictating || isDictationActiveRef.current) {
      stopDictation();
    }

    if (
      typeof navigator === 'undefined' ||
      !navigator.mediaDevices?.getUserMedia ||
      typeof MediaRecorder === 'undefined'
    ) {
      setRecordingError(
        'Audio recording is not supported in this browser. Try a modern version of Chrome, Edge, Firefox, or Safari.'
      );
      return;
    }

    // Replace any previous unattached clip safely
    revokeRecordedClip();
    discardOnStopRef.current = false;
    audioChunksRef.current = [];
    recordingSecondsRef.current = 0;
    setRecordingSeconds(0);
    setRecordingState('requesting');

    try {
      const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
      mediaStreamRef.current = stream;

      const selectedMime = selectSupportedAudioMimeType(
        typeof MediaRecorder.isTypeSupported === 'function'
          ? (m) => MediaRecorder.isTypeSupported(m)
          : undefined
      );
      const recorder = selectedMime
        ? new MediaRecorder(stream, { mimeType: selectedMime })
        : new MediaRecorder(stream);

      setCanPauseRecording(typeof recorder.pause === 'function' && typeof recorder.resume === 'function');

      stream.getTracks().forEach((track) => {
        track.onended = () => {
          if (mediaRecorderRef.current && mediaRecorderRef.current.state !== 'inactive') {
            setRecordingError('Microphone disconnected while recording.');
            try {
              mediaRecorderRef.current.stop();
            } catch {
              stopRecordingTimer();
              stopMediaTracks();
              setRecordingState('idle');
            }
          }
        };
      });

      recorder.ondataavailable = (ev: BlobEvent) => {
        if (ev.data && ev.data.size > 0) {
          audioChunksRef.current.push(ev.data);
        }
      };

      recorder.onerror = () => {
        stopRecordingTimer();
        stopMediaTracks();
        mediaRecorderRef.current = null;
        audioChunksRef.current = [];
        setRecordingError('Recording failed unexpectedly. Please check your microphone and try again.');
        setRecordingState('idle');
      };

      recorder.onstop = () => {
        stopRecordingTimer();
        stopMediaTracks();
        const shouldDiscard = discardOnStopRef.current;
        discardOnStopRef.current = false;
        const mimeType = recorder.mimeType || selectedMime || 'audio/webm';
        const chunks = audioChunksRef.current;
        audioChunksRef.current = [];
        mediaRecorderRef.current = null;

        if (shouldDiscard) {
          setRecordingSeconds(0);
          recordingSecondsRef.current = 0;
          setRecordingState('idle');
          return;
        }

        const blob = new Blob(chunks, { type: mimeType });
        if (blob.size === 0) {
          setRecordingError('The recording was empty. Please speak into your microphone and try again.');
          setRecordingState('idle');
          return;
        }

        const url = URL.createObjectURL(blob);
        recordedClipUrlRef.current = url;
        setRecordedClip({
          blob,
          url,
          mimeType,
          durationSec: recordingSecondsRef.current,
        });
        setRecordingState('recorded');
      };

      mediaRecorderRef.current = recorder;
      recorder.start(250);
      setRecordingState('recording');
      startDurationTimer();
    } catch (err) {
      stopRecordingTimer();
      stopMediaTracks();
      mediaRecorderRef.current = null;
      setRecordingState('idle');
      setRecordingError(mapMediaErrorToMessage(err));
    }
  };

  const pauseOrResumeRecording = () => {
    const recorder = mediaRecorderRef.current;
    if (!recorder) return;
    try {
      if (recorder.state === 'recording' && typeof recorder.pause === 'function') {
        recorder.pause();
        stopRecordingTimer();
        setRecordingState('paused');
      } else if (recorder.state === 'paused' && typeof recorder.resume === 'function') {
        recorder.resume();
        startDurationTimer();
        setRecordingState('recording');
      }
    } catch {
      setRecordingError('Could not change recording pause state in this browser.');
    }
  };

  const stopAudioRecording = () => {
    const recorder = mediaRecorderRef.current;
    if (!recorder || recorder.state === 'inactive') {
      stopRecordingTimer();
      stopMediaTracks();
      setRecordingState('idle');
      return;
    }
    try {
      recorder.stop();
    } catch {
      stopRecordingTimer();
      stopMediaTracks();
      mediaRecorderRef.current = null;
      setRecordingState('idle');
    }
  };

  const discardAudioRecording = () => {
    setRecordingError(null);
    const recorder = mediaRecorderRef.current;
    if (recorder && recorder.state !== 'inactive') {
      discardOnStopRef.current = true;
      try {
        recorder.stop();
      } catch {
        stopRecordingTimer();
        stopMediaTracks();
        mediaRecorderRef.current = null;
        setRecordingState('idle');
      }
      return;
    }
    stopRecordingTimer();
    stopMediaTracks();
    revokeRecordedClip();
    setRecordingSeconds(0);
    recordingSecondsRef.current = 0;
    setRecordingState('idle');
  };

  const attachRecordedClip = () => {
    if (!recordedClip) return;
    const baseMime = normalizeAudioMimeBase(recordedClip.mimeType);
    const ext = getAudioFileExtension(baseMime);
    const fileName = `voice-note-${formatRecordingDuration(recordedClip.durationSec).replace(':', 'm')}s.${ext}`;
    const file = new File([recordedClip.blob], fileName, { type: baseMime });

    if (onAttachRecordedAudio) {
      onAttachRecordedAudio(file);
    } else if (typeof DataTransfer !== 'undefined') {
      const dt = new DataTransfer();
      dt.items.add(file);
      onAddAttachments(dt.files);
    }

    revokeRecordedClip();
    setRecordingSeconds(0);
    recordingSecondsRef.current = 0;
    setRecordingState('idle');
    inputRef.current?.focus();
  };

  const activeModel = MODEL_MODES.find((m) => m.id === modelMode) ?? MODEL_MODES[0];
  const canSend = value.trim().length > 0 || attachments.length > 0;

  return (
    <footer className="shrink-0 z-20 px-3 sm:px-4 md:px-6 pb-3 sm:pb-4 md:pb-6 pt-2 bg-surface/85 backdrop-blur-md">
      <div className="max-w-3xl mx-auto relative" ref={popoverRootRef}>
        {/* MODEL SELECTOR POPOVER (6 Categories) */}
        {modelPopoverOpen && (
          <div
            role="menu"
            className="absolute bottom-full left-0 mb-2 w-full max-w-[min(36rem,calc(100vw-1.5rem))] p-3 rounded-xl bg-surface-container-high border border-outline-variant z-30 flex flex-col gap-2"
          >
            <div className="flex items-center justify-between px-1.5">
              <span className="font-label text-xs font-medium text-on-surface">
                Select AI Model Profile
              </span>
              <span className="font-label text-xs text-on-surface-variant">
                Switch mid-conversation
              </span>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-1.5">
              {MODEL_MODES.map((m) => {
                const selected = modelMode === m.id;
                return (
                  <button
                    key={m.id}
                    type="button"
                    role="menuitem"
                    onClick={() => {
                      onSelectModel(m.id);
                      setModelPopoverOpen(false);
                      inputRef.current?.focus();
                    }}
                    className={`flex items-start gap-2.5 p-2.5 rounded-lg text-left transition-colors ${
                      selected
                        ? 'bg-surface-container-highest ring-1 ring-primary'
                        : 'hover:bg-surface-container-highest/70'
                    }`}
                  >
                    <span
                      className={`material-symbols-outlined text-[18px] mt-0.5 shrink-0 ${
                        selected ? 'text-primary' : 'text-secondary'
                      }`}
                      aria-hidden="true"
                    >
                      {m.icon}
                    </span>
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center justify-between gap-1">
                        <span className="font-label text-sm font-medium text-on-surface truncate">
                          {m.category}
                        </span>
                        {selected && (
                          <span className="material-symbols-outlined text-sm text-primary" aria-hidden="true">
                            check
                          </span>
                        )}
                      </div>
                      <div className="text-xs text-on-surface-variant leading-snug mt-0.5">
                        {m.description}
                      </div>
                      <div className="font-mono text-[11px] text-secondary mt-1">
                        {m.capabilities}
                      </div>
                    </div>
                  </button>
                );
              })}
            </div>
          </div>
        )}

        {/* ADVANCED AI TOOLS POPOVER (11 Tools) */}
        {toolsOpen && (
          <div
            role="menu"
            className="absolute bottom-full left-0 mb-2 w-full max-w-[min(42rem,calc(100vw-1.5rem))] p-4 rounded-xl bg-surface-container-high border border-outline-variant z-30 flex flex-col gap-2"
          >
            <div className="flex items-center justify-between px-1">
              <span className="font-label text-[12px] leading-[16px] font-medium text-on-surface">
                Advanced AI Tools
              </span>
              <div className="flex items-center gap-3">
                {activeTool && (
                  <button
                    type="button"
                    onClick={() => {
                      onSelectTool(null);
                      setToolsOpen(false);
                    }}
                    className="font-label text-[12px] text-primary hover:underline"
                  >
                    Clear selection
                  </button>
                )}
                <span className="font-label text-[12px] leading-[14px] text-on-surface-variant hidden sm:inline">
                  Select a capability for this prompt
                </span>
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-1 max-h-[55vh] overflow-y-auto">
              {AI_TOOLS.map((tool) => {
                const isSelected = activeTool === tool.id;
                return (
                  <button
                    key={tool.id}
                    type="button"
                    role="menuitem"
                    onClick={() => {
                      if (tool.id === 'Voice Mode') {
                        setToolsOpen(false);
                        onOpenVoiceMode();
                        return;
                      }
                      if (tool.id === 'Agent Mode') {
                        setToolsOpen(false);
                        onOpenAgentMode();
                        return;
                      }
                      onSelectTool(isSelected ? null : tool.id);
                      setToolsOpen(false);
                      inputRef.current?.focus();
                    }}
                    className={`flex items-start gap-2.5 p-2 rounded-md text-left transition-colors duration-100 ${
                      isSelected
                        ? 'bg-surface-container-highest ring-1 ring-primary'
                        : 'hover:bg-surface-container-highest'
                    }`}
                  >
                    <span
                      className={`material-symbols-outlined text-[18px] ${tool.colorClass} mt-0.5 shrink-0`}
                      aria-hidden="true"
                    >
                      {tool.icon}
                    </span>
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center justify-between gap-1">
                        <span className="font-label text-[14px] leading-[20px] font-medium text-on-surface">
                          {tool.title}
                        </span>
                        {isSelected && (
                          <span className="material-symbols-outlined text-sm text-primary" aria-hidden="true">
                            check
                          </span>
                        )}
                      </div>
                      <div className="font-label text-[12px] leading-[14px] text-on-surface-variant">
                        {tool.description}
                      </div>
                    </div>
                  </button>
                );
              })}
            </div>
          </div>
        )}

        {/* COMPOSER BOX */}
        <div
          onDragOver={(e) => {
            e.preventDefault();
            setIsDragging(true);
          }}
          onDragLeave={() => setIsDragging(false)}
          onDrop={(e) => {
            e.preventDefault();
            setIsDragging(false);
            if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
              onAddAttachments(e.dataTransfer.files);
            }
          }}
          onClick={(e) => {
            const target = e.target as HTMLElement | null;
            if (!target) return;
            if (target.closest('button, input, textarea, select, audio, a, [role="menu"]')) return;
            inputRef.current?.focus();
          }}
          className={`p-3.5 sm:p-4 rounded-xl bg-surface-container border transition-colors duration-100 flex flex-col gap-2 cursor-text ${
            isDragging
              ? 'border-primary bg-surface-container-high'
              : 'border-outline-variant focus-within:border-primary'
          }`}
        >
          {/* Voice Typing / Audio Recording / Attachment Notices */}
          {(attachmentError || dictationError || recordingError) && (
            <div
              role="alert"
              className="flex items-center justify-between gap-2 px-3 py-2 rounded-lg bg-error-container/40 border border-error/40 text-xs text-on-error-container"
            >
              <span className="inline-flex items-center gap-1.5 min-w-0">
                <span className="material-symbols-outlined text-sm text-error shrink-0" aria-hidden="true">
                  warning
                </span>
                <span className="break-words">{recordingError || dictationError || attachmentError}</span>
              </span>
              <button
                type="button"
                onClick={() => {
                  setRecordingError(null);
                  setDictationError(null);
                  onDismissAttachmentError?.();
                }}
                aria-label="Dismiss notice"
                className="text-on-error-container/80 hover:text-on-error-container shrink-0"
              >
                <span className="material-symbols-outlined text-sm" aria-hidden="true">
                  close
                </span>
              </button>
            </div>
          )}

          {/* Voice Typing Live Status Indicator */}
          {isDictating && (
            <div
              role="status"
              className="flex items-center justify-between gap-2 px-3 py-1.5 rounded-lg bg-surface-container-high border border-primary/40 text-xs text-on-surface"
            >
              <span className="inline-flex items-center gap-2 min-w-0">
                <span className="w-2 h-2 rounded-full bg-error animate-pulse shrink-0" aria-hidden="true" />
                <span className="font-medium shrink-0">Listening…</span>
                {dictationInterim && (
                  <span className="text-on-surface-variant truncate italic">{dictationInterim}</span>
                )}
              </span>
              <button
                type="button"
                onClick={stopDictation}
                className="px-2 py-0.5 rounded bg-surface-container border border-outline-variant text-[11px] font-medium hover:bg-surface-container-highest shrink-0"
              >
                Stop
              </button>
            </div>
          )}

          {/* Standalone Audio Recording Bar (MediaRecorder) */}
          {(recordingState === 'requesting' ||
            recordingState === 'recording' ||
            recordingState === 'paused') && (
            <div
              role="status"
              className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 rounded-lg bg-surface-container-high border border-outline-variant text-xs text-on-surface"
            >
              <div className="flex items-center gap-2">
                <span
                  className={`w-2.5 h-2.5 rounded-full shrink-0 ${
                    recordingState === 'recording'
                      ? 'bg-error animate-pulse'
                      : recordingState === 'paused'
                      ? 'bg-amber-400'
                      : 'bg-primary animate-pulse'
                  }`}
                  aria-hidden="true"
                />
                <span className="font-medium">
                  {recordingState === 'requesting'
                    ? 'Requesting microphone…'
                    : recordingState === 'paused'
                    ? 'Recording paused'
                    : 'Recording audio'}
                </span>
                <span className="font-mono text-secondary tabular-nums">
                  {formatRecordingDuration(recordingSeconds)}
                </span>
              </div>
              <div className="flex items-center gap-1.5">
                {canPauseRecording && (recordingState === 'recording' || recordingState === 'paused') && (
                  <button
                    type="button"
                    onClick={pauseOrResumeRecording}
                    aria-label={recordingState === 'paused' ? 'Resume recording' : 'Pause recording'}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-surface-container border border-outline-variant hover:bg-surface-container-highest text-[11px] font-medium transition-colors"
                  >
                    <span className="material-symbols-outlined text-sm" aria-hidden="true">
                      {recordingState === 'paused' ? 'play_arrow' : 'pause'}
                    </span>
                    <span>{recordingState === 'paused' ? 'Resume' : 'Pause'}</span>
                  </button>
                )}
                {(recordingState === 'recording' || recordingState === 'paused') && (
                  <button
                    type="button"
                    onClick={stopAudioRecording}
                    aria-label="Stop recording"
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-primary-container text-on-primary-container hover:bg-primary hover:text-on-primary text-[11px] font-medium transition-colors"
                  >
                    <span className="material-symbols-outlined text-sm" aria-hidden="true">
                      stop
                    </span>
                    <span>Stop</span>
                  </button>
                )}
                <button
                  type="button"
                  onClick={discardAudioRecording}
                  aria-label="Cancel recording"
                  className="inline-flex items-center justify-center w-7 h-7 rounded-md text-on-surface-variant hover:text-error hover:bg-surface-container transition-colors"
                  title="Discard recording"
                >
                  <span className="material-symbols-outlined text-sm" aria-hidden="true">
                    delete
                  </span>
                </button>
              </div>
            </div>
          )}

          {/* Completed Audio Recording Review & Playback */}
          {recordingState === 'recorded' && recordedClip && (
            <div className="flex flex-col sm:flex-row sm:items-center gap-2.5 px-3 py-2.5 rounded-lg bg-surface-container-high border border-secondary/40">
              <div className="flex items-center gap-2 flex-1 min-w-0">
                <audio
                  controls
                  src={recordedClip.url}
                  preload="metadata"
                  className="h-8 w-full min-w-[160px]"
                  aria-label="Recorded audio preview"
                />
              </div>
              <div className="flex items-center justify-between sm:justify-end gap-2 shrink-0">
                <span className="font-mono text-[11px] text-on-surface-variant tabular-nums">
                  {formatRecordingDuration(recordedClip.durationSec)} ·{' '}
                  {Math.max(1, Math.round(recordedClip.blob.size / 1024))} KB
                </span>
                <button
                  type="button"
                  onClick={discardAudioRecording}
                  aria-label="Discard audio recording"
                  className="px-2.5 py-1 rounded-md bg-surface-container border border-outline-variant text-[11px] font-medium text-on-surface-variant hover:text-error hover:border-error/40 transition-colors"
                >
                  Discard
                </button>
                <button
                  type="button"
                  onClick={attachRecordedClip}
                  aria-label="Attach audio recording"
                  className="px-2.5 py-1 rounded-md bg-primary-container text-on-primary-container hover:bg-primary hover:text-on-primary text-[11px] font-medium transition-colors"
                >
                  Attach
                </button>
              </div>
            </div>
          )}

          {/* Attachments Preview */}
          {attachments.length > 0 && (
            <div className="flex flex-wrap gap-2 pb-1">
              {attachments.map((att) => (
                <div
                  key={att.id}
                  className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-surface-container-high border border-outline-variant text-xs text-on-surface"
                >
                  <button
                    type="button"
                    onClick={() => onPreviewAttachment(att)}
                    className="inline-flex items-center gap-1.5 hover:text-primary transition-colors min-w-0"
                    title="Inspect attachment"
                  >
                    {att.previewUrl && att.mimeType.startsWith('image/') ? (
                      <img
                        src={att.previewUrl}
                        alt={att.name}
                        referrerPolicy="no-referrer"
                        className="w-6 h-6 rounded object-cover shrink-0"
                      />
                    ) : (
                      <span className="material-symbols-outlined text-base text-secondary shrink-0" aria-hidden="true">
                        {att.mimeType.startsWith('audio/') ? 'graphic_eq' : 'description'}
                      </span>
                    )}
                    <span className="truncate max-w-[130px]">{att.name}</span>
                    <span className="font-mono text-[11px] text-on-surface-variant tabular-nums shrink-0">
                      {att.isProcessing
                        ? 'Reading…'
                        : att.size >= 1024 * 1024
                        ? `${(att.size / (1024 * 1024)).toFixed(1)} MB`
                        : `${Math.max(1, Math.round(att.size / 1024))} KB`}
                    </span>
                  </button>
                  <button
                    type="button"
                    onClick={() => onRemoveAttachment(att.id)}
                    aria-label={`Remove ${att.name}`}
                    className="text-on-surface-variant hover:text-error transition-colors ml-0.5"
                  >
                    <span className="material-symbols-outlined text-sm" aria-hidden="true">
                      close
                    </span>
                  </button>
                </div>
              ))}
            </div>
          )}

          {/* AI TEACHER CONTROL BAR */}
          {activeTool === 'AI Teacher' && (
            <div
              role="region"
              aria-label="AI Teacher controls"
              className="flex flex-col gap-2 px-3 py-2.5 rounded-lg bg-surface-container-high/90 border border-primary/30"
            >
              <div className="flex items-center justify-between gap-2">
                <div className="inline-flex items-center gap-1.5 min-w-0">
                  <span className="material-symbols-outlined text-[16px] text-primary shrink-0" aria-hidden="true">
                    school
                  </span>
                  <span className="font-label text-xs font-semibold text-on-surface truncate">
                    NEXUS AI Teacher
                  </span>
                  <span className="hidden sm:inline text-[11px] text-on-surface-variant truncate">
                    · One concept &amp; one question at a time
                  </span>
                </div>
                <div className="flex items-center gap-1.5 shrink-0">
                  <button
                    type="button"
                    aria-pressed={teluguExplanation}
                    onClick={() => onToggleTeluguExplanation?.()}
                    title="Explain in Telugu while keeping technical terms in English"
                    className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-md border text-[11px] font-medium transition-colors ${
                      teluguExplanation
                        ? 'bg-primary-container/30 text-primary border-primary/50'
                        : 'bg-surface-container text-on-surface-variant border-outline-variant hover:text-on-surface hover:bg-surface-container-highest'
                    }`}
                  >
                    <span className="material-symbols-outlined text-[13px]" aria-hidden="true">
                      translate
                    </span>
                    <span>Telugu</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => onSelectTool(null)}
                    aria-label="Exit AI Teacher mode"
                    title="Exit AI Teacher mode"
                    className="inline-flex items-center justify-center w-6 h-6 rounded-md text-on-surface-variant hover:text-on-surface hover:bg-surface-container transition-colors"
                  >
                    <span className="material-symbols-outlined text-[15px]" aria-hidden="true">
                      close
                    </span>
                  </button>
                </div>
              </div>

              <div
                className="flex items-center gap-1 overflow-x-auto pb-0.5 no-scrollbar"
                role="group"
                aria-label="Teaching modes"
              >
                {TEACHING_MODES.map((m) => {
                  const selected = teachingMode === m.id;
                  return (
                    <button
                      key={m.id}
                      type="button"
                      aria-pressed={selected}
                      title={m.hint}
                      onClick={() => {
                        onSelectTeachingMode?.(m.id);
                        inputRef.current?.focus();
                      }}
                      className={`inline-flex items-center gap-1 px-2 py-1 rounded-md text-[11px] font-medium whitespace-nowrap border transition-colors shrink-0 ${
                        selected
                          ? 'bg-primary-container/35 text-primary border-primary/60'
                          : 'bg-surface-container text-on-surface-variant border-outline-variant/80 hover:text-on-surface hover:bg-surface-container-highest'
                      }`}
                    >
                      <span className="material-symbols-outlined text-[13px]" aria-hidden="true">
                        {m.icon}
                      </span>
                      <span>{m.label}</span>
                    </button>
                  );
                })}
              </div>

              <div
                className="flex items-center gap-1.5 overflow-x-auto pb-0.5 no-scrollbar"
                role="group"
                aria-label="Adaptive learning shortcuts"
              >
                <span className="text-[10px] uppercase tracking-wider text-on-surface-variant/80 shrink-0 pr-0.5">
                  Adapt:
                </span>
                {TEACHER_QUICK_ACTIONS.map((action) => (
                  <button
                    key={action.label}
                    type="button"
                    disabled={isStreaming}
                    onClick={() => {
                      if (onQuickTeacherAction) {
                        onQuickTeacherAction(action.prompt);
                      } else {
                        onChange(action.prompt);
                        inputRef.current?.focus();
                      }
                    }}
                    className="px-2 py-0.5 rounded bg-surface-container border border-outline-variant/70 text-[11px] text-on-surface-variant hover:text-primary hover:border-primary/40 hover:bg-surface-container-highest whitespace-nowrap transition-colors shrink-0 disabled:opacity-50"
                  >
                    {action.label}
                  </button>
                ))}
              </div>
            </div>
          )}

          <label htmlFor="composer-input" className="sr-only">
            Message NEXUS AI
          </label>
          <textarea
            id="composer-input"
            ref={inputRef}
            rows={2}
            value={value}
            onChange={(e) => onChange(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter' && !e.shiftKey && !e.nativeEvent.isComposing) {
                e.preventDefault();
                if (canSend && !isStreaming) {
                  onSend();
                }
              }
            }}
            onPaste={(e) => {
              const items = e.clipboardData?.items;
              if (!items || items.length === 0) return;
              const pastedFiles: File[] = [];
              for (let i = 0; i < items.length; i++) {
                const item = items[i];
                if (item.kind === 'file') {
                  const f = item.getAsFile();
                  if (f) pastedFiles.push(f);
                }
              }
              if (pastedFiles.length > 0 && typeof DataTransfer !== 'undefined') {
                e.preventDefault();
                const dt = new DataTransfer();
                for (const f of pastedFiles) dt.items.add(f);
                onAddAttachments(dt.files);
              }
            }}
            placeholder={
              activeTool === 'AI Teacher'
                ? teachingMode === 'debug'
                  ? 'Paste your code or error message to debug step by step...'
                  : teachingMode === 'exam'
                  ? 'Ask for short notes or 2/5/10/15-mark exam answers...'
                  : teachingMode === 'quiz'
                  ? 'Tell me a topic to quiz you on, or answer my last question...'
                  : 'What would you like to learn? (e.g., Teach me recursion from scratch)'
                : 'Ask anything, explore ideas, or paste/drop a file or screenshot...'
            }
            className="block shrink-0 w-full min-h-[52px] max-h-[180px] overflow-y-auto resize-none bg-transparent border-0 p-0 text-on-surface placeholder:text-on-surface-variant focus:outline-none focus:ring-0 font-body text-[16px] leading-[26px]"
          />

          <input
            ref={docFileInputRef}
            type="file"
            multiple
            accept=".pdf,.docx,.xlsx,.pptx,.txt,.md,.csv,.tsv,.json,.xml,.yaml,.yml,.log,.py,.ts,.tsx,.js,.jsx,.mjs,.cjs,.java,.c,.h,.cpp,.cs,.go,.rs,.rb,.php,.html,.css,.sql,.sh,.ini,.toml,.mp3,.wav,.m4a,.ogg,.webm"
            className="hidden"
            onChange={(e) => {
              if (e.target.files && e.target.files.length > 0) {
                onAddAttachments(e.target.files);
                e.target.value = '';
              }
            }}
          />

          <input
            ref={imgFileInputRef}
            type="file"
            multiple
            accept="image/png,image/jpeg,image/webp,image/gif,.png,.jpg,.jpeg,.webp,.gif"
            className="hidden"
            onChange={(e) => {
              if (e.target.files && e.target.files.length > 0) {
                onAddAttachments(e.target.files);
                e.target.value = '';
              }
            }}
          />

          <div className="flex flex-wrap items-center justify-between gap-2">
            {/* Left Composer Controls */}
            <div className="flex items-center gap-1 flex-wrap">
              <button
                type="button"
                onClick={() => docFileInputRef.current?.click()}
                aria-label="Attach file"
                title="Attach document or code"
                className="inline-flex items-center justify-center w-9 h-9 rounded-full text-on-surface-variant hover:bg-surface-container-high hover:text-on-surface transition-colors duration-100"
              >
                <span className="material-symbols-outlined text-[18px]" aria-hidden="true">
                  attach_file
                </span>
              </button>

              <button
                type="button"
                onClick={() => imgFileInputRef.current?.click()}
                aria-label="Upload image"
                title="Upload image"
                className="inline-flex items-center justify-center w-9 h-9 rounded-full text-on-surface-variant hover:bg-surface-container-high hover:text-on-surface transition-colors duration-100"
              >
                <span className="material-symbols-outlined text-[18px]" aria-hidden="true">
                  add_photo_alternate
                </span>
              </button>

              <button
                type="button"
                aria-haspopup="true"
                aria-expanded={toolsOpen}
                onClick={(e) => {
                  e.stopPropagation();
                  setModelPopoverOpen(false);
                  setToolsOpen((v) => !v);
                }}
                className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-full border transition-colors duration-100 whitespace-nowrap ${
                  activeTool
                    ? 'bg-primary-container/25 text-primary border-primary/50 hover:bg-primary-container/35'
                    : 'bg-surface-container-high text-on-surface border-outline-variant hover:bg-surface-container-highest'
                }`}
              >
                <span
                  className={`material-symbols-outlined text-[16px] ${
                    activeTool ? 'text-primary' : 'text-secondary'
                  }`}
                  aria-hidden="true"
                >
                  tune
                </span>
                <span className="font-label text-[12px] leading-[16px] font-medium">
                  {activeTool || 'Tools'}
                </span>
              </button>

              <button
                type="button"
                aria-haspopup="true"
                aria-expanded={modelPopoverOpen}
                onClick={(e) => {
                  e.stopPropagation();
                  setToolsOpen(false);
                  setModelPopoverOpen((v) => !v);
                }}
                className="hidden sm:inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-full bg-surface-container-high text-on-surface-variant border border-outline-variant hover:bg-surface-container-highest hover:text-on-surface transition-colors duration-100 whitespace-nowrap"
              >
                <span className="material-symbols-outlined text-[15px] text-primary" aria-hidden="true">
                  {activeModel.icon}
                </span>
                <span className="font-label text-[12px] leading-[16px] font-medium">
                  {activeModel.category}
                </span>
              </button>
            </div>

            {/* Right Composer Controls */}
            <div className="flex items-center gap-1 ml-auto">
              <button
                type="button"
                onClick={() => void toggleDictation()}
                aria-label={isDictating ? 'Stop voice typing' : 'Voice typing (speech-to-text)'}
                aria-pressed={isDictating}
                title={isDictating ? 'Stop voice typing' : 'Voice typing (speech-to-text)'}
                className={`inline-flex items-center justify-center w-9 h-9 rounded-full focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary transition-colors duration-100 ${
                  isDictating
                    ? 'bg-error-container text-error animate-pulse'
                    : 'text-on-surface-variant hover:bg-surface-container-high hover:text-on-surface'
                }`}
              >
                <span className="material-symbols-outlined text-[18px]" aria-hidden="true">
                  {isDictating ? 'mic_off' : 'mic'}
                </span>
              </button>

              <button
                type="button"
                onClick={() => {
                  if (recordingState === 'recording' || recordingState === 'paused') {
                    stopAudioRecording();
                  } else {
                    void startAudioRecording();
                  }
                }}
                disabled={recordingState === 'requesting'}
                aria-label={
                  recordingState === 'recording' || recordingState === 'paused'
                    ? 'Stop audio recording'
                    : 'Record audio clip'
                }
                aria-pressed={recordingState === 'recording' || recordingState === 'paused'}
                title={
                  recordingState === 'recording' || recordingState === 'paused'
                    ? 'Stop audio recording'
                    : 'Record audio clip'
                }
                className={`inline-flex items-center justify-center w-9 h-9 rounded-full focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary transition-colors duration-100 disabled:opacity-60 ${
                  recordingState === 'recording'
                    ? 'bg-error-container text-error animate-pulse'
                    : recordingState === 'paused'
                    ? 'bg-amber-500/20 text-amber-300'
                    : 'text-on-surface-variant hover:bg-surface-container-high hover:text-on-surface'
                }`}
              >
                <span className="material-symbols-outlined text-[18px]" aria-hidden="true">
                  {recordingState === 'recording' || recordingState === 'paused'
                    ? 'stop_circle'
                    : 'fiber_manual_record'}
                </span>
              </button>

              <button
                type="button"
                onClick={onOpenVoiceMode}
                aria-label="Start voice conversation"
                className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-full bg-surface-container-high text-primary border border-outline-variant hover:bg-surface-container-highest transition-colors duration-100 whitespace-nowrap"
              >
                <span className="material-symbols-outlined text-[16px]" aria-hidden="true">
                  graphic_eq
                </span>
                <span className="font-label text-[12px] leading-[16px] font-medium">Voice</span>
              </button>

              {isStreaming ? (
                <button
                  type="button"
                  onClick={onStopStreaming}
                  aria-label="Stop generation"
                  className="inline-flex items-center justify-center w-9 h-9 rounded-full bg-surface-container-highest text-on-surface border border-outline-variant hover:bg-error-container hover:text-error focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary transition-colors duration-100"
                >
                  <span className="material-symbols-outlined text-[18px]" aria-hidden="true">
                    stop
                  </span>
                </button>
              ) : (
                <button
                  type="button"
                  onClick={onSend}
                  disabled={!canSend}
                  aria-label="Send message"
                  className={`inline-flex items-center justify-center w-9 h-9 rounded-full focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary transition-colors duration-100 ${
                    canSend
                      ? 'bg-primary-container text-on-primary-container hover:bg-primary hover:text-on-primary'
                      : 'bg-surface-container-high text-on-surface-variant opacity-60 cursor-not-allowed'
                  }`}
                >
                  <span className="material-symbols-outlined text-[18px]" aria-hidden="true">
                    arrow_upward
                  </span>
                </button>
              )}
            </div>
          </div>
        </div>

        <p className="mt-1.5 text-center font-label text-[12px] leading-[14px] text-on-surface-variant">
          NEXUS AI can make mistakes. Verify critical code and architectural decisions.
        </p>
      </div>
    </footer>
  );
};
