import {
  DEFAULT_GEMINI_VOICE,
  GEMINI_TTS_SAMPLE_RATE,
  type GeminiVoiceName,
  getGeminiVoiceGender,
  int16LeBytesToFloat32,
  isSpeakableTtsText,
  normalizeGeminiVoice,
} from './pcmAudioBuffer';
import { sanitizeTextForSpeech, selectBestVoiceMatch } from './voicePipeline';

export interface PcmTurnCallbacks {
  onStarted?: () => void;
  onLevel?: (rms: number) => void;
  onEnded?: () => void;
  onFallbackUsed?: () => void;
}

export interface PcmStreamPlayerOptions {
  getAuthHeaders?: () => Promise<Record<string, string>>;
  playbackRate?: number;
  voice?: GeminiVoiceName;
}

const WORKLET_URL = '/audio-worklet/pcm-player-processor.js';
const WORKLET_NAME = 'nexus-pcm-player';
/** Fail fast if upstream Gemini TTS stalls so users never wait 18s in silence. */
const TTS_FIRST_BYTE_TIMEOUT_MS = 5200;

interface PrefetchedChunk {
  text: string;
  controller: AbortController;
  responsePromise: Promise<Response | null>;
}

/**
 * Low-latency streaming PCM audio player backed by a same-origin AudioWorkletProcessor.
 * - Prefetches the next sentence's TTS HTTP stream while the current sentence streams into the worklet.
 * - Caches auth headers per turn to eliminate redundant async token round-trips between clauses.
 * - Applies a tight first-byte timeout so stalled upstream TTS calls fail over quickly.
 * - Guarantees gender-matched (female for Kore/Zephyr, male for Puck/Charon/Fenrir) and
 *   language-matched (Telugu / English) browser SpeechSynthesis fallback if a chunk ever fails.
 */
export class PcmStreamPlayer {
  private audioCtx: AudioContext | null = null;
  private workletNode: AudioWorkletNode | null = null;
  private workletLoaded = false;
  private workletLoadFailed = false;
  private initPromise: Promise<boolean> | null = null;

  private playbackRate: number;
  private voice: GeminiVoiceName;
  private getAuthHeaders?: () => Promise<Record<string, string>>;

  private turnId = 0;
  private turnAbortControllers = new Set<AbortController>();
  private turnAuthHeadersPromise: Promise<Record<string, string>> = Promise.resolve({});
  private callbacks: PcmTurnCallbacks = {};
  private chunkQueue: string[] = [];
  private prefetchedNext: PrefetchedChunk | null = null;
  private isDrainingQueue = false;
  private isTurnFinished = false;
  private usedWorkletForTurn = false;
  private fallbackActiveUtterances = 0;
  private hasEmittedStarted = false;
  private hasEmittedEnded = false;
  /** Skips hopeless network fetches immediately when cloud TTS quota is exhausted. */
  private ttsCooldownUntil = 0;
  private cachedVoices: SpeechSynthesisVoice[] = [];
  private voicesListenerBound = false;
  private healthProbeStarted = false;
  private onVoicesChangedHandler = () => {
    try {
      this.cachedVoices = window.speechSynthesis.getVoices();
    } catch {
      // ignore
    }
  };

  constructor(options: PcmStreamPlayerOptions = {}) {
    this.getAuthHeaders = options.getAuthHeaders;
    this.playbackRate = Math.max(0.7, Math.min(2.0, options.playbackRate || 1.12));
    this.voice = normalizeGeminiVoice(options.voice || DEFAULT_GEMINI_VOICE);
  }

  public setPlaybackRate(rate: number): void {
    this.playbackRate = Math.max(0.7, Math.min(2.0, rate || 1.12));
    if (this.workletNode) {
      this.workletNode.port.postMessage({ type: 'rate', playbackRate: this.playbackRate });
    }
  }

  public setVoice(voice: GeminiVoiceName | string): void {
    this.voice = normalizeGeminiVoice(voice);
  }

  private bindVoicesListener(): void {
    if (typeof window === 'undefined' || !('speechSynthesis' in window) || this.voicesListenerBound) {
      return;
    }
    try {
      const synth = window.speechSynthesis;
      this.cachedVoices = synth.getVoices();
      if (typeof synth.addEventListener === 'function') {
        synth.addEventListener('voiceschanged', this.onVoicesChangedHandler);
        this.voicesListenerBound = true;
      }
    } catch {
      // ignore
    }
  }

  private prefetchTtsCooldown(): void {
    if (this.healthProbeStarted || typeof window === 'undefined') return;
    this.healthProbeStarted = true;
    void fetch('/api/health')
      .then((res) => (res.ok ? res.json() : null))
      .then((data: { ttsCooldownRemainingMs?: number; ttsAvailable?: boolean } | null) => {
        if (!data) return;
        if (typeof data.ttsCooldownRemainingMs === 'number' && data.ttsCooldownRemainingMs > 0) {
          this.ttsCooldownUntil = Math.max(this.ttsCooldownUntil, Date.now() + data.ttsCooldownRemainingMs);
        } else if (data.ttsAvailable === false) {
          this.ttsCooldownUntil = Math.max(this.ttsCooldownUntil, Date.now() + 60_000);
        }
      })
      .catch(() => {
        // non-fatal
      })
      .finally(() => {
        // Allow re-check after 30s so newly updated Secrets recover automatically
        setTimeout(() => {
          this.healthProbeStarted = false;
        }, 30_000);
      });
  }

  public async warmup(): Promise<boolean> {
    if (typeof window === 'undefined') return false;
    // Pre-seed cloud TTS cooldown so even the VERY FIRST spoken sentence skips a doomed 429 round-trip
    this.prefetchTtsCooldown();
    // Eagerly prime local speechSynthesis voice list so gender-matched fallback is ready immediately.
    this.bindVoicesListener();
    const AudioCtx =
      window.AudioContext || (window as unknown as { webkitAudioContext?: typeof AudioContext }).webkitAudioContext;
    if (!AudioCtx || this.workletLoadFailed) return false;

    if (!this.audioCtx) {
      try {
        this.audioCtx = new AudioCtx({ latencyHint: 'interactive' });
      } catch {
        this.workletLoadFailed = true;
        return false;
      }
    }

    if (this.audioCtx.state === 'suspended') {
      try {
        await this.audioCtx.resume();
      } catch {
        // Autoplay policy may wait for next user tap
      }
    }

    if (this.workletLoaded && this.workletNode) return true;
    if (!this.audioCtx.audioWorklet) {
      this.workletLoadFailed = true;
      return false;
    }

    if (!this.initPromise) {
      this.initPromise = (async () => {
        try {
          await this.audioCtx!.audioWorklet.addModule(WORKLET_URL);
          const node = new AudioWorkletNode(this.audioCtx!, WORKLET_NAME, {
            numberOfInputs: 0,
            numberOfOutputs: 1,
            outputChannelCount: [1],
            processorOptions: {
              inputSampleRate: GEMINI_TTS_SAMPLE_RATE,
              playbackRate: this.playbackRate,
            },
          });
          node.port.onmessage = (event) => this.handleWorkletMessage(event.data);
          node.connect(this.audioCtx!.destination);
          this.workletNode = node;
          this.workletLoaded = true;
          return true;
        } catch {
          this.workletLoadFailed = true;
          return false;
        } finally {
          this.initPromise = null;
        }
      })();
    }

    return this.initPromise;
  }

  private handleWorkletMessage(msg: any): void {
    if (!msg || typeof msg !== 'object') return;
    if (msg.type === 'started') {
      if (!this.hasEmittedStarted) {
        this.hasEmittedStarted = true;
        this.callbacks.onStarted?.();
      }
    } else if (msg.type === 'level' && typeof msg.rms === 'number') {
      this.callbacks.onLevel?.(msg.rms);
    } else if (msg.type === 'ended') {
      this.maybeEmitTurnEnded();
    }
  }

  private maybeEmitTurnEnded(): void {
    if (this.hasEmittedEnded) return;
    if (!this.isTurnFinished) return;
    if (this.isDrainingQueue || this.chunkQueue.length > 0 || this.prefetchedNext) return;
    if (this.fallbackActiveUtterances > 0) return;
    this.hasEmittedEnded = true;
    this.callbacks.onLevel?.(0);
    this.callbacks.onEnded?.();
  }

  public beginTurn(callbacks: PcmTurnCallbacks): number {
    this.stop();
    this.turnId += 1;
    this.callbacks = callbacks;
    this.chunkQueue = [];
    this.prefetchedNext = null;
    this.isDrainingQueue = false;
    this.isTurnFinished = false;
    this.usedWorkletForTurn = false;
    this.fallbackActiveUtterances = 0;
    this.hasEmittedStarted = false;
    this.hasEmittedEnded = false;
    // Resolve auth headers ONCE per turn so chunks start with zero redundant async delay
    this.turnAuthHeadersPromise = this.getAuthHeaders
      ? this.getAuthHeaders().catch(() => ({}))
      : Promise.resolve({});

    if (this.workletNode) {
      this.workletNode.port.postMessage({ type: 'reset' });
      this.workletNode.port.postMessage({ type: 'rate', playbackRate: this.playbackRate });
    }
    return this.turnId;
  }

  public enqueueText(rawText: string, expectedTurnId: number): void {
    if (expectedTurnId !== this.turnId) return;
    const cleaned = sanitizeTextForSpeech(rawText);
    if (!cleaned || !isSpeakableTtsText(cleaned)) return;

    this.chunkQueue.push(cleaned);
    // Start prefetching immediately if we're already streaming the current chunk
    if (this.isDrainingQueue && !this.prefetchedNext && this.chunkQueue.length === 1) {
      const next = this.chunkQueue.shift()!;
      this.prefetchedNext = this.startTtsFetch(next, expectedTurnId);
    }
    if (!this.isDrainingQueue) {
      void this.drainQueue(expectedTurnId);
    }
  }

  public finishTurn(expectedTurnId: number): void {
    if (expectedTurnId !== this.turnId) return;
    this.isTurnFinished = true;
    if (!this.isDrainingQueue && this.chunkQueue.length === 0 && !this.prefetchedNext) {
      if (this.usedWorkletForTurn && this.workletNode) {
        this.workletNode.port.postMessage({ type: 'end' });
      } else {
        this.maybeEmitTurnEnded();
      }
    }
  }

  public stop(): void {
    this.turnId += 1;
    this.chunkQueue = [];
    this.prefetchedNext = null;
    this.isDrainingQueue = false;
    this.isTurnFinished = true;
    this.hasEmittedEnded = true;
    this.fallbackActiveUtterances = 0;

    for (const ctrl of this.turnAbortControllers) {
      ctrl.abort();
    }
    this.turnAbortControllers.clear();

    if (this.workletNode) {
      this.workletNode.port.postMessage({ type: 'clear' });
    }
    this.callbacks.onLevel?.(0);
    if (typeof window !== 'undefined' && 'speechSynthesis' in window) {
      try {
        const synth = window.speechSynthesis;
        if (synth.speaking || synth.pending) {
          synth.cancel();
        }
      } catch {
        // ignore cancel error
      }
    }
  }

  public dispose(): void {
    this.stop();
    if (this.voicesListenerBound && typeof window !== 'undefined' && 'speechSynthesis' in window) {
      try {
        window.speechSynthesis.removeEventListener('voiceschanged', this.onVoicesChangedHandler);
      } catch {
        // ignore
      }
      this.voicesListenerBound = false;
    }
    if (this.workletNode) {
      try {
        this.workletNode.disconnect();
      } catch {
        // ignore
      }
      this.workletNode = null;
    }
    this.workletLoaded = false;
    if (this.audioCtx) {
      try {
        void this.audioCtx.close();
      } catch {
        // ignore
      }
      this.audioCtx = null;
    }
  }

  private startTtsFetch(text: string, activeTurnId: number): PrefetchedChunk {
    const controller = new AbortController();
    // Skip network round-trip completely when cloud TTS is in quota cooldown for instant 0ms fallback.
    if (Date.now() < this.ttsCooldownUntil) {
      return { text, controller, responsePromise: Promise.resolve(null) };
    }
    this.turnAbortControllers.add(controller);
    const requestId =
      typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
        ? crypto.randomUUID()
        : `tts-${Date.now()}-${Math.random().toString(36).slice(2, 9)}`;

    const firstByteTimer = setTimeout(() => {
      controller.abort();
    }, TTS_FIRST_BYTE_TIMEOUT_MS);

    const voiceSnapshot = this.voice;
    const responsePromise = (async (): Promise<Response | null> => {
      try {
        const authHeaders = await this.turnAuthHeadersPromise;
        if (activeTurnId !== this.turnId || controller.signal.aborted) {
          clearTimeout(firstByteTimer);
          return null;
        }
        const res = await fetch('/api/voice/tts', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'x-request-id': requestId,
            ...authHeaders,
          },
          signal: controller.signal,
          body: JSON.stringify({
            text,
            voice: voiceSnapshot,
            requestId,
          }),
        });
        clearTimeout(firstByteTimer);
        if (!res.ok || !res.body) {
          if (res.status === 429 || res.status === 503) {
            let cooldownMs = res.status === 503 ? 5 * 60_000 : 60_000;
            try {
              const errData = (await res.json()) as { code?: string; retryAfterMs?: number };
              if (typeof errData.retryAfterMs === 'number' && errData.retryAfterMs > 0) {
                cooldownMs = Math.min(errData.retryAfterMs, 10 * 60_000);
              } else if (errData.code === 'TTS_QUOTA_EXHAUSTED') {
                cooldownMs = 10 * 60_000;
              }
            } catch {
              // keep default cooldown
            }
            this.ttsCooldownUntil = Date.now() + cooldownMs;
          }
          return null;
        }
        return res;
      } catch {
        clearTimeout(firstByteTimer);
        return null;
      }
    })();

    return { text, controller, responsePromise };
  }

  private async drainQueue(activeTurnId: number): Promise<void> {
    if (this.isDrainingQueue) return;
    this.isDrainingQueue = true;

    const workletReady = await this.warmup();
    if (activeTurnId !== this.turnId) {
      this.isDrainingQueue = false;
      return;
    }

    if (this.audioCtx && this.audioCtx.state === 'suspended') {
      try {
        await this.audioCtx.resume();
      } catch {
        // ignore
      }
    }

    while ((this.prefetchedNext || this.chunkQueue.length > 0) && activeTurnId === this.turnId) {
      let current: PrefetchedChunk | null = null;
      if (this.prefetchedNext) {
        current = this.prefetchedNext;
        this.prefetchedNext = null;
      } else {
        const nextText = this.chunkQueue.shift()!;
        current = workletReady
          ? this.startTtsFetch(nextText, activeTurnId)
          : { text: nextText, controller: new AbortController(), responsePromise: Promise.resolve(null) };
      }

      // Immediately prefetch the next queued sentence while current chunk streams!
      if (workletReady && !this.prefetchedNext && this.chunkQueue.length > 0) {
        const upcoming = this.chunkQueue.shift()!;
        this.prefetchedNext = this.startTtsFetch(upcoming, activeTurnId);
      }

      const ok = workletReady
        ? await this.pipePrefetchedToWorklet(current, activeTurnId)
        : false;

      if (activeTurnId !== this.turnId) break;

      if (!ok) {
        this.callbacks.onFallbackUsed?.();
        await this.speakWithBrowserFallback(current.text, activeTurnId);
      }
    }

    this.isDrainingQueue = false;
    if (activeTurnId !== this.turnId) return;

    if (this.isTurnFinished && this.chunkQueue.length === 0 && !this.prefetchedNext) {
      if (this.usedWorkletForTurn && this.workletNode) {
        this.workletNode.port.postMessage({ type: 'end' });
      } else {
        this.maybeEmitTurnEnded();
      }
    }
  }

  private async pipePrefetchedToWorklet(
    prefetched: PrefetchedChunk,
    activeTurnId: number
  ): Promise<boolean> {
    if (!this.workletNode) return false;
    try {
      const res = await prefetched.responsePromise;
      if (!res || !res.body || activeTurnId !== this.turnId) return false;

      this.usedWorkletForTurn = true;
      const reader = res.body.getReader();
      let carryByte: number | null = null;
      let pushedAny = false;

      while (activeTurnId === this.turnId) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value || value.byteLength === 0) continue;

        const decoded = int16LeBytesToFloat32(value, carryByte);
        carryByte = decoded.carryByte;
        if (decoded.samples.length > 0 && this.workletNode && activeTurnId === this.turnId) {
          pushedAny = true;
          this.workletNode.port.postMessage(
            { type: 'push', samples: decoded.samples },
            [decoded.samples.buffer]
          );
        }
      }

      return pushedAny;
    } catch {
      return false;
    } finally {
      this.turnAbortControllers.delete(prefetched.controller);
    }
  }

  private waitForVoices(synth: SpeechSynthesis, maxWaitMs = 250): Promise<SpeechSynthesisVoice[]> {
    const immediate = synth.getVoices();
    if (immediate.length > 0) {
      this.cachedVoices = immediate;
      return Promise.resolve(immediate);
    }
    if (this.cachedVoices.length > 0) {
      return Promise.resolve(this.cachedVoices);
    }
    return new Promise((resolve) => {
      let done = false;
      const finish = () => {
        if (done) return;
        done = true;
        clearTimeout(timer);
        if (typeof synth.removeEventListener === 'function') {
          synth.removeEventListener('voiceschanged', onReady);
        }
        const loaded = synth.getVoices();
        if (loaded.length > 0) this.cachedVoices = loaded;
        resolve(loaded);
      };
      const onReady = () => finish();
      const timer = setTimeout(finish, maxWaitMs);
      if (typeof synth.addEventListener === 'function') {
        synth.addEventListener('voiceschanged', onReady);
      }
    });
  }

  private async speakWithBrowserFallback(text: string, activeTurnId: number): Promise<void> {
    if (typeof window === 'undefined' || !('speechSynthesis' in window)) {
      return;
    }

    const synth = window.speechSynthesis;
    this.bindVoicesListener();
    const availableVoices = await this.waitForVoices(synth, 250);
    if (activeTurnId !== this.turnId) return;

    await new Promise<void>((resolve) => {
      const hasTelugu = /[\u0C00-\u0C7F]/.test(text);
      const preferredGender = getGeminiVoiceGender(this.voice);
      const lang = hasTelugu ? 'te-IN' : 'en-US';

      const utterance = new SpeechSynthesisUtterance(text);
      utterance.lang = lang;
      utterance.rate = this.playbackRate;
      utterance.volume = 1.0;

      const match = selectBestVoiceMatch(availableVoices, { preferredGender, lang });
      if (match.voice) {
        utterance.voice = match.voice;
        utterance.lang = match.voice.lang || lang;
        utterance.pitch = match.genderConfirmed ? 1.0 : preferredGender === 'female' ? 1.18 : 0.88;
      } else {
        // No confirmed gender-matched voice exists yet on this device; adjust pitch gently toward the preset
        utterance.pitch = preferredGender === 'female' ? 1.2 : 0.86;
      }

      let settled = false;
      const finish = () => {
        if (settled) return;
        settled = true;
        clearTimeout(safetyTimer);
        this.fallbackActiveUtterances = Math.max(0, this.fallbackActiveUtterances - 1);
        resolve();
      };

      const estimatedMs = Math.max(8000, Math.ceil((text.length * 140) / this.playbackRate) + 5000);
      const safetyTimer = setTimeout(finish, estimatedMs);

      this.fallbackActiveUtterances += 1;
      utterance.onstart = () => {
        if (activeTurnId === this.turnId && !this.hasEmittedStarted) {
          this.hasEmittedStarted = true;
          this.callbacks.onStarted?.();
        }
      };
      utterance.onend = finish;
      utterance.onerror = finish;

      try {
        synth.speak(utterance);
      } catch {
        finish();
      }
    });
  }
}
