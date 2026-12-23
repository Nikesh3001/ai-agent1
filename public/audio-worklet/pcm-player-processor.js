/**
 * NEXUS AI Low-Latency Streaming PCM AudioWorkletProcessor.
 * Runs off the main thread for glitch-free, gapless 24kHz mono PCM playback
 * with growable jitter buffering, linear resampling, playback-rate scaling,
 * anti-click fade envelopes, live RMS metering, and accurate end-of-stream draining.
 */
class NexusPcmPlayerProcessor extends AudioWorkletProcessor {
  constructor(options) {
    super();
    const processorOptions = (options && options.processorOptions) || {};
    this.inputSampleRate = Number(processorOptions.inputSampleRate) || 24000;
    this.playbackRate = Number(processorOptions.playbackRate) || 1.0;

    // Growable ring buffer starting at 10s of 24kHz mono audio (caps at 40s to bound memory)
    this.maxCapacity = this.inputSampleRate * 40;
    this.buffer = new Float32Array(this.inputSampleRate * 10);
    this.readIndex = 0;
    this.writeIndex = 0;
    this.available = 0;
    this.fractionalPos = 0;

    // Small jitter cushion (~50ms @ 24kHz) keeps startup snappy while preventing choppy underruns
    this.prebufferSamples = Math.max(512, Math.floor(this.inputSampleRate * 0.05));
    this.isBuffering = true;
    this.endOfStream = false;
    this.hasEmittedEnded = false;
    this.hasEmittedStarted = false;

    // Anti-click gain envelope
    this.gain = 0;
    this.fadeOutActive = false;
    this.fadeStepIn = 1 / Math.max(64, Math.floor(sampleRate * 0.006)); // ~6ms fade in
    this.fadeStepOut = 1 / Math.max(64, Math.floor(sampleRate * 0.01)); // ~10ms fade out

    // Throttled live RMS meter (~20Hz) for orb reactivity
    this.rmsAccum = 0;
    this.rmsCount = 0;
    this.rmsEmitInterval = Math.max(512, Math.floor(sampleRate * 0.05));

    this.port.onmessage = (event) => this.handleMessage(event.data);
  }

  handleMessage(msg) {
    if (!msg || typeof msg !== 'object') return;

    if (msg.type === 'push' && msg.samples instanceof Float32Array) {
      if (this.fadeOutActive) {
        // Turn interrupted mid-fade; ignore stale chunks until reset
        return;
      }
      this.hasEmittedEnded = false;
      this.pushSamples(msg.samples);
    } else if (msg.type === 'end') {
      this.endOfStream = true;
      // Release buffering cushion so short replies play immediately without waiting for more samples
      if (this.available > 0) {
        this.isBuffering = false;
      } else if (!this.hasEmittedEnded) {
        this.hasEmittedEnded = true;
        this.port.postMessage({ type: 'ended' });
      }
    } else if (msg.type === 'rate' && typeof msg.playbackRate === 'number') {
      this.playbackRate = Math.max(0.7, Math.min(2.0, msg.playbackRate));
    } else if (msg.type === 'clear') {
      // Smooth ~10ms fade-out to avoid audible click/pop on instant barge-in
      if (this.available > 0 && this.gain > 0.01) {
        this.fadeOutActive = true;
      } else {
        this.hardReset();
      }
    } else if (msg.type === 'reset') {
      this.hardReset();
    }
  }

  hardReset() {
    this.readIndex = 0;
    this.writeIndex = 0;
    this.available = 0;
    this.fractionalPos = 0;
    this.isBuffering = true;
    this.endOfStream = false;
    this.hasEmittedEnded = false;
    this.hasEmittedStarted = false;
    this.fadeOutActive = false;
    this.gain = 0;
    this.rmsAccum = 0;
    this.rmsCount = 0;
  }

  ensureCapacity(needed) {
    const required = this.available + needed;
    if (required <= this.buffer.length) return;
    if (this.buffer.length >= this.maxCapacity) {
      // Cap reached: drop only the oldest overflow samples to prevent unbounded RAM growth
      const drop = Math.min(this.available, required - this.buffer.length);
      this.readIndex = (this.readIndex + drop) % this.buffer.length;
      this.available -= drop;
      return;
    }

    const nextSize = Math.min(this.maxCapacity, Math.max(this.buffer.length * 2, required + this.inputSampleRate * 2));
    const nextBuf = new Float32Array(nextSize);
    for (let i = 0; i < this.available; i++) {
      nextBuf[i] = this.buffer[(this.readIndex + i) % this.buffer.length];
    }
    this.buffer = nextBuf;
    this.readIndex = 0;
    this.writeIndex = this.available;
  }

  pushSamples(samples) {
    const len = samples.length;
    if (len === 0) return;
    this.ensureCapacity(len);

    const cap = this.buffer.length;
    for (let i = 0; i < len; i++) {
      this.buffer[this.writeIndex] = samples[i];
      this.writeIndex = (this.writeIndex + 1) % cap;
    }
    this.available = Math.min(cap, this.available + len);

    if (this.isBuffering && this.available >= this.prebufferSamples) {
      this.isBuffering = false;
    }
  }

  sampleAt(offset) {
    const cap = this.buffer.length;
    const idx = (this.readIndex + offset) % cap;
    return this.buffer[idx];
  }

  process(_inputs, outputs) {
    const output = outputs[0];
    if (!output || output.length === 0) return true;
    const channel0 = output[0];
    const frameCount = channel0.length;

    const step = (this.inputSampleRate * this.playbackRate) / sampleRate;
    let sumSq = 0;

    for (let i = 0; i < frameCount; i++) {
      if (this.fadeOutActive) {
        const raw = this.available > 0 ? this.sampleAt(0) : 0;
        this.gain = Math.max(0, this.gain - this.fadeStepOut);
        const s = raw * this.gain;
        channel0[i] = s;
        sumSq += s * s;
        if (this.gain <= 0) {
          this.hardReset();
          for (let j = i + 1; j < frameCount; j++) {
            channel0[j] = 0;
          }
          break;
        }
        this.fractionalPos += step;
        const adv = Math.floor(this.fractionalPos);
        if (adv > 0) {
          const clamped = Math.min(adv, this.available);
          this.readIndex = (this.readIndex + clamped) % this.buffer.length;
          this.available -= clamped;
          this.fractionalPos -= adv;
        }
        continue;
      }

      if (this.isBuffering || this.available === 0) {
        // Soft fade down on brief underrun rather than hard click
        if (this.gain > 0) {
          this.gain = Math.max(0, this.gain - this.fadeStepOut);
        }
        channel0[i] = 0;

        // Only re-enter prebuffering if stream is NOT finished yet
        if (!this.endOfStream && this.available === 0) {
          this.isBuffering = true;
        }
        continue;
      }

      // Linear interpolation between adjacent samples for crisp resampled playback
      const s0 = this.sampleAt(0);
      const s1 = this.available > 1 ? this.sampleAt(1) : s0;
      const frac = this.fractionalPos;
      const interpolated = s0 + (s1 - s0) * frac;

      if (!this.hasEmittedStarted) {
        this.hasEmittedStarted = true;
        this.port.postMessage({ type: 'started' });
      }

      this.gain = Math.min(1, this.gain + this.fadeStepIn);
      const outSample = interpolated * this.gain;
      channel0[i] = outSample;
      sumSq += outSample * outSample;

      this.fractionalPos += step;
      const advance = Math.floor(this.fractionalPos);
      if (advance > 0) {
        const clamped = Math.min(advance, this.available);
        this.readIndex = (this.readIndex + clamped) % this.buffer.length;
        this.available -= clamped;
        this.fractionalPos -= advance;
      }
    }

    // Mirror mono signal to any extra output channels
    for (let ch = 1; ch < output.length; ch++) {
      output[ch].set(channel0);
    }

    // Emit throttled RMS level for smooth orb animation
    this.rmsAccum += sumSq;
    this.rmsCount += frameCount;
    if (this.rmsCount >= this.rmsEmitInterval) {
      const rms = Math.sqrt(this.rmsAccum / this.rmsCount);
      this.rmsAccum = 0;
      this.rmsCount = 0;
      this.port.postMessage({ type: 'level', rms });
    }

    // Emit ended ONLY once upstream is finished AND buffer has completely drained
    if (this.endOfStream && !this.fadeOutActive && this.available === 0 && !this.hasEmittedEnded) {
      this.hasEmittedEnded = true;
      this.isBuffering = true;
      this.gain = 0;
      this.port.postMessage({ type: 'level', rms: 0 });
      this.port.postMessage({ type: 'ended' });
    }

    return true;
  }
}

registerProcessor('nexus-pcm-player', NexusPcmPlayerProcessor);
