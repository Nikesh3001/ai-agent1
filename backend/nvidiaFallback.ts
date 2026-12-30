import type { ProviderUsageMetadata } from './tokenManager';
import { isPrivateOrLoopbackHost } from '../frontend/utils/security.ts';
import { wrapUntrustedData } from '../frontend/utils/securityPipeline.ts';
import { resolveNvidiaApiKey } from './envKeys.ts';
import { scrubLogMessage } from './security.ts';

export interface FallbackSourceAttachment {
  name?: string;
  mimeType?: string;
  textContent?: string;
  dataBase64?: string;
}

export interface FallbackSourceMessage {
  role: 'user' | 'assistant';
  content: string;
  attachments?: FallbackSourceAttachment[];
}

export interface NvidiaChatMessage {
  role: 'system' | 'user' | 'assistant';
  content: string;
}

export interface NvidiaCompletionOptions {
  systemInstruction: string;
  messages: Array<{ role: 'user' | 'assistant'; content: string }>;
  timeoutMs?: number;
  maxTokens?: number;
  jsonMode?: boolean;
  signal?: AbortSignal;
  fetchImpl?: typeof fetch;
}

export interface NvidiaCompletionResult {
  text: string;
  model: string;
  usage: ProviderUsageMetadata | null;
}

export interface NvidiaStreamOptions extends NvidiaCompletionOptions {
  onDelta: (deltaText: string) => void;
}

const DEFAULT_NVIDIA_BASE_URL = 'https://integrate.api.nvidia.com/v1';
const DEFAULT_NVIDIA_MODEL = 'meta/llama-3.3-70b-instruct';

let cachedNvidiaKey: string | null = null;
let nvidiaCooldownUntil = 0;

function readNvidiaApiKey(): string | null {
  const key = resolveNvidiaApiKey();
  if (!key) {
    cachedNvidiaKey = null;
    return null;
  }
  if (cachedNvidiaKey !== key) {
    cachedNvidiaKey = key;
    // Reset cooldown immediately when a new NVIDIA key is added in Secrets
    nvidiaCooldownUntil = 0;
  }
  return key;
}

function resolveSafeNvidiaBaseUrl(): string {
  const raw = process.env.NVIDIA_BASE_URL?.trim();
  if (!raw) return DEFAULT_NVIDIA_BASE_URL;
  try {
    const parsed = new URL(raw);
    if (
      parsed.protocol !== 'https:' ||
      parsed.username ||
      parsed.password ||
      isPrivateOrLoopbackHost(parsed.hostname)
    ) {
      return DEFAULT_NVIDIA_BASE_URL;
    }
    return `${parsed.origin}${parsed.pathname}`.replace(/\/+$/, '');
  } catch {
    return DEFAULT_NVIDIA_BASE_URL;
  }
}

export function getNvidiaModel(): string {
  const model = process.env.NVIDIA_MODEL?.trim();
  return model && /^[a-zA-Z0-9._/-]{2,120}$/.test(model) ? model : DEFAULT_NVIDIA_MODEL;
}

export function isNvidiaConfigured(): boolean {
  return Boolean(readNvidiaApiKey());
}

export function isNvidiaAvailable(): boolean {
  if (!readNvidiaApiKey()) return false;
  return Date.now() >= nvidiaCooldownUntil;
}

export function resetNvidiaStateForTests(): void {
  cachedNvidiaKey = null;
  nvidiaCooldownUntil = 0;
}

/**
 * Returns true when a Gemini error should automatically fail over to NVIDIA NIM.
 * Never triggers on client validation errors (400 bad request) or local security blocks.
 */
export function shouldUseNvidiaFallback(err: unknown): boolean {
  if (!isNvidiaAvailable()) return false;
  if (!err) return false;
  const anyErr = err as {
    status?: number;
    statusCode?: number;
    code?: string;
    message?: string;
    cause?: { status?: number; statusCode?: number; message?: string };
  };
  const status =
    typeof anyErr.status === 'number'
      ? anyErr.status
      : typeof anyErr.statusCode === 'number'
      ? anyErr.statusCode
      : typeof anyErr.cause?.statusCode === 'number'
      ? anyErr.cause.statusCode
      : typeof anyErr.cause?.status === 'number'
      ? anyErr.cause.status
      : 0;
  const code = String(anyErr.code || '').toUpperCase();
  const msg = String(anyErr.message || anyErr.cause?.message || '').toLowerCase();

  if (code === 'SECURITY_BLOCKED' || code === 'CSRF_ORIGIN_MISMATCH' || code === 'DUPLICATE_REQUEST') {
    return false;
  }
  if (
    status === 402 ||
    status === 403 ||
    status === 429 ||
    status === 500 ||
    status === 502 ||
    status === 503 ||
    status === 504
  ) {
    return true;
  }
  if (
    code === 'TIMEOUT' ||
    code === 'MISSING_API_KEY' ||
    code === 'RESOURCE_EXHAUSTED' ||
    code === 'PERMISSION_DENIED'
  ) {
    return true;
  }
  return /quota|rate limit|resource_exhausted|timed out|unavailable|econnreset|permission_denied|billing|credits/.test(
    msg
  );
}

export function buildNvidiaFallbackMessages(
  messages: FallbackSourceMessage[],
  nonceTag: string
): Array<{ role: 'user' | 'assistant'; content: string }> {
  return messages.map((m) => {
    const parts: string[] = [];
    if (m.content && m.content.trim()) {
      parts.push(m.content);
    }
    if (Array.isArray(m.attachments) && m.attachments.length > 0) {
      for (const att of m.attachments) {
        if (att?.textContent && att.textContent.trim()) {
          parts.push(
            wrapUntrustedData('attached_file', att.textContent.slice(0, 12_000), nonceTag, {
              name: String(att.name || 'attachment.txt').slice(0, 80),
            })
          );
        } else if (att?.dataBase64) {
          const safeName = String(att.name || 'attachment').slice(0, 80);
          const safeMime = String(att.mimeType || 'binary').slice(0, 60);
          parts.push(
            `[System note: Attached binary file "${safeName}" (${safeMime}) cannot be visually inspected because the primary multimodal model was temporarily unavailable and this request fell back to a text-only model. Be transparent with the user and do not guess its contents.]`
          );
        }
      }
    }
    return {
      role: (m.role === 'assistant' ? 'assistant' : 'user') as 'user' | 'assistant',
      content: parts.join('\n\n'),
    };
  });
}

export function buildOpenAiMessages(
  systemInstruction: string,
  messages: Array<{ role: 'user' | 'assistant'; content: string }>
): NvidiaChatMessage[] {
  const result: NvidiaChatMessage[] = [];
  if (systemInstruction.trim()) {
    result.push({ role: 'system', content: systemInstruction.trim() });
  }
  for (const m of messages) {
    const content = m.content.trim();
    if (!content) continue;
    result.push({ role: m.role, content });
  }
  return result;
}

function normalizeNvidiaUsage(raw: any, model: string): ProviderUsageMetadata | null {
  if (!raw || typeof raw !== 'object') return null;
  const inputTokens = Math.max(0, Math.round(Number(raw.prompt_tokens) || 0));
  const outputTokens = Math.max(0, Math.round(Number(raw.completion_tokens) || 0));
  const totalTokens = Math.max(
    inputTokens + outputTokens,
    Math.round(Number(raw.total_tokens) || 0)
  );
  if (totalTokens === 0) return null;
  return {
    provider: 'nvidia-nim',
    model,
    inputTokens,
    outputTokens,
    thoughtTokens: 0,
    toolUseTokens: 0,
    cachedTokens: 0,
    totalTokens,
    source: 'provider',
  };
}

function recordNvidiaHttpError(status: number): void {
  if (status === 401 || status === 403 || status === 402) {
    // Pause briefly on auth/billing walls so requests fail fast instead of hammering NVIDIA
    nvidiaCooldownUntil = Date.now() + 2 * 60_000;
  } else if (status === 429) {
    nvidiaCooldownUntil = Date.now() + 25_000;
  }
}

function makeAbortSignal(timeoutMs: number, externalSignal?: AbortSignal): {
  signal: AbortSignal;
  cleanup: () => void;
} {
  const controller = new AbortController();
  const timer = setTimeout(() => {
    controller.abort(Object.assign(new Error('NVIDIA NIM request timed out'), { code: 'TIMEOUT', status: 504 }));
  }, timeoutMs);
  const onExternalAbort = () => controller.abort(externalSignal?.reason);
  if (externalSignal) {
    if (externalSignal.aborted) {
      controller.abort(externalSignal.reason);
    } else {
      externalSignal.addEventListener('abort', onExternalAbort, { once: true });
    }
  }
  return {
    signal: controller.signal,
    cleanup: () => {
      clearTimeout(timer);
      externalSignal?.removeEventListener('abort', onExternalAbort);
    },
  };
}

export async function completeWithNvidia(
  options: NvidiaCompletionOptions
): Promise<NvidiaCompletionResult> {
  const apiKey = readNvidiaApiKey();
  if (!apiKey) {
    throw Object.assign(new Error('NVIDIA_API_KEY is not configured.'), {
      status: 503,
      code: 'NVIDIA_NOT_CONFIGURED',
    });
  }
  const fetchFn = options.fetchImpl ?? fetch;
  const model = getNvidiaModel();
  const url = `${resolveSafeNvidiaBaseUrl()}/chat/completions`;
  const timeoutMs = options.timeoutMs ?? 25_000;
  const { signal, cleanup } = makeAbortSignal(timeoutMs, options.signal);

  try {
    const body: Record<string, unknown> = {
      model,
      messages: buildOpenAiMessages(options.systemInstruction, options.messages),
      temperature: options.jsonMode ? 0.2 : 0.6,
      max_tokens: options.maxTokens ?? 1024,
      stream: false,
    };
    if (options.jsonMode) {
      body.response_format = { type: 'json_object' };
    }

    const res = await fetchFn(url, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${apiKey}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(body),
      signal,
    });

    if (!res.ok) {
      recordNvidiaHttpError(res.status);
      const errText = await res.text().catch(() => '');
      const safeDetail = errText ? scrubLogMessage(errText) : '';
      throw Object.assign(
        new Error(`NVIDIA NIM returned HTTP ${res.status}${safeDetail ? `: ${safeDetail}` : ''}`),
        { status: res.status, code: `NVIDIA_HTTP_${res.status}` }
      );
    }

    const data = (await res.json()) as any;
    const text = String(data?.choices?.[0]?.message?.content ?? '');
    return {
      text,
      model,
      usage: normalizeNvidiaUsage(data?.usage, model),
    };
  } finally {
    cleanup();
  }
}

export async function streamWithNvidia(
  options: NvidiaStreamOptions
): Promise<NvidiaCompletionResult> {
  const apiKey = readNvidiaApiKey();
  if (!apiKey) {
    throw Object.assign(new Error('NVIDIA_API_KEY is not configured.'), {
      status: 503,
      code: 'NVIDIA_NOT_CONFIGURED',
    });
  }
  const fetchFn = options.fetchImpl ?? fetch;
  const model = getNvidiaModel();
  const url = `${resolveSafeNvidiaBaseUrl()}/chat/completions`;
  const timeoutMs = options.timeoutMs ?? 30_000;
  const { signal, cleanup } = makeAbortSignal(timeoutMs, options.signal);

  try {
    const res = await fetchFn(url, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${apiKey}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        model,
        messages: buildOpenAiMessages(options.systemInstruction, options.messages),
        temperature: 0.6,
        max_tokens: options.maxTokens ?? 1024,
        stream: true,
        stream_options: { include_usage: true },
      }),
      signal,
    });

    if (!res.ok || !res.body) {
      recordNvidiaHttpError(res.status);
      const errText = await res.text().catch(() => '');
      const safeDetail = errText ? scrubLogMessage(errText) : '';
      throw Object.assign(
        new Error(`NVIDIA NIM stream failed with HTTP ${res.status}${safeDetail ? `: ${safeDetail}` : ''}`),
        { status: res.status || 502, code: `NVIDIA_HTTP_${res.status || 502}` }
      );
    }

    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';
    let fullText = '';
    let usage: ProviderUsageMetadata | null = null;

    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const lines = buffer.split(/\r?\n/);
      buffer = lines.pop() ?? '';
      for (const rawLine of lines) {
        const line = rawLine.trim();
        if (!line.startsWith('data:')) continue;
        const payload = line.slice(5).trim();
        if (!payload || payload === '[DONE]') continue;
        try {
          const parsed = JSON.parse(payload);
          const delta = parsed?.choices?.[0]?.delta?.content;
          if (typeof delta === 'string' && delta.length > 0) {
            fullText += delta;
            options.onDelta(delta);
          }
          if (parsed?.usage) {
            usage = normalizeNvidiaUsage(parsed.usage, model);
          }
        } catch {
          // Ignore malformed SSE keep-alive/partial frames
        }
      }
    }

    return { text: fullText, model, usage };
  } finally {
    cleanup();
  }
}
