import { resolveSupabaseConfig } from './supabaseStateAdapter.ts';
import { scrubLogMessage } from './security.ts';

export interface RateLimitResult {
  allowed: boolean;
  remaining: number;
  retryAfterSec: number;
  backend: 'supabase' | 'memory' | 'memory_fallback';
}

export interface RateLimitStore {
  readonly mode: 'supabase' | 'memory';
  check(bucketKey: string, maxRequests: number, windowMs: number): Promise<RateLimitResult>;
}

const DEFAULT_MAX_KEYS = 5_000;
const DEFAULT_TIMEOUT_MS = 2_500;

export class InMemoryRateLimitStore implements RateLimitStore {
  public readonly mode = 'memory' as const;
  private readonly hits = new Map<string, number[]>();
  private readonly maxKeys: number;

  constructor(maxKeys = DEFAULT_MAX_KEYS) {
    this.maxKeys = Math.max(64, maxKeys);
  }

  public sweep(windowMs: number, now = Date.now()): void {
    for (const [k, v] of this.hits.entries()) {
      if (v.length === 0 || now - v[v.length - 1] >= windowMs) {
        this.hits.delete(k);
      }
    }
  }

  public async check(bucketKey: string, maxRequests: number, windowMs: number): Promise<RateLimitResult> {
    const now = Date.now();
    const recent = (this.hits.get(bucketKey) || []).filter((ts) => now - ts < windowMs);
    if (recent.length >= maxRequests) {
      const retryAfterSec = Math.max(1, Math.ceil((windowMs - (now - recent[0])) / 1000));
      return {
        allowed: false,
        remaining: 0,
        retryAfterSec,
        backend: 'memory',
      };
    }
    recent.push(now);
    if (!this.hits.has(bucketKey) && this.hits.size >= this.maxKeys) {
      const oldestKey = this.hits.keys().next().value;
      if (oldestKey !== undefined) this.hits.delete(oldestKey);
    }
    this.hits.set(bucketKey, recent);
    return {
      allowed: true,
      remaining: Math.max(0, maxRequests - recent.length),
      retryAfterSec: 0,
      backend: 'memory',
    };
  }
}

export type FetchLike = (input: string | URL, init?: RequestInit) => Promise<Response>;

/**
 * Cross-instance shared rate-limit store backed by Supabase PostgreSQL atomic RPC
 * (public.nexus_check_rate_limit).
 *
 * When Supabase is temporarily unreachable:
 *   - Default: logs a scrubbed, rate-limited warning and falls back to bounded in-memory limits.
 *   - Fail-closed mode (failClosed: true / RATE_LIMIT_FAIL_CLOSED=true): rejects with retryable 429/error.
 */
export class SupabaseRateLimitStore implements RateLimitStore {
  public readonly mode = 'supabase' as const;
  private readonly baseUrl: string;
  private readonly serviceRoleKey: string;
  private readonly fetchImpl: FetchLike;
  private readonly timeoutMs: number;
  private readonly failClosed: boolean;
  private readonly fallbackStore = new InMemoryRateLimitStore();
  private lastWarnAt = 0;

  constructor(options: {
    url: string;
    serviceRoleKey: string;
    fetchImpl?: FetchLike;
    timeoutMs?: number;
    failClosed?: boolean;
  }) {
    const parsed = new URL(options.url.trim().replace(/\/+$/, ''));
    if (parsed.protocol !== 'https:' || parsed.username || parsed.password) {
      throw new Error('Supabase rate-limit URL must use HTTPS without embedded credentials');
    }
    this.baseUrl = parsed.origin;
    this.serviceRoleKey = options.serviceRoleKey.trim();
    this.fetchImpl = options.fetchImpl ?? ((input, init) => fetch(input, init));
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.failClosed = Boolean(options.failClosed);
  }

  private warnThrottled(message: string): void {
    const now = Date.now();
    if (now - this.lastWarnAt < 30_000) return;
    this.lastWarnAt = now;
    console.warn(`[NEXUS RateLimit] ${scrubLogMessage(message)}`);
  }

  public async check(bucketKey: string, maxRequests: number, windowMs: number): Promise<RateLimitResult> {
    const safeKey = bucketKey.slice(0, 256);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const endpoint = `${this.baseUrl}/rest/v1/rpc/nexus_check_rate_limit`;
      const res = await this.fetchImpl(endpoint, {
        method: 'POST',
        headers: {
          apikey: this.serviceRoleKey,
          Authorization: `Bearer ${this.serviceRoleKey}`,
          'Content-Type': 'application/json',
          Accept: 'application/json',
        },
        body: JSON.stringify({
          p_bucket_key: safeKey,
          p_max_requests: Math.max(1, Math.floor(maxRequests)),
          p_window_ms: Math.max(1000, Math.floor(windowMs)),
        }),
        signal: controller.signal,
      });
      if (!res.ok) {
        throw new Error(`Supabase rate-limit RPC returned HTTP ${res.status}`);
      }
      const data = (await res.json()) as {
        allowed?: unknown;
        remaining?: unknown;
        retry_after_sec?: unknown;
      };
      if (typeof data?.allowed !== 'boolean') {
        throw new Error('Supabase rate-limit RPC returned invalid payload');
      }
      return {
        allowed: data.allowed,
        remaining: typeof data.remaining === 'number' && Number.isFinite(data.remaining) ? Math.max(0, Math.floor(data.remaining)) : 0,
        retryAfterSec: typeof data.retry_after_sec === 'number' && Number.isFinite(data.retry_after_sec) ? Math.max(0, Math.ceil(data.retry_after_sec)) : 0,
        backend: 'supabase',
      };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (this.failClosed) {
        this.warnThrottled(`Shared rate limiter unavailable (fail-closed): ${msg}`);
        return {
          allowed: false,
          remaining: 0,
          retryAfterSec: 5,
          backend: 'supabase',
        };
      }
      this.warnThrottled(`Shared rate limiter unavailable; using local fallback: ${msg}`);
      const fb = await this.fallbackStore.check(safeKey, maxRequests, windowMs);
      return { ...fb, backend: 'memory_fallback' };
    } finally {
      clearTimeout(timer);
    }
  }
}

export function createDefaultRateLimitStore(env: NodeJS.ProcessEnv = process.env): RateLimitStore {
  const supabase = resolveSupabaseConfig(env);
  if (supabase) {
    return new SupabaseRateLimitStore({
      url: supabase.url,
      serviceRoleKey: supabase.serviceRoleKey,
      failClosed: env.RATE_LIMIT_FAIL_CLOSED === 'true',
    });
  }
  return new InMemoryRateLimitStore();
}
