import type { AtomicStateAdapter, PersistenceMode } from './stateAdapters.ts';

const VALID_STORE_KEY_RE = /^[a-z0-9_-]{1,64}$/;
const DEFAULT_TIMEOUT_MS = 6_000;
const MAX_CAS_ATTEMPTS = 8;

export interface SupabaseEnvConfig {
  url: string;
  serviceRoleKey: string;
}

export type FetchLike = (input: string | URL, init?: RequestInit) => Promise<Response>;

interface SupabaseRow<T> {
  payload: T;
  version: number;
}

interface CasRpcResponse {
  ok: boolean;
  version: number;
}

/**
 * Resolves server-side Supabase credentials from environment variables.
 * Strictly requires HTTPS SUPABASE_URL and a non-empty SUPABASE_SERVICE_ROLE_KEY.
 * Never reads VITE_* client variables.
 */
export function resolveSupabaseConfig(env: NodeJS.ProcessEnv = process.env): SupabaseEnvConfig | null {
  const rawUrl = (env.SUPABASE_URL || '').trim().replace(/\/+$/, '');
  const serviceRoleKey = (env.SUPABASE_SERVICE_ROLE_KEY || '').trim();
  if (!rawUrl || !serviceRoleKey) return null;

  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return null;
  }
  if (parsed.protocol !== 'https:' || parsed.username || parsed.password) {
    return null;
  }
  return {
    url: parsed.origin,
    serviceRoleKey,
  };
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function redactErrorText(message: string): string {
  return message
    .replace(/Bearer\s+[A-Za-z0-9._\-]+/gi, 'Bearer [REDACTED]')
    .replace(/eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/g, '[REDACTED_JWT]')
    .slice(0, 240);
}

/**
 * Cross-instance transactional state adapter backed by Supabase PostgreSQL over HTTPS PostgREST.
 *
 * Uses optimistic concurrency control (compare-and-swap via public.nexus_cas_state) so
 * concurrent Netlify serverless instances cannot double-spend token reservations,
 * double-consume single-use agent approval tokens, or lose admin suspensions/revocations.
 *
 * Requires zero extra npm dependencies and avoids serverless TCP connection-pool exhaustion.
 */
export class SupabaseStateAdapter<T> implements AtomicStateAdapter<T> {
  public readonly mode: PersistenceMode = 'external';
  public readonly crossInstanceSafe = true;

  private readonly baseUrl: string;
  private readonly serviceRoleKey: string;
  private readonly storeKey: string;
  private readonly storeName: string;
  private readonly fetchImpl: FetchLike;
  private readonly timeoutMs: number;
  private readonly maxAttempts: number;

  private cachedSnapshot: T | null = null;
  private cachedVersion = 0;
  private pendingOps: Promise<void> = Promise.resolve();
  private lastWriteError: Error | null = null;
  private confirmedCommitCount = 0;

  constructor(options: {
    url: string;
    serviceRoleKey: string;
    storeKey: string;
    storeName: string;
    fetchImpl?: FetchLike;
    timeoutMs?: number;
    maxAttempts?: number;
    allowInsecureForTest?: boolean;
  }) {
    if (!VALID_STORE_KEY_RE.test(options.storeKey)) {
      throw new Error(`Invalid Supabase storeKey for ${options.storeName}`);
    }
    const parsed = new URL(options.url.trim().replace(/\/+$/, ''));
    if (
      parsed.username ||
      parsed.password ||
      (parsed.protocol !== 'https:' && !(options.allowInsecureForTest && parsed.protocol === 'http:'))
    ) {
      throw new Error(`Supabase URL for ${options.storeName} must use HTTPS without embedded credentials`);
    }
    if (!options.serviceRoleKey || !options.serviceRoleKey.trim()) {
      throw new Error(`SUPABASE_SERVICE_ROLE_KEY is required for ${options.storeName}`);
    }

    this.baseUrl = parsed.origin;
    this.serviceRoleKey = options.serviceRoleKey.trim();
    this.storeKey = options.storeKey;
    this.storeName = options.storeName;
    this.fetchImpl = options.fetchImpl ?? ((input, init) => fetch(input, init));
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.maxAttempts = Math.max(1, Math.min(16, options.maxAttempts ?? MAX_CAS_ATTEMPTS));
  }

  private buildHeaders(extra?: Record<string, string>): Record<string, string> {
    return {
      apikey: this.serviceRoleKey,
      Authorization: `Bearer ${this.serviceRoleKey}`,
      Accept: 'application/json',
      ...extra,
    };
  }

  private async fetchWithTimeout(url: string, init: RequestInit): Promise<Response> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      return await this.fetchImpl(url, { ...init, signal: controller.signal });
    } finally {
      clearTimeout(timer);
    }
  }

  private normalizeError(err: unknown): Error {
    const rawMsg = err instanceof Error ? err.message : String(err);
    const safeMsg = redactErrorText(rawMsg);
    return new Error(safeMsg);
  }

  private async readRemote(): Promise<SupabaseRow<T> | null> {
    const endpoint = `${this.baseUrl}/rest/v1/nexus_security_state?store_key=eq.${encodeURIComponent(
      this.storeKey
    )}&select=payload,version`;
    let res: Response;
    try {
      res = await this.fetchWithTimeout(endpoint, {
        method: 'GET',
        headers: this.buildHeaders(),
      });
    } catch (err) {
      throw new Error(
        `${this.storeName} Supabase read error: ${this.normalizeError(err).message}`
      );
    }
    if (!res.ok) {
      const body = await res.text().catch(() => '');
      throw new Error(
        `${this.storeName} Supabase read failed (HTTP ${res.status}): ${redactErrorText(body)}`
      );
    }
    const rows = (await res.json()) as Array<{ payload?: unknown; version?: unknown }>;
    if (!Array.isArray(rows) || rows.length === 0) {
      return null;
    }
    const row = rows[0];
    const version = Number(row.version);
    if (!Number.isFinite(version) || version < 1) {
      throw new Error(`${this.storeName} Supabase returned invalid state version`);
    }
    return {
      payload: row.payload as T,
      version: Math.floor(version),
    };
  }

  private async compareAndSwapRemote(expectedVersion: number, nextPayload: T): Promise<CasRpcResponse> {
    const endpoint = `${this.baseUrl}/rest/v1/rpc/nexus_cas_state`;
    let res: Response;
    try {
      res = await this.fetchWithTimeout(endpoint, {
        method: 'POST',
        headers: this.buildHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({
          p_store_key: this.storeKey,
          p_expected_version: expectedVersion,
          p_payload: nextPayload,
        }),
      });
    } catch (err) {
      throw new Error(
        `${this.storeName} Supabase CAS write error: ${this.normalizeError(err).message}`
      );
    }
    if (!res.ok) {
      const body = await res.text().catch(() => '');
      throw new Error(
        `${this.storeName} Supabase CAS write failed (HTTP ${res.status}): ${redactErrorText(body)}`
      );
    }
    const data = (await res.json()) as { ok?: unknown; version?: unknown };
    return {
      ok: data?.ok === true,
      version: typeof data?.version === 'number' && Number.isFinite(data.version) ? Math.floor(data.version) : 0,
    };
  }

  public getLastWriteError(): Error | null {
    return this.lastWriteError;
  }

  public getConfirmedVersion(): number {
    return this.cachedVersion;
  }

  public getConfirmedCommitCount(): number {
    return this.confirmedCommitCount;
  }

  public load(): T | null {
    return this.cachedSnapshot ? structuredClone(this.cachedSnapshot) : null;
  }

  /**
   * Queues a remote CAS write WITHOUT updating cachedSnapshot until Supabase confirms it.
   * Any write failure is captured on lastWriteError and rethrown by flush() / refresh().
   * Prefer transact() for security-critical state changes that need immediate confirmation.
   */
  public save(nextState: T): void {
    const cloned = structuredClone(nextState);
    const queued = this.pendingOps.then(async () => {
      try {
        await this.transact(() => ({ next: cloned, result: undefined }));
      } catch (err) {
        const safeErr = this.normalizeError(err);
        this.lastWriteError = safeErr;
        console.error(
          `[NEXUS ${this.storeName}] Failed to persist state to Supabase:`,
          safeErr.message
        );
      }
    });
    this.pendingOps = queued;
  }

  public async refresh(): Promise<void> {
    await this.flush();
    const remote = await this.readRemote();
    if (!remote) {
      this.cachedSnapshot = null;
      this.cachedVersion = 0;
      return;
    }
    this.cachedSnapshot = structuredClone(remote.payload);
    this.cachedVersion = remote.version;
  }

  public async flush(): Promise<void> {
    await this.pendingOps;
    if (this.lastWriteError) {
      const err = this.lastWriteError;
      this.lastWriteError = null;
      throw err;
    }
  }

  public async verifyConnectivity(): Promise<{ ok: true; version: number } | { ok: false; error: string }> {
    try {
      const remote = await this.readRemote();
      return { ok: true, version: remote ? remote.version : 0 };
    } catch (err) {
      return { ok: false, error: this.normalizeError(err).message };
    }
  }

  public async transact<R>(fn: (current: T | null) => { next?: T; result: R }): Promise<R> {
    let lastConflictError: Error | null = null;
    for (let attempt = 1; attempt <= this.maxAttempts; attempt++) {
      const remote = await this.readRemote();
      const expectedVersion = remote ? remote.version : 0;
      const currentPayload = remote ? structuredClone(remote.payload) : null;

      const outcome = fn(currentPayload);
      if (outcome.next === undefined) {
        this.cachedSnapshot = currentPayload ? structuredClone(currentPayload) : null;
        this.cachedVersion = expectedVersion;
        return outcome.result;
      }

      const cas = await this.compareAndSwapRemote(expectedVersion, outcome.next);
      if (cas.ok) {
        this.cachedSnapshot = structuredClone(outcome.next);
        this.cachedVersion = cas.version;
        this.confirmedCommitCount += 1;
        this.lastWriteError = null;
        return outcome.result;
      }

      lastConflictError = new Error(
        `${this.storeName} concurrent state conflict on attempt ${attempt}/${this.maxAttempts}`
      );
      if (attempt < this.maxAttempts) {
        const jitter = Math.floor(Math.random() * 20);
        await sleep(Math.min(200, attempt * 15) + jitter);
      }
    }
    throw lastConflictError ?? new Error(`${this.storeName} Supabase transaction failed`);
  }
}
