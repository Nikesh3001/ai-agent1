import crypto from 'crypto';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { resolveSupabaseConfig, SupabaseStateAdapter } from './supabaseStateAdapter.ts';

export type PersistenceMode = 'external' | 'file' | 'ephemeral_tmp' | 'memory';

export interface PersistenceStatus {
  mode: PersistenceMode;
  durable: boolean;
  crossInstanceSafe: boolean;
  warning: string | null;
}

export function isServerlessRuntime(env: NodeJS.ProcessEnv = process.env): boolean {
  return Boolean(
    env.NETLIFY ||
      env.AWS_LAMBDA_FUNCTION_NAME ||
      env.LAMBDA_TASK_ROOT
  );
}

export function resolveDefaultStatePath(
  localFileName: string,
  serverlessFileName: string,
  env: NodeJS.ProcessEnv = process.env
): { filePath: string; isEphemeralTmp: boolean } {
  if (isServerlessRuntime(env)) {
    return {
      filePath: path.join(os.tmpdir(), serverlessFileName),
      isEphemeralTmp: true,
    };
  }
  return {
    filePath: path.resolve(process.cwd(), '.data', localFileName),
    isEphemeralTmp: false,
  };
}

export function buildPersistenceStatus(
  mode: PersistenceMode,
  storeName: string,
  crossInstanceSafe = false
): PersistenceStatus {
  if (mode === 'external') {
    return {
      mode,
      durable: true,
      crossInstanceSafe,
      warning: null,
    };
  }
  if (mode === 'ephemeral_tmp') {
    return {
      mode,
      durable: false,
      crossInstanceSafe: false,
      warning: `${storeName} is using ephemeral /tmp storage in a serverless runtime. State is NOT durable or shared across instances until an external transactional database adapter is configured.`,
    };
  }
  if (mode === 'file') {
    return {
      mode,
      durable: true,
      crossInstanceSafe: false,
      warning: null,
    };
  }
  return {
    mode: 'memory',
    durable: false,
    crossInstanceSafe: false,
    warning: null,
  };
}

export interface AtomicStateAdapter<T> {
  readonly mode: PersistenceMode;
  readonly crossInstanceSafe: boolean;
  load(): T | null;
  save(nextState: T): void;
  refresh?(): Promise<void>;
  flush?(): Promise<void>;
  transact<R>(fn: (current: T | null) => { next?: T; result: R }): Promise<R>;
}

/**
 * In-memory adapter for unit tests or simulated multi-instance shared state tests.
 */
export class InMemoryStateAdapter<T> implements AtomicStateAdapter<T> {
  public readonly mode: PersistenceMode;
  public readonly crossInstanceSafe: boolean;
  private snapshot: T | null = null;
  private lockChain: Promise<void> = Promise.resolve();

  constructor(options?: {
    initial?: T | null;
    mode?: PersistenceMode;
    crossInstanceSafe?: boolean;
  }) {
    this.snapshot = options?.initial ? structuredClone(options.initial) : null;
    this.mode = options?.mode ?? 'memory';
    this.crossInstanceSafe = options?.crossInstanceSafe ?? false;
  }

  public load(): T | null {
    return this.snapshot ? structuredClone(this.snapshot) : null;
  }

  public save(nextState: T): void {
    this.snapshot = structuredClone(nextState);
  }

  public transact<R>(fn: (current: T | null) => { next?: T; result: R }): Promise<R> {
    const prev = this.lockChain;
    let release!: () => void;
    const nextLock = new Promise<void>((resolve) => {
      release = resolve;
    });
    const tail = prev.then(() => nextLock);
    this.lockChain = tail;

    return prev
      .then(() => {
        const current = this.snapshot ? structuredClone(this.snapshot) : null;
        const outcome = fn(current);
        if (outcome.next !== undefined) {
          this.snapshot = structuredClone(outcome.next);
        }
        return outcome.result;
      })
      .finally(() => {
        release();
      });
  }
}

/**
 * Atomic local JSON file adapter (temp file write + rename, mode 0600).
 * Safe for single-node dev/local servers; explicitly reports non-durable when used in serverless /tmp.
 */
export class JsonFileStateAdapter<T> implements AtomicStateAdapter<T> {
  public readonly mode: PersistenceMode;
  public readonly crossInstanceSafe = false;
  private readonly filePath: string;
  private readonly storeName: string;
  private lockChain: Promise<void> = Promise.resolve();

  constructor(options: { filePath: string; isEphemeralTmp: boolean; storeName: string }) {
    this.filePath = options.filePath;
    this.mode = options.isEphemeralTmp ? 'ephemeral_tmp' : 'file';
    this.storeName = options.storeName;
  }

  public load(): T | null {
    try {
      if (!fs.existsSync(this.filePath)) return null;
      const raw = fs.readFileSync(this.filePath, 'utf8');
      return JSON.parse(raw) as T;
    } catch (err) {
      console.error(
        `[NEXUS ${this.storeName}] Failed to load state:`,
        err instanceof Error ? err.message : String(err)
      );
      return null;
    }
  }

  public save(nextState: T): void {
    try {
      const dir = path.dirname(this.filePath);
      fs.mkdirSync(dir, { recursive: true });
      const tmpPath = `${this.filePath}.${process.pid}.${Date.now()}.${crypto.randomBytes(4).toString('hex')}.tmp`;
      fs.writeFileSync(tmpPath, JSON.stringify(nextState), { encoding: 'utf8', mode: 0o600 });
      fs.renameSync(tmpPath, this.filePath);
    } catch (err) {
      console.error(
        `[NEXUS ${this.storeName}] Failed to persist state:`,
        err instanceof Error ? err.message : String(err)
      );
    }
  }

  public transact<R>(fn: (current: T | null) => { next?: T; result: R }): Promise<R> {
    const prev = this.lockChain;
    let release!: () => void;
    const nextLock = new Promise<void>((resolve) => {
      release = resolve;
    });
    const tail = prev.then(() => nextLock);
    this.lockChain = tail;

    return prev
      .then(() => {
        const current = this.load();
        const outcome = fn(current);
        if (outcome.next !== undefined) {
          this.save(outcome.next);
        }
        return outcome.result;
      })
      .finally(() => {
        release();
      });
  }
}

const warnedStores = new Set<string>();

export function warnIfEphemeralServerless(status: PersistenceStatus, storeName: string): void {
  if (status.mode !== 'ephemeral_tmp' || !status.warning) return;
  if (warnedStores.has(storeName)) return;
  warnedStores.add(storeName);
  console.warn(`[NEXUS SECURITY WARNING] ${status.warning}`);
}

/**
 * Selects Supabase PostgreSQL (cross-instance safe, durable) automatically when
 * server-side SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY are configured; otherwise
 * falls back to atomic local JSON persistence (reporting ephemeral_tmp in serverless).
 */
export function createDefaultStateAdapter<T>(options: {
  storeKey: string;
  localFileName: string;
  serverlessFileName: string;
  storeName: string;
  env?: NodeJS.ProcessEnv;
}): AtomicStateAdapter<T> {
  const supabase = resolveSupabaseConfig(options.env);
  if (supabase) {
    return new SupabaseStateAdapter<T>({
      url: supabase.url,
      serviceRoleKey: supabase.serviceRoleKey,
      storeKey: options.storeKey,
      storeName: options.storeName,
    });
  }
  const def = resolveDefaultStatePath(
    options.localFileName,
    options.serverlessFileName,
    options.env
  );
  return new JsonFileStateAdapter<T>({
    filePath: def.filePath,
    isEphemeralTmp: def.isEphemeralTmp,
    storeName: options.storeName,
  });
}
