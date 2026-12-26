import crypto from 'crypto';
import {
  type AtomicStateAdapter,
  buildPersistenceStatus,
  createDefaultStateAdapter,
  InMemoryStateAdapter,
  JsonFileStateAdapter,
  type PersistenceStatus,
  warnIfEphemeralServerless,
} from './stateAdapters.ts';

export type UsageSource = 'provider' | 'estimated';
export type UsageStatus = 'completed' | 'failed' | 'interrupted';
export type UsageEndpoint = 'chat' | 'verify' | 'agent_plan' | 'agent_step' | 'title' | 'voice_tts';
export type LimitScope = 'daily' | 'monthly';

export interface TokenConfig {
  monthlyAllowance: number;
  dailyLimit: number;
  warningThresholdPct: number;
  maxTransactionsPerUser: number;
  maxIdempotencyEntries: number;
}

export const DEFAULT_TOKEN_CONFIG: TokenConfig = {
  monthlyAllowance: 100_000,
  dailyLimit: 25_000,
  warningThresholdPct: 80,
  maxTransactionsPerUser: 50,
  maxIdempotencyEntries: 5_000,
};

function parsePositiveInt(raw: string | undefined, fallback: number, min = 1, max = 1_000_000_000): number {
  if (!raw) return fallback;
  const parsed = Number.parseInt(raw.trim(), 10);
  if (!Number.isFinite(parsed) || parsed < min || parsed > max) return fallback;
  return parsed;
}

export function loadTokenConfigFromEnv(env: NodeJS.ProcessEnv = process.env): TokenConfig {
  return {
    monthlyAllowance: parsePositiveInt(env.TOKEN_MONTHLY_ALLOWANCE, DEFAULT_TOKEN_CONFIG.monthlyAllowance, 100),
    dailyLimit: parsePositiveInt(env.TOKEN_DAILY_LIMIT, DEFAULT_TOKEN_CONFIG.dailyLimit, 50),
    warningThresholdPct: parsePositiveInt(env.TOKEN_WARNING_THRESHOLD_PCT, DEFAULT_TOKEN_CONFIG.warningThresholdPct, 1, 99),
    maxTransactionsPerUser: DEFAULT_TOKEN_CONFIG.maxTransactionsPerUser,
    maxIdempotencyEntries: DEFAULT_TOKEN_CONFIG.maxIdempotencyEntries,
  };
}

export interface ProviderUsageMetadata {
  provider: string;
  model: string;
  source: UsageSource;
  inputTokens: number;
  outputTokens: number;
  thoughtTokens: number;
  toolUseTokens: number;
  cachedTokens: number;
  totalTokens: number;
}

export interface TokenUsageTransaction {
  id: string;
  requestId: string;
  userId: string;
  conversationId: string | null;
  endpoint: UsageEndpoint;
  provider: string;
  model: string;
  source: UsageSource;
  status: UsageStatus;
  inputTokens: number;
  outputTokens: number;
  thoughtTokens: number;
  toolUseTokens: number;
  cachedTokens: number;
  totalTokens: number;
  timestamp: string;
  errorReason?: string;
}

interface ActiveReservation {
  requestId: string;
  userId: string;
  conversationId: string | null;
  endpoint: UsageEndpoint;
  model: string;
  amount: number;
  createdAt: string;
  dayKey: string;
  monthKey: string;
}

export interface UserTokenAccount {
  userId: string;
  createdAt: string;
  updatedAt: string;
  dayKey: string;
  monthKey: string;
  usedDaily: number;
  usedMonthly: number;
  totalInputTokens: number;
  totalOutputTokens: number;
  totalThoughtTokens: number;
  totalToolUseTokens: number;
  totalCachedTokens: number;
  totalTokensAllTime: number;
  dailyRequestCount: number;
  monthlyRequestCount: number;
  recentTransactions: TokenUsageTransaction[];
}

export interface TokenUsageSnapshot {
  userId: string;
  monthlyAllowance: number;
  dailyLimit: number;
  warningThresholdPct: number;
  usedMonthly: number;
  remainingMonthly: number;
  monthlyUsagePct: number;
  usedDaily: number;
  remainingDaily: number;
  dailyUsagePct: number;
  reservedTokens: number;
  totalInputTokens: number;
  totalOutputTokens: number;
  totalThoughtTokens: number;
  totalTokensAllTime: number;
  dailyRequestCount: number;
  monthlyRequestCount: number;
  warningActive: boolean;
  warningScope: LimitScope | null;
  limitReached: boolean;
  limitScope: LimitScope | null;
  nextDailyResetAt: string;
  nextMonthlyResetAt: string;
  updatedAt: string;
  recentTransactions: TokenUsageTransaction[];
}

export interface ResetWindows {
  dayKey: string;
  monthKey: string;
  nextDailyResetAt: string;
  nextMonthlyResetAt: string;
}

export interface ReserveParams {
  userId: string;
  requestId: string;
  conversationId?: string | null;
  endpoint: UsageEndpoint;
  model: string;
  estimatedTokens: number;
  nowMs?: number;
}

export type ReserveResult =
  | {
      ok: true;
      requestId: string;
      reservedAmount: number;
      snapshot: TokenUsageSnapshot;
    }
  | {
      ok: false;
      requestId: string;
      code: 'TOKEN_LIMIT_EXCEEDED' | 'DUPLICATE_REQUEST';
      limitScope?: LimitScope;
      message: string;
      snapshot: TokenUsageSnapshot;
    };

export interface SettleParams {
  userId: string;
  requestId: string;
  conversationId?: string | null;
  endpoint: UsageEndpoint;
  usage: ProviderUsageMetadata;
  status?: Exclude<UsageStatus, 'failed'>;
  nowMs?: number;
}

export interface ReleaseParams {
  userId: string;
  requestId: string;
  conversationId?: string | null;
  endpoint: UsageEndpoint;
  model: string;
  provider?: string;
  errorReason?: string;
  nowMs?: number;
}

export interface SettlementResult {
  duplicate: boolean;
  transaction: TokenUsageTransaction;
  snapshot: TokenUsageSnapshot;
}

export interface PersistedLedger {
  version: 1;
  accounts: Record<string, UserTokenAccount>;
  reservations?: Record<string, ActiveReservation>;
  finalizedRequestIds: Record<string, TokenUsageTransaction>;
}

function toNonNegInt(value: unknown): number {
  const num = typeof value === 'number' ? value : Number(value);
  if (!Number.isFinite(num) || num <= 0) return 0;
  return Math.floor(num);
}

/**
 * Pure UTC reset window computation.
 * Daily resets at 00:00:00.000Z next day; monthly resets at 00:00:00.000Z on the 1st of next month.
 */
export function computeResetWindows(nowMs = Date.now()): ResetWindows {
  const d = new Date(nowMs);
  const year = d.getUTCFullYear();
  const month = d.getUTCMonth();
  const day = d.getUTCDate();

  const mm = String(month + 1).padStart(2, '0');
  const dd = String(day).padStart(2, '0');

  const nextDaily = new Date(Date.UTC(year, month, day + 1, 0, 0, 0, 0));
  const nextMonthly = new Date(Date.UTC(year, month + 1, 1, 0, 0, 0, 0));

  return {
    dayKey: `${year}-${mm}-${dd}`,
    monthKey: `${year}-${mm}`,
    nextDailyResetAt: nextDaily.toISOString(),
    nextMonthlyResetAt: nextMonthly.toISOString(),
  };
}

/**
 * Extract real provider-reported usage metadata from a Google GenAI Interactions API response.
 * Returns null if the provider omitted usage metadata so callers never silently fake provider counts.
 */
export function extractGeminiInteractionUsage(
  interaction: unknown,
  model: string
): ProviderUsageMetadata | null {
  const usage = (interaction as { usage?: Record<string, unknown> } | null | undefined)?.usage;
  if (!usage || typeof usage !== 'object') {
    return null;
  }

  const hasAnyMetric =
    usage.total_input_tokens !== undefined ||
    usage.total_output_tokens !== undefined ||
    usage.total_thought_tokens !== undefined ||
    usage.total_tool_use_tokens !== undefined ||
    usage.total_cached_tokens !== undefined ||
    usage.total_tokens !== undefined;

  if (!hasAnyMetric) return null;

  const inputTokens = toNonNegInt(usage.total_input_tokens);
  const outputTokens = toNonNegInt(usage.total_output_tokens);
  const thoughtTokens = toNonNegInt(usage.total_thought_tokens);
  const toolUseTokens = toNonNegInt(usage.total_tool_use_tokens);
  const cachedTokens = toNonNegInt(usage.total_cached_tokens);
  const reportedTotal = toNonNegInt(usage.total_tokens);
  const computedTotal = inputTokens + outputTokens + thoughtTokens + toolUseTokens;

  return {
    provider: 'google-gemini',
    model,
    source: 'provider',
    inputTokens,
    outputTokens,
    thoughtTokens,
    toolUseTokens,
    cachedTokens,
    totalTokens: reportedTotal > 0 ? Math.max(reportedTotal, computedTotal) : computedTotal,
  };
}

/**
 * Combine provider/estimated usage metadata across multi-round tool-calling turns.
 */
export function aggregateUsageMetadata(
  entries: ProviderUsageMetadata[],
  fallbackModel: string,
  provider = 'google-gemini'
): ProviderUsageMetadata | null {
  if (entries.length === 0) return null;

  let inputTokens = 0;
  let outputTokens = 0;
  let thoughtTokens = 0;
  let toolUseTokens = 0;
  let cachedTokens = 0;
  let totalTokens = 0;
  let hasEstimated = false;

  for (const e of entries) {
    inputTokens += toNonNegInt(e.inputTokens);
    outputTokens += toNonNegInt(e.outputTokens);
    thoughtTokens += toNonNegInt(e.thoughtTokens);
    toolUseTokens += toNonNegInt(e.toolUseTokens);
    cachedTokens += toNonNegInt(e.cachedTokens);
    totalTokens += toNonNegInt(e.totalTokens);
    if (e.source === 'estimated') hasEstimated = true;
  }

  return {
    provider: entries[0]?.provider || provider,
    model: entries[entries.length - 1]?.model || fallbackModel,
    source: hasEstimated ? 'estimated' : 'provider',
    inputTokens,
    outputTokens,
    thoughtTokens,
    toolUseTokens,
    cachedTokens,
    totalTokens: totalTokens > 0 ? totalTokens : inputTokens + outputTokens + thoughtTokens + toolUseTokens,
  };
}

/**
 * Conservative text token estimate used ONLY for pre-flight reservation sizing
 * or explicitly labeled fallback accounting when a stream is interrupted before
 * the AI provider returns usage metadata.
 */
export function estimateTokensFromText(text: string): number {
  if (!text) return 0;
  const trimmed = text.trim();
  if (!trimmed) return 0;
  return Math.max(1, Math.ceil(trimmed.length / 4));
}

export function buildEstimatedUsage(opts: {
  inputText: string;
  outputText: string;
  model: string;
  provider?: string;
  binaryAttachmentCount?: number;
}): ProviderUsageMetadata {
  const binaryAllowance = Math.max(0, opts.binaryAttachmentCount || 0) * 256;
  const inputTokens = estimateTokensFromText(opts.inputText) + binaryAllowance;
  const outputTokens = estimateTokensFromText(opts.outputText);
  return {
    provider: opts.provider || 'google-gemini',
    model: opts.model,
    source: 'estimated',
    inputTokens,
    outputTokens,
    thoughtTokens: 0,
    toolUseTokens: 0,
    cachedTokens: 0,
    totalTokens: inputTokens + outputTokens,
  };
}

export function estimateReservationTokens(opts: {
  inputText: string;
  binaryAttachmentCount?: number;
  outputBuffer: number;
  minReservation?: number;
}): number {
  const binaryTokens = Math.max(0, opts.binaryAttachmentCount || 0) * 256;
  const inputEstimate = estimateTokensFromText(opts.inputText) + binaryTokens;
  const floor = Math.max(1, opts.minReservation ?? 64);
  return Math.max(floor, inputEstimate + Math.max(0, opts.outputBuffer));
}

function applyResetIfNeeded(account: UserTokenAccount, nowMs: number): ResetWindows {
  const windows = computeResetWindows(nowMs);
  if (account.dayKey !== windows.dayKey) {
    account.dayKey = windows.dayKey;
    account.usedDaily = 0;
    account.dailyRequestCount = 0;
  }
  if (account.monthKey !== windows.monthKey) {
    account.monthKey = windows.monthKey;
    account.usedMonthly = 0;
    account.monthlyRequestCount = 0;
  }
  return windows;
}

export function buildUsageSnapshot(
  account: UserTokenAccount,
  config: TokenConfig,
  reservedTokens: number,
  nowMs = Date.now()
): TokenUsageSnapshot {
  const windows = computeResetWindows(nowMs);
  const effectiveDailyUsed = account.dayKey === windows.dayKey ? account.usedDaily : 0;
  const effectiveMonthlyUsed = account.monthKey === windows.monthKey ? account.usedMonthly : 0;
  const effectiveDailyReq = account.dayKey === windows.dayKey ? account.dailyRequestCount : 0;
  const effectiveMonthlyReq = account.monthKey === windows.monthKey ? account.monthlyRequestCount : 0;

  const safeReserved = Math.max(0, Math.floor(reservedTokens));
  const remainingMonthly = Math.max(0, config.monthlyAllowance - effectiveMonthlyUsed - safeReserved);
  const remainingDaily = Math.max(0, config.dailyLimit - effectiveDailyUsed - safeReserved);

  const monthlyUsagePct =
    config.monthlyAllowance > 0
      ? Math.min(100, Math.round((effectiveMonthlyUsed / config.monthlyAllowance) * 1000) / 10)
      : 100;
  const dailyUsagePct =
    config.dailyLimit > 0
      ? Math.min(100, Math.round((effectiveDailyUsed / config.dailyLimit) * 1000) / 10)
      : 100;

  const monthlyExhausted = remainingMonthly <= 0;
  const dailyExhausted = remainingDaily <= 0;
  const limitReached = monthlyExhausted || dailyExhausted;
  const limitScope: LimitScope | null = monthlyExhausted
    ? 'monthly'
    : dailyExhausted
    ? 'daily'
    : null;

  const monthlyWarning = monthlyUsagePct >= config.warningThresholdPct;
  const dailyWarning = dailyUsagePct >= config.warningThresholdPct;
  const warningActive = !limitReached && (monthlyWarning || dailyWarning);
  const warningScope: LimitScope | null = warningActive
    ? monthlyWarning
      ? 'monthly'
      : 'daily'
    : null;

  return {
    userId: account.userId,
    monthlyAllowance: config.monthlyAllowance,
    dailyLimit: config.dailyLimit,
    warningThresholdPct: config.warningThresholdPct,
    usedMonthly: effectiveMonthlyUsed,
    remainingMonthly,
    monthlyUsagePct,
    usedDaily: effectiveDailyUsed,
    remainingDaily,
    dailyUsagePct,
    reservedTokens: safeReserved,
    totalInputTokens: account.totalInputTokens,
    totalOutputTokens: account.totalOutputTokens,
    totalThoughtTokens: account.totalThoughtTokens,
    totalTokensAllTime: account.totalTokensAllTime,
    dailyRequestCount: effectiveDailyReq,
    monthlyRequestCount: effectiveMonthlyReq,
    warningActive,
    warningScope,
    limitReached,
    limitScope,
    nextDailyResetAt: windows.nextDailyResetAt,
    nextMonthlyResetAt: windows.nextMonthlyResetAt,
    updatedAt: account.updatedAt,
    recentTransactions: [...account.recentTransactions],
  };
}

function createFreshAccount(userId: string, nowMs: number): UserTokenAccount {
  const windows = computeResetWindows(nowMs);
  const iso = new Date(nowMs).toISOString();
  return {
    userId,
    createdAt: iso,
    updatedAt: iso,
    dayKey: windows.dayKey,
    monthKey: windows.monthKey,
    usedDaily: 0,
    usedMonthly: 0,
    totalInputTokens: 0,
    totalOutputTokens: 0,
    totalThoughtTokens: 0,
    totalToolUseTokens: 0,
    totalCachedTokens: 0,
    totalTokensAllTime: 0,
    dailyRequestCount: 0,
    monthlyRequestCount: 0,
    recentTransactions: [],
  };
}

function sanitizeUserId(userId: string): string {
  const cleaned = String(userId || '').trim().slice(0, 128);
  return cleaned || 'anonymous';
}

function sanitizeRequestId(requestId: string): string {
  const cleaned = String(requestId || '').trim().slice(0, 128);
  return cleaned || crypto.randomUUID();
}

function sanitizeConversationId(conversationId: string | null | undefined): string | null {
  if (typeof conversationId !== 'string') return null;
  const cleaned = conversationId.trim().slice(0, 128);
  return cleaned || null;
}

function formatLimitMessage(scope: LimitScope, nextResetAt: string): string {
  const resetDate = new Date(nextResetAt).toLocaleString('en-US', {
    month: 'short',
    day: 'numeric',
    hour: 'numeric',
    minute: '2-digit',
    timeZone: 'UTC',
    timeZoneName: 'short',
  });
  if (scope === 'daily') {
    return `You have reached your daily token limit. Usage resets automatically on ${resetDate}.`;
  }
  return `You have reached your monthly token allowance. Usage resets automatically on ${resetDate}.`;
}

/**
 * Authoritative, server-side per-user token ledger with:
 * - Per-user async mutex & atomic adapter transactions preventing concurrent overspending
 * - Request-ID idempotency preventing duplicate deductions
 * - Atomic reserve -> settle / release flow with persisted active reservations
 * - Pluggable AtomicStateAdapter (shared durable DB adapter ready; honest status in serverless /tmp)
 */
export class TokenManager {
  private readonly config: TokenConfig;
  private readonly adapter: AtomicStateAdapter<PersistedLedger>;
  private readonly persistenceStatus: PersistenceStatus;
  private readonly accounts = new Map<string, UserTokenAccount>();
  private readonly reservations = new Map<string, ActiveReservation>();
  private readonly finalizedByRequest = new Map<string, TokenUsageTransaction>();
  private readonly userLocks = new Map<string, Promise<void>>();

  constructor(options?: {
    config?: Partial<TokenConfig>;
    ledgerFilePath?: string | null;
    adapter?: AtomicStateAdapter<PersistedLedger>;
  }) {
    this.config = {
      ...loadTokenConfigFromEnv(),
      ...(options?.config || {}),
    };

    if (options?.adapter) {
      this.adapter = options.adapter;
    } else if (options?.ledgerFilePath === null) {
      this.adapter = new InMemoryStateAdapter<PersistedLedger>();
    } else if (typeof options?.ledgerFilePath === 'string') {
      this.adapter = new JsonFileStateAdapter<PersistedLedger>({
        filePath: options.ledgerFilePath,
        isEphemeralTmp: false,
        storeName: 'TokenManager',
      });
    } else {
      this.adapter = createDefaultStateAdapter<PersistedLedger>({
        storeKey: 'token_ledger',
        localFileName: 'token-ledger.json',
        serverlessFileName: 'nexus-token-ledger.json',
        storeName: 'TokenManager',
      });
    }

    this.persistenceStatus = buildPersistenceStatus(
      this.adapter.mode,
      'TokenManager',
      this.adapter.crossInstanceSafe
    );
    warnIfEphemeralServerless(this.persistenceStatus, 'TokenManager');
    this.hydrateFromAdapter();
  }

  public getConfig(): TokenConfig {
    return { ...this.config };
  }

  public getPersistenceStatus(): PersistenceStatus {
    return { ...this.persistenceStatus };
  }

  private withUserLock<T>(userId: string, fn: () => T | Promise<T>): Promise<T> {
    const key = sanitizeUserId(userId);
    const prev = this.userLocks.get(key) || Promise.resolve();
    let release!: () => void;
    const next = new Promise<void>((resolve) => {
      release = resolve;
    });
    const tail = prev.then(() => next);
    this.userLocks.set(key, tail);

    return prev
      .then(fn)
      .finally(() => {
        release();
        if (this.userLocks.get(key) === tail) {
          this.userLocks.delete(key);
        }
      });
  }

  private getReservedTotal(userId: string, windows: ResetWindows, nowMs = Date.now()): number {
    const MAX_RESERVATION_AGE_MS = 5 * 60_000;
    let total = 0;
    for (const [key, res] of this.reservations.entries()) {
      if (res.userId !== userId) continue;
      const createdMs = Date.parse(res.createdAt);
      if (Number.isFinite(createdMs) && nowMs - createdMs > MAX_RESERVATION_AGE_MS) {
        this.reservations.delete(key);
        continue;
      }
      if (res.dayKey !== windows.dayKey && res.monthKey !== windows.monthKey) continue;
      total += res.amount;
    }
    return total;
  }

  private ensureAccountLocked(userId: string, nowMs: number): { account: UserTokenAccount; windows: ResetWindows; created: boolean } {
    const safeUid = sanitizeUserId(userId);
    let account = this.accounts.get(safeUid);
    let created = false;
    if (!account) {
      account = createFreshAccount(safeUid, nowMs);
      this.accounts.set(safeUid, account);
      created = true;
    }
    const windows = applyResetIfNeeded(account, nowMs);
    return { account, windows, created };
  }

  private pushTransaction(account: UserTokenAccount, tx: TokenUsageTransaction): void {
    account.recentTransactions.unshift(tx);
    if (account.recentTransactions.length > this.config.maxTransactionsPerUser) {
      account.recentTransactions.length = this.config.maxTransactionsPerUser;
    }
    this.finalizedByRequest.set(this.reqKey(tx.userId, tx.requestId), tx);
    while (this.finalizedByRequest.size > this.config.maxIdempotencyEntries) {
      const oldestKey = this.finalizedByRequest.keys().next().value;
      if (!oldestKey) break;
      this.finalizedByRequest.delete(oldestKey);
    }
  }

  private reqKey(userId: string, requestId: string): string {
    return JSON.stringify([sanitizeUserId(userId), sanitizeRequestId(requestId)]);
  }

  private hydrateFromSnapshot(parsed: Partial<PersistedLedger> | null): void {
    this.accounts.clear();
    this.reservations.clear();
    this.finalizedByRequest.clear();
    if (!parsed) return;
    if (parsed.accounts && typeof parsed.accounts === 'object') {
      for (const [uid, acc] of Object.entries(parsed.accounts)) {
        if (!acc || typeof acc !== 'object') continue;
        this.accounts.set(uid, {
          ...createFreshAccount(uid, Date.now()),
          ...acc,
          userId: uid,
          recentTransactions: Array.isArray(acc.recentTransactions)
            ? acc.recentTransactions.slice(0, this.config.maxTransactionsPerUser)
            : [],
        });
      }
    }
    if (parsed.reservations && typeof parsed.reservations === 'object') {
      for (const [key, res] of Object.entries(parsed.reservations)) {
        if (res && typeof res === 'object' && typeof res.userId === 'string' && typeof res.amount === 'number') {
          this.reservations.set(key, res);
        }
      }
    }
    if (parsed.finalizedRequestIds && typeof parsed.finalizedRequestIds === 'object') {
      for (const [key, tx] of Object.entries(parsed.finalizedRequestIds)) {
        if (tx && typeof tx === 'object') {
          this.finalizedByRequest.set(key, tx);
        }
      }
    }
  }

  private hydrateFromAdapter(): void {
    if (this.adapter.mode === 'memory' && !this.adapter.crossInstanceSafe) return;
    this.hydrateFromSnapshot(this.adapter.load());
  }

  public async refreshFromAdapter(): Promise<void> {
    if (this.adapter.mode === 'memory' && !this.adapter.crossInstanceSafe) return;
    if (typeof this.adapter.refresh === 'function') {
      await this.adapter.refresh();
    }
    this.hydrateFromSnapshot(this.adapter.load());
  }

  private buildSnapshot(): PersistedLedger {
    return {
      version: 1,
      accounts: Object.fromEntries(this.accounts.entries()),
      reservations: Object.fromEntries(this.reservations.entries()),
      finalizedRequestIds: Object.fromEntries(this.finalizedByRequest.entries()),
    };
  }

  private syncAndRun<R>(fn: () => { dirty: boolean; result: R }): Promise<R> {
    if (this.adapter.mode === 'memory' && !this.adapter.crossInstanceSafe) {
      return Promise.resolve(fn().result);
    }
    return this.adapter.transact<R>((current) => {
      this.hydrateFromSnapshot(current);
      const outcome = fn();
      if (outcome.dirty) {
        return { next: this.buildSnapshot(), result: outcome.result };
      }
      return { result: outcome.result };
    });
  }

  private persistToDisk(): void {
    // Kept as explicit no-op helper for callers using syncAndRun transactions
    if (this.adapter.mode === 'memory' && !this.adapter.crossInstanceSafe) return;
    this.adapter.save(this.buildSnapshot());
  }

  public async getUsageSnapshot(userId: string, nowMs = Date.now()): Promise<TokenUsageSnapshot> {
    const safeUid = sanitizeUserId(userId);
    return this.withUserLock(safeUid, () =>
      this.syncAndRun(() => {
        const prevDayKey = this.accounts.get(safeUid)?.dayKey;
        const prevMonthKey = this.accounts.get(safeUid)?.monthKey;
        const prevResCount = this.reservations.size;
        const { account, windows, created } = this.ensureAccountLocked(safeUid, nowMs);
        const reserved = this.getReservedTotal(safeUid, windows, nowMs);
        const dirty =
          created ||
          prevDayKey !== windows.dayKey ||
          prevMonthKey !== windows.monthKey ||
          prevResCount !== this.reservations.size;
        if (created || prevDayKey !== windows.dayKey || prevMonthKey !== windows.monthKey) {
          account.updatedAt = new Date(nowMs).toISOString();
        }
        return {
          dirty,
          result: buildUsageSnapshot(account, this.config, reserved, nowMs),
        };
      })
    );
  }

  public async reserve(params: ReserveParams): Promise<ReserveResult> {
    const safeUid = sanitizeUserId(params.userId);
    const safeReqId = sanitizeRequestId(params.requestId);
    const nowMs = params.nowMs ?? Date.now();
    const key = this.reqKey(safeUid, safeReqId);

    return this.withUserLock(safeUid, () =>
      this.syncAndRun<ReserveResult>(() => {
        const { account, windows, created } = this.ensureAccountLocked(safeUid, nowMs);

        const existingReservation = this.reservations.get(key);
        if (existingReservation) {
          const reserved = this.getReservedTotal(safeUid, windows, nowMs);
          return {
            dirty: created,
            result: {
              ok: false,
              requestId: safeReqId,
              code: 'DUPLICATE_REQUEST',
              message: 'This request is already being processed. Please wait for it to finish.',
              snapshot: buildUsageSnapshot(account, this.config, reserved, nowMs),
            },
          };
        }

        if (this.finalizedByRequest.has(key)) {
          const reserved = this.getReservedTotal(safeUid, windows, nowMs);
          return {
            dirty: created,
            result: {
              ok: false,
              requestId: safeReqId,
              code: 'DUPLICATE_REQUEST',
              message: 'Duplicate request ID rejected. Use a unique request ID for each request.',
              snapshot: buildUsageSnapshot(account, this.config, reserved, nowMs),
            },
          };
        }

        const requestedReserve = Math.max(1, Math.floor(params.estimatedTokens));
        const currentlyReserved = this.getReservedTotal(safeUid, windows, nowMs);
        const remainingMonthly = Math.max(0, this.config.monthlyAllowance - account.usedMonthly - currentlyReserved);
        const remainingDaily = Math.max(0, this.config.dailyLimit - account.usedDaily - currentlyReserved);

        if (created) {
          account.updatedAt = new Date(nowMs).toISOString();
        }

        if (remainingMonthly < requestedReserve) {
          return {
            dirty: created,
            result: {
              ok: false,
              requestId: safeReqId,
              code: 'TOKEN_LIMIT_EXCEEDED',
              limitScope: 'monthly',
              message: formatLimitMessage('monthly', windows.nextMonthlyResetAt),
              snapshot: buildUsageSnapshot(account, this.config, currentlyReserved, nowMs),
            },
          };
        }

        if (remainingDaily < requestedReserve) {
          return {
            dirty: created,
            result: {
              ok: false,
              requestId: safeReqId,
              code: 'TOKEN_LIMIT_EXCEEDED',
              limitScope: 'daily',
              message: formatLimitMessage('daily', windows.nextDailyResetAt),
              snapshot: buildUsageSnapshot(account, this.config, currentlyReserved, nowMs),
            },
          };
        }

        this.reservations.set(key, {
          requestId: safeReqId,
          userId: safeUid,
          conversationId: sanitizeConversationId(params.conversationId),
          endpoint: params.endpoint,
          model: params.model,
          amount: requestedReserve,
          createdAt: new Date(nowMs).toISOString(),
          dayKey: windows.dayKey,
          monthKey: windows.monthKey,
        });

        const nextReserved = currentlyReserved + requestedReserve;
        return {
          dirty: true,
          result: {
            ok: true,
            requestId: safeReqId,
            reservedAmount: requestedReserve,
            snapshot: buildUsageSnapshot(account, this.config, nextReserved, nowMs),
          },
        };
      })
    );
  }

  public async settle(params: SettleParams): Promise<SettlementResult> {
    const safeUid = sanitizeUserId(params.userId);
    const safeReqId = sanitizeRequestId(params.requestId);
    const nowMs = params.nowMs ?? Date.now();
    const key = this.reqKey(safeUid, safeReqId);

    return this.withUserLock(safeUid, () =>
      this.syncAndRun<SettlementResult>(() => {
        const { account, windows } = this.ensureAccountLocked(safeUid, nowMs);

        const priorTx = this.finalizedByRequest.get(key);
        if (priorTx) {
          const reserved = this.getReservedTotal(safeUid, windows, nowMs);
          return {
            dirty: false,
            result: {
              duplicate: true,
              transaction: priorTx,
              snapshot: buildUsageSnapshot(account, this.config, reserved, nowMs),
            },
          };
        }

        const reservation = this.reservations.get(key);
        this.reservations.delete(key);

        const inputTokens = toNonNegInt(params.usage.inputTokens);
        const outputTokens = toNonNegInt(params.usage.outputTokens);
        const thoughtTokens = toNonNegInt(params.usage.thoughtTokens);
        const toolUseTokens = toNonNegInt(params.usage.toolUseTokens);
        const cachedTokens = toNonNegInt(params.usage.cachedTokens);
        const computedSum = inputTokens + outputTokens + thoughtTokens + toolUseTokens;
        const totalTokens = Math.max(toNonNegInt(params.usage.totalTokens), computedSum);

        account.usedDaily += totalTokens;
        account.usedMonthly += totalTokens;
        account.totalInputTokens += inputTokens;
        account.totalOutputTokens += outputTokens;
        account.totalThoughtTokens += thoughtTokens;
        account.totalToolUseTokens += toolUseTokens;
        account.totalCachedTokens += cachedTokens;
        account.totalTokensAllTime += totalTokens;
        account.dailyRequestCount += 1;
        account.monthlyRequestCount += 1;
        account.updatedAt = new Date(nowMs).toISOString();

        const tx: TokenUsageTransaction = {
          id: `tx_${crypto.randomBytes(8).toString('hex')}`,
          requestId: safeReqId,
          userId: safeUid,
          conversationId: sanitizeConversationId(params.conversationId ?? reservation?.conversationId),
          endpoint: params.endpoint,
          provider: params.usage.provider || 'google-gemini',
          model: params.usage.model || reservation?.model || 'unknown',
          source: params.usage.source,
          status: params.status || 'completed',
          inputTokens,
          outputTokens,
          thoughtTokens,
          toolUseTokens,
          cachedTokens,
          totalTokens,
          timestamp: new Date(nowMs).toISOString(),
        };

        this.pushTransaction(account, tx);
        const reserved = this.getReservedTotal(safeUid, windows, nowMs);
        return {
          dirty: true,
          result: {
            duplicate: false,
            transaction: tx,
            snapshot: buildUsageSnapshot(account, this.config, reserved, nowMs),
          },
        };
      })
    );
  }

  public async release(params: ReleaseParams): Promise<SettlementResult> {
    const safeUid = sanitizeUserId(params.userId);
    const safeReqId = sanitizeRequestId(params.requestId);
    const nowMs = params.nowMs ?? Date.now();
    const key = this.reqKey(safeUid, safeReqId);

    return this.withUserLock(safeUid, () =>
      this.syncAndRun<SettlementResult>(() => {
        const { account, windows } = this.ensureAccountLocked(safeUid, nowMs);

        const priorTx = this.finalizedByRequest.get(key);
        if (priorTx) {
          const reserved = this.getReservedTotal(safeUid, windows, nowMs);
          return {
            dirty: false,
            result: {
              duplicate: true,
              transaction: priorTx,
              snapshot: buildUsageSnapshot(account, this.config, reserved, nowMs),
            },
          };
        }

        const reservation = this.reservations.get(key);
        this.reservations.delete(key);
        account.updatedAt = new Date(nowMs).toISOString();

        const tx: TokenUsageTransaction = {
          id: `tx_${crypto.randomBytes(8).toString('hex')}`,
          requestId: safeReqId,
          userId: safeUid,
          conversationId: sanitizeConversationId(params.conversationId ?? reservation?.conversationId),
          endpoint: params.endpoint,
          provider: params.provider || 'google-gemini',
          model: params.model || reservation?.model || 'unknown',
          source: 'provider',
          status: 'failed',
          inputTokens: 0,
          outputTokens: 0,
          thoughtTokens: 0,
          toolUseTokens: 0,
          cachedTokens: 0,
          totalTokens: 0,
          timestamp: new Date(nowMs).toISOString(),
          ...(params.errorReason ? { errorReason: params.errorReason.slice(0, 180) } : {}),
        };

        this.pushTransaction(account, tx);
        const reserved = this.getReservedTotal(safeUid, windows, nowMs);
        return {
          dirty: true,
          result: {
            duplicate: false,
            transaction: tx,
            snapshot: buildUsageSnapshot(account, this.config, reserved, nowMs),
          },
        };
      })
    );
  }

  public getAdminSummary(nowMs = Date.now()): {
    trackedAccounts: number;
    activeReservations: number;
    totalDailyTokensUsed: number;
    totalMonthlyTokensUsed: number;
    totalAllTimeTokens: number;
    config: TokenConfig;
    persistence: PersistenceStatus;
  } {
    this.hydrateFromAdapter();
    const windows = computeResetWindows(nowMs);
    let totalDailyTokensUsed = 0;
    let totalMonthlyTokensUsed = 0;
    let totalAllTimeTokens = 0;
    for (const acc of this.accounts.values()) {
      if (acc.dayKey === windows.dayKey) totalDailyTokensUsed += acc.usedDaily;
      if (acc.monthKey === windows.monthKey) totalMonthlyTokensUsed += acc.usedMonthly;
      totalAllTimeTokens += acc.totalTokensAllTime;
    }
    return {
      trackedAccounts: this.accounts.size,
      activeReservations: this.reservations.size,
      totalDailyTokensUsed,
      totalMonthlyTokensUsed,
      totalAllTimeTokens,
      config: { ...this.config },
      persistence: this.getPersistenceStatus(),
    };
  }

  public async resetUserUsage(
    userId: string,
    scope: 'daily' | 'monthly' | 'both' = 'both',
    nowMs = Date.now()
  ): Promise<TokenUsageSnapshot> {
    const safeUid = sanitizeUserId(userId);
    return this.withUserLock(safeUid, () =>
      this.syncAndRun(() => {
        const { account, windows } = this.ensureAccountLocked(safeUid, nowMs);
        if (scope === 'daily' || scope === 'both') {
          account.usedDaily = 0;
          account.dailyRequestCount = 0;
          account.dayKey = windows.dayKey;
        }
        if (scope === 'monthly' || scope === 'both') {
          account.usedMonthly = 0;
          account.monthlyRequestCount = 0;
          account.monthKey = windows.monthKey;
        }
        account.updatedAt = new Date(nowMs).toISOString();
        const reserved = this.getReservedTotal(safeUid, windows, nowMs);
        return {
          dirty: true,
          result: buildUsageSnapshot(account, this.config, reserved, nowMs),
        };
      })
    );
  }
}

export const tokenManager = new TokenManager();
