import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import {
  aggregateUsageMetadata,
  buildEstimatedUsage,
  computeResetWindows,
  extractGeminiInteractionUsage,
  loadTokenConfigFromEnv,
  type PersistedLedger,
  TokenManager,
} from './tokenManager.ts';
import { buildPersistenceStatus, InMemoryStateAdapter } from './stateAdapters.ts';

describe('TokenManager & Provider Usage Accounting', () => {
  it('loads configurable limits from env vars with safe defaults', () => {
    const defaults = loadTokenConfigFromEnv({});
    assert.equal(defaults.monthlyAllowance, 100_000);
    assert.equal(defaults.dailyLimit, 25_000);
    assert.equal(defaults.warningThresholdPct, 80);

    const custom = loadTokenConfigFromEnv({
      TOKEN_MONTHLY_ALLOWANCE: '250000',
      TOKEN_DAILY_LIMIT: '50000',
      TOKEN_WARNING_THRESHOLD_PCT: '75',
    });
    assert.equal(custom.monthlyAllowance, 250_000);
    assert.equal(custom.dailyLimit, 50_000);
    assert.equal(custom.warningThresholdPct, 75);

    const invalid = loadTokenConfigFromEnv({
      TOKEN_MONTHLY_ALLOWANCE: '-10',
      TOKEN_DAILY_LIMIT: 'abc',
      TOKEN_WARNING_THRESHOLD_PCT: '150',
    });
    assert.equal(invalid.monthlyAllowance, 100_000);
    assert.equal(invalid.dailyLimit, 25_000);
    assert.equal(invalid.warningThresholdPct, 80);
  });

  it('creates independent zero-used accounts for different users', async () => {
    const tm = new TokenManager({
      ledgerFilePath: null,
      config: { monthlyAllowance: 10_000, dailyLimit: 2_000, warningThresholdPct: 80 },
    });

    const alice = await tm.getUsageSnapshot('uid-alice');
    const bob = await tm.getUsageSnapshot('uid-bob');

    assert.equal(alice.usedMonthly, 0);
    assert.equal(alice.remainingMonthly, 10_000);
    assert.equal(alice.remainingDaily, 2_000);
    assert.equal(alice.recentTransactions.length, 0);

    await tm.settle({
      userId: 'uid-alice',
      requestId: 'req-a1',
      conversationId: 'conv-a',
      endpoint: 'chat',
      usage: {
        provider: 'google-gemini',
        model: 'gemini-4-hydrogen',
        source: 'provider',
        inputTokens: 120,
        outputTokens: 380,
        thoughtTokens: 50,
        toolUseTokens: 0,
        cachedTokens: 0,
        totalTokens: 550,
      },
    });

    const aliceAfter = await tm.getUsageSnapshot('uid-alice');
    const bobAfter = await tm.getUsageSnapshot('uid-bob');

    assert.equal(aliceAfter.usedMonthly, 550);
    assert.equal(aliceAfter.remainingMonthly, 9_450);
    assert.equal(aliceAfter.totalInputTokens, 120);
    assert.equal(aliceAfter.totalOutputTokens, 380);
    assert.equal(aliceAfter.totalThoughtTokens, 50);
    assert.equal(bobAfter.usedMonthly, 0);
    assert.equal(bobAfter.remainingMonthly, bob.remainingMonthly);
    assert.equal(bobAfter.recentTransactions.length, 0);
  });

  it('extracts actual Gemini Interactions API usage metadata and aggregates multi-round calls', () => {
    const round1 = extractGeminiInteractionUsage(
      {
        usage: {
          total_input_tokens: 200,
          total_output_tokens: 45,
          total_thought_tokens: 15,
          total_tool_use_tokens: 30,
          total_cached_tokens: 50,
          total_tokens: 290,
        },
      },
      'gemini-4-hydrogen'
    );
    const round2 = extractGeminiInteractionUsage(
      {
        usage: {
          total_input_tokens: 310,
          total_output_tokens: 190,
          total_tokens: 500,
        },
      },
      'gemini-4-hydrogen'
    );

    assert.ok(round1 && round2);
    assert.equal(round1.source, 'provider');
    assert.equal(round1.inputTokens, 200);
    assert.equal(round1.outputTokens, 45);
    assert.equal(round1.totalTokens, 290);

    const missing = extractGeminiInteractionUsage({}, 'gemini-4-hydrogen');
    assert.equal(missing, null);

    const combined = aggregateUsageMetadata([round1, round2], 'gemini-4-hydrogen');
    assert.ok(combined);
    assert.equal(combined.source, 'provider');
    assert.equal(combined.inputTokens, 510);
    assert.equal(combined.outputTokens, 235);
    assert.equal(combined.thoughtTokens, 15);
    assert.equal(combined.toolUseTokens, 30);
    assert.equal(combined.totalTokens, 790);

    const estimated = buildEstimatedUsage({
      inputText: 'hello world',
      outputText: 'response text here',
      model: 'gemini-3.5-flash-lite',
    });
    assert.equal(estimated.source, 'estimated');
    const mixed = aggregateUsageMetadata([round1, estimated], 'gemini-4-hydrogen');
    assert.equal(mixed?.source, 'estimated');
  });

  it('prevents concurrent overspending via per-user mutex and active reservations', async () => {
    const tm = new TokenManager({
      ledgerFilePath: null,
      config: { monthlyAllowance: 1_000, dailyLimit: 1_000, warningThresholdPct: 80 },
    });

    // Fire 5 concurrent reservations of 400 tokens each against a 1,000-token balance.
    // Only 2 should succeed (800 reserved); 3 must be rejected with TOKEN_LIMIT_EXCEEDED.
    const results = await Promise.all(
      Array.from({ length: 5 }, (_, i) =>
        tm.reserve({
          userId: 'uid-race',
          requestId: `race-${i}`,
          endpoint: 'chat',
          model: 'gemini-3.5-flash-lite',
          estimatedTokens: 400,
        })
      )
    );

    const approved = results.filter((r) => r.ok);
    const rejected = results.filter((r) => !r.ok);

    assert.equal(approved.length, 2);
    assert.equal(rejected.length, 3);
    for (const r of rejected) {
      assert.equal(r.code, 'TOKEN_LIMIT_EXCEEDED');
    }

    const snap = await tm.getUsageSnapshot('uid-race');
    assert.equal(snap.reservedTokens, 800);
    assert.equal(snap.remainingMonthly, 200);
  });

  it('enforces idempotency so duplicate settle/release calls never double-deduct', async () => {
    const tm = new TokenManager({
      ledgerFilePath: null,
      config: { monthlyAllowance: 5_000, dailyLimit: 5_000, warningThresholdPct: 80 },
    });

    const firstReserve = await tm.reserve({
      userId: 'uid-idem',
      requestId: 'req-dup-1',
      endpoint: 'chat',
      model: 'gemini-4-hydrogen',
      estimatedTokens: 300,
    });
    assert.equal(firstReserve.ok, true);

    const inflightDup = await tm.reserve({
      userId: 'uid-idem',
      requestId: 'req-dup-1',
      endpoint: 'chat',
      model: 'gemini-4-hydrogen',
      estimatedTokens: 300,
    });
    assert.equal(inflightDup.ok, false);
    if (!inflightDup.ok) {
      assert.equal(inflightDup.code, 'DUPLICATE_REQUEST');
    }

    const usage = {
      provider: 'google-gemini',
      model: 'gemini-4-hydrogen',
      source: 'provider' as const,
      inputTokens: 100,
      outputTokens: 200,
      thoughtTokens: 0,
      toolUseTokens: 0,
      cachedTokens: 0,
      totalTokens: 300,
    };

    const first = await tm.settle({
      userId: 'uid-idem',
      requestId: 'req-dup-1',
      endpoint: 'chat',
      usage,
    });
    const second = await tm.settle({
      userId: 'uid-idem',
      requestId: 'req-dup-1',
      endpoint: 'chat',
      usage,
    });

    assert.equal(first.duplicate, false);
    assert.equal(second.duplicate, true);
    assert.equal(second.snapshot.usedMonthly, 300);
    assert.equal(second.snapshot.monthlyRequestCount, 1);
    assert.equal(second.snapshot.reservedTokens, 0);

    const replayedReserve = await tm.reserve({
      userId: 'uid-idem',
      requestId: 'req-dup-1',
      endpoint: 'chat',
      model: 'gemini-4-hydrogen',
      estimatedTokens: 300,
    });
    assert.equal(replayedReserve.ok, false);
    if (!replayedReserve.ok) {
      assert.equal(replayedReserve.code, 'DUPLICATE_REQUEST');
    }
  });

  it('releases reservations with zero tokens deducted on failed requests', async () => {
    const tm = new TokenManager({
      ledgerFilePath: null,
      config: { monthlyAllowance: 2_000, dailyLimit: 1_000, warningThresholdPct: 80 },
    });

    const res = await tm.reserve({
      userId: 'uid-fail',
      requestId: 'req-fail-1',
      conversationId: 'conv-1',
      endpoint: 'chat',
      model: 'gemini-4-hydrogen',
      estimatedTokens: 600,
    });
    assert.equal(res.ok, true);
    assert.equal(res.snapshot.reservedTokens, 600);
    assert.equal(res.snapshot.remainingDaily, 400);

    const released = await tm.release({
      userId: 'uid-fail',
      requestId: 'req-fail-1',
      conversationId: 'conv-1',
      endpoint: 'chat',
      model: 'gemini-4-hydrogen',
      errorReason: 'UPSTREAM_ERROR',
    });

    assert.equal(released.snapshot.reservedTokens, 0);
    assert.equal(released.snapshot.usedDaily, 0);
    assert.equal(released.snapshot.usedMonthly, 0);
    assert.equal(released.snapshot.remainingDaily, 1_000);
    assert.equal(released.transaction.status, 'failed');
    assert.equal(released.transaction.totalTokens, 0);
  });

  it('enforces daily and monthly limits and warns when approaching threshold', async () => {
    const tm = new TokenManager({
      ledgerFilePath: null,
      config: { monthlyAllowance: 5_000, dailyLimit: 1_000, warningThresholdPct: 80 },
    });

    await tm.settle({
      userId: 'uid-limit',
      requestId: 'req-l1',
      endpoint: 'chat',
      usage: {
        provider: 'google-gemini',
        model: 'gemini-4-hydrogen',
        source: 'provider',
        inputTokens: 400,
        outputTokens: 450,
        thoughtTokens: 0,
        toolUseTokens: 0,
        cachedTokens: 0,
        totalTokens: 850,
      },
    });

    const warned = await tm.getUsageSnapshot('uid-limit');
    assert.equal(warned.warningActive, true);
    assert.equal(warned.warningScope, 'daily');
    assert.equal(warned.limitReached, false);

    const blockedDaily = await tm.reserve({
      userId: 'uid-limit',
      requestId: 'req-l2',
      endpoint: 'chat',
      model: 'gemini-4-hydrogen',
      estimatedTokens: 300,
    });
    assert.equal(blockedDaily.ok, false);
    if (!blockedDaily.ok) {
      assert.equal(blockedDaily.limitScope, 'daily');
    }
  });

  it('resets daily and monthly counters accurately across UTC boundaries', async () => {
    const tm = new TokenManager({
      ledgerFilePath: null,
      config: { monthlyAllowance: 10_000, dailyLimit: 2_000, warningThresholdPct: 80 },
    });

    const jan31 = Date.UTC(2026, 0, 31, 23, 55, 0);
    const feb01 = Date.UTC(2026, 1, 1, 0, 5, 0);
    const jan31Next = Date.UTC(2026, 0, 31, 23, 59, 0);
    const w = computeResetWindows(jan31);
    assert.equal(w.dayKey, '2026-01-31');
    assert.equal(w.monthKey, '2026-01');
    assert.equal(w.nextDailyResetAt, '2026-02-01T00:00:00.000Z');
    assert.equal(w.nextMonthlyResetAt, '2026-02-01T00:00:00.000Z');

    await tm.settle({
      userId: 'uid-reset',
      requestId: 'req-r1',
      endpoint: 'chat',
      usage: {
        provider: 'google-gemini',
        model: 'gemini-4-hydrogen',
        source: 'provider',
        inputTokens: 1000,
        outputTokens: 1000,
        thoughtTokens: 0,
        toolUseTokens: 0,
        cachedTokens: 0,
        totalTokens: 2000,
      },
      nowMs: jan31,
    });

    const beforeRollover = await tm.getUsageSnapshot('uid-reset', jan31Next);
    assert.equal(beforeRollover.usedDaily, 2000);
    assert.equal(beforeRollover.usedMonthly, 2000);

    const afterRollover = await tm.getUsageSnapshot('uid-reset', feb01);
    assert.equal(afterRollover.usedDaily, 0);
    assert.equal(afterRollover.usedMonthly, 0);
    assert.equal(afterRollover.remainingMonthly, 10_000);
    assert.equal(afterRollover.totalTokensAllTime, 2000);
  });

  it('persists and reloads token ledger atomically from disk', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-token-test-'));
    const ledgerPath = path.join(tmpDir, 'token-ledger.json');
    try {
      const tm1 = new TokenManager({
        ledgerFilePath: ledgerPath,
        config: { monthlyAllowance: 10_000, dailyLimit: 5_000, warningThresholdPct: 80 },
      });

      await tm1.settle({
        userId: 'uid-disk',
        requestId: 'req-disk-1',
        conversationId: 'conv-disk',
        endpoint: 'chat',
        usage: {
          provider: 'google-gemini',
          model: 'gemini-3.5-flash-lite',
          source: 'provider',
          inputTokens: 150,
          outputTokens: 250,
          thoughtTokens: 0,
          toolUseTokens: 0,
          cachedTokens: 0,
          totalTokens: 400,
        },
      });

      const tm2 = new TokenManager({
        ledgerFilePath: ledgerPath,
        config: { monthlyAllowance: 10_000, dailyLimit: 5_000, warningThresholdPct: 80 },
      });

      const reloaded = await tm2.getUsageSnapshot('uid-disk');
      assert.equal(reloaded.usedMonthly, 400);
      assert.equal(reloaded.remainingMonthly, 9_600);
      assert.equal(reloaded.totalInputTokens, 150);
      assert.equal(reloaded.totalOutputTokens, 250);
      assert.equal(reloaded.recentTransactions.length, 1);

      // Re-settling the same requestId after restart remains idempotent
      const dup = await tm2.settle({
        userId: 'uid-disk',
        requestId: 'req-disk-1',
        endpoint: 'chat',
        usage: {
          provider: 'google-gemini',
          model: 'gemini-3.5-flash-lite',
          source: 'provider',
          inputTokens: 150,
          outputTokens: 250,
          thoughtTokens: 0,
          toolUseTokens: 0,
          cachedTokens: 0,
          totalTokens: 400,
        },
      });
      assert.equal(dup.duplicate, true);
      assert.equal(dup.snapshot.usedMonthly, 400);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('prevents key collisions across userId and requestId delimiters and expires stale reservations', async () => {
    const tm = new TokenManager({
      ledgerFilePath: null,
      config: { monthlyAllowance: 10_000, dailyLimit: 5_000, warningThresholdPct: 80 },
    });

    const r1 = await tm.reserve({
      userId: 'a::b',
      requestId: 'c',
      endpoint: 'chat',
      model: 'gemini-3.5-flash-lite',
      estimatedTokens: 200,
    });
    const r2 = await tm.reserve({
      userId: 'a',
      requestId: 'b::c',
      endpoint: 'chat',
      model: 'gemini-3.5-flash-lite',
      estimatedTokens: 200,
    });
    assert.equal(r1.ok, true);
    assert.equal(r2.ok, true);

    const t0 = Date.now();
    await tm.reserve({
      userId: 'uid-stale',
      requestId: 'req-stale-1',
      endpoint: 'chat',
      model: 'gemini-3.5-flash-lite',
      estimatedTokens: 500,
      nowMs: t0,
    });
    const locked = await tm.getUsageSnapshot('uid-stale', t0 + 1_000);
    assert.equal(locked.reservedTokens, 500);

    const expired = await tm.getUsageSnapshot('uid-stale', t0 + 6 * 60_000);
    assert.equal(expired.reservedTokens, 0);
  });

  it('persists active reservations across restarts and enforces limits across instances sharing an adapter', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-res-persist-'));
    const ledgerPath = path.join(tmpDir, 'token-ledger.json');
    try {
      const tm1 = new TokenManager({
        ledgerFilePath: ledgerPath,
        config: { monthlyAllowance: 1_000, dailyLimit: 1_000, warningThresholdPct: 80 },
      });
      const r1 = await tm1.reserve({
        userId: 'uid-res-disk',
        requestId: 'req-res-1',
        endpoint: 'chat',
        model: 'gemini-4-hydrogen',
        estimatedTokens: 700,
      });
      assert.equal(r1.ok, true);

      // New instance sees persisted reservation and blocks overspend
      const tm2 = new TokenManager({
        ledgerFilePath: ledgerPath,
        config: { monthlyAllowance: 1_000, dailyLimit: 1_000, warningThresholdPct: 80 },
      });
      const r2 = await tm2.reserve({
        userId: 'uid-res-disk',
        requestId: 'req-res-2',
        endpoint: 'chat',
        model: 'gemini-4-hydrogen',
        estimatedTokens: 400,
      });
      assert.equal(r2.ok, false);
      if (!r2.ok) assert.equal(r2.code, 'TOKEN_LIMIT_EXCEEDED');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }

    // Two concurrent instances sharing an external transactional adapter
    const sharedAdapter = new InMemoryStateAdapter<PersistedLedger>({
      mode: 'external',
      crossInstanceSafe: true,
    });
    const instA = new TokenManager({
      adapter: sharedAdapter,
      config: { monthlyAllowance: 1_000, dailyLimit: 1_000, warningThresholdPct: 80 },
    });
    const instB = new TokenManager({
      adapter: sharedAdapter,
      config: { monthlyAllowance: 1_000, dailyLimit: 1_000, warningThresholdPct: 80 },
    });

    const results = await Promise.all([
      instA.reserve({ userId: 'u-multi', requestId: 'm-1', endpoint: 'chat', model: 'g', estimatedTokens: 450 }),
      instB.reserve({ userId: 'u-multi', requestId: 'm-2', endpoint: 'chat', model: 'g', estimatedTokens: 450 }),
      instA.reserve({ userId: 'u-multi', requestId: 'm-3', endpoint: 'chat', model: 'g', estimatedTokens: 450 }),
      instB.reserve({ userId: 'u-multi', requestId: 'm-4', endpoint: 'chat', model: 'g', estimatedTokens: 450 }),
    ]);

    assert.equal(results.filter((r) => r.ok).length, 2);
    assert.equal(results.filter((r) => !r.ok).length, 2);
    assert.equal(instA.getPersistenceStatus().crossInstanceSafe, true);

    const ephStatus = buildPersistenceStatus('ephemeral_tmp', 'TokenManager');
    assert.equal(ephStatus.durable, false);
    assert.equal(ephStatus.crossInstanceSafe, false);
    assert.ok(ephStatus.warning && ephStatus.warning.includes('NOT durable'));
  });
});
