import assert from 'node:assert/strict';
import test from 'node:test';
import { AgentApprovalStore } from './agentApprovalStore.ts';
import { SecurityControlsStore, type PersistedSecurityState } from './securityControls.ts';
import { buildPersistenceStatus, createDefaultStateAdapter } from './stateAdapters.ts';
import {
  resolveSupabaseConfig,
  SupabaseStateAdapter,
  type FetchLike,
} from './supabaseStateAdapter.ts';
import { TokenManager } from './tokenManager.ts';

interface MockRow {
  payload: unknown;
  version: number;
}

/**
 * In-process mock of Supabase PostgREST + public.nexus_cas_state RPC.
 * Faithfully enforces version-checked compare-and-swap (CAS) and yields
 * across async ticks so concurrent multi-instance tests hit real contention.
 */
function createMockSupabaseServer(expectedServiceKey = 'test-service-role-key') {
  const rows = new Map<string, MockRow>();
  let casConflicts = 0;

  const fetchImpl: FetchLike = async (input, init) => {
    const url = new URL(typeof input === 'string' ? input : input.toString());
    const headers = new Headers(init?.headers);
    if (
      headers.get('apikey') !== expectedServiceKey ||
      headers.get('Authorization') !== `Bearer ${expectedServiceKey}`
    ) {
      return new Response(JSON.stringify({ message: 'unauthorized' }), { status: 401 });
    }

    // Yield to simulate network hop & encourage concurrent interleaving
    await new Promise((resolve) => setTimeout(resolve, Math.floor(Math.random() * 4) + 1));

    if (init?.method === 'GET' && url.pathname === '/rest/v1/nexus_security_state') {
      const storeEq = url.searchParams.get('store_key') || '';
      const storeKey = storeEq.startsWith('eq.') ? storeEq.slice(3) : '';
      const row = rows.get(storeKey);
      if (!row) {
        return new Response(JSON.stringify([]), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return new Response(
        JSON.stringify([{ payload: structuredClone(row.payload), version: row.version }]),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }

    if (init?.method === 'POST' && url.pathname === '/rest/v1/rpc/nexus_cas_state') {
      const body = JSON.parse(String(init.body || '{}')) as {
        p_store_key: string;
        p_expected_version: number;
        p_payload: unknown;
      };
      const existing = rows.get(body.p_store_key);
      if (body.p_expected_version === 0) {
        if (!existing) {
          rows.set(body.p_store_key, { payload: structuredClone(body.p_payload), version: 1 });
          return new Response(JSON.stringify({ ok: true, version: 1 }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          });
        }
        casConflicts++;
        return new Response(JSON.stringify({ ok: false, version: existing.version }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }

      if (existing && existing.version === body.p_expected_version) {
        const nextVersion = existing.version + 1;
        rows.set(body.p_store_key, {
          payload: structuredClone(body.p_payload),
          version: nextVersion,
        });
        return new Response(JSON.stringify({ ok: true, version: nextVersion }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }

      casConflicts++;
      return new Response(JSON.stringify({ ok: false, version: existing ? existing.version : 0 }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }

    return new Response(JSON.stringify({ message: 'not found' }), { status: 404 });
  };

  return {
    fetchImpl,
    rows,
    getCasConflicts: () => casConflicts,
  };
}

test('resolveSupabaseConfig validates HTTPS, credentials, and ignores VITE_* vars', () => {
  assert.deepEqual(
    resolveSupabaseConfig({
      SUPABASE_URL: 'https://proj-ref.supabase.co/',
      SUPABASE_SERVICE_ROLE_KEY: 'srv_secret',
    } as NodeJS.ProcessEnv),
    {
      url: 'https://proj-ref.supabase.co',
      serviceRoleKey: 'srv_secret',
    }
  );

  // Rejects HTTP
  assert.equal(
    resolveSupabaseConfig({
      SUPABASE_URL: 'http://proj-ref.supabase.co',
      SUPABASE_SERVICE_ROLE_KEY: 'srv_secret',
    } as NodeJS.ProcessEnv),
    null
  );

  // Rejects embedded credentials in URL
  assert.equal(
    resolveSupabaseConfig({
      SUPABASE_URL: 'https://user:pass@proj-ref.supabase.co',
      SUPABASE_SERVICE_ROLE_KEY: 'srv_secret',
    } as NodeJS.ProcessEnv),
    null
  );

  // Rejects missing key and never reads VITE_*
  assert.equal(
    resolveSupabaseConfig({
      VITE_SUPABASE_URL: 'https://proj-ref.supabase.co',
      VITE_SUPABASE_SERVICE_ROLE_KEY: 'srv_secret',
    } as NodeJS.ProcessEnv),
    null
  );
});

test('SupabaseStateAdapter rejects non-HTTPS URLs and invalid store keys', () => {
  assert.throws(
    () =>
      new SupabaseStateAdapter({
        url: 'http://example.supabase.co',
        serviceRoleKey: 'key',
        storeKey: 'token_ledger',
        storeName: 'TokenManager',
      }),
    /HTTPS/
  );
  assert.throws(
    () =>
      new SupabaseStateAdapter({
        url: 'https://example.supabase.co',
        serviceRoleKey: 'key',
        storeKey: 'bad/key!',
        storeName: 'TokenManager',
      }),
    /storeKey/
  );
});

test('createDefaultStateAdapter selects external Supabase when env vars exist, else ephemeral_tmp in serverless', () => {
  const supabaseAdapter = createDefaultStateAdapter({
    storeKey: 'token_ledger',
    localFileName: 'token-ledger.json',
    serverlessFileName: 'nexus-token-ledger.json',
    storeName: 'TokenManager',
    env: {
      NETLIFY: 'true',
      SUPABASE_URL: 'https://example.supabase.co',
      SUPABASE_SERVICE_ROLE_KEY: 'srv-key',
    } as NodeJS.ProcessEnv,
  });
  assert.equal(supabaseAdapter.mode, 'external');
  assert.equal(supabaseAdapter.crossInstanceSafe, true);
  assert.deepEqual(
    buildPersistenceStatus(supabaseAdapter.mode, 'TokenManager', supabaseAdapter.crossInstanceSafe),
    {
      mode: 'external',
      durable: true,
      crossInstanceSafe: true,
      warning: null,
    }
  );

  const fallbackAdapter = createDefaultStateAdapter({
    storeKey: 'token_ledger',
    localFileName: 'token-ledger.json',
    serverlessFileName: 'nexus-token-ledger.json',
    storeName: 'TokenManager',
    env: {
      NETLIFY: 'true',
    } as NodeJS.ProcessEnv,
  });
  assert.equal(fallbackAdapter.mode, 'ephemeral_tmp');
  assert.equal(fallbackAdapter.crossInstanceSafe, false);
});

test('Multi-instance TokenManager CAS race prevents overspending across separate serverless instances', async () => {
  const mock = createMockSupabaseServer();
  const makeAdapter = () =>
    new SupabaseStateAdapter<any>({
      url: 'https://example.supabase.co',
      serviceRoleKey: 'test-service-role-key',
      storeKey: 'token_ledger',
      storeName: 'TokenManager',
      fetchImpl: mock.fetchImpl,
      maxAttempts: 12,
    });

  const instanceA = new TokenManager({
    config: { dailyLimit: 1000, monthlyAllowance: 1000 },
    adapter: makeAdapter(),
  });
  const instanceB = new TokenManager({
    config: { dailyLimit: 1000, monthlyAllowance: 1000 },
    adapter: makeAdapter(),
  });

  // 4 concurrent 450-token reservations against a 1000-token cap across 2 separate instances
  const results = await Promise.all([
    instanceA.reserve({
      userId: 'user_1',
      requestId: 'req_1',
      endpoint: 'chat',
      model: 'gemini-4-hydrogen',
      estimatedTokens: 450,
    }),
    instanceB.reserve({
      userId: 'user_1',
      requestId: 'req_2',
      endpoint: 'chat',
      model: 'gemini-4-hydrogen',
      estimatedTokens: 450,
    }),
    instanceA.reserve({
      userId: 'user_1',
      requestId: 'req_3',
      endpoint: 'chat',
      model: 'gemini-4-hydrogen',
      estimatedTokens: 450,
    }),
    instanceB.reserve({
      userId: 'user_1',
      requestId: 'req_4',
      endpoint: 'chat',
      model: 'gemini-4-hydrogen',
      estimatedTokens: 450,
    }),
  ]);

  const approved = results.filter((r) => r.ok);
  const rejected = results.filter((r) => !r.ok);
  assert.equal(approved.length, 2);
  assert.equal(rejected.length, 2);
  for (const r of rejected) {
    assert.equal(r.code, 'TOKEN_LIMIT_EXCEEDED');
  }

  // Fresh cold-start instance sees exact committed reserved total (900)
  const coldInstance = new TokenManager({
    config: { dailyLimit: 1000, monthlyAllowance: 1000 },
    adapter: makeAdapter(),
  });
  const snap = await coldInstance.getUsageSnapshot('user_1');
  assert.equal(snap.reservedTokens, 900);
  assert.equal(snap.remainingDaily, 100);
  assert.ok(mock.getCasConflicts() > 0, 'Expected real CAS contention during parallel writes');
});

test('Multi-instance AgentApprovalStore CAS race allows single-use approval token consumption only once', async () => {
  const mock = createMockSupabaseServer();
  const makeAdapter = () =>
    new SupabaseStateAdapter<any>({
      url: 'https://example.supabase.co',
      serviceRoleKey: 'test-service-role-key',
      storeKey: 'agent_approvals',
      storeName: 'AgentApprovalStore',
      fetchImpl: mock.fetchImpl,
      maxAttempts: 12,
    });

  const instanceA = new AgentApprovalStore({ adapter: makeAdapter() });
  const instanceB = new AgentApprovalStore({ adapter: makeAdapter() });

  const plan = await instanceA.registerPlanRun({
    uid: 'user_1',
    goal: 'Research release notes',
    steps: [
      {
        id: 'step_1',
        title: 'Fetch official docs',
        description: 'Look up public release notes',
        tool: 'Web Search',
        requiresApproval: true,
      },
    ],
  });

  const granted = await instanceB.approveStep({
    uid: 'user_1',
    runId: plan.runId,
    stepId: 'step_1',
  });
  assert.equal(granted.ok, true);
  if (!granted.ok) return;

  // Two separate instances race to consume the exact same single-use approval token
  const [resA, resB] = await Promise.all([
    instanceA.authorizeAndConsumeStep({
      uid: 'user_1',
      runId: plan.runId,
      stepId: 'step_1',
      approvalId: granted.approvalId,
      goal: 'Research release notes',
      title: 'Fetch official docs',
      description: 'Look up public release notes',
      tool: 'Web Search',
    }),
    instanceB.authorizeAndConsumeStep({
      uid: 'user_1',
      runId: plan.runId,
      stepId: 'step_1',
      approvalId: granted.approvalId,
      goal: 'Research release notes',
      title: 'Fetch official docs',
      description: 'Look up public release notes',
      tool: 'Web Search',
    }),
  ]);

  const wins = [resA, resB].filter((r) => r.ok);
  const losses = [resA, resB].filter((r) => !r.ok);
  assert.equal(wins.length, 1);
  assert.equal(losses.length, 1);
  assert.equal(losses[0].code, 'APPROVAL_REUSED');
});

test('Multi-instance SecurityControlsStore preserves concurrent delta updates and enforces suspensions after refresh', async () => {
  const mock = createMockSupabaseServer();
  const makeAdapter = () =>
    new SupabaseStateAdapter<PersistedSecurityState>({
      url: 'https://example.supabase.co',
      serviceRoleKey: 'test-service-role-key',
      storeKey: 'security_controls',
      storeName: 'SecurityControlsStore',
      fetchImpl: mock.fetchImpl,
      maxAttempts: 12,
    });

  const instanceA = new SecurityControlsStore({ adapter: makeAdapter() });
  const instanceB = new SecurityControlsStore({ adapter: makeAdapter() });

  const nowMs = Date.now();
  await Promise.all([
    instanceA.setSuspendedAsync({
      actorUid: 'admin_1',
      actorEmail: 'nikeshreddy3001@gmail.com',
      targetUid: 'bad_user',
      targetEmail: 'bad@example.com',
      suspended: true,
      note: 'Policy violation',
      nowMs,
    }),
    instanceB.revokeUserSessionsAsync({
      actorUid: 'admin_1',
      actorEmail: 'nikeshreddy3001@gmail.com',
      targetUid: 'other_user',
      targetEmail: 'other@example.com',
      nowMs,
    }),
    instanceA.recordTokenResetAsync({
      actorUid: 'admin_1',
      actorEmail: 'nikeshreddy3001@gmail.com',
      targetUid: 'user_3',
      scope: 'daily',
      nowMs,
    }),
    instanceB.recordAgentApprovalEventAsync({
      actorUid: 'user_4',
      action: 'AGENT_APPROVAL_GRANTED',
      runId: 'run_1',
      stepId: 'step_1',
      tool: 'Web Search',
      details: 'Issued test approval',
      nowMs,
    }),
  ]);

  // Third cold-start instance refreshes and sees every single mutation and audit entry
  const instanceC = new SecurityControlsStore({ adapter: makeAdapter() });
  await instanceC.refreshFromAdapter();

  assert.equal(instanceC.isSuspended('bad_user'), true);
  assert.equal(instanceC.getSuspensionInfo('bad_user').note, 'Policy violation');
  assert.equal(
    instanceC.isTokenRevoked('other_user', Math.floor(nowMs / 1000) - 10, Math.floor(nowMs / 1000) - 10),
    true
  );
  assert.equal(instanceC.getAuditLogs(20).length, 4);
  const actions = new Set(instanceC.getAuditLogs(20).map((l) => l.action));
  assert.ok(actions.has('USER_SUSPENDED'));
  assert.ok(actions.has('SESSION_REVOKED'));
  assert.ok(actions.has('TOKENS_RESET'));
  assert.ok(actions.has('AGENT_APPROVAL_GRANTED'));
});

test('SupabaseStateAdapter redacts leaked JWTs and Bearer tokens from error responses', async () => {
  const leakingFetch: FetchLike = async () =>
    new Response(
      'upstream error Authorization: Bearer secret_token_123 eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature_xyz',
      { status: 500 }
    );
  const adapter = new SupabaseStateAdapter({
    url: 'https://example.supabase.co',
    serviceRoleKey: 'test-key',
    storeKey: 'token_ledger',
    storeName: 'TokenManager',
    fetchImpl: leakingFetch,
  });

  await assert.rejects(
    () => adapter.refresh(),
    (err: unknown) => {
      const msg = err instanceof Error ? err.message : String(err);
      assert.ok(msg.includes('HTTP 500'));
      assert.ok(msg.includes('Bearer [REDACTED]'));
      assert.ok(msg.includes('[REDACTED_JWT]'));
      assert.ok(!msg.includes('secret_token_123'));
      assert.ok(!msg.includes('signature_xyz'));
      return true;
    }
  );
});
