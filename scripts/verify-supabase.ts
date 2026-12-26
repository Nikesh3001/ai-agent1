import { resolveSupabaseConfig, SupabaseStateAdapter } from '../backend/supabaseStateAdapter.ts';
import { SupabaseRateLimitStore } from '../backend/rateLimiter.ts';

/**
 * Verifies a live production Supabase deployment for NEXUS AI:
 *   1. Server-side SUPABASE_URL (HTTPS) and SUPABASE_SERVICE_ROLE_KEY are set.
 *   2. public.nexus_security_state + public.nexus_cas_state RPC work concurrently.
 *   3. public.nexus_check_rate_limit RPC enforces shared quotas atomically.
 *   4. Optional: if SUPABASE_ANON_KEY is provided, confirms RLS blocks anonymous reads.
 *
 * Run:
 *   npm run verify:supabase
 */
async function main(): Promise<void> {
  const cfg = resolveSupabaseConfig(process.env);
  if (!cfg) {
    console.error('[FAIL] SUPABASE_URL (HTTPS) and SUPABASE_SERVICE_ROLE_KEY must be set.');
    process.exit(1);
  }
  console.log(`[OK] Loaded HTTPS Supabase target: ${cfg.url}`);

  const storeKey = '_healthcheck_cas';
  const instA = new SupabaseStateAdapter<{ runId: string; count: number }>({
    url: cfg.url,
    serviceRoleKey: cfg.serviceRoleKey,
    storeKey,
    storeName: 'VerifyA',
  });
  const instB = new SupabaseStateAdapter<{ runId: string; count: number }>({
    url: cfg.url,
    serviceRoleKey: cfg.serviceRoleKey,
    storeKey,
    storeName: 'VerifyB',
  });

  const conn = await instA.verifyConnectivity();
  if (!conn.ok) {
    console.error(`[FAIL] Schema/auth check failed: ${conn.error}`);
    process.exit(1);
  }
  console.log(`[OK] nexus_security_state reachable (current version=${conn.version}).`);

  const runId = `verify_${Date.now()}`;
  const startCount = (await instA.transact((cur) => ({
    next: { runId, count: (cur?.count ?? 0) + 1 },
    result: cur?.count ?? 0,
  }))) + 1;

  // Concurrent CAS race across two independent adapter instances
  await Promise.all([
    instA.transact((cur) => ({
      next: { runId, count: (cur?.count ?? 0) + 1 },
      result: undefined,
    })),
    instB.transact((cur) => ({
      next: { runId, count: (cur?.count ?? 0) + 1 },
      result: undefined,
    })),
  ]);
  await instA.refresh();
  const finalCount = instA.load()?.count ?? -1;
  if (finalCount !== startCount + 2) {
    console.error(`[FAIL] Expected count ${startCount + 2} after concurrent CAS writes, got ${finalCount}.`);
    process.exit(1);
  }
  console.log('[OK] Concurrent CAS writes succeeded with zero lost updates.');

  // Shared rate-limit RPC probe
  const rl = new SupabaseRateLimitStore({
    url: cfg.url,
    serviceRoleKey: cfg.serviceRoleKey,
    failClosed: true,
  });
  const rlBucket = `_healthcheck:${runId}`;
  const r1 = await rl.check(rlBucket, 1, 5_000);
  const r2 = await rl.check(rlBucket, 1, 5_000);
  if (!r1.allowed || r1.backend !== 'supabase' || r2.allowed) {
    console.error(`[FAIL] Unexpected rate-limit RPC behavior: r1=${JSON.stringify(r1)} r2=${JSON.stringify(r2)}`);
    process.exit(1);
  }
  console.log('[OK] nexus_check_rate_limit RPC enforced shared limit atomically.');

  // Optional anonymous-key RLS denial check
  const anonKey = (process.env.SUPABASE_ANON_KEY || '').trim();
  if (anonKey) {
    const anonRes = await fetch(
      `${cfg.url}/rest/v1/nexus_security_state?select=store_key&limit=1`,
      {
        method: 'GET',
        headers: { apikey: anonKey, Authorization: `Bearer ${anonKey}` },
      }
    );
    if (anonRes.status === 200) {
      const rows = await anonRes.json();
      if (Array.isArray(rows) && rows.length > 0) {
        console.error('[FAIL] RLS breach: anon key read rows from nexus_security_state!');
        process.exit(1);
      }
    }
    console.log(`[OK] Anonymous access denied/empty (HTTP ${anonRes.status}).`);
  }

  console.log('[PASS] Live Supabase security state & rate-limiting verification complete.');
}

main().catch((err) => {
  console.error('[FAIL] Verification error:', err instanceof Error ? err.message : String(err));
  process.exit(1);
});
