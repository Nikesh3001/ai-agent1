import assert from 'node:assert/strict';
import test from 'node:test';
import {
  createDefaultRateLimitStore,
  InMemoryRateLimitStore,
  SupabaseRateLimitStore,
  type FetchLike,
} from './rateLimiter.ts';

test('InMemoryRateLimitStore enforces per-key quota and bounds map capacity', async () => {
  const store = new InMemoryRateLimitStore(64);
  const r1 = await store.check('/api/chat:u1', 2, 60_000);
  const r2 = await store.check('/api/chat:u1', 2, 60_000);
  const r3 = await store.check('/api/chat:u1', 2, 60_000);
  assert.equal(r1.allowed, true);
  assert.equal(r1.remaining, 1);
  assert.equal(r2.allowed, true);
  assert.equal(r2.remaining, 0);
  assert.equal(r3.allowed, false);
  assert.ok(r3.retryAfterSec >= 1);

  // Fill beyond maxKeys without crashing
  for (let i = 0; i < 80; i++) {
    const res = await store.check(`/api/chat:ip_${i}`, 2, 60_000);
    assert.equal(res.allowed, true);
  }
});

test('SupabaseRateLimitStore shares counts across multiple server instances', async () => {
  const counts = new Map<string, number>();
  const mockFetch: FetchLike = async (_input, init) => {
    const body = JSON.parse(String(init?.body || '{}')) as {
      p_bucket_key: string;
      p_max_requests: number;
    };
    const next = (counts.get(body.p_bucket_key) ?? 0) + 1;
    counts.set(body.p_bucket_key, next);
    const allowed = next <= body.p_max_requests;
    return new Response(
      JSON.stringify({
        allowed,
        remaining: allowed ? body.p_max_requests - next : 0,
        retry_after_sec: allowed ? 0 : 12,
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } }
    );
  };

  const instA = new SupabaseRateLimitStore({
    url: 'https://example.supabase.co',
    serviceRoleKey: 'srv-key',
    fetchImpl: mockFetch,
  });
  const instB = new SupabaseRateLimitStore({
    url: 'https://example.supabase.co',
    serviceRoleKey: 'srv-key',
    fetchImpl: mockFetch,
  });

  // 3 requests split across two separate instances against a shared limit of 2
  const a1 = await instA.check('/api/chat:uid:alice', 2, 60_000);
  const b1 = await instB.check('/api/chat:uid:alice', 2, 60_000);
  const a2 = await instA.check('/api/chat:uid:alice', 2, 60_000);

  assert.equal(a1.allowed, true);
  assert.equal(a1.backend, 'supabase');
  assert.equal(b1.allowed, true);
  assert.equal(b1.remaining, 0);
  assert.equal(a2.allowed, false);
  assert.equal(a2.retryAfterSec, 12);
});

test('SupabaseRateLimitStore supports fallback_local and failClosed modes during outages', async () => {
  const downFetch: FetchLike = async () => new Response('down', { status: 503 });

  const fallbackStore = new SupabaseRateLimitStore({
    url: 'https://example.supabase.co',
    serviceRoleKey: 'srv-key',
    fetchImpl: downFetch,
    failClosed: false,
  });
  const fbRes = await fallbackStore.check('/api/chat:u1', 5, 60_000);
  assert.equal(fbRes.allowed, true);
  assert.equal(fbRes.backend, 'memory_fallback');

  const closedStore = new SupabaseRateLimitStore({
    url: 'https://example.supabase.co',
    serviceRoleKey: 'srv-key',
    fetchImpl: downFetch,
    failClosed: true,
  });
  const closedRes = await closedStore.check('/api/chat:u1', 5, 60_000);
  assert.equal(closedRes.allowed, false);
  assert.equal(closedRes.backend, 'supabase');
});

test('createDefaultRateLimitStore selects Supabase when configured and memory otherwise', () => {
  assert.equal(
    createDefaultRateLimitStore({
      SUPABASE_URL: 'https://example.supabase.co',
      SUPABASE_SERVICE_ROLE_KEY: 'srv-key',
    } as NodeJS.ProcessEnv).mode,
    'supabase'
  );
  assert.equal(createDefaultRateLimitStore({} as NodeJS.ProcessEnv).mode, 'memory');
});
