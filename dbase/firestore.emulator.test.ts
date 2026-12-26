import assert from 'node:assert/strict';
import { describe, it, beforeEach } from 'node:test';

/**
 * Real Firebase Local Emulator Suite test for firestore.rules.
 *
 * Uses the Firestore Emulator REST API directly so it requires zero extra npm packages.
 * Execute in any environment with Java 17+ and firebase-tools:
 *   npm run test:emulator
 * (i.e. firebase emulators:exec --only firestore "tsx --test dbase/firestore.emulator.test.ts")
 */
const EMULATOR_HOST = process.env.FIRESTORE_EMULATOR_HOST || '127.0.0.1:8080';
const PROJECT_ID = process.env.GCLOUD_PROJECT || 'demo-nexus-security';
const BASE_URL = `http://${EMULATOR_HOST}/v1/projects/${PROJECT_ID}/databases/(default)/documents`;
const COMMIT_URL = `http://${EMULATOR_HOST}/v1/projects/${PROJECT_ID}/databases/(default)/documents:commit`;
const CLEAR_URL = `http://${EMULATOR_HOST}/emulator/v1/projects/${PROJECT_ID}/databases/(default)/documents`;

function makeUnsignedJwt(claims: {
  sub: string;
  email: string;
  email_verified?: boolean;
}): string {
  const b64url = (obj: unknown) =>
    Buffer.from(JSON.stringify(obj), 'utf8')
      .toString('base64')
      .replace(/=+$/g, '')
      .replace(/\+/g, '-')
      .replace(/\//g, '_');
  const nowSec = Math.floor(Date.now() / 1000);
  const header = b64url({ alg: 'none', typ: 'JWT' });
  const payload = b64url({
    iss: `https://securetoken.google.com/${PROJECT_ID}`,
    aud: PROJECT_ID,
    user_id: claims.sub,
    sub: claims.sub,
    email: claims.email,
    email_verified: claims.email_verified ?? true,
    iat: nowSec,
    exp: nowSec + 3600,
    firebase: { sign_in_provider: 'password' },
  });
  return `${header}.${payload}.`;
}

async function req(
  url: string,
  options: { method?: string; token?: string; body?: unknown } = {}
): Promise<Response> {
  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  if (options.token) {
    headers.Authorization = `Bearer ${options.token}`;
  }
  return fetch(url, {
    method: options.method ?? 'GET',
    headers,
    ...(options.body !== undefined ? { body: JSON.stringify(options.body) } : {}),
  });
}

async function clearDb(): Promise<void> {
  const res = await fetch(CLEAR_URL, { method: 'DELETE' });
  assert.equal(res.ok, true, `Failed to clear emulator database (HTTP ${res.status})`);
}

async function seedAdminOwner(uid: string, email: string): Promise<void> {
  const res = await fetch(`${BASE_URL}/user_directory/${uid}`, {
    method: 'PATCH',
    headers: {
      Authorization: 'Bearer owner',
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      fields: {
        uid: { stringValue: uid },
        email: { stringValue: email },
        displayName: { stringValue: 'Seeded User' },
        emailVerified: { booleanValue: true },
        providerId: { stringValue: 'password' },
        role: { stringValue: 'user' },
      },
    }),
  });
  assert.equal(res.ok, true, `Failed to seed user_directory/${uid}`);
}

const aliceToken = makeUnsignedJwt({ sub: 'alice_uid', email: 'alice@example.com', email_verified: true });
const bobToken = makeUnsignedJwt({ sub: 'bob_uid', email: 'bob@example.com', email_verified: true });
const unverifiedToken = makeUnsignedJwt({
  sub: 'unverified_uid',
  email: 'new@example.com',
  email_verified: false,
});
const superAdminToken = makeUnsignedJwt({
  sub: 'super_uid',
  email: 'nikeshreddy3001@gmail.com',
  email_verified: true,
});

describe('firestore.rules live emulator enforcement', () => {
  beforeEach(async () => {
    await clearDb();
  });

  it('denies unauthenticated reads and cross-user memory reads', async () => {
    const unauth = await req(`${BASE_URL}/users/alice_uid`);
    assert.equal(unauth.status, 403);

    const crossRead = await req(`${BASE_URL}/users/alice_uid/memories/mem_1`, {
      token: bobToken,
    });
    assert.equal(crossRead.status, 403);
  });

  it('denies writes from unverified email accounts', async () => {
    const res = await req(`${BASE_URL}/users/unverified_uid/memories/mem_1`, {
      method: 'PATCH',
      token: unverifiedToken,
      body: {
        fields: {
          ownerId: { stringValue: 'unverified_uid' },
          title: { stringValue: 'Note' },
          content: { stringValue: 'Hello' },
        },
      },
    });
    assert.equal(res.status, 403);
  });

  it('denies standalone forged admin audit logs even for super admin', async () => {
    const forged = await req(`${BASE_URL}/admin_audit_logs/log_forged_1`, {
      method: 'PATCH',
      token: superAdminToken,
      body: {
        fields: {
          actorUid: { stringValue: 'super_uid' },
          actorEmail: { stringValue: 'nikeshreddy3001@gmail.com' },
          action: { stringValue: 'USER_SUSPENDED' },
          targetUid: { stringValue: 'alice_uid' },
          targetEmail: { stringValue: 'alice@example.com' },
          details: { stringValue: 'forged standalone entry' },
        },
      },
    });
    assert.equal(forged.status, 403);
  });

  it('allows atomic writeBatch suspending a user and creating matching audit log', async () => {
    await seedAdminOwner('alice_uid', 'alice@example.com');
    const docPrefix = `projects/${PROJECT_ID}/databases/(default)/documents`;
    const batchRes = await req(COMMIT_URL, {
      method: 'POST',
      token: superAdminToken,
      body: {
        writes: [
          {
            update: {
              name: `${docPrefix}/admin_user_controls/alice_uid`,
              fields: {
                uid: { stringValue: 'alice_uid' },
                suspended: { booleanValue: true },
                note: { stringValue: 'Policy review' },
                updatedBy: { stringValue: 'nikeshreddy3001@gmail.com' },
              },
            },
            updateTransforms: [
              { fieldPath: 'updatedAt', setToServerValue: 'REQUEST_TIME' },
            ],
          },
          {
            update: {
              name: `${docPrefix}/admin_audit_logs/log_atomic_1`,
              fields: {
                actorUid: { stringValue: 'super_uid' },
                actorEmail: { stringValue: 'nikeshreddy3001@gmail.com' },
                action: { stringValue: 'USER_SUSPENDED' },
                targetUid: { stringValue: 'alice_uid' },
                targetEmail: { stringValue: 'alice@example.com' },
                details: { stringValue: 'Suspended in atomic batch' },
              },
            },
            updateTransforms: [
              { fieldPath: 'createdAt', setToServerValue: 'REQUEST_TIME' },
            ],
          },
        ],
      },
    });
    assert.equal(batchRes.status, 200);

    // Audit logs must be immutable (update/delete denied)
    const delAudit = await req(`${BASE_URL}/admin_audit_logs/log_atomic_1`, {
      method: 'DELETE',
      token: superAdminToken,
    });
    assert.equal(delAudit.status, 403);
  });

  it('denies client writes to read-only token usage ledgers and orphaned messages', async () => {
    const usageWrite = await req(`${BASE_URL}/users/alice_uid/usage/current`, {
      method: 'PATCH',
      token: aliceToken,
      body: { fields: { totalTokens: { integerValue: '0' } } },
    });
    assert.equal(usageWrite.status, 403);

    const orphanMsg = await req(
      `${BASE_URL}/users/alice_uid/conversations/missing_conv/messages/msg_1`,
      {
        method: 'PATCH',
        token: aliceToken,
        body: {
          fields: {
            ownerId: { stringValue: 'alice_uid' },
            role: { stringValue: 'user' },
            content: { stringValue: 'Orphan' },
          },
        },
      }
    );
    assert.equal(orphanMsg.status, 403);
  });

  it('denies oversized memory content and client-forged timestamps', async () => {
    const docPrefix = `projects/${PROJECT_ID}/databases/(default)/documents`;
    const oversized = await req(COMMIT_URL, {
      method: 'POST',
      token: aliceToken,
      body: {
        writes: [
          {
            update: {
              name: `${docPrefix}/users/alice_uid/memories/mem_big`,
              fields: {
                ownerId: { stringValue: 'alice_uid' },
                title: { stringValue: 'Too big' },
                content: { stringValue: 'A'.repeat(4001) },
              },
            },
            updateTransforms: [
              { fieldPath: 'createdAt', setToServerValue: 'REQUEST_TIME' },
              { fieldPath: 'updatedAt', setToServerValue: 'REQUEST_TIME' },
            ],
          },
        ],
      },
    });
    assert.equal(oversized.status, 403);

    const forgedTs = await req(`${BASE_URL}/users/alice_uid/memories/mem_ts`, {
      method: 'PATCH',
      token: aliceToken,
      body: {
        fields: {
          ownerId: { stringValue: 'alice_uid' },
          title: { stringValue: 'Forged' },
          content: { stringValue: 'Valid content' },
          createdAt: { timestampValue: '2020-01-01T00:00:00Z' },
          updatedAt: { timestampValue: '2020-01-01T00:00:00Z' },
        },
      },
    });
    assert.equal(forgedTs.status, 403);
  });

  it('enforces root global catch-all deny on unknown collections', async () => {
    const res = await req(`${BASE_URL}/unlisted_collection/doc_1`, {
      token: superAdminToken,
    });
    assert.equal(res.status, 403);
  });
});
