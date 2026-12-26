import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { type PersistedSecurityState, SecurityControlsStore } from './securityControls.ts';
import { InMemoryStateAdapter } from './stateAdapters.ts';

describe('SecurityControlsStore', () => {
  it('suspends a user, revokes pre-suspension tokens, and records immutable audit logs', () => {
    const store = new SecurityControlsStore({ filePath: null });
    const t0Ms = 1_700_000_000_000;
    const t0Sec = Math.floor(t0Ms / 1000);

    assert.equal(store.isSuspended('u-1'), false);
    assert.equal(store.isTokenRevoked('u-1', t0Sec - 10, t0Sec - 20), false);

    store.setSuspended({
      actorUid: 'super-1',
      actorEmail: 'nikeshreddy3001@gmail.com',
      targetUid: 'u-1',
      targetEmail: 'alice@example.com',
      suspended: true,
      note: 'Policy violation',
      nowMs: t0Ms,
    });

    assert.equal(store.isSuspended('u-1'), true);
    assert.equal(store.getSuspensionInfo('u-1').note, 'Policy violation');
    // Token signed before suspension is revoked even after token refresh updates iat
    assert.equal(store.isTokenRevoked('u-1', t0Sec + 300, t0Sec - 5), true);
    // Fresh login strictly after suspension clears revocation timestamp
    assert.equal(store.isTokenRevoked('u-1', t0Sec + 10, t0Sec + 10), false);

    store.setSuspended({
      actorUid: 'super-1',
      actorEmail: 'nikeshreddy3001@gmail.com',
      targetUid: 'u-1',
      targetEmail: 'alice@example.com',
      suspended: false,
      nowMs: t0Ms + 5000,
    });
    assert.equal(store.isSuspended('u-1'), false);

    const logs = store.getAuditLogs();
    assert.equal(logs.length, 2);
    assert.equal(logs[0].action, 'USER_RESTORED');
    assert.equal(logs[1].action, 'USER_SUSPENDED');
    assert.equal(logs[0].source, 'server');
  });

  it('revokes sessions independently and fails closed if timestamps are missing', () => {
    const store = new SecurityControlsStore({ filePath: null });
    const nowMs = 1_700_000_500_000;
    const nowSec = Math.floor(nowMs / 1000);

    store.revokeUserSessions({
      actorUid: 'super-1',
      actorEmail: 'nikeshreddy3001@gmail.com',
      targetUid: 'u-2',
      targetEmail: 'bob@example.com',
      nowMs,
    });

    assert.equal(store.isTokenRevoked('u-2', nowSec, nowSec), true);
    assert.equal(store.isTokenRevoked('u-2', null, null), true);
    assert.equal(store.isTokenRevoked('u-2', nowSec + 1, nowSec + 1), false);
    assert.equal(store.getAuditLogs()[0].action, 'SESSION_REVOKED');
  });

  it('updates and clamps public sign-up and maintenance config safely', () => {
    const store = new SecurityControlsStore({ filePath: null });
    const updated = store.updatePublicConfig({
      actorUid: 'super-1',
      actorEmail: 'nikeshreddy3001@gmail.com',
      signupsEnabled: false,
      maintenanceMode: true,
      maintenanceMessage: 'A'.repeat(400),
    });

    assert.equal(updated.config.signupsEnabled, false);
    assert.equal(updated.config.maintenanceMode, true);
    assert.equal(updated.config.maintenanceMessage.length, 300);
    assert.equal(store.getPublicConfig().signupsEnabled, false);
    assert.equal(store.getAuditLogs()[0].action, 'SETTINGS_UPDATED');
  });

  it('propagates suspensions, revocations, and agent approval audits across instances sharing an adapter', () => {
    const sharedAdapter = new InMemoryStateAdapter<PersistedSecurityState>({
      mode: 'external',
      crossInstanceSafe: true,
    });
    const instA = new SecurityControlsStore({ adapter: sharedAdapter });
    const instB = new SecurityControlsStore({ adapter: sharedAdapter });
    const t0Ms = 1_700_001_000_000;
    const t0Sec = Math.floor(t0Ms / 1000);

    instA.setSuspended({
      actorUid: 'super-1',
      actorEmail: 'nikeshreddy3001@gmail.com',
      targetUid: 'u-shared',
      targetEmail: 'shared@example.com',
      suspended: true,
      note: 'Cross-instance block',
      nowMs: t0Ms,
    });

    // Instance B immediately observes suspension and token revocation written by Instance A
    assert.equal(instB.isSuspended('u-shared'), true);
    assert.equal(instB.isTokenRevoked('u-shared', t0Sec - 1, t0Sec - 1), true);

    instB.recordAgentApprovalEvent({
      actorUid: 'u-agent',
      action: 'AGENT_APPROVAL_GRANTED',
      runId: 'run_123',
      stepId: 'step-1',
      tool: 'Web Search',
      details: 'Approved search step',
      nowMs: t0Ms + 1000,
    });

    const logsOnA = instA.getAuditLogs();
    assert.equal(logsOnA.length, 2);
    assert.equal(logsOnA[0].action, 'AGENT_APPROVAL_GRANTED');
    assert.equal(logsOnA[0].targetUid, 'run_123:step-1');
    assert.equal(instA.getSummary().persistence.crossInstanceSafe, true);
  });

  it('scrubs nvapi keys, Supabase secret keys, and JWT tokens from error logs', async () => {
    const { scrubLogMessage } = await import('./security.ts');
    const raw =
      'Auth failed nvapi-AbCdEf12345678901234 sb_secret_XyZ9876543210 eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ1MSJ9.abc123def456';
    const scrubbed = scrubLogMessage(raw);
    assert.doesNotMatch(scrubbed, /nvapi-AbCdEf/);
    assert.doesNotMatch(scrubbed, /sb_secret_XyZ/);
    assert.doesNotMatch(scrubbed, /eyJhbGciOiJSUzI1NiJ9/);
    assert.match(scrubbed, /\[REDACTED_KEY\]/);
    assert.match(scrubbed, /\[REDACTED_JWT\]/);
  });
});

