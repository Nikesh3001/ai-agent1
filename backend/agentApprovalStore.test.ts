import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { AgentApprovalStore } from './agentApprovalStore.ts';
import { InMemoryStateAdapter } from './stateAdapters.ts';

describe('AgentApprovalStore', () => {
  it('blocks direct execution of external-search tools without a server approval token', async () => {
    const store = new AgentApprovalStore({ filePath: null });
    const res = await store.authorizeAndConsumeStep({
      uid: 'user-1',
      goal: 'Research latest Kubernetes CVEs',
      title: 'Search public advisories',
      description: 'Look up recent CVEs.',
      tool: 'Web Search',
    });

    assert.equal(res.ok, false);
    if (!res.ok) {
      assert.equal(res.code, 'APPROVAL_REQUIRED');
    }
  });

  it('blocks steps marked requiresApproval by server plan even for internal tools', async () => {
    const store = new AgentApprovalStore({ filePath: null });
    const plan = await store.registerPlanRun({
      uid: 'user-1',
      goal: 'Audit production config',
      steps: [
        {
          title: 'Analyze sensitive settings',
          description: 'Review deployment flags.',
          tool: 'Code Analysis',
          requiresApproval: true,
        },
      ],
    });

    const bypass = await store.authorizeAndConsumeStep({
      uid: 'user-1',
      runId: plan.runId,
      stepId: plan.steps[0].id,
      goal: 'Audit production config',
      title: 'Analyze sensitive settings',
      description: 'Review deployment flags.',
      tool: 'Code Analysis',
    });
    assert.equal(bypass.ok, false);
    if (!bypass.ok) assert.equal(bypass.code, 'APPROVAL_REQUIRED');
  });

  it('allows single-use approval bound strictly to (uid, runId, stepId, tool, paramsHash)', async () => {
    const store = new AgentApprovalStore({ filePath: null });
    const t0 = 1_700_000_000_000;
    const plan = await store.registerPlanRun({
      uid: 'user-alice',
      goal: 'Compare React and Vue',
      steps: [
        {
          title: 'Search ecosystem metrics',
          description: 'Gather public stats.',
          tool: 'Web Search',
          requiresApproval: true,
        },
      ],
      nowMs: t0,
    });

    const approved = await store.approveStep({
      uid: 'user-alice',
      runId: plan.runId,
      stepId: plan.steps[0].id,
      nowMs: t0 + 1_000,
      approvalTtlMs: 60_000,
    });
    assert.equal(approved.ok, true);
    if (!approved.ok) return;

    // Cross-user reuse rejected
    const wrongUser = await store.authorizeAndConsumeStep({
      uid: 'user-bob',
      runId: plan.runId,
      stepId: plan.steps[0].id,
      approvalId: approved.approvalId,
      goal: 'Compare React and Vue',
      title: 'Search ecosystem metrics',
      description: 'Gather public stats.',
      tool: 'Web Search',
      nowMs: t0 + 2_000,
    });
    assert.equal(wrongUser.ok, false);
    if (!wrongUser.ok) assert.equal(wrongUser.code, 'APPROVAL_FORBIDDEN');

    // Parameter tampering rejected (modified description)
    const tampered = await store.authorizeAndConsumeStep({
      uid: 'user-alice',
      runId: plan.runId,
      stepId: plan.steps[0].id,
      approvalId: approved.approvalId,
      goal: 'Compare React and Vue',
      title: 'Search ecosystem metrics',
      description: 'INJECTED EVIL DESCRIPTION',
      tool: 'Web Search',
      nowMs: t0 + 2_000,
    });
    assert.equal(tampered.ok, false);
    if (!tampered.ok) assert.equal(tampered.code, 'APPROVAL_PARAMS_MISMATCH');

    // Valid execution succeeds and consumes token
    const valid = await store.authorizeAndConsumeStep({
      uid: 'user-alice',
      runId: plan.runId,
      stepId: plan.steps[0].id,
      approvalId: approved.approvalId,
      goal: 'Compare React and Vue',
      title: 'Search ecosystem metrics',
      description: 'Gather public stats.',
      tool: 'Web Search',
      nowMs: t0 + 3_000,
    });
    assert.equal(valid.ok, true);
    if (valid.ok) {
      assert.equal(valid.approvalRequired, true);
      assert.equal(valid.approvalConsumed, true);
    }

    // Double-use replay rejected
    const replay = await store.authorizeAndConsumeStep({
      uid: 'user-alice',
      runId: plan.runId,
      stepId: plan.steps[0].id,
      approvalId: approved.approvalId,
      goal: 'Compare React and Vue',
      title: 'Search ecosystem metrics',
      description: 'Gather public stats.',
      tool: 'Web Search',
      nowMs: t0 + 4_000,
    });
    assert.equal(replay.ok, false);
    if (!replay.ok) assert.equal(replay.code, 'APPROVAL_REUSED');
  });

  it('rejects expired approval tokens and forged approval IDs', async () => {
    const store = new AgentApprovalStore({ filePath: null });
    const t0 = 1_700_000_000_000;
    const plan = await store.registerPlanRun({
      uid: 'user-1',
      goal: 'Research WebAssembly',
      steps: [
        {
          title: 'Deep read specs',
          description: 'Review W3C specs.',
          tool: 'Deep Research',
          requiresApproval: true,
        },
      ],
      nowMs: t0,
    });

    const forged = await store.authorizeAndConsumeStep({
      uid: 'user-1',
      runId: plan.runId,
      stepId: plan.steps[0].id,
      approvalId: 'apr_forged_token_12345',
      goal: 'Research WebAssembly',
      title: 'Deep read specs',
      description: 'Review W3C specs.',
      tool: 'Deep Research',
      nowMs: t0 + 1_000,
    });
    assert.equal(forged.ok, false);
    if (!forged.ok) assert.equal(forged.code, 'APPROVAL_INVALID');

    const approved = await store.approveStep({
      uid: 'user-1',
      runId: plan.runId,
      stepId: plan.steps[0].id,
      nowMs: t0 + 1_000,
      approvalTtlMs: 5_000,
    });
    assert.equal(approved.ok, true);
    if (!approved.ok) return;

    const expired = await store.authorizeAndConsumeStep({
      uid: 'user-1',
      runId: plan.runId,
      stepId: plan.steps[0].id,
      approvalId: approved.approvalId,
      goal: 'Research WebAssembly',
      title: 'Deep read specs',
      description: 'Review W3C specs.',
      tool: 'Deep Research',
      nowMs: t0 + 10_000,
    });
    assert.equal(expired.ok, false);
    if (!expired.ok) assert.equal(expired.code, 'APPROVAL_EXPIRED');
  });

  it('prevents cross-user approval issuance and persists hashed approvals across instances', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-apr-test-'));
    const filePath = path.join(tmpDir, 'approvals.json');
    try {
      const store1 = new AgentApprovalStore({ filePath });
      const plan = await store1.registerPlanRun({
        uid: 'owner-1',
        goal: 'Verify benchmark numbers',
        steps: [
          {
            title: 'Verify citations',
            description: 'Cross-check published data.',
            tool: 'Verification',
            requiresApproval: true,
          },
        ],
      });

      const stolen = await store1.approveStep({
        uid: 'attacker-2',
        runId: plan.runId,
        stepId: plan.steps[0].id,
      });
      assert.equal(stolen.ok, false);
      if (!stolen.ok) assert.equal(stolen.code, 'APPROVAL_FORBIDDEN');

      const approved = await store1.approveStep({
        uid: 'owner-1',
        runId: plan.runId,
        stepId: plan.steps[0].id,
      });
      assert.equal(approved.ok, true);
      if (!approved.ok) return;

      // Ensure raw approvalId token is NOT stored in plaintext on disk
      const rawDisk = fs.readFileSync(filePath, 'utf8');
      assert.ok(!rawDisk.includes(approved.approvalId));

      // Second instance reading same persistence store can verify and consume once
      const store2 = new AgentApprovalStore({ filePath });
      const ok = await store2.authorizeAndConsumeStep({
        uid: 'owner-1',
        runId: plan.runId,
        stepId: plan.steps[0].id,
        approvalId: approved.approvalId,
        goal: 'Verify benchmark numbers',
        title: 'Verify citations',
        description: 'Cross-check published data.',
        tool: 'Verification',
      });
      assert.equal(ok.ok, true);

      const replay = await store1.authorizeAndConsumeStep({
        uid: 'owner-1',
        runId: plan.runId,
        stepId: plan.steps[0].id,
        approvalId: approved.approvalId,
        goal: 'Verify benchmark numbers',
        title: 'Verify citations',
        description: 'Cross-check published data.',
        tool: 'Verification',
      });
      assert.equal(replay.ok, false);
      if (!replay.ok) assert.equal(replay.code, 'APPROVAL_REUSED');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('prevents double consumption across two instances sharing an external adapter', async () => {
    const sharedAdapter = new InMemoryStateAdapter<any>({
      mode: 'external',
      crossInstanceSafe: true,
    });
    const instA = new AgentApprovalStore({ adapter: sharedAdapter });
    const instB = new AgentApprovalStore({ adapter: sharedAdapter });

    const plan = await instA.registerPlanRun({
      uid: 'u-shared',
      goal: 'Search docs',
      steps: [
        { title: 'Lookup API', description: 'Check docs.', tool: 'Web Search', requiresApproval: true },
      ],
    });
    const apr = await instB.approveStep({
      uid: 'u-shared',
      runId: plan.runId,
      stepId: plan.steps[0].id,
    });
    assert.equal(apr.ok, true);
    if (!apr.ok) return;

    const [r1, r2] = await Promise.all([
      instA.authorizeAndConsumeStep({
        uid: 'u-shared',
        runId: plan.runId,
        stepId: plan.steps[0].id,
        approvalId: apr.approvalId,
        goal: 'Search docs',
        title: 'Lookup API',
        description: 'Check docs.',
        tool: 'Web Search',
      }),
      instB.authorizeAndConsumeStep({
        uid: 'u-shared',
        runId: plan.runId,
        stepId: plan.steps[0].id,
        approvalId: apr.approvalId,
        goal: 'Search docs',
        title: 'Lookup API',
        description: 'Check docs.',
        tool: 'Web Search',
      }),
    ]);

    const okCount = [r1, r2].filter((r) => r.ok).length;
    assert.equal(okCount, 1);
  });
});
