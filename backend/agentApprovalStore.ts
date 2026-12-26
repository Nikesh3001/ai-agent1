import crypto from 'crypto';
import {
  toolAllowsExternalSearch,
  type AllowedAgentTool,
} from '../frontend/utils/securityPipeline.ts';
import {
  type AtomicStateAdapter,
  buildPersistenceStatus,
  InMemoryStateAdapter,
  JsonFileStateAdapter,
  type PersistenceStatus,
  resolveDefaultStatePath,
  warnIfEphemeralServerless,
} from './stateAdapters.ts';

export interface AgentPlanStepInput {
  id?: string;
  title: string;
  description: string;
  tool: AllowedAgentTool;
  requiresApproval: boolean;
}

export interface StoredAgentPlanStep {
  stepId: string;
  title: string;
  description: string;
  tool: AllowedAgentTool;
  requiresApproval: boolean;
  paramsHash: string;
  approvedAtMs: number | null;
  consumedAtMs: number | null;
}

export interface StoredAgentRun {
  runId: string;
  uid: string;
  createdAtMs: number;
  expiresAtMs: number;
  steps: Record<string, StoredAgentPlanStep>;
}

export interface StoredAgentApproval {
  tokenHash: string;
  uid: string;
  runId: string;
  stepId: string;
  tool: AllowedAgentTool;
  paramsHash: string;
  createdAtMs: number;
  expiresAtMs: number;
  consumedAtMs: number | null;
}

interface PersistedAgentApprovalState {
  version: 1;
  runs: Record<string, StoredAgentRun>;
  approvals: Record<string, StoredAgentApproval>;
}

export type ApprovalRejectionCode =
  | 'APPROVAL_REQUIRED'
  | 'APPROVAL_RUN_NOT_FOUND'
  | 'APPROVAL_STEP_NOT_FOUND'
  | 'APPROVAL_INVALID'
  | 'APPROVAL_FORBIDDEN'
  | 'APPROVAL_EXPIRED'
  | 'APPROVAL_REUSED'
  | 'APPROVAL_PARAMS_MISMATCH';

export type AuthorizeStepResult =
  | {
      ok: true;
      approvalRequired: boolean;
      approvalConsumed: boolean;
      paramsHash: string;
      runId: string | null;
      stepId: string | null;
      tool: AllowedAgentTool;
    }
  | {
      ok: false;
      code: ApprovalRejectionCode;
      message: string;
      paramsHash: string;
      runId: string | null;
      stepId: string | null;
      tool: AllowedAgentTool;
    };

export type ApproveStepResult =
  | {
      ok: true;
      approvalId: string;
      runId: string;
      stepId: string;
      tool: AllowedAgentTool;
      paramsHash: string;
      expiresAtMs: number;
    }
  | {
      ok: false;
      code: ApprovalRejectionCode;
      message: string;
    };

const DEFAULT_RUN_TTL_MS = 2 * 60 * 60_000; // 2 hours
const DEFAULT_APPROVAL_TTL_MS = 15 * 60_000; // 15 minutes
const MAX_STORED_RUNS = 200;
const MAX_STORED_APPROVALS = 500;

function hashToken(rawToken: string): string {
  return crypto.createHash('sha256').update(rawToken, 'utf8').digest('hex');
}

function timingSafeHexEqual(a: string, b: string): boolean {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  try {
    return crypto.timingSafeEqual(Buffer.from(a, 'hex'), Buffer.from(b, 'hex'));
  } catch {
    return false;
  }
}

export function computeAgentStepParamsHash(params: {
  goal: string;
  title: string;
  description: string;
  tool: AllowedAgentTool;
}): string {
  const canonical = JSON.stringify([
    params.goal.trim(),
    params.title.trim(),
    params.description.trim(),
    params.tool,
  ]);
  return crypto.createHash('sha256').update(canonical, 'utf8').digest('hex');
}

function createEmptyState(): PersistedAgentApprovalState {
  return { version: 1, runs: {}, approvals: {} };
}

function pruneExpiredState(state: PersistedAgentApprovalState, nowMs: number): PersistedAgentApprovalState {
  const runsEntries = Object.entries(state.runs || {})
    .filter(([, run]) => run && typeof run.expiresAtMs === 'number' && run.expiresAtMs > nowMs)
    .sort((a, b) => b[1].createdAtMs - a[1].createdAtMs)
    .slice(0, MAX_STORED_RUNS);

  const approvalsEntries = Object.entries(state.approvals || {})
    .filter(([, apr]) => {
      if (!apr || typeof apr.expiresAtMs !== 'number') return false;
      // Keep recently consumed tokens briefly so replay attempts produce clear APPROVAL_REUSED errors
      if (apr.consumedAtMs !== null) {
        return nowMs - apr.consumedAtMs < DEFAULT_RUN_TTL_MS;
      }
      return apr.expiresAtMs + DEFAULT_RUN_TTL_MS > nowMs;
    })
    .sort((a, b) => b[1].createdAtMs - a[1].createdAtMs)
    .slice(0, MAX_STORED_APPROVALS);

  return {
    version: 1,
    runs: Object.fromEntries(runsEntries),
    approvals: Object.fromEntries(approvalsEntries),
  };
}

/**
 * Server-authoritative store for Agent execution plans and single-use cryptographic approvals.
 * Never trusts client-supplied `approved: true` or `requiresApproval: false` booleans.
 */
export class AgentApprovalStore {
  private readonly adapter: AtomicStateAdapter<PersistedAgentApprovalState>;
  private readonly persistenceStatus: PersistenceStatus;

  constructor(options?: {
    adapter?: AtomicStateAdapter<PersistedAgentApprovalState>;
    filePath?: string | null;
  }) {
    if (options?.adapter) {
      this.adapter = options.adapter;
    } else if (options?.filePath === null) {
      this.adapter = new InMemoryStateAdapter<PersistedAgentApprovalState>({
        initial: createEmptyState(),
      });
    } else if (typeof options?.filePath === 'string') {
      this.adapter = new JsonFileStateAdapter<PersistedAgentApprovalState>({
        filePath: options.filePath,
        isEphemeralTmp: false,
        storeName: 'AgentApprovalStore',
      });
    } else {
      const def = resolveDefaultStatePath('agent-approvals.json', 'nexus-agent-approvals.json');
      this.adapter = new JsonFileStateAdapter<PersistedAgentApprovalState>({
        filePath: def.filePath,
        isEphemeralTmp: def.isEphemeralTmp,
        storeName: 'AgentApprovalStore',
      });
    }

    this.persistenceStatus = buildPersistenceStatus(
      this.adapter.mode,
      'AgentApprovalStore',
      this.adapter.crossInstanceSafe
    );
    warnIfEphemeralServerless(this.persistenceStatus, 'AgentApprovalStore');
  }

  public getPersistenceStatus(): PersistenceStatus {
    return { ...this.persistenceStatus };
  }

  public async registerPlanRun(params: {
    uid: string;
    goal: string;
    steps: AgentPlanStepInput[];
    nowMs?: number;
    runTtlMs?: number;
  }): Promise<{
    runId: string;
    steps: Array<AgentPlanStepInput & { id: string }>;
    expiresAtMs: number;
  }> {
    const nowMs = params.nowMs ?? Date.now();
    const ttlMs = params.runTtlMs ?? DEFAULT_RUN_TTL_MS;
    const runId = `run_${crypto.randomBytes(12).toString('hex')}`;
    const expiresAtMs = nowMs + ttlMs;

    const stepsWithIds = params.steps.map((s, idx) => ({
      id: typeof s.id === 'string' && s.id.trim() ? s.id.trim() : `step-${idx + 1}`,
      title: s.title,
      description: s.description,
      tool: s.tool,
      requiresApproval: Boolean(s.requiresApproval) || toolAllowsExternalSearch(s.tool),
    }));

    const storedSteps: Record<string, StoredAgentPlanStep> = {};
    for (const s of stepsWithIds) {
      storedSteps[s.id] = {
        stepId: s.id,
        title: s.title,
        description: s.description,
        tool: s.tool,
        requiresApproval: s.requiresApproval,
        paramsHash: computeAgentStepParamsHash({
          goal: params.goal,
          title: s.title,
          description: s.description,
          tool: s.tool,
        }),
        approvedAtMs: null,
        consumedAtMs: null,
      };
    }

    await this.adapter.transact((current) => {
      const state = pruneExpiredState(current ?? createEmptyState(), nowMs);
      state.runs[runId] = {
        runId,
        uid: params.uid,
        createdAtMs: nowMs,
        expiresAtMs,
        steps: storedSteps,
      };
      return { next: state, result: undefined };
    });

    return { runId, steps: stepsWithIds, expiresAtMs };
  }

  public async approveStep(params: {
    uid: string;
    runId: string;
    stepId: string;
    nowMs?: number;
    approvalTtlMs?: number;
  }): Promise<ApproveStepResult> {
    const nowMs = params.nowMs ?? Date.now();
    const approvalTtlMs = params.approvalTtlMs ?? DEFAULT_APPROVAL_TTL_MS;
    const rawApprovalId = `apr_${crypto.randomBytes(24).toString('base64url')}`;
    const tokenHash = hashToken(rawApprovalId);

    return this.adapter.transact<ApproveStepResult>((current) => {
      const state = pruneExpiredState(current ?? createEmptyState(), nowMs);
      const run = state.runs[params.runId];
      if (!run) {
        return {
          result: {
            ok: false,
            code: 'APPROVAL_RUN_NOT_FOUND',
            message: 'Agent run not found or expired. Please re-plan this task.',
          },
        };
      }
      if (run.uid !== params.uid) {
        return {
          result: {
            ok: false,
            code: 'APPROVAL_FORBIDDEN',
            message: 'You are not authorized to approve steps for this agent run.',
          },
        };
      }
      const step = run.steps[params.stepId];
      if (!step) {
        return {
          result: {
            ok: false,
            code: 'APPROVAL_STEP_NOT_FOUND',
            message: 'Requested step was not found in the server-side execution plan.',
          },
        };
      }
      if (step.consumedAtMs !== null) {
        // Allow explicit fresh re-approval for retries by resetting consumedAtMs to null? No — create a new approval token bound to the same step params.
        // Note: step.consumedAtMs tracks whether the *previous* run finished; explicit human approval issues a fresh single-use token.
        step.consumedAtMs = null;
      }

      const expiresAtMs = nowMs + approvalTtlMs;
      state.approvals[tokenHash] = {
        tokenHash,
        uid: params.uid,
        runId: params.runId,
        stepId: params.stepId,
        tool: step.tool,
        paramsHash: step.paramsHash,
        createdAtMs: nowMs,
        expiresAtMs,
        consumedAtMs: null,
      };
      step.approvedAtMs = nowMs;

      return {
        next: state,
        result: {
          ok: true,
          approvalId: rawApprovalId,
          runId: params.runId,
          stepId: params.stepId,
          tool: step.tool,
          paramsHash: step.paramsHash,
          expiresAtMs,
        },
      };
    });
  }

  public async authorizeAndConsumeStep(params: {
    uid: string;
    runId?: string | null;
    stepId?: string | null;
    approvalId?: string | null;
    goal: string;
    title: string;
    description: string;
    tool: AllowedAgentTool;
    nowMs?: number;
  }): Promise<AuthorizeStepResult> {
    const nowMs = params.nowMs ?? Date.now();
    const runId = typeof params.runId === 'string' && params.runId.trim() ? params.runId.trim() : null;
    const stepId = typeof params.stepId === 'string' && params.stepId.trim() ? params.stepId.trim() : null;
    const approvalId =
      typeof params.approvalId === 'string' && params.approvalId.trim()
        ? params.approvalId.trim()
        : null;
    const paramsHash = computeAgentStepParamsHash({
      goal: params.goal,
      title: params.title,
      description: params.description,
      tool: params.tool,
    });
    const toolAlwaysRequiresApproval = toolAllowsExternalSearch(params.tool);

    return this.adapter.transact<AuthorizeStepResult>((current) => {
      const state = pruneExpiredState(current ?? createEmptyState(), nowMs);

      let serverRequiresApproval = toolAlwaysRequiresApproval;
      let matchedStep: StoredAgentPlanStep | null = null;

      if (runId) {
        const run = state.runs[runId];
        if (!run) {
          return {
            result: {
              ok: false,
              code: 'APPROVAL_RUN_NOT_FOUND',
              message: 'Agent run not found or expired. Re-plan the task before executing steps.',
              paramsHash,
              runId,
              stepId,
              tool: params.tool,
            },
          };
        }
        if (run.uid !== params.uid) {
          return {
            result: {
              ok: false,
              code: 'APPROVAL_FORBIDDEN',
              message: 'You are not authorized to execute steps belonging to another user run.',
              paramsHash,
              runId,
              stepId,
              tool: params.tool,
            },
          };
        }
        if (stepId) {
          matchedStep = run.steps[stepId] ?? null;
          if (!matchedStep) {
            return {
              result: {
                ok: false,
                code: 'APPROVAL_STEP_NOT_FOUND',
                message: 'Step not found in the server-side execution plan.',
                paramsHash,
                runId,
                stepId,
                tool: params.tool,
              },
            };
          }
          if (matchedStep.requiresApproval) {
            serverRequiresApproval = true;
          }
          // Even for non-approval steps in a registered run, prevent tampering with step parameters!
          if (!timingSafeHexEqual(matchedStep.paramsHash, paramsHash)) {
            return {
              result: {
                ok: false,
                code: 'APPROVAL_PARAMS_MISMATCH',
                message: 'Step parameters do not match the approved server-side execution plan.',
                paramsHash,
                runId,
                stepId,
                tool: params.tool,
              },
            };
          }
        }
      }

      if (!serverRequiresApproval) {
        return {
          result: {
            ok: true,
            approvalRequired: false,
            approvalConsumed: false,
            paramsHash,
            runId,
            stepId,
            tool: params.tool,
          },
        };
      }

      if (!approvalId) {
        return {
          result: {
            ok: false,
            code: 'APPROVAL_REQUIRED',
            message: 'Explicit server-side approval is required before executing this step.',
            paramsHash,
            runId,
            stepId,
            tool: params.tool,
          },
        };
      }

      const tokenHash = hashToken(approvalId);
      const record = state.approvals[tokenHash];
      if (!record || !timingSafeHexEqual(record.tokenHash, tokenHash)) {
        return {
          result: {
            ok: false,
            code: 'APPROVAL_INVALID',
            message: 'Invalid or unknown approval token.',
            paramsHash,
            runId,
            stepId,
            tool: params.tool,
          },
        };
      }
      if (record.uid !== params.uid) {
        return {
          result: {
            ok: false,
            code: 'APPROVAL_FORBIDDEN',
            message: 'Approval token belongs to a different user.',
            paramsHash,
            runId,
            stepId,
            tool: params.tool,
          },
        };
      }
      if (!runId || !stepId || record.runId !== runId || record.stepId !== stepId) {
        return {
          result: {
            ok: false,
            code: 'APPROVAL_PARAMS_MISMATCH',
            message: 'Approval token does not match the specified run and step.',
            paramsHash,
            runId,
            stepId,
            tool: params.tool,
          },
        };
      }
      if (record.tool !== params.tool || !timingSafeHexEqual(record.paramsHash, paramsHash)) {
        return {
          result: {
            ok: false,
            code: 'APPROVAL_PARAMS_MISMATCH',
            message: 'Step parameters were modified after approval. Request fresh approval.',
            paramsHash,
            runId,
            stepId,
            tool: params.tool,
          },
        };
      }
      if (record.consumedAtMs !== null) {
        return {
          result: {
            ok: false,
            code: 'APPROVAL_REUSED',
            message: 'Approval token has already been used. Request fresh approval to re-run.',
            paramsHash,
            runId,
            stepId,
            tool: params.tool,
          },
        };
      }
      if (nowMs > record.expiresAtMs) {
        return {
          result: {
            ok: false,
            code: 'APPROVAL_EXPIRED',
            message: 'Approval token has expired. Approve this step again to continue.',
            paramsHash,
            runId,
            stepId,
            tool: params.tool,
          },
        };
      }

      // Atomically mark approval consumed (single-use)
      record.consumedAtMs = nowMs;
      if (matchedStep) {
        matchedStep.consumedAtMs = nowMs;
      }

      return {
        next: state,
        result: {
          ok: true,
          approvalRequired: true,
          approvalConsumed: true,
          paramsHash,
          runId,
          stepId,
          tool: params.tool,
        },
      };
    });
  }
}

export const agentApprovalStore = new AgentApprovalStore();
