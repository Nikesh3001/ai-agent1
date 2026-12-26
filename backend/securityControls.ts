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

export type ServerAdminAuditAction =
  | 'USER_SUSPENDED'
  | 'USER_RESTORED'
  | 'TOKENS_RESET'
  | 'SESSION_REVOKED'
  | 'SETTINGS_UPDATED'
  | 'AGENT_APPROVAL_GRANTED'
  | 'AGENT_APPROVAL_CONSUMED'
  | 'AGENT_APPROVAL_REJECTED';

export interface ServerAuditLogRecord {
  id: string;
  actorUid: string;
  actorEmail: string;
  action: ServerAdminAuditAction;
  targetUid: string;
  targetEmail: string;
  details: string;
  source: 'server';
  createdAtMs: number;
}

export interface ServerPublicConfig {
  signupsEnabled: boolean;
  maintenanceMode: boolean;
  maintenanceMessage: string;
}

export interface PersistedSecurityState {
  version: 1;
  suspendedUsers: Record<
    string,
    {
      targetEmail: string;
      note: string;
      updatedBy: string;
      updatedAtMs: number;
    }
  >;
  revokedBeforeSec: Record<string, number>;
  publicConfig: ServerPublicConfig;
  auditLogs: ServerAuditLogRecord[];
}

const VALID_UID_RE = /^[a-zA-Z0-9_-]{1,128}$/;
const MAX_AUDIT_LOGS = 200;

export const DEFAULT_PUBLIC_CONFIG: ServerPublicConfig = {
  signupsEnabled: true,
  maintenanceMode: false,
  maintenanceMessage:
    'NEXUS AI is undergoing brief scheduled maintenance. Some actions may be temporarily paused.',
};

function sanitizeText(raw: unknown, maxLen: number): string {
  if (typeof raw !== 'string') return '';
  return raw
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '')
    .trim()
    .slice(0, maxLen);
}

/**
 * Authoritative server-side store for:
 * - Suspended user UIDs (blocks AI/API routes even if client UI is bypassed)
 * - Instant session revocation timestamps (invalidates pre-revocation JWTs)
 * - Public non-PII operational config (signupsEnabled / maintenanceMode)
 * - Atomic append-only server-verified admin audit logs
 */
export class SecurityControlsStore {
  private readonly adapter: AtomicStateAdapter<PersistedSecurityState>;
  private readonly persistenceStatus: PersistenceStatus;
  private suspendedUsers = new Map<
    string,
    { targetEmail: string; note: string; updatedBy: string; updatedAtMs: number }
  >();
  private revokedBeforeSec = new Map<string, number>();
  private publicConfig: ServerPublicConfig = { ...DEFAULT_PUBLIC_CONFIG };
  private auditLogs: ServerAuditLogRecord[] = [];

  constructor(options?: {
    filePath?: string | null;
    adapter?: AtomicStateAdapter<PersistedSecurityState>;
  }) {
    if (options?.adapter) {
      this.adapter = options.adapter;
    } else if (options?.filePath === null) {
      this.adapter = new InMemoryStateAdapter<PersistedSecurityState>();
    } else if (typeof options?.filePath === 'string') {
      this.adapter = new JsonFileStateAdapter<PersistedSecurityState>({
        filePath: options.filePath,
        isEphemeralTmp: false,
        storeName: 'SecurityControlsStore',
      });
    } else {
      this.adapter = createDefaultStateAdapter<PersistedSecurityState>({
        storeKey: 'security_controls',
        localFileName: 'security-controls.json',
        serverlessFileName: 'nexus-security-controls.json',
        storeName: 'SecurityControlsStore',
      });
    }

    this.persistenceStatus = buildPersistenceStatus(
      this.adapter.mode,
      'SecurityControlsStore',
      this.adapter.crossInstanceSafe
    );
    warnIfEphemeralServerless(this.persistenceStatus, 'SecurityControlsStore');
    this.loadFromAdapter();
  }

  public async refreshFromAdapter(): Promise<void> {
    if (this.adapter.mode === 'memory' && !this.adapter.crossInstanceSafe) return;
    if (typeof this.adapter.refresh === 'function') {
      await this.adapter.refresh();
    }
    this.hydrateFromSnapshot(this.adapter.load());
  }

  public async flush(): Promise<void> {
    if (typeof this.adapter.flush === 'function') {
      await this.adapter.flush();
    }
  }

  public getPersistenceStatus(): PersistenceStatus {
    return { ...this.persistenceStatus };
  }

  private hydrateFromSnapshot(raw: Partial<PersistedSecurityState> | null): void {
    this.suspendedUsers.clear();
    this.revokedBeforeSec.clear();
    this.publicConfig = { ...DEFAULT_PUBLIC_CONFIG };
    this.auditLogs = [];
    if (!raw) return;

    if (raw.suspendedUsers && typeof raw.suspendedUsers === 'object') {
      for (const [uid, entry] of Object.entries(raw.suspendedUsers)) {
        if (!VALID_UID_RE.test(uid) || !entry || typeof entry !== 'object') continue;
        this.suspendedUsers.set(uid, {
          targetEmail: sanitizeText(entry.targetEmail, 254),
          note: sanitizeText(entry.note, 500),
          updatedBy: sanitizeText(entry.updatedBy, 254),
          updatedAtMs: typeof entry.updatedAtMs === 'number' ? entry.updatedAtMs : 0,
        });
      }
    }
    if (raw.revokedBeforeSec && typeof raw.revokedBeforeSec === 'object') {
      for (const [uid, ts] of Object.entries(raw.revokedBeforeSec)) {
        if (!VALID_UID_RE.test(uid) || typeof ts !== 'number' || !Number.isFinite(ts) || ts <= 0) {
          continue;
        }
        this.revokedBeforeSec.set(uid, Math.floor(ts));
      }
    }
    if (raw.publicConfig && typeof raw.publicConfig === 'object') {
      this.publicConfig = {
        signupsEnabled: raw.publicConfig.signupsEnabled !== false,
        maintenanceMode: raw.publicConfig.maintenanceMode === true,
        maintenanceMessage:
          sanitizeText(raw.publicConfig.maintenanceMessage, 300) ||
          DEFAULT_PUBLIC_CONFIG.maintenanceMessage,
      };
    }
    if (Array.isArray(raw.auditLogs)) {
      this.auditLogs = raw.auditLogs.slice(0, MAX_AUDIT_LOGS).map((log) => ({
        id: sanitizeText(log.id, 128) || crypto.randomUUID(),
        actorUid: sanitizeText(log.actorUid, 128),
        actorEmail: sanitizeText(log.actorEmail, 254),
        action: log.action,
        targetUid: sanitizeText(log.targetUid, 128),
        targetEmail: sanitizeText(log.targetEmail, 254),
        details: sanitizeText(log.details, 500),
        source: 'server' as const,
        createdAtMs: typeof log.createdAtMs === 'number' ? log.createdAtMs : 0,
      }));
    }
  }

  private loadFromAdapter(): void {
    if (this.adapter.mode === 'memory' && !this.adapter.crossInstanceSafe) return;
    this.hydrateFromSnapshot(this.adapter.load());
  }

  private buildSnapshot(): PersistedSecurityState {
    return {
      version: 1,
      suspendedUsers: Object.fromEntries(this.suspendedUsers.entries()),
      revokedBeforeSec: Object.fromEntries(this.revokedBeforeSec.entries()),
      publicConfig: { ...this.publicConfig },
      auditLogs: this.auditLogs.slice(0, MAX_AUDIT_LOGS),
    };
  }

  private persistToDisk(): void {
    if (this.adapter.mode === 'memory' && !this.adapter.crossInstanceSafe) return;
    this.adapter.save(this.buildSnapshot());
  }

  public async transactState<R>(
    fn: () => { dirty: boolean; result: R }
  ): Promise<R> {
    if (this.adapter.mode === 'memory' && !this.adapter.crossInstanceSafe) {
      return fn().result;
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

  private appendAudit(entry: {
    actorUid: string;
    actorEmail: string;
    action: ServerAdminAuditAction;
    targetUid: string;
    targetEmail: string;
    details: string;
    nowMs?: number;
  }): ServerAuditLogRecord {
    const record: ServerAuditLogRecord = {
      id: `srv_${Date.now()}_${crypto.randomBytes(6).toString('hex')}`,
      actorUid: sanitizeText(entry.actorUid, 128),
      actorEmail: sanitizeText(entry.actorEmail, 254),
      action: entry.action,
      targetUid: sanitizeText(entry.targetUid, 128),
      targetEmail: sanitizeText(entry.targetEmail, 254),
      details: sanitizeText(entry.details, 500),
      source: 'server',
      createdAtMs: entry.nowMs ?? Date.now(),
    };
    this.auditLogs.unshift(record);
    if (this.auditLogs.length > MAX_AUDIT_LOGS) {
      this.auditLogs.length = MAX_AUDIT_LOGS;
    }
    return record;
  }

  public isSuspended(uid: string): boolean {
    if (!uid) return false;
    this.loadFromAdapter();
    return this.suspendedUsers.has(uid);
  }

  public getSuspensionInfo(uid: string): {
    suspended: boolean;
    note: string;
    updatedAtMs: number;
  } {
    this.loadFromAdapter();
    const entry = this.suspendedUsers.get(uid);
    if (!entry) return { suspended: false, note: '', updatedAtMs: 0 };
    return {
      suspended: true,
      note: entry.note,
      updatedAtMs: entry.updatedAtMs,
    };
  }

  public isTokenRevoked(uid: string, iatSec: number | null, authTimeSec: number | null): boolean {
    this.loadFromAdapter();
    const threshold = this.revokedBeforeSec.get(uid);
    if (!threshold) return false;
    // Checking auth_time forces a real fresh sign-in (token refresh alone keeps the old auth_time).
    if (typeof authTimeSec === 'number' && Number.isFinite(authTimeSec)) {
      return authTimeSec <= threshold;
    }
    if (typeof iatSec === 'number' && Number.isFinite(iatSec)) {
      return iatSec <= threshold;
    }
    // Fail closed if token has no issue/auth timestamp
    return true;
  }

  private applySetSuspended(params: {
    actorUid: string;
    actorEmail: string;
    targetUid: string;
    targetEmail?: string;
    suspended: boolean;
    note?: string;
    nowMs?: number;
  }): { suspended: boolean; audit: ServerAuditLogRecord } {
    const nowMs = params.nowMs ?? Date.now();
    const targetEmail = sanitizeText(params.targetEmail || '', 254);
    const note = sanitizeText(params.note || '', 500);

    if (params.suspended) {
      this.suspendedUsers.set(params.targetUid, {
        targetEmail,
        note,
        updatedBy: sanitizeText(params.actorEmail, 254),
        updatedAtMs: nowMs,
      });
      // Immediately revoke active tokens when suspending so existing sessions cannot bypass
      this.revokedBeforeSec.set(params.targetUid, Math.floor(nowMs / 1000));
    } else {
      this.suspendedUsers.delete(params.targetUid);
    }

    const audit = this.appendAudit({
      actorUid: params.actorUid,
      actorEmail: params.actorEmail,
      action: params.suspended ? 'USER_SUSPENDED' : 'USER_RESTORED',
      targetUid: params.targetUid,
      targetEmail,
      details:
        note ||
        (params.suspended
          ? 'Suspended on server and revoked active sessions.'
          : 'Restored server API access.'),
      nowMs,
    });
    return { suspended: params.suspended, audit };
  }

  public setSuspended(params: {
    actorUid: string;
    actorEmail: string;
    targetUid: string;
    targetEmail?: string;
    suspended: boolean;
    note?: string;
    nowMs?: number;
  }): { suspended: boolean; audit: ServerAuditLogRecord } {
    this.loadFromAdapter();
    const result = this.applySetSuspended(params);
    this.persistToDisk();
    return result;
  }

  public async setSuspendedAsync(params: {
    actorUid: string;
    actorEmail: string;
    targetUid: string;
    targetEmail?: string;
    suspended: boolean;
    note?: string;
    nowMs?: number;
  }): Promise<{ suspended: boolean; audit: ServerAuditLogRecord }> {
    return this.transactState(() => ({
      dirty: true,
      result: this.applySetSuspended(params),
    }));
  }

  private applyRevokeUserSessions(params: {
    actorUid: string;
    actorEmail: string;
    targetUid: string;
    targetEmail?: string;
    nowMs?: number;
  }): { revokedBeforeSec: number; audit: ServerAuditLogRecord } {
    const nowMs = params.nowMs ?? Date.now();
    const cutoffSec = Math.floor(nowMs / 1000);
    this.revokedBeforeSec.set(params.targetUid, cutoffSec);
    const audit = this.appendAudit({
      actorUid: params.actorUid,
      actorEmail: params.actorEmail,
      action: 'SESSION_REVOKED',
      targetUid: params.targetUid,
      targetEmail: sanitizeText(params.targetEmail || '', 254),
      details: `Invalidated all active API tokens issued at or before ${new Date(cutoffSec * 1000).toISOString()}.`,
      nowMs,
    });
    return { revokedBeforeSec: cutoffSec, audit };
  }

  public revokeUserSessions(params: {
    actorUid: string;
    actorEmail: string;
    targetUid: string;
    targetEmail?: string;
    nowMs?: number;
  }): { revokedBeforeSec: number; audit: ServerAuditLogRecord } {
    this.loadFromAdapter();
    const result = this.applyRevokeUserSessions(params);
    this.persistToDisk();
    return result;
  }

  public async revokeUserSessionsAsync(params: {
    actorUid: string;
    actorEmail: string;
    targetUid: string;
    targetEmail?: string;
    nowMs?: number;
  }): Promise<{ revokedBeforeSec: number; audit: ServerAuditLogRecord }> {
    return this.transactState(() => ({
      dirty: true,
      result: this.applyRevokeUserSessions(params),
    }));
  }

  private applyRecordTokenReset(params: {
    actorUid: string;
    actorEmail: string;
    targetUid: string;
    targetEmail?: string;
    scope: 'daily' | 'monthly' | 'both';
    nowMs?: number;
  }): ServerAuditLogRecord {
    return this.appendAudit({
      actorUid: params.actorUid,
      actorEmail: params.actorEmail,
      action: 'TOKENS_RESET',
      targetUid: params.targetUid,
      targetEmail: sanitizeText(params.targetEmail || '', 254),
      details: `Reset server token ledger (${params.scope}).`,
      nowMs: params.nowMs,
    });
  }

  public recordTokenReset(params: {
    actorUid: string;
    actorEmail: string;
    targetUid: string;
    targetEmail?: string;
    scope: 'daily' | 'monthly' | 'both';
    nowMs?: number;
  }): ServerAuditLogRecord {
    this.loadFromAdapter();
    const audit = this.applyRecordTokenReset(params);
    this.persistToDisk();
    return audit;
  }

  public async recordTokenResetAsync(params: {
    actorUid: string;
    actorEmail: string;
    targetUid: string;
    targetEmail?: string;
    scope: 'daily' | 'monthly' | 'both';
    nowMs?: number;
  }): Promise<ServerAuditLogRecord> {
    return this.transactState(() => ({
      dirty: true,
      result: this.applyRecordTokenReset(params),
    }));
  }

  private applyRecordAgentApprovalEvent(params: {
    actorUid: string;
    actorEmail?: string;
    action: 'AGENT_APPROVAL_GRANTED' | 'AGENT_APPROVAL_CONSUMED' | 'AGENT_APPROVAL_REJECTED';
    runId?: string | null;
    stepId?: string | null;
    tool: string;
    details: string;
    nowMs?: number;
  }): ServerAuditLogRecord {
    const target = [params.runId, params.stepId].filter(Boolean).join(':') || 'agent_step';
    return this.appendAudit({
      actorUid: params.actorUid,
      actorEmail: params.actorEmail || '',
      action: params.action,
      targetUid: target,
      targetEmail: sanitizeText(params.tool, 100),
      details: params.details,
      nowMs: params.nowMs,
    });
  }

  public recordAgentApprovalEvent(params: {
    actorUid: string;
    actorEmail?: string;
    action: 'AGENT_APPROVAL_GRANTED' | 'AGENT_APPROVAL_CONSUMED' | 'AGENT_APPROVAL_REJECTED';
    runId?: string | null;
    stepId?: string | null;
    tool: string;
    details: string;
    nowMs?: number;
  }): ServerAuditLogRecord {
    this.loadFromAdapter();
    const audit = this.applyRecordAgentApprovalEvent(params);
    this.persistToDisk();
    return audit;
  }

  public async recordAgentApprovalEventAsync(params: {
    actorUid: string;
    actorEmail?: string;
    action: 'AGENT_APPROVAL_GRANTED' | 'AGENT_APPROVAL_CONSUMED' | 'AGENT_APPROVAL_REJECTED';
    runId?: string | null;
    stepId?: string | null;
    tool: string;
    details: string;
    nowMs?: number;
  }): Promise<ServerAuditLogRecord> {
    return this.transactState(() => ({
      dirty: true,
      result: this.applyRecordAgentApprovalEvent(params),
    }));
  }

  public getPublicConfig(): ServerPublicConfig {
    this.loadFromAdapter();
    return { ...this.publicConfig };
  }

  private applyUpdatePublicConfig(params: {
    actorUid: string;
    actorEmail: string;
    signupsEnabled: boolean;
    maintenanceMode: boolean;
    maintenanceMessage: string;
    nowMs?: number;
  }): { config: ServerPublicConfig; audit: ServerAuditLogRecord } {
    this.publicConfig = {
      signupsEnabled: params.signupsEnabled !== false,
      maintenanceMode: params.maintenanceMode === true,
      maintenanceMessage:
        sanitizeText(params.maintenanceMessage, 300) ||
        DEFAULT_PUBLIC_CONFIG.maintenanceMessage,
    };
    const audit = this.appendAudit({
      actorUid: params.actorUid,
      actorEmail: params.actorEmail,
      action: 'SETTINGS_UPDATED',
      targetUid: 'platform',
      targetEmail: '',
      details: `signupsEnabled=${this.publicConfig.signupsEnabled}, maintenanceMode=${this.publicConfig.maintenanceMode}`,
      nowMs: params.nowMs,
    });
    return { config: { ...this.publicConfig }, audit };
  }

  public updatePublicConfig(params: {
    actorUid: string;
    actorEmail: string;
    signupsEnabled: boolean;
    maintenanceMode: boolean;
    maintenanceMessage: string;
    nowMs?: number;
  }): { config: ServerPublicConfig; audit: ServerAuditLogRecord } {
    this.loadFromAdapter();
    const result = this.applyUpdatePublicConfig(params);
    this.persistToDisk();
    return result;
  }

  public async updatePublicConfigAsync(params: {
    actorUid: string;
    actorEmail: string;
    signupsEnabled: boolean;
    maintenanceMode: boolean;
    maintenanceMessage: string;
    nowMs?: number;
  }): Promise<{ config: ServerPublicConfig; audit: ServerAuditLogRecord }> {
    return this.transactState(() => ({
      dirty: true,
      result: this.applyUpdatePublicConfig(params),
    }));
  }

  public getAuditLogs(limitCount = 100): ServerAuditLogRecord[] {
    this.loadFromAdapter();
    const safeLimit = Math.min(MAX_AUDIT_LOGS, Math.max(1, Math.floor(limitCount)));
    return this.auditLogs.slice(0, safeLimit);
  }

  public getSummary(): {
    suspendedCount: number;
    revokedUserCount: number;
    auditLogCount: number;
    signupsEnabled: boolean;
    maintenanceMode: boolean;
    persistence: PersistenceStatus;
  } {
    this.loadFromAdapter();
    return {
      suspendedCount: this.suspendedUsers.size,
      revokedUserCount: this.revokedBeforeSec.size,
      auditLogCount: this.auditLogs.length,
      signupsEnabled: this.publicConfig.signupsEnabled,
      maintenanceMode: this.publicConfig.maintenanceMode,
      persistence: this.getPersistenceStatus(),
    };
  }
}

export const securityControls = new SecurityControlsStore();
