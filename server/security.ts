import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import type express from 'express';
import {
  SecurityAction,
  SecurityEvent,
  SecurityMetricsSummary,
  SecurityRiskLevel,
  SecurityThreatCategory,
} from '../src/types.ts';

const MAX_EVENTS = 250;

let projectId = 'gen-lang-client-0475127863';
try {
  const cfgPath = path.resolve(process.cwd(), 'firebase-applet-config.json');
  if (fs.existsSync(cfgPath)) {
    const parsed = JSON.parse(fs.readFileSync(cfgPath, 'utf8'));
    if (typeof parsed.projectId === 'string' && parsed.projectId.trim()) {
      projectId = parsed.projectId.trim();
    }
  }
} catch {
  // Use default project ID fallback
}

// --- Structured Security Event Monitor (No raw secrets or full prompts stored) ---
class SecurityMonitor {
  private events: SecurityEvent[] = [];
  private totalInspected = 0;
  private allowed = 0;
  private isolated = 0;
  private redacted = 0;
  private blocked = 0;
  private outputRedactions = 0;
  private toolValidations = 0;
  private totalDetectionLatencyMs = 0;
  private totalModelLatencyMs = 0;
  private modelCallCount = 0;
  private estimatedTokensTotal = 0;
  private categoryCounts = new Map<string, number>();

  record(evt: {
    endpoint: string;
    authMode: 'firebase_verified' | 'local_preview';
    riskLevel: SecurityRiskLevel;
    riskScore: number;
    action: SecurityAction;
    categories: SecurityThreatCategory[];
    redactionCount: number;
    detectionLatencyMs: number;
    modelLatencyMs?: number;
    estimatedInputTokens?: number;
    estimatedOutputTokens?: number;
    summary: string;
    outputRedacted?: boolean;
  }): SecurityEvent {
    this.totalInspected += 1;
    this.totalDetectionLatencyMs += evt.detectionLatencyMs;

    if (evt.action === 'allow') this.allowed += 1;
    else if (evt.action === 'allow_with_isolation') this.isolated += 1;
    else if (evt.action === 'redact_and_allow') this.redacted += 1;
    else if (evt.action === 'block') this.blocked += 1;

    if (evt.outputRedacted) this.outputRedactions += 1;

    if (typeof evt.modelLatencyMs === 'number' && evt.modelLatencyMs >= 0) {
      this.totalModelLatencyMs += evt.modelLatencyMs;
      this.modelCallCount += 1;
    }

    const tokIn = evt.estimatedInputTokens ?? 0;
    const tokOut = evt.estimatedOutputTokens ?? 0;
    this.estimatedTokensTotal += tokIn + tokOut;

    for (const cat of evt.categories) {
      this.categoryCounts.set(cat, (this.categoryCounts.get(cat) || 0) + 1);
    }

    const entry: SecurityEvent = {
      id: `sec-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
      timestamp: new Date().toISOString(),
      endpoint: evt.endpoint.slice(0, 64),
      authMode: evt.authMode,
      riskLevel: evt.riskLevel,
      riskScore: evt.riskScore,
      action: evt.action,
      categories: evt.categories.slice(0, 8),
      redactionCount: evt.redactionCount,
      detectionLatencyMs: Number(evt.detectionLatencyMs.toFixed(2)),
      modelLatencyMs:
        typeof evt.modelLatencyMs === 'number' ? Math.round(evt.modelLatencyMs) : undefined,
      estimatedInputTokens: tokIn || undefined,
      estimatedOutputTokens: tokOut || undefined,
      summary: evt.summary.slice(0, 220),
      blocked: evt.action === 'block',
    };

    this.events.unshift(entry);
    if (this.events.length > MAX_EVENTS) {
      this.events.length = MAX_EVENTS;
    }
    return entry;
  }

  recordToolValidation(): void {
    this.toolValidations += 1;
  }

  getEvents(limit = 60): SecurityEvent[] {
    return this.events.slice(0, Math.max(1, Math.min(200, limit)));
  }

  getMetrics(authPolicy: 'optional_preview' | 'required'): SecurityMetricsSummary {
    const counts: Record<string, number> = {};
    for (const [k, v] of this.categoryCounts.entries()) {
      counts[k] = v;
    }
    return {
      totalInspected: this.totalInspected,
      allowed: this.allowed,
      isolated: this.isolated,
      redacted: this.redacted,
      blocked: this.blocked,
      outputRedactions: this.outputRedactions,
      toolValidations: this.toolValidations,
      avgDetectionLatencyMs:
        this.totalInspected > 0
          ? Number((this.totalDetectionLatencyMs / this.totalInspected).toFixed(2))
          : 0,
      avgModelLatencyMs:
        this.modelCallCount > 0
          ? Math.round(this.totalModelLatencyMs / this.modelCallCount)
          : 0,
      estimatedTokensTotal: this.estimatedTokensTotal,
      categoryCounts: counts,
      recentEventsCount: this.events.length,
      authPolicy,
    };
  }

  clear(): void {
    this.events = [];
  }
}

export const securityMonitor = new SecurityMonitor();

export function estimateTokens(text: string): number {
  if (!text) return 0;
  return Math.max(1, Math.ceil(text.length / 4));
}

// --- Firebase ID Token Verification (RS256 against Google public x509 certs, cached) ---
const FIREBASE_CERTS_URL =
  'https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com';

let cachedCerts: Record<string, string> = {};
let certsExpiresAt = 0;
let certsInFlight: Promise<Record<string, string>> | null = null;

function decodeJwtSegment(seg: string): Record<string, unknown> | null {
  try {
    const normalized = seg.replace(/-/g, '+').replace(/_/g, '/');
    const padded = normalized.padEnd(normalized.length + ((4 - (normalized.length % 4)) % 4), '=');
    return JSON.parse(Buffer.from(padded, 'base64').toString('utf8'));
  } catch {
    return null;
  }
}

async function getGoogleCerts(): Promise<Record<string, string>> {
  if (Date.now() < certsExpiresAt && Object.keys(cachedCerts).length > 0) {
    return cachedCerts;
  }
  if (certsInFlight) {
    return certsInFlight;
  }
  certsInFlight = (async () => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5000);
    try {
      const res = await fetch(FIREBASE_CERTS_URL, { signal: controller.signal });
      if (!res.ok) throw new Error('Failed to fetch Firebase signing certificates');
      const cc = res.headers.get('cache-control') || '';
      const maxAgeMatch = cc.match(/max-age=(\d+)/i);
      const maxAgeMs = maxAgeMatch ? Number(maxAgeMatch[1]) * 1000 : 3600_000;
      cachedCerts = (await res.json()) as Record<string, string>;
      certsExpiresAt = Date.now() + Math.min(maxAgeMs, 6 * 3600_000);
      return cachedCerts;
    } finally {
      clearTimeout(timer);
      certsInFlight = null;
    }
  })();
  return certsInFlight;
}

export interface RequestAuthContext {
  authMode: 'firebase_verified' | 'local_preview';
  uid: string | null;
  emailVerified: boolean;
}

export async function verifyFirebaseIdToken(token: string): Promise<{
  uid: string;
  emailVerified: boolean;
} | null> {
  const parts = token.split('.');
  if (parts.length !== 3) return null;

  const header = decodeJwtSegment(parts[0]);
  const payload = decodeJwtSegment(parts[1]);
  if (!header || !payload) return null;
  if (header.alg !== 'RS256' || typeof header.kid !== 'string') return null;

  const nowSec = Math.floor(Date.now() / 1000);
  const iss = `https://securetoken.google.com/${projectId}`;
  if (payload.iss !== iss) return null;
  if (payload.aud !== projectId) return null;
  if (typeof payload.sub !== 'string' || !payload.sub || payload.sub.length > 128) return null;
  if (typeof payload.exp !== 'number' || payload.exp <= nowSec) return null;
  if (typeof payload.iat !== 'number' || payload.iat > nowSec + 60) return null;

  try {
    const certs = await getGoogleCerts();
    const cert = certs[header.kid];
    if (!cert) return null;

    const sigInput = `${parts[0]}.${parts[1]}`;
    const sigBase64 = parts[2].replace(/-/g, '+').replace(/_/g, '/');
    const sigPadded = sigBase64.padEnd(sigBase64.length + ((4 - (sigBase64.length % 4)) % 4), '=');
    const sigBuf = Buffer.from(sigPadded, 'base64');

    const verifier = crypto.createVerify('RSA-SHA256');
    verifier.update(sigInput);
    verifier.end();
    if (!verifier.verify(cert, sigBuf)) return null;

    return {
      uid: payload.sub,
      emailVerified: Boolean(payload.email_verified),
    };
  } catch {
    return null;
  }
}

export function getAuthPolicy(): 'optional_preview' | 'required' {
  return process.env.REQUIRE_AUTH === 'true' ? 'required' : 'optional_preview';
}

export async function attachAuthContext(
  req: express.Request,
  res: express.Response,
  next: express.NextFunction
): Promise<void> {
  const authHeader = req.headers.authorization || '';
  const policy = getAuthPolicy();

  if (authHeader.startsWith('Bearer ')) {
    const token = authHeader.slice(7).trim();
    if (token) {
      const verified = await verifyFirebaseIdToken(token);
      if (verified) {
        (req as any).authContext = {
          authMode: 'firebase_verified',
          uid: verified.uid,
          emailVerified: verified.emailVerified,
        } satisfies RequestAuthContext;
        next();
        return;
      }
      if (policy === 'required') {
        res.status(401).json({ error: 'Invalid or expired authentication token.', code: 'AUTH_INVALID' });
        return;
      }
    }
  }

  if (policy === 'required') {
    res.status(401).json({ error: 'Authentication is required for this endpoint.', code: 'AUTH_REQUIRED' });
    return;
  }

  (req as any).authContext = {
    authMode: 'local_preview',
    uid: null,
    emailVerified: false,
  } satisfies RequestAuthContext;
  next();
}

export function getRequestAuth(req: express.Request): RequestAuthContext {
  return (
    ((req as any).authContext as RequestAuthContext | undefined) || {
      authMode: 'local_preview',
      uid: null,
      emailVerified: false,
    }
  );
}

export function withTimeout<T>(promise: Promise<T>, timeoutMs: number, label = 'Upstream request'): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => {
      const err = new Error(`${label} timed out after ${Math.round(timeoutMs / 1000)}s.`);
      (err as any).status = 504;
      (err as any).code = 'TIMEOUT';
      reject(err);
    }, timeoutMs);
    promise.then(
      (val) => {
        clearTimeout(timer);
        resolve(val);
      },
      (err) => {
        clearTimeout(timer);
        reject(err);
      }
    );
  });
}
