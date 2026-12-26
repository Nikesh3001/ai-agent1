import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import type express from 'express';

let projectId = '';
try {
  const cfgPath = path.resolve(process.cwd(), 'firebase-applet-config.json');
  if (fs.existsSync(cfgPath)) {
    const parsed = JSON.parse(fs.readFileSync(cfgPath, 'utf8'));
    if (typeof parsed.projectId === 'string' && parsed.projectId.trim()) {
      projectId = parsed.projectId.trim();
    }
  }
} catch {
  // Use empty project ID fallback (fail closed)
}

// --- Firebase ID Token Verification (RS256 against Google public x509 certs, cached) ---
const FIREBASE_CERTS_URL =
  'https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com';

let cachedCerts: Record<string, string> = {};
let certsExpiresAt = 0;
let lastForcedRefreshAt = 0;
let certsInFlight: Promise<Record<string, string>> | null = null;
const MIN_FORCE_REFRESH_INTERVAL_MS = 60_000;

function decodeJwtSegment(seg: string): Record<string, unknown> | null {
  try {
    const normalized = seg.replace(/-/g, '+').replace(/_/g, '/');
    const padded = normalized.padEnd(normalized.length + ((4 - (normalized.length % 4)) % 4), '=');
    return JSON.parse(Buffer.from(padded, 'base64').toString('utf8'));
  } catch {
    return null;
  }
}

async function getGoogleCerts(forceRefresh = false): Promise<Record<string, string>> {
  const now = Date.now();
  if (!forceRefresh && now < certsExpiresAt && Object.keys(cachedCerts).length > 0) {
    return cachedCerts;
  }
  if (forceRefresh && now - lastForcedRefreshAt < MIN_FORCE_REFRESH_INTERVAL_MS && Object.keys(cachedCerts).length > 0) {
    return cachedCerts;
  }
  if (certsInFlight) {
    return certsInFlight;
  }
  if (forceRefresh) {
    lastForcedRefreshAt = now;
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
  email: string | null;
  iat: number | null;
  authTime: number | null;
}

export async function verifyFirebaseIdToken(token: string): Promise<{
  uid: string;
  emailVerified: boolean;
  email: string | null;
  iat: number | null;
  authTime: number | null;
} | null> {
  if (!projectId) return null;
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
  if (payload.exp - payload.iat > 7200) return null;
  if (
    payload.auth_time !== undefined &&
    (typeof payload.auth_time !== 'number' || payload.auth_time > nowSec + 60)
  ) {
    return null;
  }

  try {
    let certs = await getGoogleCerts();
    let cert = certs[header.kid];
    if (!cert) {
      certs = await getGoogleCerts(true);
      cert = certs[header.kid];
    }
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
      email: typeof payload.email === 'string' && payload.email.trim()
        ? payload.email.trim().toLowerCase()
        : null,
      iat: typeof payload.iat === 'number' ? payload.iat : null,
      authTime: typeof payload.auth_time === 'number' ? payload.auth_time : null,
    };
  } catch {
    return null;
  }
}

export function getAuthPolicy(): 'optional_preview' | 'required' {
  if (process.env.REQUIRE_AUTH === 'true') return 'required';
  if (process.env.REQUIRE_AUTH === 'false') return 'optional_preview';
  // Fail closed automatically in production or Netlify serverless runtimes when REQUIRE_AUTH is unset.
  if (process.env.NODE_ENV === 'production' || Boolean(process.env.NETLIFY)) {
    return 'required';
  }
  return 'optional_preview';
}

const PUBLIC_UNAUTH_PATHS = new Set(['/health', '/config/public']);

export async function attachAuthContext(
  req: express.Request,
  res: express.Response,
  next: express.NextFunction
): Promise<void> {
  const authHeader = req.headers.authorization || '';
  const policy = getAuthPolicy();
  const isPublicEndpoint = req.method === 'GET' && PUBLIC_UNAUTH_PATHS.has(req.path);

  if (authHeader.startsWith('Bearer ')) {
    const token = authHeader.slice(7).trim();
    if (token) {
      const verified = await verifyFirebaseIdToken(token);
      if (verified) {
        (req as any).authContext = {
          authMode: 'firebase_verified',
          uid: verified.uid,
          emailVerified: verified.emailVerified,
          email: verified.email,
          iat: verified.iat,
          authTime: verified.authTime,
        } satisfies RequestAuthContext;
        next();
        return;
      }
      if (policy === 'required' && !isPublicEndpoint) {
        res.status(401).json({ error: 'Invalid or expired authentication token.', code: 'AUTH_INVALID' });
        return;
      }
    }
  }

  if (policy === 'required' && !isPublicEndpoint) {
    res.status(401).json({ error: 'Authentication is required for this endpoint.', code: 'AUTH_REQUIRED' });
    return;
  }

  (req as any).authContext = {
    authMode: 'local_preview',
    uid: null,
    emailVerified: false,
    email: null,
    iat: null,
    authTime: null,
  } satisfies RequestAuthContext;
  next();
}

export function getRequestAuth(req: express.Request): RequestAuthContext {
  return (
    ((req as any).authContext as RequestAuthContext | undefined) || {
      authMode: 'local_preview',
      uid: null,
      emailVerified: false,
      email: null,
      iat: null,
      authTime: null,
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

export function scrubLogMessage(raw: string): string {
  return raw
    .replace(/\bAIza[0-9A-Za-z_-]{20,}\b/g, '[REDACTED_KEY]')
    .replace(/\bsk-[A-Za-z0-9_-]{16,}\b/g, '[REDACTED_KEY]')
    .replace(/\bnvapi-[A-Za-z0-9_-]{16,}\b/g, '[REDACTED_KEY]')
    .replace(/\bsb_secret_[A-Za-z0-9_-]{12,}\b/g, '[REDACTED_KEY]')
    .replace(/\bgh[pousr]_[A-Za-z0-9_]{16,}\b/g, '[REDACTED_TOKEN]')
    .replace(/eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/g, '[REDACTED_JWT]')
    .replace(/Bearer\s+[A-Za-z0-9._-]{16,}/gi, 'Bearer [REDACTED]')
    .slice(0, 200);
}

