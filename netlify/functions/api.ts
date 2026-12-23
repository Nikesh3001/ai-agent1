import serverless from 'serverless-http';
import { createApiApp } from '../../server.ts';

type ServerlessEvent = {
  path?: string;
  rawUrl?: string;
  [key: string]: unknown;
};

const apiApp = createApiApp();
const wrappedHandler = serverless(apiApp, {
  binary: ['audio/*', 'image/*', 'application/octet-stream'],
});

const FUNCTION_PREFIX = '/.netlify/functions/api';

function normalizeApiPath(rawPath: string): string {
  const cleaned = rawPath || '/';
  if (cleaned === FUNCTION_PREFIX || cleaned === `${FUNCTION_PREFIX}/`) {
    return '/api';
  }
  if (cleaned.startsWith(`${FUNCTION_PREFIX}/`)) {
    const rest = cleaned.slice(FUNCTION_PREFIX.length);
    return rest.startsWith('/api/') || rest === '/api' ? rest : `/api${rest}`;
  }
  if (cleaned === '/api' || cleaned.startsWith('/api/')) {
    return cleaned;
  }
  return cleaned.startsWith('/') ? `/api${cleaned}` : `/api/${cleaned}`;
}

export async function handler(event: ServerlessEvent, context: unknown) {
  const normalizedPath = normalizeApiPath(typeof event?.path === 'string' ? event.path : '/');
  const normalizedEvent: ServerlessEvent = {
    ...event,
    path: normalizedPath,
  };

  if (typeof event?.rawUrl === 'string' && event.rawUrl) {
    try {
      const parsed = new URL(event.rawUrl);
      parsed.pathname = normalizeApiPath(parsed.pathname);
      normalizedEvent.rawUrl = parsed.toString();
    } catch {
      // Preserve rawUrl if malformed
    }
  }

  return wrappedHandler(normalizedEvent as never, context as never);
}
