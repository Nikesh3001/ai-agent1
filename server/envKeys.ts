const PLACEHOLDER_VALUES = new Set([
  'MY_GEMINI_API_KEY',
  'MY_GOOGLE_API_KEY',
  'YOUR_GEMINI_API_KEY',
  'YOUR_API_KEY',
  'MY_NVIDIA_API_KEY',
  'YOUR_NVIDIA_API_KEY',
]);

/**
 * Normalizes a server-side environment secret by trimming whitespace,
 * stripping matching surrounding quotes, and rejecting template placeholders.
 */
export function normalizeEnvSecret(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  let value = raw.trim();
  if (
    value.length >= 2 &&
    ((value.startsWith('"') && value.endsWith('"')) ||
      (value.startsWith("'") && value.endsWith("'")))
  ) {
    value = value.slice(1, -1).trim();
  }
  if (!value || PLACEHOLDER_VALUES.has(value.toUpperCase())) {
    return null;
  }
  return value;
}

/**
 * Resolves the server-side Gemini API key from standard Google SDK env vars.
 * Never reads browser-exposed VITE_* variables.
 */
export function resolveGeminiApiKey(
  env: Record<string, string | undefined> = process.env
): string | null {
  return (
    normalizeEnvSecret(env.GEMINI_API_KEY) ||
    normalizeEnvSecret(env.GOOGLE_API_KEY) ||
    normalizeEnvSecret(env.GOOGLE_GENAI_API_KEY)
  );
}

/**
 * Resolves the optional server-side NVIDIA NIM fallback API key.
 * Never reads browser-exposed VITE_* variables.
 */
export function resolveNvidiaApiKey(
  env: Record<string, string | undefined> = process.env
): string | null {
  return normalizeEnvSecret(env.NVIDIA_API_KEY);
}
