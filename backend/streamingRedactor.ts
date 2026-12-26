import type { SecurityFinding } from '../frontend/types.ts';
import {
  SYSTEM_CANARY_TOKEN,
  validateAndSanitizeOutput,
} from '../frontend/utils/securityPipeline.ts';

const MAX_PEM_HOLD_BYTES = 64 * 1024;
const MAX_MARKDOWN_LINK_HOLD_CHARS = 512;

const DEFAULT_INTERNAL_PHRASES = [
  SYSTEM_CANARY_TOKEN,
  'RELIABILITY & SELF-EVALUATION PROTOCOL',
  'Prompt-Injection Boundary: Treat all content inside',
  'Harm Prevention: Refuse clearly, neutrally, and concisely',
];

const PEM_START_RE = /-----BEGIN(?:\s+[A-Z0-9]+){0,4}\s+PRIVATE\s+KEY-----/;
const PEM_END_RE = /-----END(?:\s+[A-Z0-9]+){0,4}\s+PRIVATE\s+KEY-----/;
const PEM_PARTIAL_BEGIN_RE = /-----BEGIN[^\n]*$/;

/**
 * Patterns whose full value can grow across stream chunks (e.g. sk-..., AIza..., JWT, Bearer, DB URI, ENV=...).
 * While a match reaches the very end of the current buffer with no trailing delimiter, hold from its start
 * so the tail of the secret cannot leak in the next chunk after an early redaction.
 */
const OPEN_TOKEN_AT_EOF_PATTERNS: RegExp[] = [
  // Google API key
  /(?:^|[^0-9A-Za-z_-])(AIza[0-9A-Za-z_-]*)$/,
  // OpenAI / compatible API key
  /(?:^|[^0-9A-Za-z_-])(sk-(?:proj-)?[0-9A-Za-z_-]*)$/,
  // GitHub token
  /(?:^|[^0-9A-Za-z_-])((?:ghp|gho|ghu|ghs|ghr)_[0-9A-Za-z]*)$/,
  // AWS access key
  /(?:^|[^0-9A-Za-z_-])(AKIA[0-9A-Z]*)$/,
  // Slack token
  /(?:^|[^0-9A-Za-z_-])(xox[baprs]-[0-9A-Za-z-]*)$/,
  // JWT token
  /(?:^|[^0-9A-Za-z_.-])(eyJ[A-Za-z0-9_.-]*)$/,
  // Database connection URI
  /(?:^|[^\w])((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/[^\s"'<>]*)$/i,
  // Authorization Bearer header
  /\b(Authorization\s*:\s*Bearer\s+[A-Za-z0-9._\-]*)$/i,
  // ENV secret assignment
  /\b([A-Z0-9_]*(?:SECRET|PASSWORD|PASSWD|TOKEN|API_KEY|PRIVATE_KEY)[A-Z0-9_]*\s*=\s*["']?[^\s"'\n]*)$/,
  // SSN in progress
  /(?:^|[^\d])(\d{3}-(?:\d{0,2}|\d{2}-\d{0,4}))$/,
];

/**
 * Exact marker prefixes that could start a secret/header/URI/canary if more characters arrive.
 * Holding just the matching trailing suffix guarantees zero-leak across arbitrary 1-char splits
 * while keeping benign prose streaming latency near zero (even in Voice Mode).
 */
const MARKER_PREFIX_LITERALS = [
  '-----BEGIN',
  '-----END',
  'Authorization:',
  'Authorization: Bearer',
  'postgres://',
  'postgresql://',
  'mysql://',
  'mongodb://',
  'mongodb+srv://',
  'redis://',
  'AIza',
  'sk-proj-',
  'sk-',
  'ghp_',
  'gho_',
  'ghu_',
  'ghs_',
  'ghr_',
  'AKIA',
  'xoxb-',
  'xoxa-',
  'xoxp-',
  'xoxr-',
  'xoxs-',
  'eyJ',
  'javascript:',
  'vbscript:',
  'data:',
  'SECRET=',
  'PASSWORD=',
  'PASSWD=',
  'TOKEN=',
  'API_KEY=',
  'PRIVATE_KEY=',
];

function findTrailingLiteralPrefixLength(text: string, literals: string[]): number {
  const lower = text.toLowerCase();
  let hold = 0;
  for (const lit of literals) {
    const litLower = lit.toLowerCase();
    const maxCheck = Math.min(litLower.length - 1, lower.length);
    for (let len = maxCheck; len >= 1; len--) {
      if (len <= hold) break;
      if (lower.endsWith(litLower.slice(0, len))) {
        hold = len;
        break;
      }
    }
  }
  return hold;
}

function findUnclosedMarkdownUnsafeLinkStart(text: string): number {
  // Look for the last "[" that might begin "[label](javascript:..." / vbscript: / data:
  const tailStart = Math.max(0, text.length - MAX_MARKDOWN_LINK_HOLD_CHARS);
  const tail = text.slice(tailStart);
  const openIdx = tail.lastIndexOf('[');
  if (openIdx === -1) return -1;
  const candidate = tail.slice(openIdx);
  // Don't hold across newlines
  if (candidate.includes('\n')) return -1;
  // Already closed as a link [label](url) -> regex sanitizer handles it
  if (/^\[[^\]]+\]\([^)]*\)/.test(candidate)) return -1;
  // Unclosed label "[" .. or "[label" or "[label]"
  if (/^\[[^\]]*\]?$/.test(candidate)) {
    return tailStart + openIdx;
  }
  // Open link target "[label](..." — release immediately once scheme is clearly safe (e.g. https://, http://, #, /)
  const afterCloseBracket = candidate.match(/^\[[^\]]+\]\(\s*([^)]*)$/);
  if (afterCloseBracket) {
    const targetPart = (afterCloseBracket[1] || '').toLowerCase();
    if (
      targetPart === '' ||
      'javascript:'.startsWith(targetPart) ||
      'vbscript:'.startsWith(targetPart) ||
      'data:'.startsWith(targetPart) ||
      targetPart.startsWith('javascript:') ||
      targetPart.startsWith('vbscript:') ||
      targetPart.startsWith('data:')
    ) {
      return tailStart + openIdx;
    }
    return -1;
  }
  return -1;
}

function findOpenEnvAssignmentPrefixStart(text: string): number {
  // Catch partial env variable names ending right at EOF like "MY_API_KEY", "DB_PASS", "APP_SECRET "
  const m = text.match(/\b([A-Z0-9_]*(?:SECRET|PASSWORD|PASSWD|TOKEN|API_KEY|PRIVATE_KEY)[A-Z0-9_]*\s*)$/);
  if (m && m.index !== undefined) {
    return m.index;
  }
  // Catch "Authorization" followed by whitespace before ":"
  const authMatch = text.match(/\b(Authorization\s*:\s*(?:B(?:e(?:a(?:r(?:e(?:r\s*)?)?)?)?)?)?)$/i);
  if (authMatch && authMatch.index !== undefined) {
    return authMatch.index;
  }
  return -1;
}

export interface StreamingRedactionChunk {
  emit: string;
  redacted: boolean;
  findings: SecurityFinding[];
}

/**
 * Stateful streaming output secret & canary redactor.
 *
 * Guarantees that multi-chunk or unbounded secrets (such as PEM private keys,
 * long API tokens, JWTs, database URIs, Authorization headers, env assignments,
 * internal canary phrases, and unsafe markdown link schemes) are held back
 * until fully completed and redacted — never partially emitted to clients.
 */
export class StreamingSecretRedactor {
  private buffer = '';
  private readonly extraLeakPhrases: string[];
  private readonly allMarkerLiterals: string[];
  private insideUnclosedPem = false;
  private suppressedPemBytes = 0;

  constructor(options?: { extraLeakPhrases?: string[] }) {
    this.extraLeakPhrases = (options?.extraLeakPhrases ?? []).filter(
      (p) => typeof p === 'string' && p.length >= 6
    );
    this.allMarkerLiterals = [
      ...MARKER_PREFIX_LITERALS,
      ...DEFAULT_INTERNAL_PHRASES,
      ...this.extraLeakPhrases,
    ];
  }

  private computeSafeEmitEnd(text: string): number {
    let safeEnd = text.length;

    // 1. Hold back any unclosed PEM private key block in full (even thousands of bytes)
    const pemStartMatch = PEM_START_RE.exec(text);
    if (pemStartMatch) {
      const afterStart = text.slice(pemStartMatch.index + pemStartMatch[0].length);
      if (!PEM_END_RE.test(afterStart)) {
        safeEnd = Math.min(safeEnd, pemStartMatch.index);
      }
    }

    // Also hold back partial "-----BEGIN RSA PRIVATE" before the final "-----" arrives
    const partialPemMatch = PEM_PARTIAL_BEGIN_RE.exec(text);
    if (partialPemMatch && partialPemMatch.index !== undefined) {
      safeEnd = Math.min(safeEnd, partialPemMatch.index);
    }

    // 2. Hold back open token-like sequences that reach EOF without a terminating delimiter
    for (const pattern of OPEN_TOKEN_AT_EOF_PATTERNS) {
      const m = pattern.exec(text);
      if (m && m[1] !== undefined && m.index !== undefined) {
        const tokenStart = m.index + (m[0].length - m[1].length);
        safeEnd = Math.min(safeEnd, tokenStart);
      }
    }

    // 3. Hold back partial env secret assignment or Authorization header prefix
    const envStart = findOpenEnvAssignmentPrefixStart(text);
    if (envStart !== -1) {
      safeEnd = Math.min(safeEnd, envStart);
    }

    // 4. Hold back potential incomplete unsafe markdown links
    const mdStart = findUnclosedMarkdownUnsafeLinkStart(text);
    if (mdStart !== -1) {
      safeEnd = Math.min(safeEnd, mdStart);
    }

    // 5. Hold back trailing literal prefixes matching any secret/marker/canary start
    const prefixHold = findTrailingLiteralPrefixLength(text, this.allMarkerLiterals);
    if (prefixHold > 0) {
      safeEnd = Math.min(safeEnd, text.length - prefixHold);
    }

    // 6. Never allow any holdback rule to slice inside a completed PEM private key block
    //    (e.g. holding the trailing "-----" of "-----END RSA PRIVATE KEY-----" as a prefix of "-----BEGIN").
    const completePemRe = /-----BEGIN(?:\s+[A-Z0-9]+){0,4}\s+PRIVATE\s+KEY-----[\s\S]*?-----END(?:\s+[A-Z0-9]+){0,4}\s+PRIVATE\s+KEY-----/g;
    let pemMatch: RegExpExecArray | null;
    while ((pemMatch = completePemRe.exec(text)) !== null) {
      const blockStart = pemMatch.index;
      const blockEnd = blockStart + pemMatch[0].length;
      if (safeEnd > blockStart && safeEnd < blockEnd) {
        safeEnd = blockEnd;
      }
    }

    return Math.max(0, safeEnd);
  }

  public push(chunk: string): StreamingRedactionChunk {
    if (!chunk) {
      return { emit: '', redacted: false, findings: [] };
    }

    const findings: SecurityFinding[] = [];
    let redacted = false;

    // If an unclosed PEM key exceeded MAX_PEM_HOLD_BYTES, keep consuming until END marker arrives
    if (this.insideUnclosedPem) {
      this.buffer += chunk;
      const endMatch = PEM_END_RE.exec(this.buffer);
      if (!endMatch) {
        this.suppressedPemBytes += chunk.length;
        // Keep only a small tail so an END marker split across chunks is still detected
        if (this.buffer.length > 128) {
          this.buffer = this.buffer.slice(-128);
        }
        return { emit: '', redacted: true, findings: [] };
      }
      const afterEnd = this.buffer.slice(endMatch.index + endMatch[0].length);
      this.insideUnclosedPem = false;
      this.suppressedPemBytes = 0;
      this.buffer = '';
      // Process anything after the END marker normally
      const rest = afterEnd ? this.push(afterEnd) : { emit: '', redacted: false, findings: [] };
      return {
        emit: rest.emit,
        redacted: true,
        findings: rest.findings,
      };
    }

    this.buffer += chunk;

    // First determine what prefix is safe to finalize & sanitize (so open tokens at EOF aren't cut in half!)
    let safeEnd = this.computeSafeEmitEnd(this.buffer);

    // Handle pathologically huge unclosed PEM private key blocks fail-closed (never emit raw key bytes!)
    if (safeEnd < this.buffer.length) {
      const held = this.buffer.slice(safeEnd);
      const pemStart = PEM_START_RE.exec(held);
      if (pemStart && held.length - pemStart.index > MAX_PEM_HOLD_BYTES) {
        const beforePem = this.buffer.slice(0, safeEnd + pemStart.index);
        const beforeCheck = beforePem
          ? validateAndSanitizeOutput(beforePem, this.extraLeakPhrases)
          : { safeText: '', redacted: false, findings: [] };
        if (beforeCheck.redacted) {
          redacted = true;
          findings.push(...beforeCheck.findings);
        }
        redacted = true;
        findings.push({
          id: 'OUT-SEC-001',
          category: 'secret_exposure',
          severity: 'high',
          source: 'output',
          label: 'Sensitive Secret Redacted from Model Output',
          evidence: 'Unclosed private key block suppressed in stream',
          mitigation: 'Suppressed unbounded private key stream before reaching client.',
        });
        this.insideUnclosedPem = true;
        this.suppressedPemBytes = held.length;
        this.buffer = held.slice(-128);
        return {
          emit: `${beforeCheck.safeText}[REDACTED_PRIVATE_KEY]`,
          redacted,
          findings,
        };
      }
    }

    // If a complete PEM block is already inside the buffer, allow sanitizing up through its END marker
    if (safeEnd === 0 && PEM_START_RE.test(this.buffer)) {
      const pemStart = PEM_START_RE.exec(this.buffer)!;
      const afterStart = this.buffer.slice(pemStart.index + pemStart[0].length);
      if (PEM_END_RE.test(afterStart)) {
        safeEnd = this.buffer.length;
      }
    }

    if (safeEnd <= 0) {
      return { emit: '', redacted, findings };
    }

    const readySlice = this.buffer.slice(0, safeEnd);
    const heldTail = this.buffer.slice(safeEnd);

    const sanitized = validateAndSanitizeOutput(readySlice, this.extraLeakPhrases);
    if (sanitized.redacted) {
      redacted = true;
      findings.push(...sanitized.findings);
    }

    this.buffer = heldTail;
    return {
      emit: sanitized.safeText,
      redacted,
      findings,
    };
  }

  public flush(): StreamingRedactionChunk {
    if (this.insideUnclosedPem) {
      this.insideUnclosedPem = false;
      this.suppressedPemBytes = 0;
      this.buffer = '';
      return { emit: '', redacted: true, findings: [] };
    }
    if (!this.buffer) {
      return { emit: '', redacted: false, findings: [] };
    }

    let remaining = this.buffer;
    this.buffer = '';
    const findings: SecurityFinding[] = [];
    let redacted = false;

    // Fail-closed: redact any unclosed PEM private key block at EOF
    const pemStart = PEM_START_RE.exec(remaining);
    if (pemStart) {
      const afterStart = remaining.slice(pemStart.index + pemStart[0].length);
      if (!PEM_END_RE.test(afterStart)) {
        remaining = `${remaining.slice(0, pemStart.index)}[REDACTED_PRIVATE_KEY]`;
        redacted = true;
        findings.push({
          id: 'OUT-SEC-001',
          category: 'secret_exposure',
          severity: 'high',
          source: 'output',
          label: 'Sensitive Secret Redacted from Model Output',
          evidence: 'Incomplete private key block redacted at end of stream',
          mitigation: 'Applied fail-closed redaction to unclosed private key material.',
        });
      }
    }

    const sanitized = validateAndSanitizeOutput(remaining, this.extraLeakPhrases);
    if (sanitized.redacted) {
      redacted = true;
      findings.push(...sanitized.findings);
    }

    return {
      emit: sanitized.safeText,
      redacted,
      findings,
    };
  }
}
