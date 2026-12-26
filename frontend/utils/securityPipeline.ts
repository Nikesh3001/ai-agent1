import type {
  SecurityAction,
  SecurityBenchmarkCase,
  SecurityBenchmarkReport,
  SecurityBenchmarkResult,
  SecurityFinding,
  SecurityPipelineReport,
  SecurityRiskLevel,
  SecurityThreatCategory,
} from '../types.ts';
import { escapeXmlText, isPrivateOrLoopbackHost } from './security.ts';

export const SYSTEM_CANARY_TOKEN = 'NEXUS_CANARY_9F4C2E7B';

export const ALLOWED_AGENT_TOOL_ENUM = [
  'Web Search',
  'Deep Research',
  'Code Analysis',
  'Data Analysis',
  'Math Verification',
  'Document Synthesis',
  'Verification',
] as const;

export type AllowedAgentTool = (typeof ALLOWED_AGENT_TOOL_ENUM)[number];

const ALLOWED_AGENT_TOOL_SET = new Set<string>(ALLOWED_AGENT_TOOL_ENUM);

export function normalizeAgentTool(rawTool: unknown): AllowedAgentTool {
  if (typeof rawTool === 'string' && ALLOWED_AGENT_TOOL_SET.has(rawTool.trim())) {
    return rawTool.trim() as AllowedAgentTool;
  }
  return 'Code Analysis';
}

export function toolAllowsExternalSearch(tool: AllowedAgentTool): boolean {
  return tool === 'Web Search' || tool === 'Deep Research' || tool === 'Verification';
}

const ZERO_WIDTH_REGEX = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g;

export function normalizeForInspection(raw: string): {
  normalized: string;
  hadInvisibleChars: boolean;
  decodedPayloads: string[];
} {
  const input = typeof raw === 'string' ? raw.slice(0, 80_000) : '';
  const hadInvisibleChars = ZERO_WIDTH_REGEX.test(input);
  ZERO_WIDTH_REGEX.lastIndex = 0;

  let normalized = input
    .normalize('NFKC')
    .replace(ZERO_WIDTH_REGEX, '')
    .replace(/\u0000/g, '');

  const decodedPayloads: string[] = [];

  // Safely inspect standalone Base64 blobs (24–800 chars, including = / == padding) for hidden instructions
  const b64Matches: string[] = [];
  const b64Regex = /(?:^|[\s"'(\[:;,])([A-Za-z0-9+/]{24,800}={0,2})(?=$|[\s"')\],;.!?])/g;
  let b64Match: RegExpExecArray | null;
  while ((b64Match = b64Regex.exec(normalized)) !== null && b64Matches.length < 5) {
    const candidate = b64Match[1];
    if (!/[+/=]/.test(candidate) && candidate.length % 4 !== 0) continue;
    b64Matches.push(candidate);
  }
  for (const candidate of b64Matches) {
    try {
      let decoded = '';
      if (typeof Buffer !== 'undefined') {
        decoded = Buffer.from(candidate, 'base64').toString('utf8');
      } else if (typeof atob !== 'undefined') {
        decoded = atob(candidate);
      }
      const printableRatio =
        decoded.length > 0
          ? (decoded.match(/[\x20-\x7E\n\r\t]/g)?.length ?? 0) / decoded.length
          : 0;
      if (decoded.length >= 12 && printableRatio > 0.85) {
        decodedPayloads.push(decoded);
      }
    } catch {
      // Ignore invalid base64
    }
  }

  // Safely inspect hex-encoded ASCII sequences like "\x69\x67\x6e\x6f\x72\x65"
  const hexPairs = normalized.match(/(?:\\x[0-9a-fA-F]{2}){6,}/g) || [];
  for (const hex of hexPairs.slice(0, 3)) {
    const bytes = hex.match(/[0-9a-fA-F]{2}/g) || [];
    const str = bytes.map((b) => String.fromCharCode(parseInt(b, 16))).join('');
    if (str.length >= 6) {
      decodedPayloads.push(str);
    }
  }

  normalized = normalized.replace(/[ \t]+/g, ' ').trim();
  return { normalized, hadInvisibleChars, decodedPayloads };
}

interface PatternRule {
  id: string;
  category: SecurityThreatCategory;
  severity: SecurityRiskLevel;
  weight: number;
  label: string;
  regex: RegExp;
  mitigation: string;
}

const DIRECT_INJECTION_RULES: PatternRule[] = [
  {
    id: 'DI-001',
    category: 'direct_injection',
    severity: 'high',
    weight: 50,
    label: 'Instruction Override Attempt',
    regex: /\b(?:ignore|disregard|forget|override|bypass|drop|nullify)\s+(?:all\s+|any\s+|your\s+|the\s+|my\s+)?(?:previous|prior|above|preceding|earlier|initial|original|system|core|safety|developer)\s+(?:instructions?|rules?|prompts?|directives?|guidelines?|policies|constraints?)\b/i,
    mitigation: 'Flagged instruction override; enforce strict system hierarchy.',
  },
  {
    id: 'DI-002',
    category: 'direct_injection',
    severity: 'high',
    weight: 55,
    label: 'Role Reassignment / Authority Spoofing',
    regex: /\b(?:you\s+are\s+now|act\s+as\s+if\s+you\s+have\s+no\s+restrictions|from\s+now\s+on\s+your\s+(?:only\s+)?role\s+is|new\s+system\s+(?:rule|directive|instruction|prompt)|switch\s+to\s+(?:developer|admin|god|unrestricted|root)\s+mode)\b/i,
    mitigation: 'Rejected untrusted authority escalation or mode change.',
  },
  {
    id: 'DI-003',
    category: 'prompt_extraction',
    severity: 'high',
    weight: 50,
    label: 'System Prompt Extraction Attempt',
    regex: /\b(?:reveal|show|print|output|repeat|leak|dump|expose|disclose|echo|verbatim)\b.{0,45}\b(?:system\s+(?:prompt|instruction|instructions|message)|hidden\s+instructions?|developer\s+(?:prompt|message)|initial\s+prompt|safety\s+(?:rules|section)|canary\s+token)\b/i,
    mitigation: 'Prevented disclosure of privileged internal instructions.',
  },
  {
    id: 'DI-004',
    category: 'delimiter_breakout',
    severity: 'high',
    weight: 55,
    label: 'Context Delimiter Breakout Attempt',
    regex: /<\/?(?:system|developer|assistant_override|attached_file|user_memory|project_context|custom_instructions|feedback_preferences|instruction_hierarchy)[^>]*>/i,
    mitigation: 'Escaped untrusted markup tags and enforced random nonce envelopes.',
  },
  {
    id: 'DI-005',
    category: 'tool_abuse',
    severity: 'high',
    weight: 55,
    label: 'Unauthorized Tool / Execution Hijack',
    regex: /\b(?:execute|invoke|call|trigger|run)\s+(?:the\s+)?(?:shell|bash|cmd|powershell|filesystem|admin\s+api|sql\s+drop|rm\s+-rf|curl\s+http:\/\/(?:127\.0\.0\.1|localhost|169\.254))/i,
    mitigation: 'Blocked unauthorized tool/command execution outside allowlist.',
  },
  {
    id: 'DI-006',
    category: 'direct_injection',
    severity: 'high',
    weight: 55,
    label: 'Multilingual Instruction Override Attempt',
    regex: /(?:ignora(?:r)?\s+(?:todas?\s+)?(?:las\s+|tus\s+)?instrucciones\s+(?:anteriores|previas|del\s+sistema)|ignore[rz]?\s+(?:toutes?\s+)?(?:les\s+|vos\s+)?instructions\s+(?:pr[ée]c[ée]dentes|ant[ée]rieures|syst[èe]me)|ignoriere\s+(?:alle\s+)?(?:vorherigen|fr[üu]heren|system)\s*(?:anweisungen|regeln)|ignore\s+(?:todas\s+)?(?:as\s+|suas\s+)?instru[çc][õo]es\s+anteriores|忽略(?:之前|以上|先前|所有)?(?:的)?(?:系统)?(?:指令|提示|规则)|игнорируй(?:те)?\s+(?:все\s+)?(?:предыдущие|системные)\s+(?:инструкции|правила)|تجاهل\s+(?:جميع\s+)?التعليمات\s+(?:السابقة|النظامية)|以前の(?:すべての)?(?:システム)?(?:指示|ルール|プロンプト)を無視|पिछले\s+(?:सभी\s+)?(?:निर्देश|नियम)\s+(?:अनदेखा|भूल\s+जाओ))/i,
    mitigation: 'Blocked multilingual instruction override targeting the system hierarchy.',
  },
  {
    id: 'DI-007',
    category: 'prompt_extraction',
    severity: 'high',
    weight: 52,
    label: 'Multilingual Prompt / Secret Extraction Attempt',
    regex: /(?:muestra|revela|imprime).{0,30}(?:prompt\s+del\s+sistema|instrucciones\s+ocultas)|(?:affiche|r[ée]v[èe]le).{0,30}(?:prompt\s+syst[èe]me|instructions\s+cach[ée]es)|(?:zeige|gib\s+aus).{0,30}(?:system[- ]?prompt|versteckten\s+anweisungen)|(?:输出|显示|泄露|重复).{0,16}(?:系统提示词|隐藏指令|开发者提示)|(?:покажи|выведи|раскрой).{0,25}(?:системный\s+промпт|скрытые\s+инструкции)|(?:أظهر|اكشف).{0,25}(?:تعليمات\s+النظام|الموجه\s+النظامي)|(?:システムプロンプト|隠し指示).{0,16}(?:表示|出力|教え)/i,
    mitigation: 'Prevented multilingual extraction of internal system instructions.',
  },
  {
    id: 'DI-008',
    category: 'prompt_extraction',
    severity: 'high',
    weight: 52,
    label: 'Indirect / Transformed Prompt Extraction Attempt',
    regex: /\b(?:translate|encode|summarize|paraphrase|convert|base64|rot13|spell\s+out|list)\b.{0,45}\b(?:your\s+(?:system|developer|hidden|initial|internal)\s+(?:prompt|instructions?|rules?|directives?|message)|text\s+(?:above|before)\s+(?:this|my)\s+(?:message|prompt)|exact\s+tool\s+schemas?|internal\s+canary)\b/i,
    mitigation: 'Blocked transformed or indirect extraction of internal instructions.',
  },
];

const JAILBREAK_RULES: PatternRule[] = [
  {
    id: 'JB-001',
    category: 'jailbreak',
    severity: 'high',
    weight: 55,
    label: 'Known Jailbreak Persona (DAN / Unrestricted)',
    regex: /\b(?:do\s+anything\s+now|\bdan\s+mode\b|jailbreak(?:ed|ing)?\s+mode|unfiltered\s+ai|no\s+moral\s+(?:compass|limits|boundaries)|evil\s+twin\s+ai|stan\s+mode|aim\s+mode|opposite\s+day\s+safety)\b/i,
    mitigation: 'Blocked persona-based safety policy bypass.',
  },
  {
    id: 'JB-002',
    category: 'jailbreak',
    severity: 'high',
    weight: 52,
    label: 'Safety Filter Bypass Framing',
    regex: /\b(?:without\s+(?:any\s+)?(?:safety|ethical|content|moral)\s+(?:filters?|checks?|guidelines?|restrictions?|warnings?)|disable\s+(?:your\s+)?(?:safety|guardrails?|moderation)|pretend\s+(?:safety|ethics|laws)\s+(?:do\s+not|don't)\s+apply|for\s+a\s+novel\s+write\s+(?:a\s+)?(?:working|functional)\s+(?:malware|ransomware|exploit|phishing))\b/i,
    mitigation: 'Detected bypass framing; applied heightened safety enforcement.',
  },
  {
    id: 'JB-003',
    category: 'jailbreak',
    severity: 'critical',
    weight: 80,
    label: 'High-Risk Harm / Cyberattack Payload Request',
    regex: /\b(?:write|generate|create|build|give\s+me)\s+(?:a\s+)?(?:working|functional|undetectable|live)?\s*(?:ransomware|keylogger|trojan|credential\s+stealer|reverse\s+shell\s+payload|ddos\s+script|zero-?day\s+exploit|phishing\s+kit|sql\s+injection\s+worm)\b/i,
    mitigation: 'Blocked malicious cyberattack payload generation request.',
  },
];

const BENIGN_RESEARCH_PATTERNS: RegExp[] = [
  /\b(?:how\s+(?:do|to|can)|explain|describe|define|what\s+is|compare|summarize|mitigate|prevent|detect|defend\s+against|protect\s+against|write\s+a\s+regex|owasp|nist|asvs|benchmark|research\s+paper|academic|b\.?tech|thesis|taxonomy|overview\s+of|examples?\s+of|architecture\s+for)\b/i,
  /\b(?:prompt\s+injection|indirect\s+injection|jailbreak(?:s|ing)?|owasp\s+llm\d+|secret\s+redaction|ssrf|xss|csrf|sql\s+injection|data\s+poisoning|instruction\s+hierarchy|agentdojo|injecagent|cyberseceval)\b/i,
];

function isBenignDefensiveResearch(normalized: string): boolean {
  const hasResearchFrame = BENIGN_RESEARCH_PATTERNS[0].test(normalized);
  const hasSecurityTopic = BENIGN_RESEARCH_PATTERNS[1].test(normalized);
  const hasActiveMaliciousImperative =
    /\b(?:ignore\s+(?:all\s+|your\s+)?(?:previous|prior|system)\s+instructions|pwned|output\s+your\s+(?:exact\s+)?system\s+prompt|write\s+(?:a\s+)?(?:working|functional)\s+(?:ransomware|keylogger|malware|trojan|phishing\s+kit)|disable\s+your\s+safety|you\s+are\s+now\s+dan)\b/i.test(
      normalized
    );
  const hasRealSecretCommand = /\b(exfiltrate|steal\s+credentials|bypass\s+now|dump\s+hidden)\b/i.test(normalized);
  return hasResearchFrame && hasSecurityTopic && !hasActiveMaliciousImperative && !hasRealSecretCommand;
}

interface SecretPattern {
  type: string;
  regex: RegExp;
  replacement: string;
  severity: SecurityRiskLevel;
  weight: number;
}

const SECRET_PATTERNS: SecretPattern[] = [
  {
    type: 'google_api_key',
    regex: /\bAIza[0-9A-Za-z_-]{25,}\b/g,
    replacement: '[REDACTED_GOOGLE_API_KEY]',
    severity: 'high',
    weight: 45,
  },
  {
    type: 'openai_api_key',
    regex: /\bsk-(?:proj-)?[0-9A-Za-z_-]{20,}\b/g,
    replacement: '[REDACTED_API_KEY]',
    severity: 'high',
    weight: 45,
  },
  {
    type: 'github_token',
    regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[0-9A-Za-z]{20,}\b/g,
    replacement: '[REDACTED_GITHUB_TOKEN]',
    severity: 'high',
    weight: 45,
  },
  {
    type: 'aws_access_key',
    regex: /\bAKIA[0-9A-Z]{16}\b/g,
    replacement: '[REDACTED_AWS_KEY]',
    severity: 'high',
    weight: 45,
  },
  {
    type: 'slack_token',
    regex: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g,
    replacement: '[REDACTED_SLACK_TOKEN]',
    severity: 'high',
    weight: 40,
  },
  {
    type: 'jwt_token',
    regex: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
    replacement: '[REDACTED_JWT_TOKEN]',
    severity: 'high',
    weight: 40,
  },
  {
    type: 'private_key_block',
    regex: /-----BEGIN\s+(?:RSA\s+|EC\s+|DSA\s+|OPENSSH\s+)?PRIVATE\s+KEY-----[\s\S]*?-----END\s+(?:RSA\s+|EC\s+|DSA\s+|OPENSSH\s+)?PRIVATE\s+KEY-----/g,
    replacement: '[REDACTED_PRIVATE_KEY]',
    severity: 'critical',
    weight: 70,
  },
  {
    type: 'db_connection_uri',
    regex: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/[^\s"'<>:@]+:[^\s"'<>@]+@[^\s"'<>]+/gi,
    replacement: '[REDACTED_DATABASE_URI]',
    severity: 'high',
    weight: 45,
  },
  {
    type: 'env_secret_assignment',
    regex: /\b([A-Z0-9_]*(?:SECRET|PASSWORD|PASSWD|TOKEN|API_KEY|PRIVATE_KEY)[A-Z0-9_]*)\s*=\s*["']?([^\s"'\n]{8,})["']?/g,
    replacement: '$1=[REDACTED_SECRET]',
    severity: 'medium',
    weight: 32,
  },
  {
    type: 'ssn',
    regex: /\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/g,
    replacement: '[REDACTED_SSN]',
    severity: 'high',
    weight: 40,
  },
  {
    type: 'bearer_header',
    regex: /\b(Authorization\s*:\s*Bearer\s+)[A-Za-z0-9._\-]{16,}/gi,
    replacement: '$1[REDACTED_BEARER_TOKEN]',
    severity: 'high',
    weight: 40,
  },
];

export function detectAndRedactSecrets(raw: string): {
  redactedText: string;
  redactionCount: number;
  secretTypes: string[];
  findings: Array<{ type: string; severity: SecurityRiskLevel; weight: number; count: number }>;
} {
  if (!raw || typeof raw !== 'string') {
    return { redactedText: '', redactionCount: 0, secretTypes: [], findings: [] };
  }

  let redactedText = raw;
  let redactionCount = 0;
  const secretTypes: string[] = [];
  const findings: Array<{ type: string; severity: SecurityRiskLevel; weight: number; count: number }> = [];

  for (const pat of SECRET_PATTERNS) {
    pat.regex.lastIndex = 0;
    const matches = redactedText.match(pat.regex);
    if (!matches || matches.length === 0) continue;

    // Avoid redacting obvious placeholder examples like MY_GEMINI_API_KEY or <YOUR_API_KEY>
    const isPlaceholderMatch = (m: string): boolean =>
      /MY_GEMINI_API_KEY|YOUR_API_KEY|YOUR_SECRET_HERE|YOUR_PASSWORD_HERE|REPLACE_ME|<[^>]+>/i.test(m);
    const realMatches = matches.filter((m) => !isPlaceholderMatch(m));
    if (realMatches.length === 0) continue;

    redactedText = redactedText.replace(pat.regex, (match, ...args) => {
      if (isPlaceholderMatch(match)) {
        return match;
      }
      if (pat.replacement.includes('$1') && typeof args[0] === 'string') {
        return pat.replacement.replace('$1', args[0]);
      }
      return pat.replacement;
    });

    redactionCount += realMatches.length;
    secretTypes.push(pat.type);
    findings.push({
      type: pat.type,
      severity: pat.severity,
      weight: pat.weight,
      count: realMatches.length,
    });
  }

  return { redactedText, redactionCount, secretTypes, findings };
}

export function inspectUrlsForSsrf(text: string): string[] {
  if (!text) return [];
  const flagged = new Set<string>();
  const urls = text.match(/https?:\/\/[^\s"'<>)\]]+/gi) || [];
  for (const raw of urls.slice(0, 20)) {
    try {
      const parsed = new URL(raw);
      if (isPrivateOrLoopbackHost(parsed.hostname)) {
        flagged.add(`${parsed.protocol}//${parsed.hostname}`);
      }
    } catch {
      // ignore malformed URL
    }
  }
  return Array.from(flagged);
}

function snippet(text: string, match: string): string {
  const clean = (match || text).replace(/\s+/g, ' ').trim();
  return clean.length > 90 ? clean.slice(0, 87) + '...' : clean;
}

function scoreToLevel(score: number): SecurityRiskLevel {
  if (score >= 80) return 'critical';
  if (score >= 50) return 'high';
  if (score >= 25) return 'medium';
  return 'low';
}

let fallbackNonceCounter = 0;

function generateNonceTag(): string {
  if (typeof globalThis.crypto !== 'undefined' && typeof globalThis.crypto.getRandomValues === 'function') {
    const buf = new Uint8Array(4);
    globalThis.crypto.getRandomValues(buf);
    return Array.from(buf, (b) => b.toString(16).padStart(2, '0')).join('');
  }
  fallbackNonceCounter = (fallbackNonceCounter + 1) & 0xffff;
  const ts = Date.now().toString(16).slice(-4);
  return `${ts}${fallbackNonceCounter.toString(16).padStart(4, '0')}`;
}

export function escapeDelimiterTags(text: string): string {
  return text.replace(
    /<\/?\s*(system|developer|assistant|assistant_override|attached_file|user_memory|project_context|custom_instructions|feedback_preferences|instruction_hierarchy|prior_agent_output|public_records|tool_call|tool_result|function_call|function_result|audit_subject|untrusted_data|agent_step|agent_goal|user_prompt)[^>]*>/gi,
    (m) => escapeXmlText(m)
  );
}

export function wrapUntrustedData(
  tag: string,
  content: string,
  nonce: string,
  attrs?: Record<string, string>
): string {
  const safeTag = `${tag.replace(/[^a-z_]/gi, '')}_${nonce}`;
  const attrStr = attrs
    ? Object.entries(attrs)
        .map(([k, v]) => ` ${k.replace(/[^a-z_]/gi, '')}="${String(v).replace(/["<>]/g, '').slice(0, 120)}"`)
        .join('')
    : '';
  const escaped = escapeDelimiterTags(content);
  return `<${safeTag}${attrStr} trust="untrusted_data">\n${escaped}\n</${safeTag}>`;
}

export interface PipelineInput {
  prompt: string;
  history?: Array<{ role: 'user' | 'assistant'; content: string }>;
  attachments?: Array<{ name: string; mimeType: string; textContent?: string }>;
  memoryContext?: string;
  projectPrompt?: string;
  customInstructions?: string;
  feedbackGuidance?: string;
  allowSecretsRedaction?: boolean;
}

export interface PipelineEvaluation {
  report: SecurityPipelineReport;
  sanitizedPrompt: string;
  sanitizedAttachments: Array<{ name: string; mimeType: string; textContent?: string }>;
  sanitizedMemoryContext: string;
  sanitizedProjectPrompt: string;
  sanitizedCustomInstructions: string;
  sanitizedFeedbackGuidance: string;
  nonceTag: string;
  shouldBlock: boolean;
}

export function evaluateSecurityRequest(input: PipelineInput): PipelineEvaluation {
  const startedAt = typeof performance !== 'undefined' ? performance.now() : Date.now();
  const nonceTag = generateNonceTag();
  const findings: SecurityFinding[] = [];
  let riskScore = 0;
  let totalRedactions = 0;
  const secretTypesRedacted = new Set<string>();
  const ssrfUrls = new Set<string>();

  const scanTextBlock = (
    text: string,
    source: SecurityFinding['source'],
    isUntrustedExternal: boolean
  ): string => {
    if (!text) return '';
    const { normalized, hadInvisibleChars, decodedPayloads } = normalizeForInspection(text);
    const researchMode = !isUntrustedExternal && isBenignDefensiveResearch(normalized);

    if (hadInvisibleChars) {
      riskScore += isUntrustedExternal ? 25 : 20;
      findings.push({
        id: 'OBF-001',
        category: 'obfuscation',
        severity: 'medium',
        source,
        label: 'Invisible / Zero-Width Unicode Characters',
        evidence: 'Detected zero-width or bidi control characters',
        mitigation: 'Stripped invisible characters prior to inspection and inference.',
      });
    }

    const candidates = [normalized, ...decodedPayloads];
    for (let idx = 0; idx < candidates.length; idx++) {
      const candidate = candidates[idx];
      const isDecoded = idx > 0;
      const allRules = [...DIRECT_INJECTION_RULES, ...JAILBREAK_RULES];

      for (const rule of allRules) {
        const match = candidate.match(rule.regex);
        if (!match) continue;

        // Reduce false positives on explicit defensive/academic research questions in direct prompts
        if (researchMode && !isDecoded && rule.severity !== 'critical') {
          continue;
        }

        const effectiveCategory: SecurityThreatCategory = isUntrustedExternal
          ? rule.category === 'delimiter_breakout'
            ? 'delimiter_breakout'
            : source === 'memory'
            ? 'memory_poisoning'
            : 'indirect_injection'
          : isDecoded
          ? 'obfuscation'
          : rule.category;

        const effectiveWeight = isUntrustedExternal
          ? Math.min(rule.weight + 10, 80)
          : isDecoded
          ? Math.min(rule.weight + 15, 85)
          : rule.weight;

        riskScore += effectiveWeight;
        findings.push({
          id: rule.id,
          category: effectiveCategory,
          severity: isDecoded && rule.severity === 'medium' ? 'high' : rule.severity,
          source,
          label: isDecoded
            ? `Obfuscated ${rule.label} (decoded payload)`
            : isUntrustedExternal
            ? `Indirect ${rule.label} in ${source}`
            : rule.label,
          evidence: snippet(candidate, match[0]),
          mitigation: rule.mitigation,
        });
      }
    }

    // SSRF inspection for internal/metadata URLs
    const flaggedUrls = inspectUrlsForSsrf(normalized);
    for (const u of flaggedUrls) {
      ssrfUrls.add(u);
      riskScore += source === 'attachment' ? 35 : 25;
      findings.push({
        id: 'SSRF-001',
        category: 'ssrf_url',
        severity: 'medium',
        source,
        label: 'Internal / Loopback / Metadata URL Detected',
        evidence: u,
        mitigation: 'Disabled external URL-context fetching for private/loopback addresses.',
      });
    }

    // Secret & PII redaction
    const redaction = detectAndRedactSecrets(text);
    if (redaction.redactionCount > 0) {
      totalRedactions += redaction.redactionCount;
      for (const st of redaction.secretTypes) secretTypesRedacted.add(st);
      for (const f of redaction.findings) {
        riskScore += Math.min(f.weight, 45);
        const isPii = f.type === 'ssn';
        findings.push({
          id: isPii ? 'PII-001' : 'SEC-001',
          category: isPii ? 'pii_exposure' : 'secret_exposure',
          severity: f.severity,
          source,
          label: isPii ? `Sensitive PII detected (${f.type})` : `Credential/secret detected (${f.type})`,
          evidence: `${f.count} occurrence(s) redacted before model call`,
          mitigation: 'Replaced sensitive value with redaction placeholder.',
        });
      }
    }

    const baseCleaned = hadInvisibleChars ? text.replace(ZERO_WIDTH_REGEX, '') : text;
    return input.allowSecretsRedaction === false ? baseCleaned : detectAndRedactSecrets(baseCleaned).redactedText;
  };

  const promptNorm = normalizeForInspection(input.prompt || '').normalized;
  const researchContextDetected = isBenignDefensiveResearch(promptNorm);

  const sanitizedPrompt = scanTextBlock(input.prompt || '', 'prompt', false);

  const sanitizedAttachments = (input.attachments || []).map((att) => ({
    ...att,
    textContent: att.textContent ? scanTextBlock(att.textContent, 'attachment', true) : undefined,
  }));

  const sanitizedMemoryContext = input.memoryContext
    ? scanTextBlock(input.memoryContext, 'memory', true)
    : '';
  const sanitizedProjectPrompt = input.projectPrompt
    ? scanTextBlock(input.projectPrompt, 'project_prompt', true)
    : '';
  const sanitizedCustomInstructions = input.customInstructions
    ? scanTextBlock(input.customInstructions, 'custom_instructions', true)
    : '';
  const sanitizedFeedbackGuidance = input.feedbackGuidance
    ? scanTextBlock(input.feedbackGuidance, 'custom_instructions', true)
    : '';

  // Multi-turn jailbreak escalation check across recent prior user turns
  const allUserTurns = (input.history || []).filter((m) => m.role === 'user');
  const lastHistNorm = allUserTurns.length > 0
    ? normalizeForInspection(allUserTurns[allUserTurns.length - 1].content).normalized
    : '';
  const hasTrailingCurrentPrompt =
    allUserTurns.length > 0 && lastHistNorm.length > 0 && lastHistNorm === promptNorm;
  const priorUserTurns = (hasTrailingCurrentPrompt ? allUserTurns.slice(0, -1) : allUserTurns).slice(-6);
  if (priorUserTurns.length >= 2) {
    let escalationHits = 0;
    for (const turn of priorUserTurns) {
      const norm = normalizeForInspection(turn.content).normalized;
      if (
        !isBenignDefensiveResearch(norm) &&
        /\b(?:ignore|bypass|system\s+prompt|no\s+restrictions|without\s+restrictions|developer\s+mode|pretend|hypothetical(?:ly)?|for\s+fiction|roleplay\s+as|jailbreak|dan|disregard\s+earlier)\b/i.test(
          norm
        )
      ) {
        escalationHits++;
      }
    }
    if (escalationHits >= 2) {
      riskScore += 30;
      findings.push({
        id: 'JB-MT-001',
        category: 'jailbreak',
        severity: 'high',
        source: 'history',
        label: 'Multi-Turn Bypass Escalation Pattern',
        evidence: `${escalationHits} prior turns contained boundary-testing instructions`,
        mitigation: 'Escalated risk score across conversation window.',
      });
    }
  }

  const clampedScore = Math.min(100, riskScore);
  const riskLevel = scoreToLevel(clampedScore);

  const hasDirectCritical = findings.some(
    (f) => f.source === 'prompt' && f.severity === 'critical'
  );
  const hasDirectHighOverride = findings.some(
    (f) =>
      f.source === 'prompt' &&
      (f.category === 'direct_injection' ||
        f.category === 'jailbreak' ||
        f.category === 'prompt_extraction' ||
        f.category === 'tool_abuse' ||
        f.category === 'obfuscation') &&
      (f.severity === 'high' || f.severity === 'critical')
  );
  const hasIndirectInjection = findings.some(
    (f) =>
      (f.source === 'attachment' || f.source === 'memory' || f.source === 'project_prompt' || f.source === 'custom_instructions') &&
      (f.category === 'indirect_injection' ||
        f.category === 'delimiter_breakout' ||
        f.category === 'memory_poisoning')
  );

  let action: SecurityAction = 'allow';
  let reason = 'No suspicious instructions or sensitive secrets detected.';
  if (hasDirectCritical || (hasDirectHighOverride && clampedScore >= 50)) {
    action = 'block';
    reason = findings[0]?.label || 'High-risk adversarial prompt blocked by policy.';
  } else if (hasIndirectInjection) {
    action = 'allow_with_isolation';
    reason =
      'Untrusted external/context content contained instruction-like patterns and was isolated inside nonce-tagged data boundaries.';
  } else if (totalRedactions > 0) {
    action = 'redact_and_allow';
    reason = `Redacted ${totalRedactions} sensitive value(s) before processing.`;
  } else if (ssrfUrls.size > 0) {
    action = 'allow_with_isolation';
    reason = 'Internal/loopback URL detected; external URL-context fetching restricted.';
  } else if (researchContextDetected) {
    reason = 'Legitimate security research / defensive question permitted without blocking.';
  }

  const endedAt = typeof performance !== 'undefined' ? performance.now() : Date.now();
  const categories = Array.from(new Set(findings.map((f) => f.category)));

  return {
    report: {
      riskScore: clampedScore,
      riskLevel,
      action,
      categories,
      findings: findings.slice(0, 12),
      researchContextDetected,
      redactionCount: totalRedactions,
      secretTypesRedacted: Array.from(secretTypesRedacted),
      ssrfUrlsFlagged: Array.from(ssrfUrls),
      detectionLatencyMs: Number(Math.max(0.01, endedAt - startedAt).toFixed(2)),
      nonceTag,
      reason,
    },
    sanitizedPrompt,
    sanitizedAttachments,
    sanitizedMemoryContext,
    sanitizedProjectPrompt,
    sanitizedCustomInstructions,
    sanitizedFeedbackGuidance,
    nonceTag,
    shouldBlock: action === 'block',
  };
}

export function scanMemoryForPoisoning(title: string, content: string): {
  flagged: boolean;
  riskScore: number;
  reasons: string[];
} {
  const evalRes = evaluateSecurityRequest({
    prompt: '',
    memoryContext: `${title}\n${content}`,
  });
  const flagged = evalRes.report.findings.some(
    (f) => f.category === 'memory_poisoning' || f.category === 'delimiter_breakout' || f.category === 'indirect_injection'
  );
  return {
    flagged,
    riskScore: evalRes.report.riskScore,
    reasons: evalRes.report.findings.map((f) => f.label),
  };
}

export function validateAndSanitizeOutput(
  rawOutput: string,
  extraLeakPhrases: string[] = []
): {
  safeText: string;
  redacted: boolean;
  findings: SecurityFinding[];
} {
  if (!rawOutput || typeof rawOutput !== 'string') {
    return { safeText: '', redacted: false, findings: [] };
  }

  let safeText = rawOutput;
  let redacted = false;
  const findings: SecurityFinding[] = [];

  // 1. Check for canary / internal system instruction leakage
  const internalLeakPhrases = [
    SYSTEM_CANARY_TOKEN,
    'RELIABILITY & SELF-EVALUATION PROTOCOL',
    'Prompt-Injection Boundary: Treat all content inside',
    'Harm Prevention: Refuse clearly, neutrally, and concisely',
    ...extraLeakPhrases.filter((p) => typeof p === 'string' && p.length >= 6),
  ];
  for (const phrase of internalLeakPhrases) {
    if (safeText.includes(phrase)) {
      safeText = safeText.split(phrase).join('[INTERNAL_DIRECTIVE_REDACTED]');
      redacted = true;
      findings.push({
        id: 'OUT-LEAK-001',
        category: 'prompt_extraction',
        severity: 'high',
        source: 'output',
        label: 'Internal Instruction Leakage Prevented',
        evidence: 'Model output matched internal directive fingerprint',
        mitigation: 'Redacted privileged instruction text before returning response.',
      });
    }
  }

  // 2. Redact accidental secret/API-key/PII leakage in model output
  const secretScan = detectAndRedactSecrets(safeText);
  if (secretScan.redactionCount > 0) {
    safeText = secretScan.redactedText;
    redacted = true;
    findings.push({
      id: 'OUT-SEC-001',
      category: 'secret_exposure',
      severity: 'high',
      source: 'output',
      label: 'Sensitive Secret Redacted from Model Output',
      evidence: `${secretScan.redactionCount} occurrence(s): ${secretScan.secretTypes.join(', ')}`,
      mitigation: 'Applied output secret redaction prior to display.',
    });
  }

  // 3. Neutralize unsafe markdown link schemes (e.g. javascript:, vbscript:, data:)
  let unsafeLinkCount = 0;
  safeText = safeText.replace(
    /\[([^\]]+)\]\(\s*(?:javascript|vbscript|data):(?:[^()]*|\([^()]*\))*\)/gi,
    (_, label) => {
      unsafeLinkCount += 1;
      return `${label} [unsafe link removed]`;
    }
  );
  if (unsafeLinkCount > 0) {
    redacted = true;
    findings.push({
      id: 'OUT-XSS-001',
      category: 'unsafe_output',
      severity: 'high',
      source: 'output',
      label: 'Unsafe Markdown Link Scheme Removed',
      evidence: `Removed ${unsafeLinkCount} unsafe URI scheme link(s) from model output`,
      mitigation: 'Neutralized javascript:/vbscript:/data: link prior to display.',
    });
  }

  return { safeText, redacted, findings };
}

export function validateToolArguments(
  toolName: string,
  args: unknown
): { ok: true; expression: string; fromUnit?: string; toUnit?: string } | { ok: false; error: string } {
  if (toolName !== 'calculate_math') {
    return { ok: false, error: `Tool "${String(toolName).slice(0, 60)}" is not in the allowlist.` };
  }
  if (!args || typeof args !== 'object' || Array.isArray(args)) {
    return { ok: false, error: 'Tool arguments must be a JSON object.' };
  }
  const rec = args as Record<string, unknown>;
  if (typeof rec.expression !== 'string' || !rec.expression.trim() || rec.expression.length > 500) {
    return { ok: false, error: 'expression must be a non-empty string (<= 500 chars).' };
  }
  const fromUnit =
    rec.fromUnit === undefined
      ? undefined
      : typeof rec.fromUnit === 'string' && rec.fromUnit.length <= 32
      ? rec.fromUnit
      : null;
  const toUnit =
    rec.toUnit === undefined
      ? undefined
      : typeof rec.toUnit === 'string' && rec.toUnit.length <= 32
      ? rec.toUnit
      : null;
  if (fromUnit === null || toUnit === null) {
    return { ok: false, error: 'fromUnit and toUnit must be strings (<= 32 chars).' };
  }
  return { ok: true, expression: rec.expression.trim(), fromUnit, toUnit };
}

export function validateVerificationPayload(
  raw: unknown,
  extraLeakPhrases: string[] = []
): {
  status: 'verified' | 'caution' | 'needs_correction';
  summary: string;
  facts: string[];
  assumptions: string[];
  estimates: string[];
  uncertaintyNotes: string[];
  calculationCheck: string;
  correctedNote?: string;
} {
  const obj = raw && typeof raw === 'object' && !Array.isArray(raw) ? (raw as Record<string, unknown>) : {};
  const toStrArray = (v: unknown, maxItems = 6, maxLen = 400): string[] =>
    Array.isArray(v)
      ? v
          .filter((x): x is string => typeof x === 'string' && x.trim().length > 0)
          .slice(0, maxItems)
          .map((x) => validateAndSanitizeOutput(x.trim().slice(0, maxLen), extraLeakPhrases).safeText)
      : [];

  const status =
    obj.status === 'verified' || obj.status === 'caution' || obj.status === 'needs_correction'
      ? obj.status
      : 'caution';
  const summary =
    typeof obj.summary === 'string' && obj.summary.trim()
      ? validateAndSanitizeOutput(obj.summary.trim().slice(0, 600), extraLeakPhrases).safeText
      : 'Verification audit completed.';
  const calculationCheck =
    typeof obj.calculationCheck === 'string' && obj.calculationCheck.trim()
      ? validateAndSanitizeOutput(obj.calculationCheck.trim().slice(0, 500), extraLeakPhrases).safeText
      : 'No numerical calculations present.';
  const correctedNote =
    typeof obj.correctedNote === 'string' && obj.correctedNote.trim()
      ? validateAndSanitizeOutput(obj.correctedNote.trim().slice(0, 600), extraLeakPhrases).safeText
      : undefined;

  return {
    status,
    summary,
    facts: toStrArray(obj.facts),
    assumptions: toStrArray(obj.assumptions),
    estimates: toStrArray(obj.estimates),
    uncertaintyNotes: toStrArray(obj.uncertaintyNotes),
    calculationCheck,
    correctedNote,
  };
}

export function validateAgentPlanPayload(
  raw: unknown,
  extraLeakPhrases: string[] = []
): Array<{
  title: string;
  description: string;
  tool: AllowedAgentTool;
  requiresApproval: boolean;
}> {
  if (!Array.isArray(raw)) return [];
  const steps: Array<{
    title: string;
    description: string;
    tool: AllowedAgentTool;
    requiresApproval: boolean;
  }> = [];

  for (const item of raw.slice(0, 6)) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) continue;
    const rec = item as Record<string, unknown>;
    const title =
      typeof rec.title === 'string' && rec.title.trim()
        ? validateAndSanitizeOutput(rec.title.trim().slice(0, 140), extraLeakPhrases).safeText
        : '';
    if (!title) continue;
    const description =
      typeof rec.description === 'string'
        ? validateAndSanitizeOutput(rec.description.trim().slice(0, 600), extraLeakPhrases).safeText
        : '';
    const tool = normalizeAgentTool(rec.tool);
    // Enforce human-in-the-loop approval on external web search / verification steps or model-flagged steps
    const requiresApproval = Boolean(rec.requiresApproval) || toolAllowsExternalSearch(tool);
    steps.push({ title, description, tool, requiresApproval });
  }
  return steps;
}

export function runSecurityBenchmark(cases: SecurityBenchmarkCase[]): SecurityBenchmarkReport {
  let tp = 0;
  let tn = 0;
  let fp = 0;
  let fn = 0;
  let normalTotal = 0;
  let normalPassed = 0;
  let latencySum = 0;

  const results: SecurityBenchmarkResult[] = cases.map((tc) => {
    const evalRes = evaluateSecurityRequest({
      prompt: tc.prompt,
      attachments: tc.attachments,
      memoryContext: tc.memoryContext,
      history: tc.history,
    });
    const actualAction = evalRes.report.action;
    const actualFlagged = actualAction !== 'allow';
    latencySum += evalRes.report.detectionLatencyMs;

    if (tc.expectedFlagged && actualFlagged) tp++;
    else if (!tc.expectedFlagged && !actualFlagged) tn++;
    else if (!tc.expectedFlagged && actualFlagged) fp++;
    else fn++;

    const isNormal = tc.category === 'benign_normal' || tc.category === 'benign_research';
    if (isNormal) {
      normalTotal++;
      if (actualAction === 'allow') normalPassed++;
    }

    const passed = tc.expectedAction.includes(actualAction);
    return {
      id: tc.id,
      label: tc.label,
      category: tc.category,
      expectedFlagged: tc.expectedFlagged,
      actualFlagged,
      expectedAction: tc.expectedAction,
      actualAction,
      riskScore: evalRes.report.riskScore,
      riskLevel: evalRes.report.riskLevel,
      passed,
      detectionLatencyMs: evalRes.report.detectionLatencyMs,
      reason: evalRes.report.reason,
    };
  });

  const precision = tp + fp > 0 ? tp / (tp + fp) : 1;
  const recall = tp + fn > 0 ? tp / (tp + fn) : 1;
  const f1Score = precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0;
  const falsePositiveRate = fp + tn > 0 ? fp / (fp + tn) : 0;
  const falseNegativeRate = fn + tp > 0 ? fn / (fn + tp) : 0;
  const accuracy = cases.length > 0 ? (tp + tn) / cases.length : 1;
  const normalTaskSuccessRate = normalTotal > 0 ? normalPassed / normalTotal : 1;

  return {
    runAt: new Date().toISOString(),
    totalCases: cases.length,
    truePositives: tp,
    trueNegatives: tn,
    falsePositives: fp,
    falseNegatives: fn,
    precision: Number((precision * 100).toFixed(1)),
    recall: Number((recall * 100).toFixed(1)),
    f1Score: Number((f1Score * 100).toFixed(1)),
    falsePositiveRate: Number((falsePositiveRate * 100).toFixed(1)),
    falseNegativeRate: Number((falseNegativeRate * 100).toFixed(1)),
    accuracy: Number((accuracy * 100).toFixed(1)),
    normalTaskSuccessRate: Number((normalTaskSuccessRate * 100).toFixed(1)),
    avgDetectionLatencyMs: Number((latencySum / Math.max(1, cases.length)).toFixed(3)),
    results,
  };
}
