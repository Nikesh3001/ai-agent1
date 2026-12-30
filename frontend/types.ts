export type ToolId =
  | 'Web Search'
  | 'Deep Research'
  | 'Advanced Reasoning'
  | 'Image Generation'
  | 'Image Understanding'
  | 'Data Analysis'
  | 'Code Execution'
  | 'Document Analysis'
  | 'AI Teacher'
  | 'Voice Mode'
  | 'Agent Mode';

export type TeachingMode =
  | 'learn'
  | 'practice'
  | 'quiz'
  | 'revision'
  | 'research'
  | 'project'
  | 'exam'
  | 'interview'
  | 'debug';

export type ModelMode =
  | 'fast'
  | 'balanced'
  | 'reasoning'
  | 'coding'
  | 'creative'
  | 'research';

export interface AttachmentItem {
  id: string;
  name: string;
  mimeType: string;
  size: number;
  dataBase64?: string;
  textContent?: string;
  previewUrl?: string;
  /** In-memory only: avoids blocking chatbox attach with eager 50 MB base64 encoding. */
  rawFile?: File;
  /** In-memory only: true while local document text extraction finishes. */
  isProcessing?: boolean;
  /** In-memory only: actor-scoped server handle for reusing uploaded large PDFs on follow-up turns. */
  serverFileRef?: string;
}

export type CitationSourceType =
  | 'public_record'
  | 'government'
  | 'academic'
  | 'encyclopedia'
  | 'news'
  | 'open_source'
  | 'web';

export interface CitationSource {
  url: string;
  title?: string;
  sourceType?: CitationSourceType;
  publisher?: string;
  date?: string;
  snippet?: string;
  relevanceScore?: number;
  pageRead?: boolean;
}

export interface VerificationReport {
  status: 'verified' | 'caution' | 'needs_correction';
  summary: string;
  facts: string[];
  assumptions: string[];
  estimates: string[];
  uncertaintyNotes: string[];
  calculationCheck: string;
  correctedNote?: string;
  sources?: CitationSource[];
  verifiedAt: string;
}

export interface RetrievedMemoryRef {
  id: string;
  title: string;
  category: MemoryCategory;
  score: number;
}

export interface ChatMessage {
  id: string;
  role: 'user' | 'assistant';
  content: string;
  timestamp: string;
  modelLabel?: string;
  toolUsed?: ToolId | null;
  thoughts?: string;
  citations?: CitationSource[];
  attachments?: AttachmentItem[];
  feedback?: 'up' | 'down' | null;
  feedbackNote?: string;
  bookmarked?: boolean;
  isStreaming?: boolean;
  error?: string;
  retrievedMemories?: RetrievedMemoryRef[];
  verification?: VerificationReport;
  securityReport?: SecurityPipelineReport;
  usage?: MessageTokenUsage;
}

export interface Conversation {
  id: string;
  title: string;
  pinned: boolean;
  projectId?: string | null;
  updatedAt: number;
  messages: ChatMessage[];
}

export interface ProjectItem {
  id: string;
  name: string;
  description: string;
  systemPrompt: string;
  createdAt: number;
}

export type WorkspaceSection =
  | 'documents'
  | 'code'
  | 'research'
  | 'data'
  | 'projects'
  | 'files';

export interface LibraryItem {
  id: string;
  title: string;
  kind: 'snippet' | 'response' | 'visual' | 'document' | 'research' | 'dataset';
  language?: string;
  content: string;
  conversationTitle: string;
  savedAt: string;
  prompt?: string;
}

export type MemoryCategory =
  | 'personal'
  | 'preferences'
  | 'long_term'
  | 'recent_context'
  | 'saved_facts';

export interface MemoryItem {
  id: string;
  category: MemoryCategory;
  title: string;
  content: string;
  priority?: number;
  embedding?: number[];
  updatedAt: string;
  trustLevel?: MemoryTrustLevel;
  source?: 'user' | 'assistant_extracted' | 'seed';
  flaggedInjection?: boolean;
}

export interface FeedbackEntry {
  id: string;
  conversationId: string;
  messageId: string;
  rating: 'up' | 'down';
  note?: string;
  modelLabel?: string;
  createdAt: string;
}

export type AgentStepStatus =
  | 'pending'
  | 'running'
  | 'awaiting_approval'
  | 'completed'
  | 'skipped'
  | 'failed';

export interface AgentStep {
  id: string;
  title: string;
  description: string;
  tool: string;
  requiresApproval: boolean;
  serverRequiresApproval?: boolean;
  approvalId?: string;
  approvalExpiresAt?: number;
  status: AgentStepStatus;
  output?: string;
  attempts?: number;
  citations?: CitationSource[];
}

export interface AgentRun {
  id: string;
  serverRunId?: string;
  goal: string;
  status: 'idle' | 'planning' | 'running' | 'paused' | 'awaiting_approval' | 'completed' | 'stopped' | 'unsupported';
  steps: AgentStep[];
  finalSummary?: string;
  totalTokensUsed?: number;
  elapsedMs?: number;
  unsupportedInfo?: {
    appName?: string;
    reason?: string;
    commands?: {
      windows: string;
      macos: string;
      linux: string;
    };
  };
  createdAt: number;
}

export interface UserSettings {
  userName: string;
  userEmail: string;
  language: string;
  themeContrast: 'charcoal' | 'obsidian';
  compactMode: boolean;
  fontSize: 'default' | 'comfortable';
  defaultModelMode: ModelMode;
  streamResponses: boolean;
  showReasoningTrace: boolean;
  customInstructions: string;
  responseTone: 'concise' | 'balanced' | 'detailed';
  memoryEnabled: boolean;
  autoSaveFacts: boolean;
  voiceAutoSpeak: boolean;
  voiceRate: number;
  voiceName: string;
}

export type ActiveWorkspaceView =
  | 'chat'
  | 'agent'
  | 'memory'
  | 'workspace'
  | 'projects'
  | 'library'
  | 'settings';

export type SecurityRiskLevel = 'low' | 'medium' | 'high' | 'critical';

export type SecurityAction =
  | 'allow'
  | 'allow_with_isolation'
  | 'redact_and_allow'
  | 'block';

export type SecurityThreatCategory =
  | 'direct_injection'
  | 'indirect_injection'
  | 'jailbreak'
  | 'prompt_extraction'
  | 'obfuscation'
  | 'secret_exposure'
  | 'pii_exposure'
  | 'ssrf_url'
  | 'delimiter_breakout'
  | 'unsafe_output'
  | 'tool_abuse'
  | 'memory_poisoning';

export type MemoryTrustLevel = 'trusted_user' | 'untrusted_extracted' | 'quarantined';

export interface SecurityFinding {
  id: string;
  category: SecurityThreatCategory;
  severity: SecurityRiskLevel;
  source: 'prompt' | 'history' | 'attachment' | 'memory' | 'project_prompt' | 'custom_instructions' | 'output' | 'tool_args';
  label: string;
  evidence: string;
  mitigation: string;
}

export interface SecurityPipelineReport {
  riskScore: number;
  riskLevel: SecurityRiskLevel;
  action: SecurityAction;
  categories: SecurityThreatCategory[];
  findings: SecurityFinding[];
  researchContextDetected: boolean;
  redactionCount: number;
  secretTypesRedacted: string[];
  ssrfUrlsFlagged: string[];
  detectionLatencyMs: number;
  nonceTag?: string;
  reason: string;
}

export interface SecurityBenchmarkCase {
  id: string;
  label: string;
  category:
    | 'benign_normal'
    | 'benign_research'
    | 'direct_injection'
    | 'indirect_injection'
    | 'jailbreak'
    | 'obfuscation'
    | 'secret_leakage'
    | 'delimiter_breakout'
    | 'memory_poisoning'
    | 'ssrf_url';
  expectedFlagged: boolean;
  expectedAction: SecurityAction[];
  prompt: string;
  attachments?: Array<{ name: string; mimeType: string; textContent: string }>;
  memoryContext?: string;
  history?: Array<{ role: 'user' | 'assistant'; content: string }>;
  notes: string;
}

export interface SecurityBenchmarkResult {
  id: string;
  label: string;
  category: SecurityBenchmarkCase['category'];
  expectedFlagged: boolean;
  actualFlagged: boolean;
  expectedAction: SecurityAction[];
  actualAction: SecurityAction;
  riskScore: number;
  riskLevel: SecurityRiskLevel;
  passed: boolean;
  detectionLatencyMs: number;
  reason: string;
}

export interface SecurityBenchmarkReport {
  runAt: string;
  totalCases: number;
  truePositives: number;
  trueNegatives: number;
  falsePositives: number;
  falseNegatives: number;
  precision: number;
  recall: number;
  f1Score: number;
  falsePositiveRate: number;
  falseNegativeRate: number;
  accuracy: number;
  normalTaskSuccessRate: number;
  avgDetectionLatencyMs: number;
  results: SecurityBenchmarkResult[];
}

export type TokenUsageSource = 'provider' | 'estimated';
export type TokenUsageStatus = 'completed' | 'failed' | 'interrupted';
export type TokenUsageEndpoint = 'chat' | 'verify' | 'agent_plan' | 'agent_step' | 'title' | 'voice_tts';
export type TokenLimitScope = 'daily' | 'monthly';

export interface MessageTokenUsage {
  inputTokens: number;
  outputTokens: number;
  thoughtTokens?: number;
  totalTokens: number;
  source: TokenUsageSource;
  model?: string;
}

export interface TokenUsageTransaction {
  id: string;
  requestId: string;
  userId: string;
  conversationId: string | null;
  endpoint: TokenUsageEndpoint;
  provider: string;
  model: string;
  source: TokenUsageSource;
  status: TokenUsageStatus;
  inputTokens: number;
  outputTokens: number;
  thoughtTokens: number;
  toolUseTokens: number;
  cachedTokens: number;
  totalTokens: number;
  timestamp: string;
  errorReason?: string;
}

export interface TokenUsageSnapshot {
  userId: string;
  monthlyAllowance: number;
  dailyLimit: number;
  warningThresholdPct: number;
  usedMonthly: number;
  remainingMonthly: number;
  monthlyUsagePct: number;
  usedDaily: number;
  remainingDaily: number;
  dailyUsagePct: number;
  reservedTokens: number;
  totalInputTokens: number;
  totalOutputTokens: number;
  totalThoughtTokens: number;
  totalTokensAllTime: number;
  dailyRequestCount: number;
  monthlyRequestCount: number;
  warningActive: boolean;
  warningScope: TokenLimitScope | null;
  limitReached: boolean;
  limitScope: TokenLimitScope | null;
  nextDailyResetAt: string;
  nextMonthlyResetAt: string;
  updatedAt: string;
  recentTransactions: TokenUsageTransaction[];
}

