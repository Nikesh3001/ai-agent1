export interface CompactableAttachment {
  name: string;
  mimeType: string;
  dataBase64?: string;
  textContent?: string;
}

export interface CompactableMessage {
  role: 'user' | 'assistant';
  content: string;
  attachments?: CompactableAttachment[];
}

export interface CompactionOptions {
  /** Number of most-recent messages to keep verbatim (full text & attachments). */
  recentVerbatimCount: number;
  /** Maximum number of older messages to retain in compact digest form for long-chat continuity. */
  maxOlderDigestCount: number;
  /** Maximum characters kept per older digested message. */
  olderTurnMaxChars: number;
  /** Maximum characters kept on any recent assistant message before middle-trimming. */
  recentAssistantMaxChars: number;
  /** Number of most-recent messages allowed to retain binary base64 attachments. */
  keepBinaryAttachmentsCount: number;
  /** Total character budget across all retained messages (latest user message is always preserved). */
  totalCharBudget: number;
}

export interface CompactionResult<T extends CompactableMessage> {
  messages: T[];
  savedCharsEstimate: number;
  compactedTurnCount: number;
  droppedTurnCount: number;
  strippedBinaryCount: number;
}

const DEFAULT_STANDARD_OPTS: CompactionOptions = {
  recentVerbatimCount: 10,
  maxOlderDigestCount: 8,
  olderTurnMaxChars: 180,
  recentAssistantMaxChars: 2400,
  keepBinaryAttachmentsCount: 4,
  totalCharBudget: 18000,
};

const DEFAULT_VOICE_OPTS: CompactionOptions = {
  recentVerbatimCount: 6,
  maxOlderDigestCount: 4,
  olderTurnMaxChars: 120,
  recentAssistantMaxChars: 600,
  keepBinaryAttachmentsCount: 2,
  totalCharBudget: 6000,
};

const DEFAULT_HEAVY_OPTS: CompactionOptions = {
  recentVerbatimCount: 14,
  maxOlderDigestCount: 10,
  olderTurnMaxChars: 220,
  recentAssistantMaxChars: 3600,
  keepBinaryAttachmentsCount: 6,
  totalCharBudget: 32000,
};

export function resolveCompactionOptions(
  modelMode: string,
  activeTool: string | null
): CompactionOptions {
  if (activeTool === 'Voice Mode') return DEFAULT_VOICE_OPTS;
  if (
    modelMode === 'coding' ||
    modelMode === 'reasoning' ||
    modelMode === 'research' ||
    activeTool === 'Deep Research' ||
    activeTool === 'Document Analysis' ||
    activeTool === 'Data Analysis' ||
    activeTool === 'Code Execution'
  ) {
    return DEFAULT_HEAVY_OPTS;
  }
  return DEFAULT_STANDARD_OPTS;
}

/**
 * Collapse excessive blank lines/trailing spaces while leaving fenced code blocks untouched.
 */
export function compactWhitespace(text: string): string {
  if (!text) return '';
  if (!text.includes('```')) {
    return text.replace(/[ \t]+$/gm, '').replace(/\n{3,}/g, '\n\n').trim();
  }
  const parts = text.split(/(```[\s\S]*?```)/g);
  return parts
    .map((part, idx) =>
      idx % 2 === 1
        ? part
        : part.replace(/[ \t]+$/gm, '').replace(/\n{3,}/g, '\n\n')
    )
    .join('')
    .trim();
}

/**
 * Trim long text while keeping its opening context and closing conclusion intact.
 */
export function trimPreserveEnds(text: string, maxChars: number): string {
  const clean = compactWhitespace(text);
  if (clean.length <= maxChars) return clean;
  if (maxChars < 80) return `${clean.slice(0, Math.max(0, maxChars - 1)).trim()}…`;
  const headLen = Math.floor(maxChars * 0.65);
  const tailLen = Math.max(20, maxChars - headLen - 16);
  return `${clean.slice(0, headLen).trim()}\n[...trimmed...]\n${clean.slice(clean.length - tailLen).trim()}`;
}

function summarizeOlderMessage(msg: CompactableMessage, maxChars: number): string {
  const compact = msg.content
    .replace(/```[\s\S]*?```/g, ' [code omitted] ')
    .replace(/\s+/g, ' ')
    .trim();
  if (compact.length <= maxChars) return compact;
  return `${compact.slice(0, Math.max(1, maxChars - 1)).trim()}…`;
}

function measureMessageChars(msg: CompactableMessage): number {
  let total = (msg.content || '').length;
  if (msg.attachments) {
    for (const att of msg.attachments) {
      total += (att.textContent || '').length + (att.dataBase64 ? 800 : 0);
    }
  }
  return total;
}

/**
 * Compact conversation history for minimal per-turn token usage while preserving:
 * - The latest user turn and its attachments verbatim (never cut off the active question!)
 * - Recent turn pairs in clean verbatim form
 * - Short continuity digests of older turns so long chats remember prior context cheaply
 * - Zero stale base64 binary blobs from older turns
 */
export function compactConversationHistory<T extends CompactableMessage>(
  messages: T[],
  options: CompactionOptions
): CompactionResult<T> {
  if (messages.length === 0) {
    return {
      messages: [],
      savedCharsEstimate: 0,
      compactedTurnCount: 0,
      droppedTurnCount: 0,
      strippedBinaryCount: 0,
    };
  }

  const originalChars = messages.reduce((sum, m) => sum + measureMessageChars(m), 0);
  const totalCount = messages.length;
  const maxRetained = options.recentVerbatimCount + options.maxOlderDigestCount;
  const droppedTurnCount = Math.max(0, totalCount - maxRetained);
  const windowSlice = messages.slice(-maxRetained);
  const recentStartIdx = Math.max(0, windowSlice.length - options.recentVerbatimCount);
  const binaryStartIdx = Math.max(0, windowSlice.length - options.keepBinaryAttachmentsCount);

  let compactedTurnCount = 0;
  let strippedBinaryCount = 0;

  const recentTextLimit = options.totalCharBudget >= 24000 ? 16000 : 8000;
  // Always keep the most recent prior user message containing attachments inside the recent window
  // so follow-up questions ("what's in row 3?", "explain that screenshot") retain full context.
  let lastPriorUserAttachmentIdx = -1;
  for (let i = windowSlice.length - 2; i >= recentStartIdx; i--) {
    const candidate = windowSlice[i];
    if (candidate.role === 'user' && candidate.attachments && candidate.attachments.length > 0) {
      lastPriorUserAttachmentIdx = i;
      break;
    }
  }

  const processed: T[] = windowSlice.map((msg, idx) => {
    const isLatest = idx === windowSlice.length - 1;
    const isRecent = idx >= recentStartIdx;
    const allowBinary = idx >= binaryStartIdx || idx === lastPriorUserAttachmentIdx;

    let nextContent = isLatest ? msg.content : compactWhitespace(msg.content);
    let nextAttachments = msg.attachments;

    if (msg.attachments && msg.attachments.length > 0 && !isLatest) {
      const updatedAtts: CompactableAttachment[] = [];
      const strippedNotes: string[] = [];
      for (const att of msg.attachments) {
        if (allowBinary && isRecent) {
          updatedAtts.push({
            ...att,
            ...(att.textContent && att.textContent.length > recentTextLimit
              ? { textContent: trimPreserveEnds(att.textContent, recentTextLimit) }
              : {}),
          });
        } else {
          if (att.dataBase64) strippedBinaryCount += 1;
          strippedNotes.push(att.name || att.mimeType || 'file');
        }
      }
      if (strippedNotes.length > 0) {
        const note = `[Previously attached: ${strippedNotes.join(', ')}]`;
        nextContent = nextContent ? `${nextContent}\n${note}` : note;
      }
      nextAttachments = updatedAtts.length > 0 ? updatedAtts : undefined;
    }

    if (!isRecent) {
      const summarized = summarizeOlderMessage(
        { ...msg, content: nextContent },
        options.olderTurnMaxChars
      );
      if (summarized.length < nextContent.length) compactedTurnCount += 1;
      nextContent = summarized;
    } else if (!isLatest && msg.role === 'assistant' && nextContent.length > options.recentAssistantMaxChars) {
      nextContent = trimPreserveEnds(nextContent, options.recentAssistantMaxChars);
      compactedTurnCount += 1;
    }

    return {
      ...msg,
      content: nextContent,
      ...(nextAttachments ? { attachments: nextAttachments } : { attachments: undefined }),
    };
  });

  // Enforce overall character budget by dropping oldest digested turns first (never drop latest message)
  let totalChars = processed.reduce((sum, m) => sum + measureMessageChars(m), 0);
  let extraDropped = 0;
  while (processed.length > 2 && totalChars > options.totalCharBudget) {
    const removed = processed.shift()!;
    totalChars -= measureMessageChars(removed);
    extraDropped += 1;
  }

  const finalChars = processed.reduce((sum, m) => sum + measureMessageChars(m), 0);
  return {
    messages: processed,
    savedCharsEstimate: Math.max(0, originalChars - finalChars),
    compactedTurnCount,
    droppedTurnCount: droppedTurnCount + extraDropped,
    strippedBinaryCount,
  };
}
