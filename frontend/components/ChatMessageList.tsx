import React, { useState } from 'react';
import { AttachmentItem, ChatMessage } from '../types';
import { toSafeHttpUrl } from '../utils/security';
import { MarkdownRenderer } from './MarkdownRenderer';

interface ChatMessageListProps {
  messages: ChatMessage[];
  showReasoningTrace?: boolean;
  compactMode?: boolean;
  fontSize?: 'default' | 'comfortable';
  autoSaveFacts?: boolean;
  verifyingMessageId?: string | null;
  onCopyMessage: (content: string) => void;
  onEditUserMessage: (messageId: string, newContent: string) => void;
  onRegenerateResponse: (assistantMessageId: string) => void;
  onVerifyMessage: (assistantMessageId: string) => void;
  onSaveToMemory?: (title: string, content: string) => Promise<void> | void;
  onFeedback: (messageId: string, value: 'up' | 'down', note?: string) => void;
  onPreviewAttachment: (att: AttachmentItem) => void;
  onSaveToLibrary: (
    title: string,
    language: string,
    content: string,
    kind: 'snippet' | 'response' | 'visual',
    messageId?: string
  ) => void;
}

export const ChatMessageList: React.FC<ChatMessageListProps> = React.memo(({
  messages,
  showReasoningTrace = true,
  compactMode = false,
  fontSize = 'default',
  autoSaveFacts = false,
  verifyingMessageId = null,
  onCopyMessage,
  onEditUserMessage,
  onRegenerateResponse,
  onVerifyMessage,
  onSaveToMemory,
  onFeedback,
  onPreviewAttachment,
  onSaveToLibrary,
}) => {
  const [editingId, setEditingId] = useState<string | null>(null);
  const [editDraft, setEditDraft] = useState('');
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [savedMemoryId, setSavedMemoryId] = useState<string | null>(null);
  const [savedSourceKeys, setSavedSourceKeys] = useState<Record<string, boolean>>({});
  const [expandedThoughts, setExpandedThoughts] = useState<Record<string, boolean>>({});
  const [feedbackNoteFor, setFeedbackNoteFor] = useState<string | null>(null);
  const [feedbackDraft, setFeedbackDraft] = useState('');

  const triggerCopy = (id: string, text: string) => {
    onCopyMessage(text);
    setCopiedId(id);
    setTimeout(() => setCopiedId((curr) => (curr === id ? null : curr)), 1600);
  };

  const triggerSaveMemory = async (msg: ChatMessage) => {
    if (!onSaveToMemory || !msg.content.trim()) return;
    const cleanTitle =
      msg.content
        .split('\n')[0]
        .replace(/[#*`>]/g, '')
        .trim()
        .slice(0, 60) || 'Saved conversation insight';
    const baseContent = msg.content.replace(/```[\s\S]*?```/g, '[code snippet]').trim().slice(0, 500);
    const primarySource = msg.citations?.[0];
    const sourceLine =
      primarySource && toSafeHttpUrl(primarySource.url)
        ? `\nSource: ${primarySource.publisher || primarySource.title || 'Public source'}${primarySource.date ? ` (${primarySource.date})` : ''} — ${primarySource.url}`
        : '';
    await onSaveToMemory(cleanTitle, `${baseContent}${sourceLine}`.slice(0, 750));
    setSavedMemoryId(msg.id);
    setTimeout(() => setSavedMemoryId((curr) => (curr === msg.id ? null : curr)), 2200);
  };

  const triggerSaveSource = async (msgId: string, src: { url: string; title?: string; publisher?: string; date?: string; snippet?: string }, idx: number) => {
    if (!onSaveToMemory) return;
    const safeUrl = toSafeHttpUrl(src.url);
    if (!safeUrl) return;
    const key = `${msgId}_${idx}`;
    const title = (src.title || src.publisher || 'Saved public source').trim().slice(0, 60);
    const meta = [src.publisher, src.date].filter(Boolean).join(' · ');
    const snippet = (src.snippet || '').trim().slice(0, 320);
    const content = [snippet, meta ? `Source: ${meta}` : '', `URL: ${safeUrl}`]
      .filter(Boolean)
      .join('\n')
      .slice(0, 700);
    await onSaveToMemory(title, content);
    setSavedSourceKeys((prev) => ({ ...prev, [key]: true }));
    setTimeout(() => {
      setSavedSourceKeys((prev) => {
        const next = { ...prev };
        delete next[key];
        return next;
      });
    }, 2600);
  };

  const userTextSizeClass =
    fontSize === 'comfortable'
      ? 'text-[17px] leading-[28px]'
      : 'text-[16px] leading-[26px]';

  return (
    <section
      aria-label="Conversation"
      className={`max-w-3xl mx-auto flex flex-col ${compactMode ? 'gap-5' : 'gap-8'}`}
    >
      {messages.map((msg) => {
        if (msg.role === 'user') {
          const isEditing = editingId === msg.id;

          return (
            <div key={msg.id} className="flex flex-col items-end gap-1">
              {msg.attachments && msg.attachments.length > 0 && (
                <div className="flex flex-wrap justify-end gap-2 mb-1 max-w-xl">
                  {msg.attachments.map((att) => (
                    <button
                      key={att.id}
                      type="button"
                      onClick={() => onPreviewAttachment(att)}
                      className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-surface-container-high border border-outline-variant hover:border-primary text-xs text-on-surface-variant hover:text-on-surface transition-colors"
                    >
                      {att.previewUrl && att.mimeType.startsWith('image/') ? (
                        <img
                          src={att.previewUrl}
                          alt={att.name}
                          referrerPolicy="no-referrer"
                          className="w-5 h-5 rounded object-cover"
                        />
                      ) : (
                        <span className="material-symbols-outlined text-sm text-secondary" aria-hidden="true">
                          {att.mimeType.startsWith('audio/') ? 'graphic_eq' : 'description'}
                        </span>
                      )}
                      <span className="truncate max-w-[160px]">{att.name}</span>
                    </button>
                  ))}
                </div>
              )}

              {isEditing ? (
                <div className="w-full max-w-xl p-3 rounded-lg bg-surface-container border border-primary flex flex-col gap-2">
                  <textarea
                    value={editDraft}
                    onChange={(e) => setEditDraft(e.target.value)}
                    rows={3}
                    className="w-full resize-y bg-transparent border-0 p-0 text-on-surface focus:ring-0 font-body text-[15px] leading-[24px]"
                  />
                  <div className="flex items-center justify-end gap-2">
                    <button
                      type="button"
                      onClick={() => setEditingId(null)}
                      className="px-3 py-1 rounded-md text-xs font-medium text-on-surface-variant hover:bg-surface-container-high transition-colors"
                    >
                      Cancel
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        if (editDraft.trim()) {
                          onEditUserMessage(msg.id, editDraft.trim());
                        }
                        setEditingId(null);
                      }}
                      className="px-3 py-1 rounded-md text-xs font-medium bg-primary-container text-on-primary-container hover:bg-primary hover:text-on-primary transition-colors"
                    >
                      Save &amp; Resend
                    </button>
                  </div>
                </div>
              ) : (
                <div className="max-w-xl px-4 py-2 rounded-lg bg-surface-container border border-outline-variant text-on-surface">
                  <p className={`font-body ${userTextSizeClass} text-pretty whitespace-pre-wrap`}>
                    {msg.content}
                  </p>
                </div>
              )}

              <div className="flex items-center gap-2 px-1">
                <span className="font-mono text-[12px] leading-[16px] text-on-surface-variant tabular-nums">
                  {msg.timestamp}
                </span>
                <button
                  type="button"
                  onClick={() => {
                    setEditingId(msg.id);
                    setEditDraft(msg.content);
                  }}
                  aria-label="Edit message"
                  className="text-on-surface-variant hover:text-on-surface transition-colors duration-100"
                >
                  <span className="material-symbols-outlined text-[16px]" aria-hidden="true">
                    edit
                  </span>
                </button>
                <button
                  type="button"
                  onClick={() => triggerCopy(msg.id, msg.content)}
                  aria-label="Copy message"
                  className="text-on-surface-variant hover:text-on-surface transition-colors duration-100"
                >
                  <span className="material-symbols-outlined text-[16px]" aria-hidden="true">
                    {copiedId === msg.id ? 'check' : 'content_copy'}
                  </span>
                </button>
              </div>
            </div>
          );
        }

        const thoughtsVisible = !!expandedThoughts[msg.id];
        const isVerifying = verifyingMessageId === msg.id;

        return (
          <article key={msg.id} className="flex items-start gap-4">
            <div className="w-8 h-8 rounded-full bg-primary-container text-on-primary-container flex items-center justify-center shrink-0 mt-0.5">
              <span className="material-symbols-outlined text-[16px]" aria-hidden="true">
                neurology
              </span>
            </div>

            <div className={`flex-1 min-w-0 flex flex-col ${compactMode ? 'gap-2.5' : 'gap-4'}`}>
              {/* AI Meta Header */}
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-title text-[16px] leading-[22px] font-semibold text-on-surface">
                  NEXUS AI
                </span>
                <span className="font-mono text-[12px] leading-[16px] text-secondary">
                  {msg.modelLabel || 'Nexus 4.5 Reasoning'}
                </span>
                {msg.toolUsed && (
                  <>
                    <span className="text-on-surface-variant text-xs" aria-hidden="true">
                      ·
                    </span>
                    <span className="font-mono text-[12px] leading-[16px] text-primary">
                      {msg.toolUsed}
                    </span>
                  </>
                )}
                <span className="font-mono text-[12px] leading-[16px] text-on-surface-variant tabular-nums">
                  {msg.timestamp}
                </span>
                {msg.usage && msg.usage.totalTokens > 0 && (
                  <>
                    <span className="text-on-surface-variant text-xs" aria-hidden="true">
                      ·
                    </span>
                    <span
                      className="font-mono text-[11px] leading-[16px] text-on-surface-variant tabular-nums"
                      title={`Input: ${msg.usage.inputTokens.toLocaleString()} · Output: ${msg.usage.outputTokens.toLocaleString()}${
                        msg.usage.thoughtTokens ? ` · Thought: ${msg.usage.thoughtTokens.toLocaleString()}` : ''
                      } (${msg.usage.source === 'provider' ? 'Provider reported' : 'Estimated fallback'})`}
                    >
                      {msg.usage.totalTokens.toLocaleString()} tok
                      {msg.usage.source === 'estimated' ? ' est.' : ''}
                    </span>
                  </>
                )}
              </div>

              {/* Semantic Memory Attribution */}
              {msg.retrievedMemories && msg.retrievedMemories.length > 0 && (
                <div className="text-xs text-on-surface-variant flex flex-wrap items-center gap-1.5">
                  <span className="material-symbols-outlined text-sm text-secondary" aria-hidden="true">
                    memory
                  </span>
                  <span>
                    Context used: {msg.retrievedMemories.map((m) => m.title).join(' · ')}
                  </span>
                </div>
              )}

              {/* Security Pipeline Trust & Mitigation Note */}
              {msg.securityReport &&
                (msg.securityReport.action !== 'allow' ||
                  msg.securityReport.redactionCount > 0 ||
                  msg.securityReport.researchContextDetected) && (
                  <div className="px-3 py-2 rounded-lg bg-surface-container-low border border-outline-variant text-xs flex flex-wrap items-center gap-2 text-on-surface-variant">
                    <span
                      className={`material-symbols-outlined text-sm shrink-0 ${
                        msg.securityReport.action === 'block'
                          ? 'text-error'
                          : msg.securityReport.action === 'allow_with_isolation'
                          ? 'text-warning'
                          : 'text-success'
                      }`}
                      aria-hidden="true"
                    >
                      shield
                    </span>
                    <span className="font-mono text-[11px] text-on-surface">
                      {msg.securityReport.action === 'allow_with_isolation'
                        ? 'Untrusted context isolated'
                        : msg.securityReport.action === 'redact_and_allow'
                        ? `Redacted ${msg.securityReport.redactionCount} sensitive item(s)`
                        : msg.securityReport.action === 'block'
                        ? 'Blocked by security policy'
                        : 'Defensive research allowed'}
                    </span>
                    <span className="text-on-surface-variant/80">·</span>
                    <span className="truncate max-w-md">{msg.securityReport.reason}</span>
                  </div>
                )}

              {/* Optional Collapsible Reasoning Trace */}
              {showReasoningTrace && msg.thoughts && msg.thoughts.trim().length > 0 && (
                <div className="rounded-lg bg-surface-container-low border border-outline-variant overflow-hidden">
                  <button
                    type="button"
                    onClick={() =>
                      setExpandedThoughts((prev) => ({ ...prev, [msg.id]: !prev[msg.id] }))
                    }
                    className="w-full px-3.5 py-2 flex items-center justify-between text-left text-xs font-medium text-on-surface-variant hover:text-on-surface transition-colors"
                  >
                    <span className="inline-flex items-center gap-1.5">
                      <span className="material-symbols-outlined text-sm text-primary" aria-hidden="true">
                        psychology
                      </span>
                      <span>Reasoning &amp; tool verification trace</span>
                    </span>
                    <span className="material-symbols-outlined text-sm" aria-hidden="true">
                      {thoughtsVisible ? 'expand_less' : 'expand_more'}
                    </span>
                  </button>
                  {thoughtsVisible && (
                    <div className="px-3.5 pb-3 pt-1 border-t border-outline-variant/60 text-xs leading-relaxed text-on-surface-variant whitespace-pre-wrap font-mono">
                      {msg.thoughts}
                    </div>
                  )}
                </div>
              )}

              {/* Error banner if request failed */}
              {msg.error && (
                <div className="px-4 py-3 rounded-lg bg-error-container/50 border border-error/40 text-on-error-container text-sm flex items-start gap-2.5">
                  <span className="material-symbols-outlined text-base text-error shrink-0 mt-0.5" aria-hidden="true">
                    error
                  </span>
                  <span>{msg.error}</span>
                </div>
              )}

              {/* Markdown Content */}
              {(!msg.error || msg.content.trim().length > 0) && (
                <MarkdownRenderer
                  content={msg.content}
                  isStreaming={msg.isStreaming}
                  fontSize={fontSize}
                  onSaveSnippet={(title, lang, code, kind) =>
                    onSaveToLibrary(title, lang, code, kind)
                  }
                />
              )}

              {/* Independent Verification & Self-Evaluation Audit */}
              {msg.verification && (
                <div className="p-4 rounded-xl bg-surface-container-low border border-outline-variant flex flex-col gap-3 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <span
                        className={`material-symbols-outlined text-base ${
                          msg.verification.status === 'verified'
                            ? 'text-success'
                            : msg.verification.status === 'needs_correction'
                            ? 'text-error'
                            : 'text-warning'
                        }`}
                        aria-hidden="true"
                      >
                        {msg.verification.status === 'verified'
                          ? 'verified'
                          : msg.verification.status === 'needs_correction'
                          ? 'warning'
                          : 'fact_check'}
                      </span>
                      <span className="font-title text-sm font-semibold text-on-surface">
                        Verification Audit
                      </span>
                      <span className="text-on-surface-variant" aria-hidden="true">
                        ·
                      </span>
                      <span
                        className={`font-mono uppercase ${
                          msg.verification.status === 'verified'
                            ? 'text-success'
                            : msg.verification.status === 'needs_correction'
                            ? 'text-error'
                            : 'text-warning'
                        }`}
                      >
                        {msg.verification.status.replace('_', ' ')}
                      </span>
                    </div>
                    <span className="font-mono text-on-surface-variant tabular-nums">
                      Checked {msg.verification.verifiedAt}
                    </span>
                  </div>

                  <p className="text-sm text-on-surface leading-relaxed">
                    {msg.verification.summary}
                  </p>

                  {msg.verification.correctedNote && (
                    <div className="p-2.5 rounded-md bg-error-container/30 border border-error/40 text-on-error-container">
                      <strong className="font-medium">Correction note: </strong>
                      {msg.verification.correctedNote}
                    </div>
                  )}

                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-1">
                    {msg.verification.facts.length > 0 && (
                      <div className="flex flex-col gap-1">
                        <span className="font-label font-medium text-success">Verified Facts</span>
                        <ul className="list-disc pl-4 text-on-surface-variant space-y-0.5">
                          {msg.verification.facts.map((f, i) => (
                            <li key={i}>{f}</li>
                          ))}
                        </ul>
                      </div>
                    )}
                    {msg.verification.assumptions.length > 0 && (
                      <div className="flex flex-col gap-1">
                        <span className="font-label font-medium text-secondary">Assumptions</span>
                        <ul className="list-disc pl-4 text-on-surface-variant space-y-0.5">
                          {msg.verification.assumptions.map((a, i) => (
                            <li key={i}>{a}</li>
                          ))}
                        </ul>
                      </div>
                    )}
                    {msg.verification.estimates.length > 0 && (
                      <div className="flex flex-col gap-1">
                        <span className="font-label font-medium text-primary">Estimates &amp; Opinions</span>
                        <ul className="list-disc pl-4 text-on-surface-variant space-y-0.5">
                          {msg.verification.estimates.map((e, i) => (
                            <li key={i}>{e}</li>
                          ))}
                        </ul>
                      </div>
                    )}
                    {msg.verification.uncertaintyNotes.length > 0 && (
                      <div className="flex flex-col gap-1">
                        <span className="font-label font-medium text-warning">Uncertainty / Gaps</span>
                        <ul className="list-disc pl-4 text-on-surface-variant space-y-0.5">
                          {msg.verification.uncertaintyNotes.map((u, i) => (
                            <li key={i}>{u}</li>
                          ))}
                        </ul>
                      </div>
                    )}
                  </div>

                  <div className="text-on-surface-variant border-t border-outline-variant/60 pt-2">
                    <span className="font-medium text-on-surface">Math &amp; Logic Check: </span>
                    {msg.verification.calculationCheck}
                  </div>

                  {msg.verification.sources && msg.verification.sources.length > 0 && (
                    <div className="flex flex-wrap items-center gap-2 pt-1">
                      <span className="font-label text-on-surface-variant">Audit Sources:</span>
                      {msg.verification.sources.map((src, idx) => {
                        const safeHref = toSafeHttpUrl(src.url);
                        if (!safeHref) return null;
                        let domain = src.title || safeHref;
                        try {
                          if (!src.title) domain = new URL(safeHref).hostname.replace(/^www\./, '');
                        } catch {
                          // fallback
                        }
                        return (
                          <a
                            key={idx}
                            href={safeHref}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-surface-container border border-outline-variant text-secondary hover:text-on-surface max-w-[220px] truncate"
                          >
                            <span className="truncate">{domain}</span>
                          </a>
                        );
                      })}
                    </div>
                  )}
                </div>
              )}

              {/* Grounded Public Record & Web Citations */}
              {msg.citations && msg.citations.length > 0 && (
                <div className="pt-2 border-t border-outline-variant/60 flex flex-col gap-1.5">
                  <span className="font-label text-xs font-medium text-on-surface-variant tabular-nums">
                    Sources ({msg.citations.length})
                  </span>
                  <div className="flex flex-col divide-y divide-outline-variant/40">
                    {msg.citations.map((src, idx) => {
                      const safeHref = toSafeHttpUrl(src.url);
                      if (!safeHref) return null;
                      let domain = safeHref;
                      try {
                        domain = new URL(safeHref).hostname.replace(/^www\./, '');
                      } catch {
                        // fallback
                      }
                      const typeLabel =
                        src.sourceType === 'government'
                          ? 'Government'
                          : src.sourceType === 'public_record'
                          ? 'Public record'
                          : src.sourceType === 'academic'
                          ? 'Paper'
                          : src.sourceType === 'encyclopedia'
                          ? 'Reference'
                          : src.sourceType === 'news'
                          ? 'News'
                          : src.sourceType === 'open_source'
                          ? 'Open source'
                          : 'Web';
                      const metaParts = [
                        src.publisher || domain,
                        typeLabel,
                        src.date || '',
                        src.pageRead ? 'Page read' : '',
                      ].filter(Boolean);
                      const sourceSaveKey = `${msg.id}_${idx}`;
                      const isSourceSaved = Boolean(savedSourceKeys[sourceSaveKey]);
                      return (
                        <div
                          key={idx}
                          className="py-1.5 flex items-center justify-between gap-3 text-xs"
                        >
                          <a
                            href={safeHref}
                            target="_blank"
                            rel="noopener noreferrer"
                            title={src.snippet || src.title || domain}
                            className="min-w-0 flex-1 group"
                          >
                            <div className="text-on-surface font-medium truncate group-hover:text-primary transition-colors">
                              {src.title || domain}
                            </div>
                            <div className="text-[11px] text-on-surface-variant truncate tabular-nums">
                              {metaParts.join(' · ')}
                            </div>
                          </a>
                          {onSaveToMemory && (
                            <button
                              type="button"
                              onClick={() => triggerSaveSource(msg.id, src, idx)}
                              aria-label={`Save finding from ${src.publisher || domain} to Memory`}
                              className={`shrink-0 whitespace-nowrap px-2 py-1 text-[11px] font-medium transition-colors rounded ${
                                isSourceSaved
                                  ? 'text-success'
                                  : 'text-on-surface-variant hover:text-on-surface hover:bg-surface-container-high'
                              }`}
                            >
                              {isSourceSaved ? 'Saved' : 'Save'}
                            </button>
                          )}
                        </div>
                      );
                    })}
                  </div>
                </div>
              )}

              {/* Message Actions Row */}
              {!msg.isStreaming && (
                <div className="flex flex-col gap-2">
                  <div className="flex flex-wrap items-center gap-1">
                    <button
                      type="button"
                      onClick={() => triggerCopy(msg.id, msg.content)}
                      aria-label="Copy response"
                      className="inline-flex items-center gap-1 px-2 py-1 rounded-full text-on-surface-variant hover:bg-surface-container-high hover:text-on-surface transition-colors duration-100 whitespace-nowrap"
                    >
                      <span className="material-symbols-outlined text-[16px]" aria-hidden="true">
                        {copiedId === msg.id ? 'check' : 'content_copy'}
                      </span>
                      <span className="font-label text-[12px] leading-[14px] font-medium">
                        {copiedId === msg.id ? 'Copied' : 'Copy'}
                      </span>
                    </button>

                    <button
                      type="button"
                      onClick={() => onRegenerateResponse(msg.id)}
                      aria-label="Regenerate response"
                      className="inline-flex items-center gap-1 px-2 py-1 rounded-full text-on-surface-variant hover:bg-surface-container-high hover:text-on-surface transition-colors duration-100 whitespace-nowrap"
                    >
                      <span className="material-symbols-outlined text-[16px]" aria-hidden="true">
                        refresh
                      </span>
                      <span className="font-label text-[12px] leading-[14px] font-medium">
                        Regenerate
                      </span>
                    </button>

                    {msg.content.trim().length > 0 && (
                      <button
                        type="button"
                        onClick={() => onVerifyMessage(msg.id)}
                        disabled={isVerifying}
                        aria-label="Verify claims and assumptions"
                        className="inline-flex items-center gap-1 px-2 py-1 rounded-full text-secondary hover:bg-surface-container-high hover:text-on-surface transition-colors duration-100 whitespace-nowrap disabled:opacity-50"
                      >
                        <span
                          className={`material-symbols-outlined text-[16px] ${
                            isVerifying ? 'animate-spin' : ''
                          }`}
                          aria-hidden="true"
                        >
                          {isVerifying ? 'progress_activity' : 'fact_check'}
                        </span>
                        <span className="font-label text-[12px] leading-[14px] font-medium">
                          {isVerifying ? 'Verifying…' : msg.verification ? 'Re-verify' : 'Verify'}
                        </span>
                      </button>
                    )}

                    <button
                      type="button"
                      onClick={() => {
                        onFeedback(msg.id, 'up');
                        setFeedbackNoteFor(msg.feedback === 'up' ? null : msg.id);
                        setFeedbackDraft(msg.feedbackNote || '');
                      }}
                      aria-label="Good response"
                      className={`inline-flex items-center justify-center w-8 h-8 rounded-full transition-colors duration-100 ${
                        msg.feedback === 'up'
                          ? 'bg-surface-container-high text-primary'
                          : 'text-on-surface-variant hover:bg-surface-container-high hover:text-on-surface'
                      }`}
                    >
                      <span
                        className={`material-symbols-outlined text-[16px] ${
                          msg.feedback === 'up' ? 'filled' : ''
                        }`}
                        aria-hidden="true"
                      >
                        thumb_up
                      </span>
                    </button>

                    <button
                      type="button"
                      onClick={() => {
                        onFeedback(msg.id, 'down');
                        setFeedbackNoteFor(msg.feedback === 'down' ? null : msg.id);
                        setFeedbackDraft(msg.feedbackNote || '');
                      }}
                      aria-label="Poor response"
                      className={`inline-flex items-center justify-center w-8 h-8 rounded-full transition-colors duration-100 ${
                        msg.feedback === 'down'
                          ? 'bg-surface-container-high text-error'
                          : 'text-on-surface-variant hover:bg-surface-container-high hover:text-on-surface'
                      }`}
                    >
                      <span
                        className={`material-symbols-outlined text-[16px] ${
                          msg.feedback === 'down' ? 'filled' : ''
                        }`}
                        aria-hidden="true"
                      >
                        thumb_down
                      </span>
                    </button>

                    {msg.content.trim().length > 0 && onSaveToMemory && (
                      <button
                        type="button"
                        onClick={() => triggerSaveMemory(msg)}
                        aria-label="Save insight to memory"
                        title={
                          autoSaveFacts
                            ? 'Suggested: Save key insight to Long-Term Memory'
                            : 'Save insight to Memory'
                        }
                        className={`inline-flex items-center gap-1 px-2 py-1 rounded-full transition-colors duration-100 whitespace-nowrap ${
                          savedMemoryId === msg.id
                            ? 'bg-surface-container-high text-success'
                            : autoSaveFacts && msg.content.length > 180
                            ? 'text-primary hover:bg-surface-container-high'
                            : 'text-on-surface-variant hover:bg-surface-container-high hover:text-on-surface'
                        }`}
                      >
                        <span className="material-symbols-outlined text-[16px]" aria-hidden="true">
                          {savedMemoryId === msg.id ? 'check' : 'neurology'}
                        </span>
                        <span className="font-label text-[12px] leading-[14px] font-medium">
                          {savedMemoryId === msg.id ? 'Saved' : 'Remember'}
                        </span>
                      </button>
                    )}

                    <button
                      type="button"
                      onClick={() =>
                        onSaveToLibrary(
                          msg.content.slice(0, 48).replace(/[#*`\n]/g, ' ').trim() || 'Saved insight',
                          'markdown',
                          msg.content,
                          'response',
                          msg.id
                        )
                      }
                      aria-label="Save response to library"
                      title="Save to Library"
                      className={`inline-flex items-center justify-center w-8 h-8 rounded-full transition-colors duration-100 ${
                        msg.bookmarked
                          ? 'bg-surface-container-high text-primary'
                          : 'text-on-surface-variant hover:bg-surface-container-high hover:text-on-surface'
                      }`}
                    >
                      <span
                        className={`material-symbols-outlined text-[16px] ${
                          msg.bookmarked ? 'filled' : ''
                        }`}
                        aria-hidden="true"
                      >
                        bookmark
                      </span>
                    </button>
                  </div>

                  {feedbackNoteFor === msg.id && msg.feedback && (
                    <form
                      onSubmit={(e) => {
                        e.preventDefault();
                        onFeedback(msg.id, msg.feedback!, feedbackDraft.trim());
                        setFeedbackNoteFor(null);
                      }}
                      className="flex items-center gap-2 max-w-md pt-1"
                    >
                      <input
                        type="text"
                        maxLength={1000}
                        value={feedbackDraft}
                        onChange={(e) => setFeedbackDraft(e.target.value)}
                        placeholder={
                          msg.feedback === 'up'
                            ? 'Optional: what made this answer useful?'
                            : 'Optional: what should be improved next time?'
                        }
                        className="flex-1 px-3 py-1.5 rounded-md bg-surface-container-low border border-outline-variant text-xs text-on-surface placeholder:text-on-surface-variant focus:outline-none focus:border-primary"
                      />
                      <button
                        type="submit"
                        className="px-3 py-1.5 rounded-md bg-primary-container text-on-primary-container text-xs font-medium hover:bg-primary hover:text-on-primary"
                      >
                        Save
                      </button>
                      <button
                        type="button"
                        onClick={() => setFeedbackNoteFor(null)}
                        className="px-2 py-1.5 text-xs text-on-surface-variant hover:text-on-surface"
                      >
                        Dismiss
                      </button>
                    </form>
                  )}
                </div>
              )}
            </div>
          </article>
        );
      })}
    </section>
  );
});
