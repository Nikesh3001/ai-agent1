import React, { useEffect, useRef, useState } from 'react';
import { User } from 'firebase/auth';
import { MODEL_MODES } from '../data/seedData';
import { TokenUsageSnapshot, UserSettings } from '../types';
import { loadAdminUserDirectory, UserDirectoryItem } from '../utils/firestoreSync';
import {
  GEMINI_VOICE_META,
  GEMINI_VOICE_PRESETS,
  normalizeGeminiVoice,
} from '../utils/pcmAudioBuffer';
import { PcmStreamPlayer } from '../utils/pcmStreamPlayer';

type SettingsSectionId =
  | 'general'
  | 'appearance'
  | 'models'
  | 'personalization'
  | 'memory'
  | 'voice'
  | 'privacy'
  | 'usage'
  | 'admin_users';

interface SettingsViewProps {
  settings: UserSettings;
  firebaseUser?: User | null;
  isAdmin?: boolean;
  stats: {
    conversations: number;
    messages: number;
    memories: number;
    projects: number;
    artifacts: number;
  };
  onUpdateSettings: (patch: Partial<UserSettings>) => void;
  onOpenMemoryPage: () => void;
  onExportWorkspace: () => void;
  onClearChats: () => void;
  initialTab?: SettingsSectionId;
  tokenUsage?: TokenUsageSnapshot | null;
  tokenUsageLoading?: boolean;
  tokenUsageError?: string | null;
  onRefreshTokenUsage?: () => void;
}

const SETTINGS_SECTIONS: Array<{ id: SettingsSectionId; label: string; icon: string }> = [
  { id: 'general', label: 'General', icon: 'tune' },
  { id: 'appearance', label: 'Appearance', icon: 'dark_mode' },
  { id: 'models', label: 'AI Models', icon: 'neurology' },
  { id: 'personalization', label: 'Personalization', icon: 'person_edit' },
  { id: 'memory', label: 'Memory', icon: 'memory' },
  { id: 'voice', label: 'Voice', icon: 'graphic_eq' },
  { id: 'privacy', label: 'Data & Privacy', icon: 'database' },
  { id: 'usage', label: 'Usage', icon: 'analytics' },
];

export const SettingsView: React.FC<SettingsViewProps> = ({
  settings,
  firebaseUser = null,
  isAdmin = false,
  stats,
  onUpdateSettings,
  onOpenMemoryPage,
  onExportWorkspace,
  onClearChats,
  initialTab = 'general',
  tokenUsage = null,
  tokenUsageLoading = false,
  tokenUsageError = null,
  onRefreshTokenUsage,
}) => {
  const [activeTab, setActiveTab] = useState<SettingsSectionId>(initialTab);
  const [confirmClear, setConfirmClear] = useState(false);
  const [previewingVoice, setPreviewingVoice] = useState<string | null>(null);
  const previewPlayerRef = useRef<PcmStreamPlayer | null>(null);
  const [adminUsers, setAdminUsers] = useState<UserDirectoryItem[]>([]);
  const [adminUsersLoading, setAdminUsersLoading] = useState(false);
  const [adminUsersError, setAdminUsersError] = useState<string | null>(null);

  useEffect(() => {
    setActiveTab(initialTab);
  }, [initialTab]);

  useEffect(() => {
    return () => {
      previewPlayerRef.current?.dispose();
      previewPlayerRef.current = null;
    };
  }, []);

  const handlePreviewVoice = (preset?: string) => {
    const targetVoice = normalizeGeminiVoice(preset || settings.voiceName);
    if (!previewPlayerRef.current) {
      previewPlayerRef.current = new PcmStreamPlayer({
        voice: targetVoice,
        playbackRate: settings.voiceRate || 1.12,
      });
    }
    const player = previewPlayerRef.current;
    player.setVoice(targetVoice);
    player.setPlaybackRate(settings.voiceRate || 1.12);
    void player.warmup();
    setPreviewingVoice(targetVoice);
    const turnId = player.beginTurn({
      onEnded: () => setPreviewingVoice((curr) => (curr === targetVoice ? null : curr)),
    });
    const meta = GEMINI_VOICE_META[targetVoice];
    player.enqueueText(`Hi! I am ${targetVoice}, your ${meta.tone.toLowerCase()} ${meta.gender} assistant voice.`, turnId);
    player.finishTurn(turnId);
  };

  useEffect(() => {
    if (activeTab !== 'admin_users' || !isAdmin || !firebaseUser) return;
    let cancelled = false;
    setAdminUsersLoading(true);
    setAdminUsersError(null);
    loadAdminUserDirectory(firebaseUser)
      .then((rows) => {
        if (!cancelled) setAdminUsers(rows);
      })
      .catch(() => {
        if (!cancelled) {
          setAdminUsersError('Unable to load registered users. Make sure your admin email is verified and rules are deployed.');
        }
      })
      .finally(() => {
        if (!cancelled) setAdminUsersLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [activeTab, isAdmin, firebaseUser]);

  const ToggleRow: React.FC<{
    title: string;
    description: string;
    checked: boolean;
    onToggle: () => void;
  }> = ({ title, description, checked, onToggle }) => (
    <div className="py-3 border-t border-outline-variant/50 first:border-t-0 first:pt-0 last:pb-0 flex items-center justify-between gap-4">
      <div>
        <div className="font-label text-sm font-medium text-on-surface">{title}</div>
        <div className="text-xs text-on-surface-variant mt-0.5">{description}</div>
      </div>
      <button
        type="button"
        role="switch"
        aria-checked={checked}
        onClick={onToggle}
        className={`w-11 h-6 rounded-full p-0.5 transition-colors shrink-0 ${
          checked ? 'bg-primary-container' : 'bg-surface-container-highest'
        }`}
      >
        <span
          className={`block w-5 h-5 rounded-full bg-on-primary-container transition-transform ${
            checked ? 'translate-x-5' : 'translate-x-0'
          }`}
        />
      </button>
    </div>
  );

  return (
    <div className="max-w-5xl mx-auto px-4 md:px-6 py-8 flex flex-col gap-6">
      <div>
        <h1 className="font-headline text-[28px] leading-[36px] font-semibold text-on-surface">
          Settings
        </h1>
        <p className="font-body text-[14px] leading-[22px] text-on-surface-variant mt-1">
          Configure workspace behavior, models, personalization, voice, and privacy controls.
        </p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-12 gap-6 items-start">
        {/* Settings Section Nav */}
        <nav
          aria-label="Settings sections"
          className="md:col-span-4 lg:col-span-3 flex md:flex-col gap-1 overflow-x-auto pb-2 md:pb-0"
        >
          {[
            ...SETTINGS_SECTIONS,
            ...(isAdmin
              ? [{ id: 'admin_users' as SettingsSectionId, label: 'Users (Admin)', icon: 'group' }]
              : []),
          ].map((sec) => {
            const active = activeTab === sec.id;
            return (
              <button
                key={sec.id}
                type="button"
                onClick={() => setActiveTab(sec.id)}
                className={`inline-flex items-center gap-2.5 px-3 py-2 rounded-lg text-left text-sm font-medium transition-colors whitespace-nowrap ${
                  active
                    ? 'bg-surface-container text-on-surface border border-outline-variant'
                    : 'text-on-surface-variant hover:bg-surface-container-low hover:text-on-surface'
                }`}
              >
                <span
                  className={`material-symbols-outlined text-[18px] shrink-0 ${
                    active ? 'text-primary' : ''
                  }`}
                  aria-hidden="true"
                >
                  {sec.icon}
                </span>
                <span>{sec.label}</span>
              </button>
            );
          })}
        </nav>

        {/* Settings Panel */}
        <div className="md:col-span-8 lg:col-span-9 flex flex-col gap-4">
          {activeTab === 'general' && (
            <section className="p-5 rounded-xl bg-surface-container border border-outline-variant flex flex-col gap-4">
              <h2 className="font-title text-base font-semibold text-on-surface">General</h2>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div className="flex flex-col gap-1.5">
                  <label htmlFor="set-name" className="font-label text-xs text-on-surface-variant">
                    Display Name
                  </label>
                  <input
                    id="set-name"
                    type="text"
                    maxLength={120}
                    value={settings.userName}
                    onChange={(e) => onUpdateSettings({ userName: e.target.value })}
                    className="px-3 py-2 rounded-md bg-surface-container-low border border-outline-variant text-sm text-on-surface focus:outline-none focus:border-primary"
                  />
                </div>
                <div className="flex flex-col gap-1.5">
                  <label htmlFor="set-email" className="font-label text-xs text-on-surface-variant">
                    Workspace Email
                  </label>
                  <input
                    id="set-email"
                    type="email"
                    maxLength={254}
                    value={settings.userEmail}
                    onChange={(e) => onUpdateSettings({ userEmail: e.target.value })}
                    className="px-3 py-2 rounded-md bg-surface-container-low border border-outline-variant text-sm text-on-surface focus:outline-none focus:border-primary"
                  />
                </div>
              </div>
              <div className="flex flex-col gap-1.5 max-w-xs">
                <label htmlFor="set-lang" className="font-label text-xs text-on-surface-variant">
                  Interface Language
                </label>
                <select
                  id="set-lang"
                  value={settings.language}
                  onChange={(e) => onUpdateSettings({ language: e.target.value })}
                  className="px-3 py-2 rounded-md bg-surface-container-low border border-outline-variant text-sm text-on-surface focus:outline-none focus:border-primary"
                >
                  <option>English (US)</option>
                  <option>English (UK)</option>
                  <option>Japanese</option>
                  <option>German</option>
                  <option>Spanish</option>
                </select>
              </div>
            </section>
          )}

          {activeTab === 'appearance' && (
            <section className="p-5 rounded-xl bg-surface-container border border-outline-variant flex flex-col gap-4">
              <h2 className="font-title text-base font-semibold text-on-surface">Appearance</h2>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                {(
                  [
                    { id: 'charcoal', label: 'Deep Charcoal', desc: 'Balanced #131316 neutral surface' },
                    { id: 'obsidian', label: 'Obsidian Black', desc: 'High-contrast #0E0E11 canvas' },
                  ] as const
                ).map((opt) => (
                  <button
                    key={opt.id}
                    type="button"
                    onClick={() => onUpdateSettings({ themeContrast: opt.id })}
                    className={`p-3.5 rounded-lg border text-left transition-colors ${
                      settings.themeContrast === opt.id
                        ? 'bg-surface-container-high border-primary text-on-surface'
                        : 'bg-surface-container-low border-outline-variant text-on-surface-variant'
                    }`}
                  >
                    <div className="font-label text-sm font-medium text-on-surface">{opt.label}</div>
                    <div className="text-xs text-on-surface-variant mt-0.5">{opt.desc}</div>
                  </button>
                ))}
              </div>
              <div className="flex flex-col gap-2">
                <span className="font-label text-xs text-on-surface-variant">Conversation Text Size</span>
                <div className="flex flex-wrap gap-2">
                  {(
                    [
                      { id: 'default', label: 'Default (16px)' },
                      { id: 'comfortable', label: 'Comfortable (17px)' },
                    ] as const
                  ).map((sz) => (
                    <button
                      key={sz.id}
                      type="button"
                      onClick={() => onUpdateSettings({ fontSize: sz.id })}
                      className={`px-3.5 py-1.5 rounded-md border text-xs font-medium transition-colors ${
                        settings.fontSize === sz.id
                          ? 'bg-surface-container-high border-primary text-on-surface'
                          : 'bg-surface-container-low border-outline-variant text-on-surface-variant'
                      }`}
                    >
                      {sz.label}
                    </button>
                  ))}
                </div>
              </div>
              <ToggleRow
                title="Compact message spacing"
                description="Reduce vertical spacing between turns in dense technical threads."
                checked={settings.compactMode}
                onToggle={() => onUpdateSettings({ compactMode: !settings.compactMode })}
              />
            </section>
          )}

          {activeTab === 'models' && (
            <section className="p-5 rounded-xl bg-surface-container border border-outline-variant flex flex-col gap-4">
              <h2 className="font-title text-base font-semibold text-on-surface">AI Models</h2>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                {MODEL_MODES.map((mode) => {
                  const active = settings.defaultModelMode === mode.id;
                  return (
                    <button
                      key={mode.id}
                      type="button"
                      onClick={() => onUpdateSettings({ defaultModelMode: mode.id })}
                      className={`p-3 rounded-lg border text-left transition-colors ${
                        active
                          ? 'bg-surface-container-high border-primary text-on-surface'
                          : 'bg-surface-container-low border-outline-variant text-on-surface-variant'
                      }`}
                    >
                      <div className="flex items-center justify-between">
                        <span className="font-label text-sm font-medium text-on-surface">
                          {mode.label}
                        </span>
                        <span className="font-mono text-[11px] text-secondary">{mode.category}</span>
                      </div>
                      <p className="text-xs text-on-surface-variant mt-1">{mode.description}</p>
                    </button>
                  );
                })}
              </div>
              <ToggleRow
                title="Stream responses incrementally"
                description="Display tokens live as they arrive from the server."
                checked={settings.streamResponses}
                onToggle={() => onUpdateSettings({ streamResponses: !settings.streamResponses })}
              />
              <ToggleRow
                title="Show reasoning trace"
                description="Display expandable step-by-step thinking summaries when provided."
                checked={settings.showReasoningTrace}
                onToggle={() =>
                  onUpdateSettings({ showReasoningTrace: !settings.showReasoningTrace })
                }
              />
            </section>
          )}

          {activeTab === 'personalization' && (
            <section className="p-5 rounded-xl bg-surface-container border border-outline-variant flex flex-col gap-4">
              <h2 className="font-title text-base font-semibold text-on-surface">
                Personalization
              </h2>
              <div className="flex flex-col gap-2">
                <span className="font-label text-xs text-on-surface-variant">Response Tone</span>
                <div className="flex flex-wrap gap-2">
                  {(['concise', 'balanced', 'detailed'] as const).map((tone) => (
                    <button
                      key={tone}
                      type="button"
                      onClick={() => onUpdateSettings({ responseTone: tone })}
                      className={`px-3.5 py-1.5 rounded-md border text-xs font-medium capitalize transition-colors ${
                        settings.responseTone === tone
                          ? 'bg-surface-container-high border-primary text-on-surface'
                          : 'bg-surface-container-low border-outline-variant text-on-surface-variant'
                      }`}
                    >
                      {tone}
                    </button>
                  ))}
                </div>
              </div>
              <div className="flex flex-col gap-1.5">
                <label htmlFor="custom-instr" className="font-label text-xs text-on-surface-variant">
                  Custom Instructions
                </label>
                <textarea
                  id="custom-instr"
                  rows={4}
                  maxLength={6000}
                  value={settings.customInstructions}
                  onChange={(e) => onUpdateSettings({ customInstructions: e.target.value })}
                  placeholder="Describe how you would like NEXUS AI to format code, cite sources, or frame technical trade-offs..."
                  className="px-3 py-2 rounded-md bg-surface-container-low border border-outline-variant text-sm text-on-surface placeholder:text-on-surface-variant focus:outline-none focus:border-primary resize-y"
                />
              </div>
            </section>
          )}

          {activeTab === 'memory' && (
            <section className="p-5 rounded-xl bg-surface-container border border-outline-variant flex flex-col gap-4">
              <div className="flex items-center justify-between gap-2">
                <h2 className="font-title text-base font-semibold text-on-surface">Memory</h2>
                <button
                  type="button"
                  onClick={onOpenMemoryPage}
                  className="px-3 py-1.5 rounded-md bg-surface-container-high border border-outline-variant text-xs font-medium text-on-surface hover:bg-surface-container-highest transition-colors"
                >
                  Open Memory Manager
                </button>
              </div>
              <ToggleRow
                title="Enable persistent memory"
                description="Include active personal context and saved facts in new conversations."
                checked={settings.memoryEnabled}
                onToggle={() => onUpdateSettings({ memoryEnabled: !settings.memoryEnabled })}
              />
              <ToggleRow
                title="Suggest fact extraction"
                description="Highlight key architectural decisions for saving to Long-Term Memory."
                checked={settings.autoSaveFacts}
                onToggle={() => onUpdateSettings({ autoSaveFacts: !settings.autoSaveFacts })}
              />
            </section>
          )}

          {activeTab === 'voice' && (
            <section className="p-5 rounded-xl bg-surface-container border border-outline-variant flex flex-col gap-4">
              <h2 className="font-title text-base font-semibold text-on-surface">Voice</h2>
              <ToggleRow
                title="Speak replies aloud in Voice Mode"
                description="Stream low-latency 24kHz audio via AudioWorklet with automatic gender-matched local fallback."
                checked={settings.voiceAutoSpeak}
                onToggle={() => onUpdateSettings({ voiceAutoSpeak: !settings.voiceAutoSpeak })}
              />
              <div className="flex flex-col gap-2 pt-2">
                <span className="text-xs text-on-surface-variant">Voice Preset</span>
                <div className="flex flex-wrap gap-2">
                  {GEMINI_VOICE_PRESETS.map((preset) => {
                    const meta = GEMINI_VOICE_META[preset];
                    const selected = normalizeGeminiVoice(settings.voiceName) === preset;
                    return (
                      <button
                        key={preset}
                        type="button"
                        onClick={() => {
                          onUpdateSettings({ voiceName: preset });
                          handlePreviewVoice(preset);
                        }}
                        className={`px-3.5 py-2 rounded-lg text-xs font-label border transition-colors ${
                          selected
                            ? 'bg-primary text-on-primary border-primary font-semibold'
                            : 'bg-surface-container-high text-on-surface border-outline-variant hover:bg-surface-container-highest'
                        }`}
                      >
                        {preset} · {meta.gender === 'female' ? 'Female' : 'Male'} · {meta.tone}
                      </button>
                    );
                  })}
                </div>
                <div className="pt-1">
                  <button
                    type="button"
                    onClick={() => handlePreviewVoice()}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-surface-container-high border border-outline-variant text-xs font-label text-on-surface hover:bg-surface-container-highest transition-colors"
                  >
                    <span className="material-symbols-outlined text-sm" aria-hidden="true">
                      {previewingVoice ? 'graphic_eq' : 'volume_up'}
                    </span>
                    <span>
                      {previewingVoice
                        ? `Playing ${previewingVoice}…`
                        : `Preview ${normalizeGeminiVoice(settings.voiceName)}`}
                    </span>
                  </button>
                </div>
              </div>
              <div className="flex flex-col gap-1.5 max-w-xs pt-2">
                <div className="flex items-center justify-between text-xs text-on-surface-variant">
                  <span>Speech Playback Speed</span>
                  <span className="font-mono tabular-nums">{Number(settings.voiceRate.toFixed(2))}x</span>
                </div>
                <input
                  type="range"
                  min="0.8"
                  max="1.6"
                  step="0.05"
                  value={settings.voiceRate}
                  onChange={(e) => onUpdateSettings({ voiceRate: Number(e.target.value) })}
                  className="accent-primary"
                />
              </div>
            </section>
          )}

          {activeTab === 'privacy' && (
            <section className="p-5 rounded-xl bg-surface-container border border-outline-variant flex flex-col gap-4">
              <h2 className="font-title text-base font-semibold text-on-surface">
                Data &amp; Privacy
              </h2>
              <p className="text-sm text-on-surface-variant leading-relaxed">
                Conversations, projects, memories, and saved artifacts are stored locally in your browser (scoped per signed-in user) and optionally synced to your Google account. Server inference calls run with stateless storage disabled (<code className="font-mono text-xs px-1 py-0.5 rounded bg-surface-container-high text-secondary">store: false</code>).
              </p>
              <div className="flex flex-wrap items-center gap-2 pt-1">
                <button
                  type="button"
                  onClick={onExportWorkspace}
                  className="px-3.5 py-2 rounded-md bg-surface-container-high border border-outline-variant text-xs font-medium text-on-surface hover:bg-surface-container-highest transition-colors"
                >
                  Export All Workspace JSON
                </button>
                {confirmClear ? (
                  <div className="inline-flex items-center gap-2 px-3 py-1.5 rounded-md bg-error-container/40 border border-error/40">
                    <span className="text-xs text-on-error-container">Clear all conversations?</span>
                    <button
                      type="button"
                      onClick={() => {
                        setConfirmClear(false);
                        onClearChats();
                      }}
                      className="px-2.5 py-1 rounded bg-error text-on-error text-xs font-medium hover:opacity-90"
                    >
                      Confirm
                    </button>
                    <button
                      type="button"
                      onClick={() => setConfirmClear(false)}
                      className="px-2 py-1 text-xs text-on-surface-variant hover:text-on-surface"
                    >
                      Cancel
                    </button>
                  </div>
                ) : (
                  <button
                    type="button"
                    onClick={() => setConfirmClear(true)}
                    className="px-3.5 py-2 rounded-md bg-surface-container-high border border-outline-variant text-xs font-medium text-error hover:bg-error-container/40 transition-colors"
                  >
                    Clear Chat History
                  </button>
                )}
              </div>
            </section>
          )}

          {activeTab === 'usage' && (
            <div className="flex flex-col gap-4">
              <section className="p-5 rounded-xl bg-surface-container border border-outline-variant flex flex-col gap-5">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div>
                    <h2 className="font-title text-base font-semibold text-on-surface">
                      Token Allowance &amp; Usage
                    </h2>
                    <p className="text-xs text-on-surface-variant mt-0.5">
                      Server-tracked AI token consumption linked strictly to your account.
                    </p>
                  </div>
                  {onRefreshTokenUsage && (
                    <button
                      type="button"
                      onClick={onRefreshTokenUsage}
                      disabled={tokenUsageLoading}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-surface-container-low border border-outline-variant text-xs font-medium text-on-surface hover:bg-surface-container-high disabled:opacity-60 transition-colors"
                    >
                      <span
                        className={`material-symbols-outlined text-sm ${tokenUsageLoading ? 'animate-spin' : ''}`}
                        aria-hidden="true"
                      >
                        {tokenUsageLoading ? 'progress_activity' : 'refresh'}
                      </span>
                      <span>{tokenUsageLoading ? 'Refreshing…' : 'Refresh'}</span>
                    </button>
                  )}
                </div>

                {tokenUsageError && (
                  <div
                    role="alert"
                    className="p-3 rounded-lg bg-error-container/40 border border-error/40 text-xs text-on-error-container"
                  >
                    {tokenUsageError}
                  </div>
                )}

                {!tokenUsage ? (
                  <p className="text-xs text-on-surface-variant py-2">
                    {tokenUsageLoading
                      ? 'Loading your token usage account…'
                      : 'Sign in with your account to view your server-verified token balance.'}
                  </p>
                ) : (
                  <>
                    {(tokenUsage.limitReached || tokenUsage.warningActive) && (
                      <div
                        role="status"
                        className={`p-3 rounded-lg border text-xs flex items-start gap-2 ${
                          tokenUsage.limitReached
                            ? 'bg-error-container/40 border-error/40 text-on-error-container'
                            : 'bg-warning-container/30 border-warning/40 text-on-surface'
                        }`}
                      >
                        <span
                          className={`material-symbols-outlined text-base shrink-0 mt-0.5 ${
                            tokenUsage.limitReached ? 'text-error' : 'text-warning'
                          }`}
                          aria-hidden="true"
                        >
                          {tokenUsage.limitReached ? 'block' : 'warning'}
                        </span>
                        <span>
                          {tokenUsage.limitReached
                            ? `You have reached your ${tokenUsage.limitScope === 'daily' ? 'daily limit' : 'monthly allowance'}. Requests resume automatically after the next reset date.`
                            : `Approaching your ${tokenUsage.warningScope === 'daily' ? 'daily limit' : 'monthly allowance'} (${tokenUsage.warningScope === 'daily' ? tokenUsage.dailyUsagePct : tokenUsage.monthlyUsagePct}% used).`}
                        </span>
                      </div>
                    )}

                    {/* Primary Allowance Summary */}
                    <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
                      {[
                        {
                          label: 'Total Allowance',
                          value: `${tokenUsage.monthlyAllowance.toLocaleString()}`,
                          sub: 'tokens / month',
                        },
                        {
                          label: 'Used',
                          value: `${tokenUsage.usedMonthly.toLocaleString()}`,
                          sub: `${tokenUsage.monthlyUsagePct}% of monthly`,
                        },
                        {
                          label: 'Remaining',
                          value: `${tokenUsage.remainingMonthly.toLocaleString()}`,
                          sub:
                            tokenUsage.reservedTokens > 0
                              ? `${tokenUsage.reservedTokens.toLocaleString()} reserved`
                              : 'tokens available',
                        },
                        {
                          label: 'Next Reset',
                          value: new Date(tokenUsage.nextMonthlyResetAt).toLocaleDateString(undefined, {
                            month: 'short',
                            day: 'numeric',
                          }),
                          sub: new Date(tokenUsage.nextMonthlyResetAt).toLocaleTimeString(undefined, {
                            hour: 'numeric',
                            minute: '2-digit',
                          }),
                        },
                      ].map((card) => (
                        <div
                          key={card.label}
                          className="p-3.5 rounded-lg bg-surface-container-low border border-outline-variant"
                        >
                          <div className="text-xs text-on-surface-variant">{card.label}</div>
                          <div className="font-mono text-xl font-semibold text-on-surface tabular-nums mt-1">
                            {card.value}
                          </div>
                          <div className="text-[11px] text-on-surface-variant mt-0.5 tabular-nums">
                            {card.sub}
                          </div>
                        </div>
                      ))}
                    </div>

                    {/* Daily & Monthly Meters */}
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                      <div className="p-3.5 rounded-lg bg-surface-container-low border border-outline-variant flex flex-col gap-2">
                        <div className="flex items-center justify-between text-xs">
                          <span className="font-medium text-on-surface">Monthly Usage</span>
                          <span className="font-mono text-on-surface-variant tabular-nums">
                            {tokenUsage.monthlyUsagePct}%
                          </span>
                        </div>
                        <div className="w-full h-2 rounded-full bg-surface-container-highest overflow-hidden">
                          <div
                            className={`h-full transition-all duration-300 ${
                              tokenUsage.limitScope === 'monthly'
                                ? 'bg-error'
                                : tokenUsage.monthlyUsagePct >= tokenUsage.warningThresholdPct
                                ? 'bg-warning'
                                : 'bg-primary'
                            }`}
                            style={{ width: `${Math.min(100, Math.max(0, tokenUsage.monthlyUsagePct))}%` }}
                          />
                        </div>
                        <div className="flex items-center justify-between text-[11px] text-on-surface-variant tabular-nums">
                          <span>
                            {tokenUsage.usedMonthly.toLocaleString()} / {tokenUsage.monthlyAllowance.toLocaleString()} tokens
                          </span>
                          <span>
                            Resets {new Date(tokenUsage.nextMonthlyResetAt).toLocaleDateString()}
                          </span>
                        </div>
                      </div>

                      <div className="p-3.5 rounded-lg bg-surface-container-low border border-outline-variant flex flex-col gap-2">
                        <div className="flex items-center justify-between text-xs">
                          <span className="font-medium text-on-surface">Daily Usage</span>
                          <span className="font-mono text-on-surface-variant tabular-nums">
                            {tokenUsage.dailyUsagePct}%
                          </span>
                        </div>
                        <div className="w-full h-2 rounded-full bg-surface-container-highest overflow-hidden">
                          <div
                            className={`h-full transition-all duration-300 ${
                              tokenUsage.limitScope === 'daily'
                                ? 'bg-error'
                                : tokenUsage.dailyUsagePct >= tokenUsage.warningThresholdPct
                                ? 'bg-warning'
                                : 'bg-secondary'
                            }`}
                            style={{ width: `${Math.min(100, Math.max(0, tokenUsage.dailyUsagePct))}%` }}
                          />
                        </div>
                        <div className="flex items-center justify-between text-[11px] text-on-surface-variant tabular-nums">
                          <span>
                            {tokenUsage.usedDaily.toLocaleString()} / {tokenUsage.dailyLimit.toLocaleString()} tokens
                          </span>
                          <span>
                            Resets {new Date(tokenUsage.nextDailyResetAt).toLocaleTimeString(undefined, { hour: 'numeric', minute: '2-digit' })}
                          </span>
                        </div>
                      </div>
                    </div>

                    {/* Input / Output Lifetime Breakdown */}
                    <div className="flex flex-wrap items-center gap-x-5 gap-y-1.5 text-xs text-on-surface-variant border-t border-outline-variant/60 pt-3">
                      <span>
                        Input: <strong className="font-mono text-on-surface tabular-nums">{tokenUsage.totalInputTokens.toLocaleString()}</strong>
                      </span>
                      <span>
                        Output: <strong className="font-mono text-on-surface tabular-nums">{tokenUsage.totalOutputTokens.toLocaleString()}</strong>
                      </span>
                      {tokenUsage.totalThoughtTokens > 0 && (
                        <span>
                          Reasoning: <strong className="font-mono text-on-surface tabular-nums">{tokenUsage.totalThoughtTokens.toLocaleString()}</strong>
                        </span>
                      )}
                      <span>
                        Requests today: <strong className="font-mono text-on-surface tabular-nums">{tokenUsage.dailyRequestCount}</strong>
                      </span>
                      <span>
                        Requests this month: <strong className="font-mono text-on-surface tabular-nums">{tokenUsage.monthlyRequestCount}</strong>
                      </span>
                    </div>

                    {/* Recent Token Transactions */}
                    <div className="flex flex-col gap-2 pt-1">
                      <h3 className="font-label text-xs font-medium text-on-surface-variant uppercase tracking-wider">
                        Recent Usage History
                      </h3>
                      {tokenUsage.recentTransactions.length === 0 ? (
                        <p className="text-xs text-on-surface-variant py-2">
                          No token transactions recorded yet. Usage appears automatically after your next AI request.
                        </p>
                      ) : (
                        <div className="overflow-x-auto rounded-lg border border-outline-variant/70">
                          <table className="w-full text-left text-xs">
                            <thead className="bg-surface-container-low text-on-surface-variant border-b border-outline-variant/70">
                              <tr>
                                <th className="px-3 py-2 font-medium">Time</th>
                                <th className="px-3 py-2 font-medium">Model</th>
                                <th className="px-3 py-2 font-medium text-right">In</th>
                                <th className="px-3 py-2 font-medium text-right">Out</th>
                                <th className="px-3 py-2 font-medium text-right">Total</th>
                                <th className="px-3 py-2 font-medium">Source</th>
                                <th className="px-3 py-2 font-medium">Status</th>
                              </tr>
                            </thead>
                            <tbody className="divide-y divide-outline-variant/50">
                              {tokenUsage.recentTransactions.slice(0, 15).map((tx) => (
                                <tr key={tx.id} className="bg-surface-container hover:bg-surface-container-high/40">
                                  <td className="px-3 py-2 text-on-surface-variant whitespace-nowrap tabular-nums">
                                    {new Date(tx.timestamp).toLocaleTimeString(undefined, {
                                      hour: 'numeric',
                                      minute: '2-digit',
                                    })}
                                  </td>
                                  <td className="px-3 py-2 font-mono text-[11px] text-on-surface whitespace-nowrap">
                                    {tx.model}
                                  </td>
                                  <td className="px-3 py-2 font-mono text-right text-on-surface-variant tabular-nums">
                                    {tx.inputTokens.toLocaleString()}
                                  </td>
                                  <td className="px-3 py-2 font-mono text-right text-on-surface-variant tabular-nums">
                                    {tx.outputTokens.toLocaleString()}
                                  </td>
                                  <td className="px-3 py-2 font-mono text-right font-medium text-on-surface tabular-nums">
                                    {tx.totalTokens.toLocaleString()}
                                  </td>
                                  <td className="px-3 py-2 whitespace-nowrap">
                                    <span
                                      className={`text-[11px] ${
                                        tx.source === 'provider' ? 'text-success' : 'text-warning'
                                      }`}
                                    >
                                      {tx.source === 'provider' ? 'Provider' : 'Estimated'}
                                    </span>
                                  </td>
                                  <td className="px-3 py-2 whitespace-nowrap capitalize">
                                    <span
                                      className={`text-[11px] ${
                                        tx.status === 'completed'
                                          ? 'text-on-surface-variant'
                                          : tx.status === 'failed'
                                          ? 'text-error'
                                          : 'text-warning'
                                      }`}
                                    >
                                      {tx.status}
                                    </span>
                                  </td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      )}
                    </div>
                  </>
                )}
              </section>

              <section className="p-5 rounded-xl bg-surface-container border border-outline-variant flex flex-col gap-4">
                <h2 className="font-title text-base font-semibold text-on-surface">
                  Workspace Activity
                </h2>
                <div className="grid grid-cols-2 sm:grid-cols-3 gap-3">
                  {[
                    { label: 'Conversations', value: stats.conversations },
                    { label: 'Total Messages', value: stats.messages },
                    { label: 'Saved Memories', value: stats.memories },
                    { label: 'Projects', value: stats.projects },
                    { label: 'Workspace Artifacts', value: stats.artifacts },
                  ].map((metric) => (
                    <div
                      key={metric.label}
                      className="p-3.5 rounded-lg bg-surface-container-low border border-outline-variant"
                    >
                      <div className="text-xs text-on-surface-variant">{metric.label}</div>
                      <div className="font-mono text-2xl font-semibold text-on-surface tabular-nums mt-1">
                        {metric.value}
                      </div>
                    </div>
                  ))}
                </div>
              </section>
            </div>
          )}

          {activeTab === 'admin_users' && isAdmin && (
            <section className="p-5 rounded-xl bg-surface-container border border-outline-variant flex flex-col gap-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h2 className="font-title text-base font-semibold text-on-surface">
                    Registered Users (Admin Only)
                  </h2>
                  <p className="text-xs text-on-surface-variant mt-0.5">
                    Account metadata saved in Firebase Firestore. Passwords are never stored here — Firebase Authentication hashes and protects them separately.
                  </p>
                </div>
                <button
                  type="button"
                  disabled={adminUsersLoading || !firebaseUser}
                  onClick={() => {
                    if (!firebaseUser) return;
                    setAdminUsersLoading(true);
                    setAdminUsersError(null);
                    loadAdminUserDirectory(firebaseUser)
                      .then(setAdminUsers)
                      .catch(() => setAdminUsersError('Unable to refresh user directory.'))
                      .finally(() => setAdminUsersLoading(false));
                  }}
                  className="px-3 py-1.5 rounded-md bg-surface-container-low border border-outline-variant text-xs font-medium text-on-surface hover:bg-surface-container-high disabled:opacity-60"
                >
                  {adminUsersLoading ? 'Refreshing…' : 'Refresh'}
                </button>
              </div>

              {adminUsersError && (
                <div
                  role="alert"
                  className="p-3 rounded-lg bg-error-container/40 border border-error/40 text-xs text-on-error-container"
                >
                  {adminUsersError}
                </div>
              )}

              {adminUsersLoading && adminUsers.length === 0 ? (
                <p className="text-xs text-on-surface-variant py-4">Loading registered accounts…</p>
              ) : adminUsers.length === 0 ? (
                <p className="text-xs text-on-surface-variant py-4">
                  No user records yet. Accounts appear here as users sign up or sign in.
                </p>
              ) : (
                <div className="overflow-x-auto rounded-lg border border-outline-variant/70">
                  <table className="w-full text-left text-xs">
                    <thead className="bg-surface-container-low text-on-surface-variant border-b border-outline-variant/70">
                      <tr>
                        <th className="px-3 py-2.5 font-medium">Name</th>
                        <th className="px-3 py-2.5 font-medium">Email</th>
                        <th className="px-3 py-2.5 font-medium">Provider</th>
                        <th className="px-3 py-2.5 font-medium">Verified</th>
                        <th className="px-3 py-2.5 font-medium">Last Active</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-outline-variant/50">
                      {adminUsers.map((u) => (
                        <tr key={u.uid} className="bg-surface-container hover:bg-surface-container-high/50">
                          <td className="px-3 py-2.5 text-on-surface font-medium whitespace-nowrap">
                            {u.displayName}
                          </td>
                          <td className="px-3 py-2.5 text-on-surface-variant whitespace-nowrap">
                            {u.email}
                          </td>
                          <td className="px-3 py-2.5 text-on-surface-variant whitespace-nowrap">
                            {u.provider === 'google.com'
                              ? 'Google'
                              : u.provider === 'github.com'
                              ? 'GitHub'
                              : u.provider === 'password'
                              ? 'Email / Password'
                              : 'Unknown'}
                          </td>
                          <td className="px-3 py-2.5 whitespace-nowrap">
                            <span className={u.emailVerified ? 'text-success' : 'text-warning'}>
                              {u.emailVerified ? 'Yes' : 'Pending'}
                            </span>
                          </td>
                          <td className="px-3 py-2.5 text-on-surface-variant whitespace-nowrap tabular-nums">
                            {u.lastLoginAtMs
                              ? new Date(u.lastLoginAtMs).toLocaleString()
                              : '—'}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>
          )}
        </div>
      </div>
    </div>
  );
};
