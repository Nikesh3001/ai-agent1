import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { onAuthStateChanged, User } from 'firebase/auth';
import { Sidebar } from './components/Sidebar';
import { WelcomeScreen } from './components/WelcomeScreen';
import { ChatMessageList } from './components/ChatMessageList';
import { Composer } from './components/Composer';
import { ProjectsView } from './components/ProjectsView';
import { LibraryView } from './components/LibraryView';
import { SettingsView } from './components/SettingsView';
import { VoiceModeModal } from './components/VoiceModeModal';
import { AttachmentPreviewModal } from './components/AttachmentPreviewModal';
import { AgentModeView } from './components/AgentModeView';
import { MemoryView } from './components/MemoryView';
import { WorkspaceView } from './components/WorkspaceView';
import { LoginPage } from './components/LoginPage';
import {
  DEFAULT_SETTINGS,
  LEGACY_SEED_IDS,
  MODEL_MODES,
} from './data/seedData';
import {
  auth,
  consumeOAuthRedirectResult,
  resendVerificationEmail,
  signOutUser,
} from '../dbase/firebase';
import {
  ActiveWorkspaceView,
  AgentRun,
  AttachmentItem,
  ChatMessage,
  CitationSource,
  Conversation,
  FeedbackEntry,
  LibraryItem,
  MemoryCategory,
  MemoryItem,
  MessageTokenUsage,
  ModelMode,
  ProjectItem,
  RetrievedMemoryRef,
  SecurityPipelineReport,
  TeachingMode,
  TokenUsageSnapshot,
  ToolId,
  UserSettings,
  VerificationReport,
} from './types';
import {
  compileFeedbackGuidance,
  computeLocalVector,
  detectDuplicateMemory,
  generateMemoryEmbedding,
  retrieveRelevantMemories,
  screenMemoryItem,
  toRetrievedRefs,
} from './utils/memoryEngine';
import {
  AdminPlatformSettingsDoc,
  NON_ADMIN_PROFILE,
  checkOwnSuspensionStatus,
  loadCurrentAdminProfile,
  clearFirestoreSyncCaches,
  deleteCloudConversation,
  deleteCloudMemory,
  deleteCloudProject,
  ensureUserProfile,
  isCurrentUserAdmin,
  loadAdminPlatformSettings,
  loadCloudConversations,
  loadCloudFeedback,
  loadCloudMemories,
  loadCloudProjects,
  recordUserDirectoryEntry,
  saveCloudFeedback,
  upsertCloudConversation,
  upsertCloudMemory,
  upsertCloudMessage,
  upsertCloudProject,
} from '../dbase/firestoreSync';
import {
  formatCurrentTime,
  loadAgentRuns,
  loadConversations,
  loadFeedback,
  loadLibrary,
  loadMemories,
  loadProjects,
  loadSettings,
  saveAgentRuns,
  saveConversations,
  saveFeedback,
  saveLibrary,
  saveMemories,
  saveProjects,
  saveSettings,
  setActiveStorageScope,
} from './utils/storage';
import {
  inferMimeTypeFromFilename,
  isAllowedAudioMime,
  isAllowedRasterImageMime,
  isOfficeDocumentMime,
  isUnsupportedBinaryFile,
  normalizeMimeType,
} from './utils/security';
import {
  detectClientOfficeKind,
  extractOfficeTextLocally,
} from './utils/clientOfficeExtractor';

function makeId(prefix: string): string {
  return `${prefix}-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
}

const SEED_MEMORY_IDS = LEGACY_SEED_IDS.memories;
const SEED_CONV_IDS = LEGACY_SEED_IDS.conversations;
const SEED_PROJECT_IDS = LEGACY_SEED_IDS.projects;

function mergeCloudWithLocal<T extends { id: string }>(
  cloudItems: T[],
  localItems: T[],
  seedIds: Set<string>
): T[] {
  const cleanCloud = cloudItems.filter((i) => !seedIds.has(i.id));
  const cloudIds = new Set(cleanCloud.map((i) => i.id));
  const localCustom = localItems.filter((i) => !seedIds.has(i.id) && !cloudIds.has(i.id));
  return [...localCustom, ...cleanCloud];
}

const MAX_BINARY_ATTACHMENT_BYTES = 10 * 1024 * 1024; // 10 MB (images, audio)
const MAX_DOCUMENT_ATTACHMENT_BYTES = 50 * 1024 * 1024; // 50 MB (PDF, DOCX, XLSX, PPTX)
const MAX_TEXT_ATTACHMENT_BYTES = 2 * 1024 * 1024; // 2 MB

async function readBlobAsBase64(blob: Blob): Promise<string> {
  if (typeof FileReader !== 'undefined') {
    return new Promise<string>((resolve, reject) => {
      const reader = new FileReader();
      reader.onerror = () => reject(reader.error || new Error('Failed to read file.'));
      reader.onload = () => {
        const result = typeof reader.result === 'string' ? reader.result : '';
        const commaIdx = result.indexOf(',');
        resolve(commaIdx >= 0 ? result.slice(commaIdx + 1) : result);
      };
      reader.readAsDataURL(blob);
    });
  }
  const buffer = await blob.arrayBuffer();
  const bytes = new Uint8Array(buffer);
  const chunkSize = 0x8000;
  const parts: string[] = [];
  for (let i = 0; i < bytes.length; i += chunkSize) {
    parts.push(String.fromCharCode(...bytes.subarray(i, i + chunkSize)));
  }
  return btoa(parts.join(''));
}

function revokeConversationBlobUrls(convs: Conversation[]): void {
  for (const conv of convs) {
    for (const msg of conv.messages) {
      if (!msg.attachments) continue;
      for (const att of msg.attachments) {
        if (att.previewUrl && att.previewUrl.startsWith('blob:')) {
          URL.revokeObjectURL(att.previewUrl);
        }
      }
    }
  }
}

async function readFileAsAttachment(
  file: File,
  getAuthHeaders?: () => Promise<Record<string, string>>
): Promise<AttachmentItem> {
  const id = makeId('att');
  const normMime = inferMimeTypeFromFilename(file.name, file.type);
  const isPdf = normMime === 'application/pdf';
  const isImage = normMime.startsWith('image/');
  const isAudio = isAllowedAudioMime(normMime);
  const isOffice = isOfficeDocumentMime(normMime, file.name);

  if (isImage && !isAllowedRasterImageMime(normMime)) {
    throw new Error(
      `"${file.name}" (${normMime}) is not supported directly. Convert or export it as PNG, JPEG, WebP, or GIF.`
    );
  }

  // Instant attach for images, PDFs, and audio: zero blocking read/base64 while adding to composer!
  // Base64 encoding happens lazily only when the user actually sends the message.
  if (isImage || isPdf || isAudio) {
    const maxBytes = isPdf ? MAX_DOCUMENT_ATTACHMENT_BYTES : MAX_BINARY_ATTACHMENT_BYTES;
    if (file.size > maxBytes) {
      throw new Error(
        isPdf
          ? `"${file.name}" exceeds the 50 MB limit for PDF documents.`
          : `"${file.name}" exceeds the 10 MB limit for images and audio clips.`
      );
    }
    return {
      id,
      name: file.name,
      mimeType: normMime,
      size: file.size,
      rawFile: file,
      previewUrl: URL.createObjectURL(file),
    };
  }

  if (isOffice) {
    if (file.size > MAX_DOCUMENT_ATTACHMENT_BYTES) {
      throw new Error(`"${file.name}" exceeds the 50 MB limit for Office documents.`);
    }
    const kind = detectClientOfficeKind(normMime, file.name);
    if (kind) {
      const localExtracted = await extractOfficeTextLocally(file, kind);
      if (localExtracted) {
        if (!localExtracted.text.trim()) {
          throw new Error(
            `No readable text was found inside "${file.name}". If it contains scanned images only, export it as a PDF or PNG and upload that instead.`
          );
        }
        return {
          id,
          name: file.name,
          mimeType: 'text/plain',
          size: file.size,
          textContent: localExtracted.text,
        };
      }
    }
    // Fallback to server extraction only if browser lacks DecompressionStream or ZIP variant isn't supported locally
    const base64 = await readBlobAsBase64(file);
    const authHeaders = getAuthHeaders ? await getAuthHeaders() : {};
    const resp = await fetch('/api/extract-document', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...authHeaders,
      },
      body: JSON.stringify({
        name: file.name,
        mimeType: normMime,
        dataBase64: base64,
      }),
    });
    const json = await resp.json().catch(() => ({}));
    if (!resp.ok || typeof json.textContent !== 'string') {
      throw new Error(json.error || `Could not extract readable text from "${file.name}".`);
    }
    return {
      id,
      name: file.name,
      mimeType: 'text/plain',
      size: file.size,
      textContent: json.textContent,
    };
  }

  if (isUnsupportedBinaryFile(normMime, file.name)) {
    throw new Error(
      `"${file.name}" is an unsupported binary format. Upload PDF, DOCX, XLSX, PPTX, PNG/JPEG/WebP/GIF, audio, or plain text/code files.`
    );
  }

  if (file.size > MAX_TEXT_ATTACHMENT_BYTES) {
    throw new Error(`"${file.name}" exceeds the 2 MB limit for text and code attachments.`);
  }
  const textContent = await file.text();
  if (textContent.includes('\u0000')) {
    throw new Error(
      `"${file.name}" appears to be a binary file. Upload PDF, DOCX, XLSX, PPTX, PNG/JPEG/WebP/GIF, audio, or plain text/code files.`
    );
  }
  return {
    id,
    name: file.name,
    mimeType: normalizeMimeType(normMime) || 'text/plain',
    size: file.size,
    textContent,
  };
}

export default function App() {
  const [conversations, setConversations] = useState<Conversation[]>(() => loadConversations());
  const [projects, setProjects] = useState<ProjectItem[]>(() => loadProjects());
  const [library, setLibrary] = useState<LibraryItem[]>(() => loadLibrary());
  const [memories, setMemories] = useState<MemoryItem[]>(() => loadMemories());
  const [agentRuns, setAgentRuns] = useState<AgentRun[]>(() => loadAgentRuns());
  const [feedbackEntries, setFeedbackEntries] = useState<FeedbackEntry[]>(() => loadFeedback());
  const [settings, setSettings] = useState<UserSettings>(() => loadSettings());

  const [firebaseUser, setFirebaseUser] = useState<User | null>(null);
  const [authReady, setAuthReady] = useState(false);
  const [verifyNotice, setVerifyNotice] = useState<string | null>(null);
  const [verifyBusy, setVerifyBusy] = useState(false);
  const [showLoginPage, setShowLoginPage] = useState<boolean>(
    () => typeof window !== 'undefined' && window.location.pathname === '/login'
  );

  const [activeConversationId, setActiveConversationId] = useState<string | null>(null);
  const [isShowingWelcome, setIsShowingWelcome] = useState(true);
  const [activeView, setActiveView] = useState<ActiveWorkspaceView>('chat');
  const [activeProjectId, setActiveProjectId] = useState<string | null>(null);

  const [searchQuery, setSearchQuery] = useState('');
  const [composerValue, setComposerValue] = useState('');
  const [activeTool, setActiveTool] = useState<ToolId | null>(null);
  const [teachingMode, setTeachingMode] = useState<TeachingMode>('learn');
  const [teluguExplanation, setTeluguExplanation] = useState(false);
  const [modelMode, setModelMode] = useState<ModelMode>(() => loadSettings().defaultModelMode);
  const [modelMenuOpen, setModelMenuOpen] = useState(false);
  const [attachments, setAttachments] = useState<AttachmentItem[]>([]);
  const [attachmentError, setAttachmentError] = useState<string | null>(null);
  const [previewAttachment, setPreviewAttachment] = useState<AttachmentItem | null>(null);
  const [agentInitialGoal, setAgentInitialGoal] = useState('');

  const [isSidebarCollapsedDesktop, setIsSidebarCollapsedDesktop] = useState(false);
  const [isSidebarOpenMobile, setIsSidebarOpenMobile] = useState(false);
  const [isVoiceModalOpen, setIsVoiceModalOpen] = useState(false);
  const [isStreaming, setIsStreaming] = useState(false);
  const [verifyingMessageId, setVerifyingMessageId] = useState<string | null>(null);
  const [storageScopeTick, setStorageScopeTick] = useState(0);
  const [tokenUsage, setTokenUsage] = useState<TokenUsageSnapshot | null>(null);
  const [tokenUsageLoading, setTokenUsageLoading] = useState(false);
  const [tokenUsageError, setTokenUsageError] = useState<string | null>(null);
  const [settingsInitialTab, setSettingsInitialTab] = useState<'general' | 'usage'>('general');
  const [adminProfile, setAdminProfile] = useState(NON_ADMIN_PROFILE);
  const [suspensionState, setSuspensionState] = useState<{ suspended: boolean; note: string }>({
    suspended: false,
    note: '',
  });
  const [platformSettings, setPlatformSettings] = useState<AdminPlatformSettingsDoc | null>(null);

  const abortControllerRef = useRef<AbortController | null>(null);
  const composerInputRef = useRef<HTMLTextAreaElement>(null);
  const searchInputRef = useRef<HTMLInputElement>(null);
  const threadEndRef = useRef<HTMLDivElement>(null);
  const modelMenuRef = useRef<HTMLDivElement>(null);

  const prevUidRef = useRef<string | null>(null);
  const skipSaveRef = useRef(false);

  useEffect(() => {
    if (skipSaveRef.current) return;
    const timer = setTimeout(() => {
      if (!skipSaveRef.current) saveConversations(conversations);
    }, 250);
    return () => clearTimeout(timer);
  }, [conversations]);

  useEffect(() => {
    if (skipSaveRef.current) return;
    saveProjects(projects);
  }, [projects]);

  useEffect(() => {
    if (skipSaveRef.current) return;
    saveLibrary(library);
  }, [library]);

  useEffect(() => {
    if (skipSaveRef.current) return;
    saveMemories(memories);
  }, [memories]);

  useEffect(() => {
    if (skipSaveRef.current) return;
    saveAgentRuns(agentRuns);
  }, [agentRuns]);

  useEffect(() => {
    if (skipSaveRef.current) return;
    saveFeedback(feedbackEntries);
  }, [feedbackEntries]);

  useEffect(() => {
    if (skipSaveRef.current) return;
    saveSettings(settings);
  }, [settings]);

  useEffect(() => {
    skipSaveRef.current = false;
  }, [storageScopeTick]);

  const getAuthHeaders = useCallback(async (): Promise<Record<string, string>> => {
    const current = auth.currentUser;
    if (!current) return {};
    try {
      const token = await current.getIdToken();
      return token ? { Authorization: `Bearer ${token}` } : {};
    } catch {
      return {};
    }
  }, []);

  const refreshTokenUsage = useCallback(async () => {
    const current = auth.currentUser;
    if (!current) {
      setTokenUsage(null);
      setTokenUsageError(null);
      return;
    }
    setTokenUsageLoading(true);
    setTokenUsageError(null);
    try {
      const authHeaders = await getAuthHeaders();
      const res = await fetch('/api/usage', { headers: authHeaders });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(data.error || 'Unable to load token usage.');
      }
      if (data?.usage) {
        setTokenUsage(data.usage as TokenUsageSnapshot);
      }
    } catch (err) {
      setTokenUsageError(err instanceof Error ? err.message : 'Unable to load token usage.');
    } finally {
      setTokenUsageLoading(false);
    }
  }, [getAuthHeaders]);

  // Process any pending OAuth redirect callback gracefully on load
  useEffect(() => {
    void consumeOAuthRedirectResult();
  }, []);

  // Firebase Auth listener & UID-scoped hydration / cleanup
  useEffect(() => {
    const unsubscribe = onAuthStateChanged(auth, async (user) => {
      const nextUid = user?.uid ?? null;
      const hadSignedInUser = prevUidRef.current !== null;
      prevUidRef.current = nextUid;

      setFirebaseUser(user);
      setAuthReady(true);

      if (user) {
        void recordUserDirectoryEntry(user).catch((err) => {
          console.error('Directory sync notice:', err);
        });
      }

      if (!nextUid || !user) {
        if (hadSignedInUser) {
          // Always clear in-memory state and Firestore doc caches cleanly when signing out so accounts never bleed into each other.
          skipSaveRef.current = true;
          clearFirestoreSyncCaches();
          setActiveStorageScope(null);
          setConversations((prev) => {
            revokeConversationBlobUrls(prev);
            return [];
          });
          setProjects([]);
          setLibrary([]);
          setMemories([]);
          setAgentRuns([]);
          setFeedbackEntries([]);
          setSettings(DEFAULT_SETTINGS);
          setModelMode(DEFAULT_SETTINGS.defaultModelMode);
          setActiveConversationId(null);
          setActiveProjectId(null);
          setIsShowingWelcome(true);
          setTokenUsage(null);
          setTokenUsageError(null);
          setAdminProfile(NON_ADMIN_PROFILE);
          setSuspensionState({ suspended: false, note: '' });
          setPlatformSettings(null);
          setStorageScopeTick((t) => t + 1);
        }
        return;
      }

      // Guard saves during scope transition and isolate storage to this exact UID (even before email verification).
      skipSaveRef.current = true;
      setActiveStorageScope(nextUid);
      const scopedConvs = loadConversations();
      setConversations(scopedConvs);
      setProjects(loadProjects());
      setLibrary(loadLibrary());
      setMemories(loadMemories());
      setAgentRuns(loadAgentRuns());
      setFeedbackEntries(loadFeedback());
      const scopedSettings = loadSettings();
      setSettings({
        ...scopedSettings,
        userName: user.displayName || scopedSettings.userName,
        userEmail: user.email || scopedSettings.userEmail,
      });
      setModelMode(scopedSettings.defaultModelMode);
      setActiveConversationId(scopedConvs[0]?.id ?? null);
      setActiveProjectId(null);
      setIsShowingWelcome(scopedConvs.length === 0);
      setStorageScopeTick((t) => t + 1);

      // Load non-PII platform flags and admin/suspension status
      void loadAdminPlatformSettings().then(setPlatformSettings).catch(() => undefined);
      if (user.emailVerified) {
        void loadCurrentAdminProfile(user).then(setAdminProfile).catch(() => setAdminProfile(NON_ADMIN_PROFILE));
        void checkOwnSuspensionStatus(user).then(setSuspensionState).catch(() => undefined);
      } else {
        setAdminProfile(NON_ADMIN_PROFILE);
        setSuspensionState({ suspended: false, note: '' });
      }

      // Cloud Firestore sync requires verified email per firestore.rules.
      if (!user.emailVerified) {
        return;
      }

      try {
        await ensureUserProfile(user);

        const [cloudMems, cloudConvs, cloudProjs, cloudFb] = await Promise.all([
          loadCloudMemories(user),
          loadCloudConversations(user),
          loadCloudProjects(user),
          loadCloudFeedback(user),
        ]);

        if (cloudMems.length > 0) {
          setMemories((local) => mergeCloudWithLocal(cloudMems, local, SEED_MEMORY_IDS));
        }
        if (cloudConvs.length > 0) {
          const merged = mergeCloudWithLocal(cloudConvs, scopedConvs, SEED_CONV_IDS);
          setConversations(merged);
          setActiveConversationId((curr) =>
            curr && merged.some((c) => c.id === curr) ? curr : merged[0]?.id ?? null
          );
          setIsShowingWelcome(merged.length === 0);
        }
        if (cloudProjs.length > 0) {
          setProjects((local) => mergeCloudWithLocal(cloudProjs, local, SEED_PROJECT_IDS));
        }
        if (cloudFb.length > 0) {
          setFeedbackEntries((local) => mergeCloudWithLocal(cloudFb, local, new Set()));
        }
      } catch (err) {
        console.error('Cloud hydration notice:', err);
      }
    });
    return unsubscribe;
  }, []);

  useEffect(() => {
    const handleGlobalKeys = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setActiveView('chat');
        setIsShowingWelcome(true);
        setActiveConversationId(null);
        setTimeout(() => composerInputRef.current?.focus(), 20);
      } else if (e.key === 'Escape') {
        setModelMenuOpen(false);
      }
    };
    window.addEventListener('keydown', handleGlobalKeys);
    return () => window.removeEventListener('keydown', handleGlobalKeys);
  }, []);

  useEffect(() => {
    const handleClickOutside = (e: MouseEvent) => {
      if (modelMenuRef.current && !modelMenuRef.current.contains(e.target as Node)) {
        setModelMenuOpen(false);
      }
    };
    document.addEventListener('click', handleClickOutside);
    return () => document.removeEventListener('click', handleClickOutside);
  }, []);

  const cloudSyncUser = firebaseUser && firebaseUser.emailVerified ? firebaseUser : null;

  useEffect(() => {
    if (!authReady) return;
    if (!firebaseUser) {
      setTokenUsage(null);
      setTokenUsageError(null);
      return;
    }
    void refreshTokenUsage();
  }, [authReady, firebaseUser, refreshTokenUsage]);

  const openLoginPage = useCallback(() => {
    setShowLoginPage(true);
  }, []);

  const closeLoginPage = useCallback(() => {
    setShowLoginPage(false);
    if (typeof window !== 'undefined' && window.location.pathname === '/login') {
      window.history.replaceState({}, '', '/');
    }
  }, []);

  const handleSignIn = useCallback(() => {
    openLoginPage();
  }, [openLoginPage]);

  const handleSignOut = async () => {
    try {
      await signOutUser();
    } catch (err) {
      console.error('Sign-out failed:', err);
    }
  };

  const activeConversation =
    conversations.find((c) => c.id === activeConversationId) ?? null;

  const activeModelObj = MODEL_MODES.find((m) => m.id === modelMode) ?? MODEL_MODES[0];

  const feedbackGuidance = useMemo(
    () => compileFeedbackGuidance(feedbackEntries),
    [feedbackEntries]
  );

  const totalMessagesCount = useMemo(
    () => conversations.reduce((sum, c) => sum + c.messages.length, 0),
    [conversations]
  );

  const streamAssistantTurn = useCallback(
    async (
      convSnapshot: Conversation,
      historyMessages: ChatMessage[],
      assistantMsgId: string,
      toolUsed: ToolId | null,
      projectPrompt?: string,
      onStreamDelta?: (partialText: string) => void
    ): Promise<string> => {
      const controller = new AbortController();
      abortControllerRef.current = controller;
      setIsStreaming(true);

      let accumulatedText = '';
      let accumulatedThoughts = '';
      let collectedCitations: CitationSource[] = [];
      let retrievedRefs: RetrievedMemoryRef[] = [];

      // Semantic & prioritized memory retrieval without blocking chat startup
      let memoryContextForTurn = '';
      const latestUserQuery =
        historyMessages.filter((m) => m.role === 'user').slice(-1)[0]?.content || '';
      const trimmedQuery = latestUserQuery.trim();
      const isSimpleGreeting =
        /^(hi+|hello+|hey+|yo|hola|greetings|good\s+(morning|afternoon|evening)|thanks?|thank\s+you|ok(?:ay)?|how\s+are\s+you\??)[!.,?\s]*$/i.test(
          trimmedQuery
        );

      let collectedSecurityReport: SecurityPipelineReport | undefined;
      let collectedMessageUsage: MessageTokenUsage | undefined;
      const requestId =
        typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
          ? crypto.randomUUID()
          : `req-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
      const authHeaders = await getAuthHeaders();

      if (settings.memoryEnabled && memories.length > 0 && trimmedQuery && !isSimpleGreeting) {
        const hasCloudEmbeddings =
          toolUsed !== 'Voice Mode' &&
          memories.some((m) => Array.isArray(m.embedding) && m.embedding.length > 128);
        const queryVec = hasCloudEmbeddings
          ? await Promise.race([
              generateMemoryEmbedding(trimmedQuery, authHeaders),
              new Promise<number[]>((resolve) =>
                setTimeout(() => resolve(computeLocalVector(trimmedQuery)), 400)
              ),
            ])
          : computeLocalVector(trimmedQuery);
        const memLimit = toolUsed === 'Voice Mode' ? 3 : 4;
        const ranked = retrieveRelevantMemories(trimmedQuery, memories, queryVec, memLimit);
        if (ranked.length > 0) {
          retrievedRefs = toRetrievedRefs(ranked);
          memoryContextForTurn = ranked
            .map(
              (r) =>
                `- [P${r.memory.priority ?? 3} · ${r.memory.category}] ${r.memory.title}: ${r.memory.content.slice(0, 260)}`
            )
            .join('\n');
        }
      }

      const updateAssistantMsg = (patch: Partial<ChatMessage>) => {
        setConversations((prev) =>
          prev.map((c) =>
            c.id === convSnapshot.id
              ? {
                  ...c,
                  updatedAt: Date.now(),
                  messages: c.messages.map((m) =>
                    m.id === assistantMsgId ? { ...m, ...patch } : m
                  ),
                }
              : c
          )
        );
      };

      if (retrievedRefs.length > 0) {
        updateAssistantMsg({ retrievedMemories: retrievedRefs });
      }

      const applyAttachmentRefs = (
        refs: Array<{ name?: string; fileRef?: string }>
      ) => {
        if (!Array.isArray(refs) || refs.length === 0) return;
        const refByName = new Map<string, string>();
        for (const r of refs) {
          if (typeof r?.name === 'string' && typeof r?.fileRef === 'string') {
            refByName.set(r.name, r.fileRef);
          }
        }
        if (refByName.size === 0) return;
        // Update in-memory attachment refs immediately (avoids pinning 67 MB base64 strings across turns)
        for (const m of historyWindow) {
          if (!m.attachments) continue;
          for (const a of m.attachments) {
            const ref = refByName.get(a.name);
            if (ref && a.mimeType === 'application/pdf') {
              a.serverFileRef = ref;
            }
          }
        }
        setConversations((prev) =>
          prev.map((c) =>
            c.id === convSnapshot.id
              ? {
                  ...c,
                  messages: c.messages.map((m) =>
                    m.attachments?.some((a) => refByName.has(a.name) && a.mimeType === 'application/pdf')
                      ? {
                          ...m,
                          attachments: m.attachments.map((a) => {
                            const ref = refByName.get(a.name);
                            return ref && a.mimeType === 'application/pdf'
                              ? { ...a, serverFileRef: ref }
                              : a;
                          }),
                        }
                      : m
                  ),
                }
              : c
          )
        );
      };

      const historyWindow = historyMessages.slice(-(toolUsed === 'Voice Mode' ? 10 : 22));
      // Keep the most recent prior user turn with attachments intact so follow-up questions
      // ("what's in row 3?", "zoom in on the error") still see the actual image/PDF/file.
      let lastPriorAttachmentIdx = -1;
      for (let i = historyWindow.length - 2; i >= 0; i--) {
        const msg = historyWindow[i];
        if (
          msg.role === 'user' &&
          msg.attachments &&
          msg.attachments.some((a) => a.serverFileRef || a.dataBase64 || a.rawFile || a.textContent)
        ) {
          lastPriorAttachmentIdx = i;
          break;
        }
      }

      const buildPayloadMessages = async (skipFileRefs: Set<string>) =>
        Promise.all(
          historyWindow.map(async (m, idx) => {
            const keepFullAttachment = idx >= historyWindow.length - 2 || idx === lastPriorAttachmentIdx;
            const serializedAtts = m.attachments
              ? await Promise.all(
                  m.attachments.map(async (a) => {
                    const useFileRef =
                      keepFullAttachment &&
                      Boolean(a.serverFileRef) &&
                      !skipFileRefs.has(a.serverFileRef!) &&
                      a.mimeType === 'application/pdf';
                    if (useFileRef) {
                      return {
                        name: a.name,
                        mimeType: a.mimeType,
                        fileRef: a.serverFileRef,
                      };
                    }
                    let b64 = a.dataBase64;
                    if (keepFullAttachment && !b64 && a.rawFile) {
                      b64 = await readBlobAsBase64(a.rawFile);
                    }
                    return {
                      name: a.name,
                      mimeType: a.mimeType,
                      ...(keepFullAttachment && b64 ? { dataBase64: b64 } : {}),
                      ...(a.textContent
                        ? { textContent: keepFullAttachment ? a.textContent : a.textContent.slice(0, 1200) }
                        : {}),
                    };
                  })
                )
              : undefined;
            return {
              role: m.role,
              content: m.content,
              ...(serializedAtts ? { attachments: serializedAtts } : {}),
            };
          })
        );

      const postChat = async (payloadMessages: unknown, reqId: string) =>
        fetch('/api/chat', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'x-request-id': reqId,
            ...authHeaders,
          },
          signal: controller.signal,
          body: JSON.stringify({
            requestId: reqId,
            conversationId: convSnapshot.id,
            messages: payloadMessages,
            modelMode,
            activeTool: toolUsed,
            ...(toolUsed === 'AI Teacher'
              ? {
                  teachingMode,
                  teluguExplanation,
                }
              : {}),
            projectPrompt: projectPrompt || '',
            memoryContext: memoryContextForTurn,
            customInstructions: settings.customInstructions,
            responseTone: settings.responseTone,
            feedbackGuidance,
            clientTimeZone:
              typeof Intl !== 'undefined'
                ? Intl.DateTimeFormat().resolvedOptions().timeZone
                : undefined,
            stream: toolUsed === 'Voice Mode' ? true : settings.streamResponses,
          }),
        });

      try {
        const skippedRefs = new Set<string>();
        let payloadMessages = await buildPayloadMessages(skippedRefs);
        let response = await postChat(payloadMessages, requestId);

        // Seamlessly re-upload rawFile once if an actor-scoped server PDF cache handle expired
        if (response.status === 410) {
          const errJson = await response.json().catch(() => ({}));
          if (errJson?.code === 'FILE_REF_EXPIRED' && Array.isArray(errJson.expiredFileRefs)) {
            for (const ref of errJson.expiredFileRefs) {
              if (typeof ref === 'string') skippedRefs.add(ref);
            }
            for (const m of historyWindow) {
              if (!m.attachments) continue;
              for (const a of m.attachments) {
                if (a.serverFileRef && skippedRefs.has(a.serverFileRef)) {
                  a.serverFileRef = undefined;
                }
              }
            }
            const retryReqId =
              typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
                ? crypto.randomUUID()
                : `req-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
            payloadMessages = await buildPayloadMessages(skippedRefs);
            response = await postChat(payloadMessages, retryReqId);
          } else {
            throw new Error(errJson?.error || `Request failed with status ${response.status}`);
          }
        }

        if (!response.ok) {
          const errJson = await response.json().catch(() => ({}));
          if (errJson.usage) {
            setTokenUsage(errJson.usage as TokenUsageSnapshot);
          }
          if (errJson.securityReport) {
            collectedSecurityReport = errJson.securityReport as SecurityPipelineReport;
            updateAssistantMsg({ securityReport: collectedSecurityReport });
          }
          throw new Error(errJson.error || `Request failed with status ${response.status}`);
        }

        if (toolUsed !== 'Voice Mode' && !settings.streamResponses) {
          const data = await response.json();
          if (Array.isArray(data.attachmentRefs)) {
            applyAttachmentRefs(data.attachmentRefs);
          }
          accumulatedText = data.text || '';
          accumulatedThoughts = data.thoughts || '';
          collectedCitations = data.citations || [];
          collectedSecurityReport = data.securityReport as SecurityPipelineReport | undefined;
          if (data.usage) {
            setTokenUsage(data.usage as TokenUsageSnapshot);
          }
          if (data.usageTransaction) {
            const tx = data.usageTransaction;
            collectedMessageUsage = {
              inputTokens: tx.inputTokens,
              outputTokens: tx.outputTokens,
              thoughtTokens: tx.thoughtTokens,
              totalTokens: tx.totalTokens,
              source: tx.source,
              model: tx.model,
            };
          }
          updateAssistantMsg({
            content: accumulatedText,
            thoughts: accumulatedThoughts || undefined,
            citations: collectedCitations.length > 0 ? collectedCitations : undefined,
            retrievedMemories: retrievedRefs.length > 0 ? retrievedRefs : undefined,
            securityReport: collectedSecurityReport,
            usage: collectedMessageUsage,
            isStreaming: false,
          });
          if (cloudSyncUser && accumulatedText) {
            void upsertCloudMessage(cloudSyncUser, convSnapshot, {
              id: assistantMsgId,
              role: 'assistant',
              content: accumulatedText,
              timestamp: formatCurrentTime(),
              modelLabel: activeModelObj.label,
              toolUsed,
            }).catch((syncErr) => {
              console.error('Cloud message sync notice:', syncErr);
            });
          }
          return accumulatedText;
        }

        const reader = response.body?.getReader();
        if (!reader) throw new Error('Streaming response body unavailable.');

        const decoder = new TextDecoder();
        let buffer = '';
        let rafId: number | null = null;
        let pendingDeltaCommit = false;
        let pendingThoughtCommit = false;

        const flushStreamUi = () => {
          rafId = null;
          if (!pendingDeltaCommit && !pendingThoughtCommit) return;
          const patch: Partial<ChatMessage> = { isStreaming: true };
          if (pendingDeltaCommit) {
            patch.content = accumulatedText;
            pendingDeltaCommit = false;
          }
          if (pendingThoughtCommit) {
            patch.thoughts = accumulatedThoughts;
            pendingThoughtCommit = false;
          }
          updateAssistantMsg(patch);
        };

        const scheduleStreamUi = (kind: 'delta' | 'thought') => {
          if (kind === 'delta') pendingDeltaCommit = true;
          else pendingThoughtCommit = true;
          if (rafId !== null) return;
          if (typeof window !== 'undefined' && typeof window.requestAnimationFrame === 'function') {
            rafId = window.requestAnimationFrame(flushStreamUi);
          } else {
            flushStreamUi();
          }
        };

        const cancelPendingStreamUi = () => {
          if (rafId !== null && typeof window !== 'undefined' && typeof window.cancelAnimationFrame === 'function') {
            window.cancelAnimationFrame(rafId);
            rafId = null;
          }
          pendingDeltaCommit = false;
          pendingThoughtCommit = false;
        };

        const processRawEvent = (rawEvent: string) => {
          const lines = rawEvent.split('\n');
          let eventName = 'message';
          let dataStr = '';

          for (const line of lines) {
            if (line.startsWith('event:')) {
              eventName = line.slice(6).trim();
            } else if (line.startsWith('data:')) {
              dataStr += line.slice(5).trim();
            }
          }

          if (!dataStr) return;
          let parsed: any;
          try {
            parsed = JSON.parse(dataStr);
          } catch {
            return;
          }

          if (eventName === 'delta' && parsed.text) {
            accumulatedText += parsed.text;
            scheduleStreamUi('delta');
            // Keep voice synthesis callbacks immediate without waiting for animation frame
            onStreamDelta?.(accumulatedText);
          } else if (eventName === 'replace_content' && typeof parsed.text === 'string') {
            accumulatedText = parsed.text;
            scheduleStreamUi('delta');
            onStreamDelta?.(accumulatedText);
          } else if (eventName === 'security' && parsed.report) {
            collectedSecurityReport = parsed.report as SecurityPipelineReport;
            updateAssistantMsg({ securityReport: collectedSecurityReport });
          } else if (eventName === 'attachment_refs' && Array.isArray(parsed.refs)) {
            applyAttachmentRefs(parsed.refs);
          } else if (eventName === 'thought' && parsed.text) {
            accumulatedThoughts += parsed.text;
            scheduleStreamUi('thought');
          } else if (eventName === 'citations' && Array.isArray(parsed.sources)) {
            collectedCitations = parsed.sources;
            updateAssistantMsg({ citations: collectedCitations });
          } else if (eventName === 'usage') {
            if (parsed.usage) {
              setTokenUsage(parsed.usage as TokenUsageSnapshot);
            }
            if (parsed.transaction) {
              const tx = parsed.transaction;
              collectedMessageUsage = {
                inputTokens: tx.inputTokens,
                outputTokens: tx.outputTokens,
                thoughtTokens: tx.thoughtTokens,
                totalTokens: tx.totalTokens,
                source: tx.source,
                model: tx.model,
              };
            }
          } else if (eventName === 'error') {
            cancelPendingStreamUi();
            throw new Error(parsed.error || 'Upstream Gemini streaming error.');
          }
        };

        try {
          while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            buffer += decoder.decode(value, { stream: true });

            const events = buffer.split('\n\n');
            buffer = events.pop() || '';

            for (const rawEvent of events) {
              processRawEvent(rawEvent);
            }
          }

          // Flush final decoder bytes and any trailing event lacking a closing blank line
          buffer += decoder.decode();
          if (buffer.trim()) {
            for (const rawEvent of buffer.split('\n\n')) {
              if (rawEvent.trim()) processRawEvent(rawEvent);
            }
          }
        } finally {
          cancelPendingStreamUi();
          try {
            reader.releaseLock();
          } catch {
            // Stream may already be released or errored
          }
        }

        updateAssistantMsg({
          content: accumulatedText,
          thoughts: accumulatedThoughts || undefined,
          citations: collectedCitations.length > 0 ? collectedCitations : undefined,
          retrievedMemories: retrievedRefs.length > 0 ? retrievedRefs : undefined,
          securityReport: collectedSecurityReport,
          usage: collectedMessageUsage,
          isStreaming: false,
        });

        if (cloudSyncUser && accumulatedText) {
          void upsertCloudMessage(cloudSyncUser, convSnapshot, {
            id: assistantMsgId,
            role: 'assistant',
            content: accumulatedText,
            timestamp: formatCurrentTime(),
            modelLabel: activeModelObj.label,
            toolUsed,
          }).catch((syncErr) => {
            console.error('Cloud message sync notice:', syncErr);
          });
        }

        return accumulatedText;
      } catch (err: any) {
        if (err?.name === 'AbortError') {
          updateAssistantMsg({
            ...(accumulatedText ? { content: accumulatedText } : {}),
            ...(accumulatedThoughts ? { thoughts: accumulatedThoughts } : {}),
            isStreaming: false,
          });
          if (cloudSyncUser && accumulatedText) {
            void upsertCloudMessage(cloudSyncUser, convSnapshot, {
              id: assistantMsgId,
              role: 'assistant',
              content: accumulatedText,
              timestamp: formatCurrentTime(),
              modelLabel: activeModelObj.label,
              toolUsed,
            }).catch((syncErr) => {
              console.error('Cloud partial message sync notice:', syncErr);
            });
          }
          return accumulatedText;
        }
        updateAssistantMsg({
          ...(accumulatedText ? { content: accumulatedText } : {}),
          ...(accumulatedThoughts ? { thoughts: accumulatedThoughts } : {}),
          error: err?.message || 'Failed to generate response.',
          isStreaming: false,
        });
        return accumulatedText;
      } finally {
        setIsStreaming(false);
        abortControllerRef.current = null;
      }
    },
    [
      modelMode,
      memories,
      settings.memoryEnabled,
      settings.customInstructions,
      settings.responseTone,
      settings.streamResponses,
      feedbackGuidance,
      teachingMode,
      teluguExplanation,
      cloudSyncUser,
      activeModelObj.label,
      getAuthHeaders,
    ]
  );

  const handleSendMessage = async (
    overrideText?: string,
    overrideTool?: ToolId | null,
    overrideAttachments?: AttachmentItem[],
    onStreamDelta?: (partialText: string) => void
  ) => {
    const promptText = (overrideText !== undefined ? overrideText : composerValue).trim();
    const currentAttachments =
      overrideAttachments !== undefined
        ? overrideAttachments
        : overrideText !== undefined
        ? []
        : attachments;
    const toolForTurn = overrideTool !== undefined ? overrideTool : activeTool;

    if (!promptText && currentAttachments.length === 0) return;

    const nowTime = formatCurrentTime();
    const userMsg: ChatMessage = {
      id: makeId('msg-u'),
      role: 'user',
      content: promptText || 'Analyze attached files.',
      timestamp: nowTime,
      attachments: currentAttachments.length > 0 ? currentAttachments : undefined,
    };

    const assistantMsgId = makeId('msg-a');
    const assistantPlaceholder: ChatMessage = {
      id: assistantMsgId,
      role: 'assistant',
      content: '',
      timestamp: nowTime,
      modelLabel: activeModelObj.label,
      toolUsed: toolForTurn,
      isStreaming: true,
    };

    let targetConvId = activeConversationId;
    let historyForApi: ChatMessage[] = [];
    let projectIdForConv: string | null = activeProjectId;
    let isBrandNewConversation = false;
    let convSnapshot: Conversation;

    if (!targetConvId || isShowingWelcome) {
      isBrandNewConversation = true;
      targetConvId = makeId('conv');
      const initialTitle = promptText
        ? promptText.slice(0, 38)
        : currentAttachments[0]?.name || 'New Chat';
      convSnapshot = {
        id: targetConvId,
        title: initialTitle,
        pinned: false,
        projectId: projectIdForConv,
        updatedAt: Date.now(),
        messages: [userMsg, assistantPlaceholder],
      };
      historyForApi = [userMsg];
      setConversations((prev) => [convSnapshot, ...prev]);
      setActiveConversationId(targetConvId);
      setIsShowingWelcome(false);
      setActiveView('chat');
    } else {
      const existing = conversations.find((c) => c.id === targetConvId);
      projectIdForConv = existing?.projectId ?? null;
      historyForApi = [...(existing?.messages ?? []), userMsg];
      convSnapshot = {
        id: targetConvId,
        title: existing?.title || 'Conversation',
        pinned: existing?.pinned ?? false,
        projectId: projectIdForConv,
        updatedAt: Date.now(),
        messages: [...historyForApi, assistantPlaceholder],
      };
      setConversations((prev) =>
        prev.map((c) => (c.id === targetConvId ? convSnapshot : c))
      );
    }

    if (cloudSyncUser) {
      void upsertCloudMessage(cloudSyncUser, convSnapshot, userMsg);
    }

    if (overrideText === undefined) {
      setComposerValue('');
      setAttachments([]);
    }

    setTimeout(() => {
      threadEndRef.current?.scrollIntoView({ behavior: 'smooth' });
    }, 50);

    const proj = projects.find((p) => p.id === projectIdForConv);
    const resultText = await streamAssistantTurn(
      convSnapshot,
      historyForApi,
      assistantMsgId,
      toolForTurn,
      proj?.systemPrompt,
      onStreamDelta
    );

    if (isBrandNewConversation && promptText.split(/\s+/).length >= 3) {
      const titleReqId =
        typeof crypto !== 'undefined' && crypto.randomUUID
          ? crypto.randomUUID()
          : `title-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
      getAuthHeaders()
        .then((authHeaders) =>
          fetch('/api/title', {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              'x-request-id': titleReqId,
              ...authHeaders,
            },
            body: JSON.stringify({
              requestId: titleReqId,
              prompt: promptText,
              conversationId: targetConvId,
            }),
          })
        )
        .then((r) => (r.ok ? r.json() : null))
        .then((data) => {
          if (!data) return;
          if (data.usage) {
            setTokenUsage(data.usage as TokenUsageSnapshot);
          }
          if (typeof data.title === 'string' && data.title.trim()) {
            setConversations((prev) =>
              prev.map((c) => {
                if (c.id !== targetConvId) return c;
                const updated = { ...c, title: data.title };
                if (cloudSyncUser) {
                  void upsertCloudConversation(cloudSyncUser, updated).catch(() => {});
                }
                return updated;
              })
            );
          }
        })
        .catch(() => {});
    }

    return resultText;
  };

  const handleVerifyMessage = async (assistantMessageId: string) => {
    if (!activeConversation || verifyingMessageId) return;
    const idx = activeConversation.messages.findIndex((m) => m.id === assistantMessageId);
    if (idx === -1) return;

    const targetMsg = activeConversation.messages[idx];
    const precedingUser = activeConversation.messages
      .slice(0, idx)
      .reverse()
      .find((m) => m.role === 'user');

    setVerifyingMessageId(assistantMessageId);
    try {
      const authHeaders = await getAuthHeaders();
      const reqId = typeof crypto !== 'undefined' && crypto.randomUUID ? crypto.randomUUID() : `verify-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
      const res = await fetch('/api/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-request-id': reqId, ...authHeaders },
        body: JSON.stringify({
          requestId: reqId,
          conversationId: activeConversation.id,
          prompt: precedingUser?.content || '',
          response: targetMsg.content,
          context: targetMsg.retrievedMemories?.map((m) => m.title).join(', ') || '',
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (data?.usage) {
        setTokenUsage(data.usage as TokenUsageSnapshot);
      }
      if (!res.ok) {
        throw new Error(data.error || 'Verification failed.');
      }
      const report: VerificationReport = data.verification;
      setConversations((prev) =>
        prev.map((c) =>
          c.id === activeConversation.id
            ? {
                ...c,
                messages: c.messages.map((m) =>
                  m.id === assistantMessageId ? { ...m, verification: report } : m
                ),
              }
            : c
        )
      );
    } catch (err: any) {
      setConversations((prev) =>
        prev.map((c) =>
          c.id === activeConversation.id
            ? {
                ...c,
                messages: c.messages.map((m) =>
                  m.id === assistantMessageId
                    ? {
                        ...m,
                        verification: {
                          status: 'caution',
                          summary: err?.message || 'Unable to run verification.',
                          facts: [],
                          assumptions: [],
                          estimates: [],
                          uncertaintyNotes: ['External verification request did not complete.'],
                          calculationCheck: 'Not checked.',
                          verifiedAt: formatCurrentTime(),
                        },
                      }
                    : m
                ),
              }
            : c
        )
      );
    } finally {
      setVerifyingMessageId(null);
    }
  };

  const handleEditUserMessage = async (messageId: string, newContent: string) => {
    if (!activeConversation) return;
    const idx = activeConversation.messages.findIndex((m) => m.id === messageId);
    if (idx === -1) return;

    const priorMessages = activeConversation.messages.slice(0, idx);
    const editedUserMsg: ChatMessage = {
      ...activeConversation.messages[idx],
      content: newContent,
      timestamp: formatCurrentTime(),
    };
    const assistantMsgId = makeId('msg-a');
    const assistantPlaceholder: ChatMessage = {
      id: assistantMsgId,
      role: 'assistant',
      content: '',
      timestamp: formatCurrentTime(),
      modelLabel: activeModelObj.label,
      toolUsed: activeTool,
      isStreaming: true,
    };

    const nextHistory = [...priorMessages, editedUserMsg];
    const updatedConv: Conversation = {
      ...activeConversation,
      updatedAt: Date.now(),
      messages: [...nextHistory, assistantPlaceholder],
    };

    setConversations((prev) =>
      prev.map((c) => (c.id === activeConversation.id ? updatedConv : c))
    );

    if (cloudSyncUser) {
      void upsertCloudMessage(cloudSyncUser, updatedConv, editedUserMsg);
    }

    const proj = projects.find((p) => p.id === activeConversation.projectId);
    await streamAssistantTurn(
      updatedConv,
      nextHistory,
      assistantMsgId,
      activeTool,
      proj?.systemPrompt
    );
  };

  const handleRegenerateResponse = async (assistantMessageId: string) => {
    if (!activeConversation || isStreaming) return;
    const idx = activeConversation.messages.findIndex((m) => m.id === assistantMessageId);
    if (idx <= 0) return;

    const historyUpToUser = activeConversation.messages.slice(0, idx);
    const newAssistantId = makeId('msg-a');
    const assistantPlaceholder: ChatMessage = {
      id: newAssistantId,
      role: 'assistant',
      content: '',
      timestamp: formatCurrentTime(),
      modelLabel: activeModelObj.label,
      toolUsed: activeConversation.messages[idx].toolUsed ?? activeTool,
      isStreaming: true,
    };

    const updatedConv: Conversation = {
      ...activeConversation,
      updatedAt: Date.now(),
      messages: [...historyUpToUser, assistantPlaceholder],
    };

    setConversations((prev) =>
      prev.map((c) => (c.id === activeConversation.id ? updatedConv : c))
    );

    const proj = projects.find((p) => p.id === activeConversation.projectId);
    await streamAssistantTurn(
      updatedConv,
      historyUpToUser,
      newAssistantId,
      assistantPlaceholder.toolUsed ?? null,
      proj?.systemPrompt
    );
  };

  const handleFeedback = (msgId: string, value: 'up' | 'down', note?: string) => {
    if (!activeConversation) return;
    const targetMsg = activeConversation.messages.find((m) => m.id === msgId);
    const nextRating = note !== undefined ? value : targetMsg?.feedback === value ? null : value;

    setConversations((prev) =>
      prev.map((c) =>
        c.id === activeConversation.id
          ? {
              ...c,
              messages: c.messages.map((m) =>
                m.id === msgId
                  ? {
                      ...m,
                      feedback: nextRating,
                      feedbackNote: note !== undefined ? note : m.feedbackNote,
                    }
                  : m
              ),
            }
          : c
      )
    );

    if (nextRating) {
      const entry: FeedbackEntry = {
        id: makeId('fb'),
        conversationId: activeConversation.id,
        messageId: msgId,
        rating: nextRating,
        note: note?.trim() || undefined,
        modelLabel: targetMsg?.modelLabel,
        createdAt: formatCurrentTime(),
      };
      setFeedbackEntries((prev) => [entry, ...prev].slice(0, 50));
      if (cloudSyncUser) {
        void saveCloudFeedback(cloudSyncUser, entry);
      }
    }

    if (cloudSyncUser && targetMsg) {
      void upsertCloudMessage(cloudSyncUser, activeConversation, {
        ...targetMsg,
        feedback: nextRating,
      });
    }
  };

  const handleAddMemory = async (
    category: MemoryCategory,
    title: string,
    content: string,
    priority = 3,
    source: 'user' | 'assistant_extracted' | 'seed' = 'user'
  ) => {
    const screen = screenMemoryItem(title, content, source);
    const authHeaders = await getAuthHeaders();
    const embedding = await generateMemoryEmbedding(`${title} ${content}`, authHeaders);
    const item: MemoryItem = {
      id: makeId('mem'),
      category,
      title,
      content,
      priority,
      embedding,
      source,
      trustLevel: screen.trustLevel,
      flaggedInjection: screen.flaggedInjection,
      updatedAt: formatCurrentTime(),
    };
    setMemories((prev) => [item, ...prev]);
    if (cloudSyncUser && !screen.flaggedInjection) {
      void upsertCloudMemory(cloudSyncUser, item);
    }
  };

  const handleUpdateMemory = async (
    id: string,
    category: MemoryCategory,
    title: string,
    content: string,
    priority = 3
  ) => {
    const screen = screenMemoryItem(title, content, 'user');
    const authHeaders = await getAuthHeaders();
    const embedding = await generateMemoryEmbedding(`${title} ${content}`, authHeaders);
    const updated: MemoryItem = {
      id,
      category,
      title,
      content,
      priority,
      embedding,
      trustLevel: screen.trustLevel,
      flaggedInjection: screen.flaggedInjection,
      updatedAt: formatCurrentTime(),
    };
    setMemories((prev) => prev.map((m) => (m.id === id ? updated : m)));
    if (cloudSyncUser && !screen.flaggedInjection) {
      void upsertCloudMemory(cloudSyncUser, updated);
    }
  };

  const handleDeleteMemory = (id: string) => {
    setMemories((prev) => prev.filter((m) => m.id !== id));
    if (cloudSyncUser) {
      void deleteCloudMemory(cloudSyncUser, id);
    }
  };

  const handleSaveChatInsightToMemory = async (title: string, content: string) => {
    const duplicate = detectDuplicateMemory(title, content, memories);
    if (duplicate) {
      await handleUpdateMemory(
        duplicate.match.id,
        duplicate.match.category,
        title,
        content,
        Math.max(4, duplicate.match.priority ?? 3)
      );
      return;
    }
    await handleAddMemory('saved_facts', title, content, 4, 'assistant_extracted');
  };

  const handleAddAttachments = async (files: FileList) => {
    setAttachmentError(null);
    const availableSlots = Math.max(0, 6 - attachments.length);
    if (availableSlots === 0) {
      setAttachmentError('Maximum of 6 attachments per message reached. Remove a file to add another.');
      return;
    }

    const incoming = Array.from(files);
    const truncatedCount = Math.max(0, incoming.length - availableSlots);
    const list = incoming.slice(0, availableSlots);
    const settled = await Promise.allSettled(list.map((f) => readFileAsAttachment(f, getAuthHeaders)));
    const parsed = settled
      .filter((r): r is PromiseFulfilledResult<AttachmentItem> => r.status === 'fulfilled')
      .map((r) => r.value);
    const rejections = settled
      .filter((r): r is PromiseRejectedResult => r.status === 'rejected')
      .map((r) => (r.reason instanceof Error ? r.reason.message : 'Unsupported or unreadable file.'));

    if (rejections.length > 0) {
      setAttachmentError(rejections[0]);
    } else if (truncatedCount > 0) {
      setAttachmentError(`Only 6 attachments are allowed per message; ${truncatedCount} extra file(s) skipped.`);
    }

    if (parsed.length === 0) return;
    setAttachments((prev) => [...prev, ...parsed].slice(0, 6));

    const hasImage = parsed.some((p) => isAllowedRasterImageMime(p.mimeType));
    const hasAudio = parsed.some((p) => isAllowedAudioMime(p.mimeType));
    const hasDoc = parsed.some(
      (p) => !isAllowedRasterImageMime(p.mimeType) && !isAllowedAudioMime(p.mimeType)
    );
    if (!activeTool && !hasAudio) {
      if (hasImage && !hasDoc) setActiveTool('Image Understanding');
      else if (hasDoc) setActiveTool('Document Analysis');
    }
  };

  const handleAttachRecordedAudio = async (file: File) => {
    setAttachmentError(null);
    if (attachments.length >= 6) {
      setAttachmentError('Maximum of 6 attachments per message reached. Remove a file to attach audio.');
      return;
    }
    try {
      const att = await readFileAsAttachment(file, getAuthHeaders);
      setAttachments((prev) => [...prev, att].slice(0, 6));
    } catch (err) {
      setAttachmentError(err instanceof Error ? err.message : 'Unable to attach audio recording.');
    }
  };

  const handleRemoveAttachment = (id: string) => {
    setAttachments((prev) => {
      const removed = prev.find((a) => a.id === id);
      if (removed?.previewUrl?.startsWith('blob:')) {
        URL.revokeObjectURL(removed.previewUrl);
      }
      return prev.filter((a) => a.id !== id);
    });
  };

  const handleSaveToLibrary = (
    title: string,
    language: string,
    content: string,
    kind: LibraryItem['kind']
  ) => {
    const item: LibraryItem = {
      id: makeId('lib'),
      title,
      kind,
      language,
      content,
      conversationTitle: activeConversation?.title || 'AI Workspace',
      savedAt: formatCurrentTime(),
    };
    setLibrary((prev) => [item, ...prev]);
  };

  const handleExportWorkspace = () => {
    const payload = JSON.stringify({ conversations, projects, library, memories }, null, 2);
    const blob = new Blob([payload], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `nexus-ai-workspace-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const currentProject =
    activeConversation?.projectId
      ? projects.find((p) => p.id === activeConversation.projectId)
      : activeProjectId
      ? projects.find((p) => p.id === activeProjectId)
      : null;

  const headerTitle =
    activeView === 'chat'
      ? isShowingWelcome
        ? 'New Conversation'
        : activeConversation?.title || 'NEXUS AI'
      : activeView === 'agent'
      ? 'AI Agent Mode'
      : activeView === 'memory'
      ? 'Memory'
      : activeView === 'workspace'
      ? 'AI Workspace'
      : activeView === 'projects'
      ? 'Projects'
      : activeView === 'library'
      ? 'Library'
      : 'Settings';

  const surfaceBgClass =
    settings.themeContrast === 'obsidian' ? 'bg-surface-container-lowest' : 'bg-surface';

  const isAuthenticated = authReady && Boolean(firebaseUser);
  const isSignedIn = authReady && Boolean(firebaseUser && firebaseUser.emailVerified);

  if (!authReady) {
    return (
      <div className="min-h-dvh w-full bg-surface-container-lowest text-on-surface flex items-center justify-center">
        <div className="flex flex-col items-center gap-3">
          <div className="w-10 h-10 rounded-lg bg-primary-container flex items-center justify-center animate-pulse">
            <svg width="22" height="22" viewBox="0 0 24 24" fill="none" aria-hidden="true">
              <path
                d="M12 3L20 7.5V16.5L12 21L4 16.5V7.5L12 3Z"
                stroke="#EDE0FF"
                strokeWidth="1.8"
                strokeLinejoin="round"
              />
              <circle cx="12" cy="12" r="2.5" fill="#ADC6FF" />
            </svg>
          </div>
          <span className="font-mono text-xs text-on-surface-variant tracking-wide">
            NEXUS AI
          </span>
        </div>
      </div>
    );
  }

  if (!isAuthenticated || showLoginPage) {
    return <LoginPage onSuccess={closeLoginPage} />;
  }

  const effectiveAdminProfile = isCurrentUserAdmin(firebaseUser)
    ? {
        isSuperAdmin: true,
        isAdmin: true,
        role: 'super_admin' as const,
        permissions: {
          viewUsers: true,
          suspendUsers: true,
          deleteUsers: true,
          manageSettings: true,
          viewAudit: true,
        },
      }
    : adminProfile;
  const effectiveIsAdmin = effectiveAdminProfile.isAdmin;

  if (suspensionState.suspended && !isCurrentUserAdmin(firebaseUser)) {
    return (
      <div className="min-h-dvh w-full bg-surface-container-lowest text-on-surface flex items-center justify-center p-6">
        <div className="max-w-md w-full p-6 rounded-xl bg-surface-container border border-error/40 flex flex-col gap-3">
          <div className="flex items-center gap-2 text-error">
            <span className="material-symbols-outlined text-[24px]" aria-hidden="true">
              block
            </span>
            <h1 className="font-title text-lg font-semibold text-on-surface">
              Account Suspended
            </h1>
          </div>
          <p className="text-sm text-on-surface-variant leading-relaxed">
            Access to NEXUS AI for <span className="text-on-surface font-medium">{firebaseUser?.email}</span> has been temporarily suspended by an administrator.
          </p>
          {suspensionState.note && (
            <div className="p-3 rounded-lg bg-surface-container-low border border-outline-variant text-xs text-on-surface-variant">
              Reason: {suspensionState.note}
            </div>
          )}
          <div className="pt-2">
            <button
              type="button"
              onClick={() => void handleSignOut()}
              className="w-full px-4 py-2 rounded-lg bg-surface-container-high border border-outline-variant text-sm font-medium text-on-surface hover:bg-surface-container-highest transition-colors"
            >
              Sign Out
            </button>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className={`h-dvh flex overflow-hidden ${surfaceBgClass} text-on-surface`}>
      <Sidebar
        conversations={conversations}
        activeConversationId={activeConversationId}
        activeView={activeView}
        isShowingWelcome={isShowingWelcome}
        searchQuery={searchQuery}
        userName={firebaseUser?.displayName || settings.userName}
        userEmail={firebaseUser?.email || settings.userEmail}
        isSignedIn={isAuthenticated}
        emailVerified={Boolean(firebaseUser?.emailVerified)}
        isOpenMobile={isSidebarOpenMobile}
        isCollapsedDesktop={isSidebarCollapsedDesktop}
        searchInputRef={searchInputRef}
        onSearchChange={setSearchQuery}
        onSelectConversation={(id) => {
          setActiveConversationId(id);
          setIsShowingWelcome(false);
          setActiveView('chat');
        }}
        onNewChat={() => {
          setActiveView('chat');
          setIsShowingWelcome(true);
          setActiveProjectId(null);
          setTimeout(() => composerInputRef.current?.focus(), 20);
        }}
        onTogglePin={(id) =>
          setConversations((prev) =>
            prev.map((c) => {
              if (c.id !== id) return c;
              const updated = { ...c, pinned: !c.pinned };
              if (cloudSyncUser) void upsertCloudConversation(cloudSyncUser, updated);
              return updated;
            })
          )
        }
        onDeleteConversation={(id) => {
          setConversations((prev) => {
            const removed = prev.find((c) => c.id === id);
            if (removed) revokeConversationBlobUrls([removed]);
            const next = prev.filter((c) => c.id !== id);
            if (activeConversationId === id) {
              setActiveConversationId(next[0]?.id ?? null);
              if (next.length === 0) setIsShowingWelcome(true);
            }
            return next;
          });
          if (cloudSyncUser) void deleteCloudConversation(cloudSyncUser, id);
        }}
        onChangeView={(view) => {
          if (view === 'settings') setSettingsInitialTab('general');
          setActiveView(view);
        }}
        onCollapseDesktop={() => setIsSidebarCollapsedDesktop(true)}
        onCloseMobile={() => setIsSidebarOpenMobile(false)}
        onSignIn={handleSignIn}
        onSignOut={handleSignOut}
        tokenUsage={tokenUsage}
        onOpenUsage={() => {
          setSettingsInitialTab('usage');
          setActiveView('settings');
          void refreshTokenUsage();
        }}
      />

      {/* MAIN CONTENT SHELL */}
      <div className={`flex-1 min-w-0 min-h-0 flex flex-col justify-between overflow-hidden ${surfaceBgClass}`}>
        {/* TOP UTILITY BAR */}
        <header className="shrink-0 z-10 h-14 px-3 sm:px-4 md:px-6 flex items-center justify-between gap-3 bg-surface/85 backdrop-blur-md border-b border-outline-variant/50">
          <div className="flex items-center gap-2 min-w-0">
            <button
              type="button"
              onClick={() => setIsSidebarOpenMobile(true)}
              aria-label="Open navigation sidebar"
              className="lg:hidden inline-flex items-center justify-center w-9 h-9 rounded-full text-on-surface-variant hover:bg-surface-container-high hover:text-on-surface transition-colors"
            >
              <span className="material-symbols-outlined text-[20px]" aria-hidden="true">
                menu
              </span>
            </button>

            {isSidebarCollapsedDesktop && (
              <button
                type="button"
                onClick={() => setIsSidebarCollapsedDesktop(false)}
                aria-label="Expand sidebar"
                className="hidden lg:inline-flex items-center justify-center w-9 h-9 rounded-full text-on-surface-variant hover:bg-surface-container-high hover:text-on-surface transition-colors"
              >
                <span className="material-symbols-outlined text-[18px]" aria-hidden="true">
                  left_panel_open
                </span>
              </button>
            )}

            <div className="flex items-center gap-2 min-w-0">
              <span className="font-title text-sm font-semibold text-on-surface truncate">
                {headerTitle}
              </span>
              {activeView === 'chat' && currentProject && (
                <>
                  <span className="text-on-surface-variant text-xs hidden sm:inline" aria-hidden="true">
                    /
                  </span>
                  <span className="font-label text-xs text-secondary truncate hidden sm:inline">
                    {currentProject.name}
                  </span>
                </>
              )}
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            {!isAuthenticated && (
              <button
                type="button"
                onClick={openLoginPage}
                aria-label="Sign in"
                title="Sign in"
                className="inline-flex items-center justify-center gap-1.5 w-9 h-9 sm:w-auto sm:h-auto sm:px-3 sm:py-1.5 rounded-full bg-surface-container border border-outline-variant hover:border-primary/60 hover:bg-surface-container-high text-xs font-medium text-on-surface transition-colors whitespace-nowrap"
              >
                <span className="material-symbols-outlined text-[16px] text-primary" aria-hidden="true">
                  login
                </span>
                <span className="hidden sm:inline">Sign in</span>
              </button>
            )}

            {/* 6-Category Model Selector Dropdown */}
            <div className="relative shrink-0" ref={modelMenuRef}>
            <button
              type="button"
              aria-haspopup="true"
              aria-expanded={modelMenuOpen}
              onClick={(e) => {
                e.stopPropagation();
                setModelMenuOpen((v) => !v);
              }}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full bg-surface-container border border-outline-variant hover:bg-surface-container-high text-xs font-medium text-on-surface transition-colors whitespace-nowrap"
            >
              <span className="material-symbols-outlined text-sm text-primary" aria-hidden="true">
                {activeModelObj.icon}
              </span>
              <span className="font-mono text-xs text-secondary">{activeModelObj.label}</span>
              <span className="material-symbols-outlined text-base text-on-surface-variant" aria-hidden="true">
                expand_more
              </span>
            </button>

            {modelMenuOpen && (
              <div
                role="menu"
                className="absolute right-0 mt-2 w-80 max-w-[90vw] p-1.5 rounded-xl bg-surface-container-high border border-outline-variant z-30 flex flex-col gap-0.5 max-h-[70vh] overflow-y-auto"
              >
                {MODEL_MODES.map((m) => (
                  <button
                    key={m.id}
                    type="button"
                    role="menuitem"
                    onClick={() => {
                      setModelMode(m.id);
                      setModelMenuOpen(false);
                    }}
                    className={`w-full p-2.5 rounded-lg text-left transition-colors ${
                      modelMode === m.id
                        ? 'bg-surface-container-highest text-on-surface'
                        : 'hover:bg-surface-container-highest/60 text-on-surface-variant'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2 min-w-0">
                        <span className="material-symbols-outlined text-base text-primary shrink-0" aria-hidden="true">
                          {m.icon}
                        </span>
                        <span className="font-label text-sm font-medium text-on-surface truncate">
                          {m.label}
                        </span>
                      </div>
                      <span className="font-mono text-[11px] text-secondary shrink-0">
                        {m.category}
                      </span>
                    </div>
                    <p className="text-xs text-on-surface-variant mt-1 leading-snug">{m.description}</p>
                    <div className="font-mono text-[11px] text-on-surface-variant/80 mt-1">
                      {m.capabilities}
                    </div>
                  </button>
                ))}
              </div>
            )}
            </div>
          </div>
        </header>

        {/* Admin-controlled Maintenance Mode Banner */}
        {platformSettings?.maintenanceMode && (
          <div
            role="status"
            className="shrink-0 px-4 py-2 bg-surface-container-high border-b border-warning/50 flex items-center gap-2 text-xs text-on-surface"
          >
            <span className="material-symbols-outlined text-base text-warning shrink-0" aria-hidden="true">
              engineering
            </span>
            <span className="min-w-0 truncate">
              {platformSettings.maintenanceMessage || 'Scheduled maintenance is currently in progress.'}
            </span>
          </div>
        )}

        {/* Non-blocking email verification banner for unverified email/password sign-ups */}
        {firebaseUser && !firebaseUser.emailVerified && (
          <div
            role="status"
            className="shrink-0 px-4 py-2 bg-surface-container-high border-b border-primary/30 flex flex-wrap items-center justify-between gap-2 text-xs text-on-surface"
          >
            <span className="inline-flex items-center gap-2 min-w-0">
              <span className="material-symbols-outlined text-base text-primary shrink-0" aria-hidden="true">
                mark_email_unread
              </span>
              <span className="truncate">
                {verifyNotice || 'Verify your email address to enable encrypted cloud sync.'}
              </span>
            </span>
            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                disabled={verifyBusy}
                onClick={async () => {
                  setVerifyBusy(true);
                  setVerifyNotice(null);
                  try {
                    await resendVerificationEmail(firebaseUser);
                    setVerifyNotice('Verification email sent. Check your inbox and spam folder.');
                  } catch {
                    setVerifyNotice('Could not resend right now. Wait a moment and try again.');
                  } finally {
                    setVerifyBusy(false);
                  }
                }}
                className="px-2.5 py-1 rounded-md bg-surface-container border border-outline-variant hover:bg-surface-container-highest text-[11px] font-medium transition-colors disabled:opacity-60"
              >
                Resend email
              </button>
              <button
                type="button"
                disabled={verifyBusy}
                onClick={async () => {
                  setVerifyBusy(true);
                  setVerifyNotice(null);
                  try {
                    await firebaseUser.reload();
                    const refreshed = auth.currentUser;
                    if (refreshed && refreshed.emailVerified) {
                      await refreshed.getIdToken(true);
                      await recordUserDirectoryEntry(refreshed).catch(() => undefined);
                      await ensureUserProfile(refreshed).catch(() => undefined);
                      setVerifyNotice(null);
                      window.location.reload();
                    } else {
                      setVerifyNotice('Email is not verified yet. Open the link sent to your inbox first.');
                    }
                  } catch {
                    setVerifyNotice('Could not refresh verification status. Please try again.');
                  } finally {
                    setVerifyBusy(false);
                  }
                }}
                className="px-2.5 py-1 rounded-md bg-primary-container text-on-primary-container hover:bg-primary hover:text-on-primary text-[11px] font-medium transition-colors disabled:opacity-60"
              >
                I&apos;ve verified
              </button>
            </div>
          </div>
        )}

        {/* Token usage warning / limit reached banner */}
        {tokenUsage && (tokenUsage.limitReached || tokenUsage.warningActive) && (
          <div
            role="status"
            className={`shrink-0 px-4 py-2 border-b flex flex-wrap items-center justify-between gap-2 text-xs ${
              tokenUsage.limitReached
                ? 'bg-error-container/40 border-error/40 text-on-error-container'
                : 'bg-warning-container/25 border-warning/40 text-on-surface'
            }`}
          >
            <span className="inline-flex items-center gap-2 min-w-0">
              <span
                className={`material-symbols-outlined text-base shrink-0 ${
                  tokenUsage.limitReached ? 'text-error' : 'text-warning'
                }`}
                aria-hidden="true"
              >
                {tokenUsage.limitReached ? 'block' : 'warning'}
              </span>
              <span className="truncate">
                {tokenUsage.limitReached
                  ? `${tokenUsage.limitScope === 'daily' ? 'Daily token limit' : 'Monthly token allowance'} reached. Resets automatically on ${new Date(
                      tokenUsage.limitScope === 'daily'
                        ? tokenUsage.nextDailyResetAt
                        : tokenUsage.nextMonthlyResetAt
                    ).toLocaleString(undefined, { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' })}.`
                  : `Approaching your ${
                      tokenUsage.warningScope === 'daily' ? 'daily limit' : 'monthly allowance'
                    } (${
                      tokenUsage.warningScope === 'daily'
                        ? tokenUsage.dailyUsagePct
                        : tokenUsage.monthlyUsagePct
                    }% used).`}
              </span>
            </span>
            <button
              type="button"
              onClick={() => {
                setSettingsInitialTab('usage');
                setActiveView('settings');
                void refreshTokenUsage();
              }}
              className="px-2.5 py-1 rounded-md bg-surface-container border border-outline-variant hover:bg-surface-container-highest text-[11px] font-medium transition-colors shrink-0"
            >
              View Usage
            </button>
          </div>
        )}

        {/* MAIN VIEWPORT */}
        {activeView === 'chat' && (
          <>
            <main className="flex-1 min-h-0 overflow-y-auto px-3 sm:px-4 md:px-6 py-6 sm:py-8">
              {isShowingWelcome || !activeConversation ? (
                <WelcomeScreen
                  userName={settings.userName}
                  onStartTeacher={() => {
                    setActiveTool('AI Teacher');
                    setTeachingMode('learn');
                    setTimeout(() => composerInputRef.current?.focus(), 0);
                  }}
                />
              ) : (
                <ChatMessageList
                  messages={activeConversation.messages}
                  showReasoningTrace={settings.showReasoningTrace}
                  compactMode={settings.compactMode}
                  fontSize={settings.fontSize}
                  autoSaveFacts={settings.autoSaveFacts}
                  verifyingMessageId={verifyingMessageId}
                  onCopyMessage={(content) => navigator.clipboard?.writeText(content)}
                  onEditUserMessage={handleEditUserMessage}
                  onRegenerateResponse={handleRegenerateResponse}
                  onVerifyMessage={handleVerifyMessage}
                  onSaveToMemory={handleSaveChatInsightToMemory}
                  onPreviewAttachment={(att) => setPreviewAttachment(att)}
                  onFeedback={handleFeedback}
                  onSaveToLibrary={(title, lang, content, kind, messageId) => {
                    handleSaveToLibrary(title, lang, content, kind);
                    if (kind === 'response') {
                      setConversations((prev) =>
                        prev.map((c) =>
                          c.id === activeConversation.id
                            ? {
                                ...c,
                                messages: c.messages.map((m) =>
                                  (messageId ? m.id === messageId : m.content === content)
                                    ? { ...m, bookmarked: true }
                                    : m
                                ),
                              }
                            : c
                        )
                      );
                    }
                  }}
                />
              )}
              <div ref={threadEndRef} />
            </main>

            <Composer
              value={composerValue}
              activeTool={activeTool}
              modelMode={modelMode}
              attachments={attachments}
              attachmentError={attachmentError}
              isStreaming={isStreaming}
              inputRef={composerInputRef}
              onChange={setComposerValue}
              onSelectTool={setActiveTool}
              onSelectModel={setModelMode}
              teachingMode={teachingMode}
              teluguExplanation={teluguExplanation}
              onSelectTeachingMode={setTeachingMode}
              onToggleTeluguExplanation={() => setTeluguExplanation((v) => !v)}
              onQuickTeacherAction={(prompt) => {
                if (!isStreaming) {
                  void handleSendMessage(prompt, 'AI Teacher');
                }
              }}
              onAddAttachments={handleAddAttachments}
              onAttachRecordedAudio={(file) => void handleAttachRecordedAudio(file)}
              onRemoveAttachment={handleRemoveAttachment}
              onDismissAttachmentError={() => setAttachmentError(null)}
              onPreviewAttachment={(att) => setPreviewAttachment(att)}
              onSend={() => handleSendMessage()}
              onStopStreaming={() => abortControllerRef.current?.abort()}
              onOpenVoiceMode={() => {
                if (typeof window !== 'undefined' && 'speechSynthesis' in window) {
                  try {
                    const synth = window.speechSynthesis;
                    if (synth.paused) synth.resume();
                    const unlock = new SpeechSynthesisUtterance(' ');
                    unlock.volume = 0;
                    unlock.rate = 2;
                    synth.speak(unlock);
                  } catch {
                    // Ignore unlock failures on restricted browsers
                  }
                }
                setIsVoiceModalOpen(true);
              }}
              onOpenAgentMode={() => {
                if (composerValue.trim()) {
                  setAgentInitialGoal(composerValue.trim());
                  setComposerValue('');
                }
                setActiveView('agent');
              }}
            />
          </>
        )}

        {activeView === 'agent' && (
          <main className="flex-1 min-h-0 overflow-y-auto">
            <AgentModeView
              runs={agentRuns}
              initialGoal={agentInitialGoal}
              getAuthHeaders={getAuthHeaders}
              onUsageUpdate={setTokenUsage}
              onSaveRun={(run) =>
                setAgentRuns((prev) => {
                  const exists = prev.some((r) => r.id === run.id);
                  return exists
                    ? prev.map((r) => (r.id === run.id ? run : r))
                    : [run, ...prev];
                })
              }
              onSendToChat={(title, content) => {
                const newId = makeId('conv');
                const now = formatCurrentTime();
                const conv: Conversation = {
                  id: newId,
                  title: title.slice(0, 42),
                  pinned: false,
                  updatedAt: Date.now(),
                  messages: [
                    {
                      id: makeId('msg-u'),
                      role: 'user',
                      content: title,
                      timestamp: now,
                    },
                    {
                      id: makeId('msg-a'),
                      role: 'assistant',
                      modelLabel: activeModelObj.label,
                      toolUsed: 'Agent Mode',
                      timestamp: now,
                      content,
                    },
                  ],
                };
                setConversations((prev) => [conv, ...prev]);
                setActiveConversationId(newId);
                setIsShowingWelcome(false);
                setActiveView('chat');
                if (cloudSyncUser) {
                  void (async () => {
                    await upsertCloudConversation(cloudSyncUser, conv);
                    await upsertCloudMessage(cloudSyncUser, conv, conv.messages[0]);
                    await upsertCloudMessage(cloudSyncUser, conv, conv.messages[1]);
                  })();
                }
              }}
              onSaveToWorkspace={(title, content) => {
                handleSaveToLibrary(title, 'markdown', content, 'research');
                setActiveView('workspace');
              }}
            />
          </main>
        )}

        {activeView === 'memory' && (
          <main className="flex-1 min-h-0 overflow-y-auto">
            <MemoryView
              memories={memories}
              memoryEnabled={settings.memoryEnabled}
              isSignedIn={isSignedIn}
              userEmail={firebaseUser?.email || undefined}
              onSignIn={handleSignIn}
              onToggleMemoryEnabled={(enabled) =>
                setSettings((prev) => ({ ...prev, memoryEnabled: enabled }))
              }
              onAddMemory={handleAddMemory}
              onUpdateMemory={handleUpdateMemory}
              onDeleteMemory={handleDeleteMemory}
            />
          </main>
        )}

        {activeView === 'workspace' && (
          <main className="flex-1 min-h-0 overflow-y-auto">
            <WorkspaceView
              library={library}
              projects={projects}
              conversations={conversations}
              activeProjectId={activeProjectId}
              onDeleteLibraryItem={(id) =>
                setLibrary((prev) => prev.filter((item) => item.id !== id))
              }
              onCreateProject={(name, description, systemPrompt) => {
                const newProj: ProjectItem = {
                  id: makeId('proj'),
                  name,
                  description,
                  systemPrompt,
                  createdAt: Date.now(),
                };
                setProjects((prev) => [newProj, ...prev]);
                if (cloudSyncUser) void upsertCloudProject(cloudSyncUser, newProj);
              }}
              onDeleteProject={(id) => {
                setProjects((prev) => prev.filter((p) => p.id !== id));
                if (activeProjectId === id) setActiveProjectId(null);
                const affected = conversations.filter((c) => c.projectId === id);
                if (affected.length > 0) {
                  setConversations((prev) =>
                    prev.map((c) => (c.projectId === id ? { ...c, projectId: null } : c))
                  );
                  if (cloudSyncUser) {
                    for (const c of affected) {
                      void upsertCloudConversation(cloudSyncUser, { ...c, projectId: null });
                    }
                  }
                }
                if (cloudSyncUser) void deleteCloudProject(cloudSyncUser, id);
              }}
              onStartChatInProject={(projectId) => {
                setActiveProjectId(projectId);
                setIsShowingWelcome(true);
                setActiveView('chat');
                setTimeout(() => composerInputRef.current?.focus(), 20);
              }}
              onSelectConversation={(convId) => {
                setActiveConversationId(convId);
                setIsShowingWelcome(false);
                setActiveView('chat');
              }}
              onOpenInChat={(prompt, tool) => {
                setActiveView('chat');
                setIsShowingWelcome(true);
                setComposerValue(prompt);
                if (tool) setActiveTool(tool);
                setTimeout(() => composerInputRef.current?.focus(), 20);
              }}
            />
          </main>
        )}

        {activeView === 'projects' && (
          <main className="flex-1 min-h-0 overflow-y-auto">
            <ProjectsView
              projects={projects}
              conversations={conversations}
              activeProjectId={activeProjectId}
              onCreateProject={(name, description, systemPrompt) => {
                const newProj: ProjectItem = {
                  id: makeId('proj'),
                  name,
                  description,
                  systemPrompt,
                  createdAt: Date.now(),
                };
                setProjects((prev) => [newProj, ...prev]);
                if (cloudSyncUser) void upsertCloudProject(cloudSyncUser, newProj);
              }}
              onDeleteProject={(id) => {
                setProjects((prev) => prev.filter((p) => p.id !== id));
                if (activeProjectId === id) setActiveProjectId(null);
                const affected = conversations.filter((c) => c.projectId === id);
                if (affected.length > 0) {
                  setConversations((prev) =>
                    prev.map((c) => (c.projectId === id ? { ...c, projectId: null } : c))
                  );
                  if (cloudSyncUser) {
                    for (const c of affected) {
                      void upsertCloudConversation(cloudSyncUser, { ...c, projectId: null });
                    }
                  }
                }
                if (cloudSyncUser) void deleteCloudProject(cloudSyncUser, id);
              }}
              onStartChatInProject={(projectId) => {
                setActiveProjectId(projectId);
                setIsShowingWelcome(true);
                setActiveView('chat');
                setTimeout(() => composerInputRef.current?.focus(), 20);
              }}
              onSelectConversation={(convId) => {
                setActiveConversationId(convId);
                setIsShowingWelcome(false);
                setActiveView('chat');
              }}
            />
          </main>
        )}

        {activeView === 'library' && (
          <main className="flex-1 min-h-0 overflow-y-auto">
            <LibraryView
              items={library}
              onDeleteItem={(id) => setLibrary((prev) => prev.filter((item) => item.id !== id))}
            />
          </main>
        )}

        {activeView === 'settings' && (
          <main className="flex-1 min-h-0 overflow-y-auto">
            <SettingsView
              settings={settings}
              firebaseUser={firebaseUser}
              isAdmin={effectiveIsAdmin}
              adminProfile={effectiveAdminProfile}
              getAuthHeaders={getAuthHeaders}
              onPlatformSettingsChanged={setPlatformSettings}
              initialTab={settingsInitialTab}
              tokenUsage={tokenUsage}
              tokenUsageLoading={tokenUsageLoading}
              tokenUsageError={tokenUsageError}
              onRefreshTokenUsage={() => void refreshTokenUsage()}
              stats={{
                conversations: conversations.length,
                messages: totalMessagesCount,
                memories: memories.length,
                projects: projects.length,
                artifacts: library.length,
              }}
              onUpdateSettings={(patch) => {
                setSettings((prev) => ({ ...prev, ...patch }));
                if (patch.defaultModelMode) {
                  setModelMode(patch.defaultModelMode);
                }
              }}
              onOpenMemoryPage={() => setActiveView('memory')}
              onExportWorkspace={handleExportWorkspace}
              onClearChats={() => {
                const toDelete = [...conversations];
                revokeConversationBlobUrls(toDelete);
                setConversations([]);
                setActiveConversationId(null);
                setIsShowingWelcome(true);
                setActiveView('chat');
                if (cloudSyncUser && toDelete.length > 0) {
                  void Promise.allSettled(
                    toDelete.map((c) => deleteCloudConversation(cloudSyncUser, c.id))
                  );
                }
              }}
            />
          </main>
        )}
      </div>

      <VoiceModeModal
        isOpen={isVoiceModalOpen}
        autoSpeak={settings.voiceAutoSpeak}
        voiceRate={settings.voiceRate}
        voiceName={settings.voiceName}
        getAuthHeaders={getAuthHeaders}
        onClose={() => setIsVoiceModalOpen(false)}
        onInterrupt={() => abortControllerRef.current?.abort()}
        onChangeVoiceRate={(rate) => setSettings((prev) => ({ ...prev, voiceRate: rate }))}
        onChangeVoiceName={(voiceName) => setSettings((prev) => ({ ...prev, voiceName }))}
        onSendVoicePrompt={async (text, onDelta) => {
          const reply = await handleSendMessage(text, 'Voice Mode', undefined, onDelta);
          return reply || '';
        }}
      />

      <AttachmentPreviewModal
        attachment={previewAttachment}
        onClose={() => setPreviewAttachment(null)}
        onAskAboutAttachment={(prompt, tool) => {
          const targetAttachment = previewAttachment;
          setActiveView('chat');
          if (
            targetAttachment &&
            (targetAttachment.dataBase64 || targetAttachment.rawFile || targetAttachment.textContent)
          ) {
            setAttachments((prev) => prev.filter((a) => a.id !== targetAttachment.id));
            handleSendMessage(prompt, tool, [targetAttachment]);
          } else {
            setComposerValue(prompt);
            setActiveTool(tool);
            setTimeout(() => composerInputRef.current?.focus(), 20);
          }
        }}
      />
    </div>
  );
}
