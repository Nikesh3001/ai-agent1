import {
  AgentRun,
  Conversation,
  FeedbackEntry,
  LibraryItem,
  MemoryItem,
  ProjectItem,
  UserSettings,
} from '../types';
import { DEFAULT_SETTINGS, LEGACY_SEED_IDS } from '../data/seedData';

const BASE_STORAGE_KEYS = {
  conversations: 'nexus_ai_conversations_v2',
  projects: 'nexus_ai_projects_v2',
  library: 'nexus_ai_library_v2',
  memories: 'nexus_ai_memories_v2',
  agentRuns: 'nexus_ai_agent_runs_v2',
  settings: 'nexus_ai_settings_v2',
  feedback: 'nexus_ai_feedback_v2',
};

let activeScope: string | null = null;

function sanitizeScope(uid: string | null): string | null {
  if (!uid) return null;
  const cleaned = uid.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 64);
  return cleaned || null;
}

export function setActiveStorageScope(uid: string | null): void {
  activeScope = sanitizeScope(uid);
}

function getScopedKey(name: keyof typeof BASE_STORAGE_KEYS): string {
  const base = BASE_STORAGE_KEYS[name];
  return activeScope ? `${base}:u:${activeScope}` : base;
}

function safeRead<T>(key: string, fallback: T): T {
  try {
    const raw = localStorage.getItem(key);
    if (!raw) return fallback;
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

function safeWrite<T>(key: string, value: T): void {
  try {
    localStorage.setItem(key, JSON.stringify(value));
  } catch {
    // Ignore quota errors
  }
}

export function loadConversations(): Conversation[] {
  try {
    const raw = localStorage.getItem(getScopedKey('conversations'));
    if (raw === null) return [];
    const data = JSON.parse(raw) as Conversation[];
    if (!Array.isArray(data)) return [];
    return data.filter((c) => c && typeof c.id === 'string' && !LEGACY_SEED_IDS.conversations.has(c.id));
  } catch {
    return [];
  }
}

export function saveConversations(conversations: Conversation[]): void {
  const sanitized = conversations.map((c) => ({
    ...c,
    messages: c.messages.map((m) => ({
      ...m,
      isStreaming: false,
      attachments: m.attachments?.map((a) => ({
        id: a.id,
        name: a.name,
        mimeType: a.mimeType,
        size: a.size,
      })),
    })),
  }));
  safeWrite(getScopedKey('conversations'), sanitized);
}

export function loadProjects(): ProjectItem[] {
  const data = safeRead<ProjectItem[]>(getScopedKey('projects'), []);
  if (!Array.isArray(data)) return [];
  return data.filter((p) => p && typeof p.id === 'string' && !LEGACY_SEED_IDS.projects.has(p.id));
}

export function saveProjects(projects: ProjectItem[]): void {
  safeWrite(getScopedKey('projects'), projects);
}

export function loadLibrary(): LibraryItem[] {
  const data = safeRead<LibraryItem[]>(getScopedKey('library'), []);
  if (!Array.isArray(data)) return [];
  return data.filter((item) => item && typeof item.id === 'string' && !LEGACY_SEED_IDS.library.has(item.id));
}

export function saveLibrary(items: LibraryItem[]): void {
  safeWrite(getScopedKey('library'), items);
}

export function loadMemories(): MemoryItem[] {
  const data = safeRead<MemoryItem[]>(getScopedKey('memories'), []);
  if (!Array.isArray(data)) return [];
  return data.filter((m) => m && typeof m.id === 'string' && !LEGACY_SEED_IDS.memories.has(m.id));
}

export function saveMemories(items: MemoryItem[]): void {
  safeWrite(getScopedKey('memories'), items);
}

export function loadAgentRuns(): AgentRun[] {
  const data = safeRead<AgentRun[]>(getScopedKey('agentRuns'), []);
  return Array.isArray(data) ? data : [];
}

export function saveAgentRuns(runs: AgentRun[]): void {
  safeWrite(getScopedKey('agentRuns'), runs);
}

export function loadFeedback(): FeedbackEntry[] {
  const data = safeRead<FeedbackEntry[]>(getScopedKey('feedback'), []);
  return Array.isArray(data) ? data : [];
}

export function saveFeedback(entries: FeedbackEntry[]): void {
  safeWrite(getScopedKey('feedback'), entries.slice(0, 50));
}

export function loadSettings(): UserSettings {
  const stored = safeRead<Partial<UserSettings>>(getScopedKey('settings'), {});
  const merged = { ...DEFAULT_SETTINGS, ...stored };
  if (merged.userName === 'Elena Lin') merged.userName = '';
  if (merged.userEmail === 'elena.lin@nexus-workspace.io') merged.userEmail = '';
  return merged;
}

export function saveSettings(settings: UserSettings): void {
  safeWrite(getScopedKey('settings'), settings);
}

export function resetAllWorkspaceData(): void {
  (Object.keys(BASE_STORAGE_KEYS) as Array<keyof typeof BASE_STORAGE_KEYS>).forEach((k) => {
    try {
      localStorage.removeItem(getScopedKey(k));
    } catch {
      // Ignore
    }
  });
}

export function formatCurrentTime(): string {
  return new Date().toLocaleTimeString([], {
    hour: 'numeric',
    minute: '2-digit',
  });
}
