import {
  Conversation,
  LibraryItem,
  MemoryCategory,
  MemoryItem,
  ModelMode,
  ProjectItem,
  TeachingMode,
  ToolId,
  UserSettings,
} from '../types';

export interface ToolDefinition {
  id: ToolId;
  title: ToolId;
  description: string;
  icon: string;
  colorClass: string;
}

export const AI_TOOLS: ToolDefinition[] = [
  {
    id: 'Web Search',
    title: 'Web Search',
    description: 'Live web results with inline citations.',
    icon: 'travel_explore',
    colorClass: 'text-secondary',
  },
  {
    id: 'Deep Research',
    title: 'Deep Research',
    description: 'Multi-step synthesis across sources.',
    icon: 'science',
    colorClass: 'text-secondary',
  },
  {
    id: 'Advanced Reasoning',
    title: 'Advanced Reasoning',
    description: 'Extended step-by-step verification.',
    icon: 'neurology',
    colorClass: 'text-primary',
  },
  {
    id: 'Image Generation',
    title: 'Image Generation',
    description: 'Create high-resolution visual concepts.',
    icon: 'image',
    colorClass: 'text-tertiary',
  },
  {
    id: 'Image Understanding',
    title: 'Image Understanding',
    description: 'Inspect diagrams, UI, and photos.',
    icon: 'image_search',
    colorClass: 'text-primary',
  },
  {
    id: 'Data Analysis',
    title: 'Data Analysis',
    description: 'Query CSVs, tables, and trend charts.',
    icon: 'analytics',
    colorClass: 'text-secondary',
  },
  {
    id: 'Code Execution',
    title: 'Code Execution',
    description: 'Run JS in an opaque-origin sandbox.',
    icon: 'terminal',
    colorClass: 'text-secondary',
  },
  {
    id: 'Document Analysis',
    title: 'Document Analysis',
    description: 'Summarize PDFs and extract clauses.',
    icon: 'description',
    colorClass: 'text-primary',
  },
  {
    id: 'AI Teacher',
    title: 'AI Teacher',
    description: 'Adaptive tutor with 9 modes, quizzes & Telugu.',
    icon: 'school',
    colorClass: 'text-primary',
  },
  {
    id: 'Voice Mode',
    title: 'Voice Mode',
    description: 'Full-screen real-time voice dialogue.',
    icon: 'graphic_eq',
    colorClass: 'text-primary',
  },
  {
    id: 'Agent Mode',
    title: 'Agent Mode',
    description: 'Autonomous multi-step task execution.',
    icon: 'smart_toy',
    colorClass: 'text-secondary',
  },
];

export interface TeachingModeDef {
  id: TeachingMode;
  label: string;
  icon: string;
  hint: string;
}

export const TEACHING_MODES: TeachingModeDef[] = [
  { id: 'learn', label: 'Learn', icon: 'menu_book', hint: 'Teach one concept from scratch with a check-in question' },
  { id: 'practice', label: 'Practice', icon: 'edit_note', hint: 'Exercises and coding problems' },
  { id: 'quiz', label: 'Quiz', icon: 'quiz', hint: 'One question at a time with feedback' },
  { id: 'revision', label: 'Revision', icon: 'history_edu', hint: 'Recap previously studied concepts' },
  { id: 'research', label: 'Research', icon: 'biotech', hint: 'Papers, docs, methodology & limitations' },
  { id: 'project', label: 'Project', icon: 'construction', hint: 'Learn step by step by building' },
  { id: 'exam', label: 'Exam', icon: 'assignment', hint: 'Short notes & 2/5/10/15-mark answers' },
  { id: 'interview', label: 'Interview', icon: 'work', hint: 'Technical mock interview prep' },
  { id: 'debug', label: 'Debug', icon: 'bug_report', hint: 'Guided root-cause debugging' },
];

export const TEACHER_QUICK_ACTIONS: Array<{ label: string; prompt: string }> = [
  { label: 'Explain simply', prompt: 'Explain simply' },
  { label: 'Give an example', prompt: 'Give an example' },
  { label: 'Go deeper', prompt: 'Go deeper' },
  { label: 'Test me', prompt: 'Test me' },
  { label: 'Revise', prompt: 'Revise' },
  { label: 'Continue', prompt: 'Continue' },
];

export interface ModelCategoryDef {
  id: ModelMode;
  category: string;
  label: string;
  description: string;
  capabilities: string;
  icon: string;
}

export const MODEL_MODES: ModelCategoryDef[] = [
  {
    id: 'fast',
    category: 'Fast',
    label: 'Nexus 4.5 Fast',
    description: 'Low-latency synthesis for quick lookups, drafts, and rapid iteration.',
    capabilities: 'Instant speed · Concise Q&A',
    icon: 'bolt',
  },
  {
    id: 'balanced',
    category: 'Balanced',
    label: 'Nexus 4.5 Balanced',
    description: 'Everyday versatility balancing depth, clarity, and response time.',
    capabilities: 'General intelligence · Multimodal',
    icon: 'tune',
  },
  {
    id: 'reasoning',
    category: 'Advanced Reasoning',
    label: 'Nexus 4.5 Reasoning',
    description: 'Extended step-by-step verification for systems design and logic.',
    capabilities: 'Deep thinking · Proof verification',
    icon: 'neurology',
  },
  {
    id: 'coding',
    category: 'Coding',
    label: 'Nexus 4.5 Coder',
    description: 'Engineered for full-stack architecture, refactoring, and test suites.',
    capabilities: 'Code synthesis · Debugging',
    icon: 'terminal',
  },
  {
    id: 'creative',
    category: 'Creative',
    label: 'Nexus 4.5 Creative',
    description: 'Expressive product copy, visual concepts, and narrative exploration.',
    capabilities: 'Ideation · Visual & editorial craft',
    icon: 'palette',
  },
  {
    id: 'research',
    category: 'Research',
    label: 'Nexus 4.5 Research',
    description: 'Grounded web synthesis with inline citations and comparative tables.',
    capabilities: 'Web grounding · Multi-source briefs',
    icon: 'travel_explore',
  },
];

export const MEMORY_CATEGORIES: Array<{
  id: MemoryCategory;
  label: string;
  description: string;
  icon: string;
}> = [
  {
    id: 'personal',
    label: 'Personal Information',
    description: 'Role, team context, and working timezone.',
    icon: 'person',
  },
  {
    id: 'preferences',
    label: 'User Preferences',
    description: 'Formatting, language defaults, and style guidelines.',
    icon: 'sliders',
  },
  {
    id: 'long_term',
    label: 'Long-Term Memory',
    description: 'Persistent architecture standards and stack choices.',
    icon: 'memory',
  },
  {
    id: 'recent_context',
    label: 'Recent Context',
    description: 'Active initiatives and current sprint priorities.',
    icon: 'history',
  },
  {
    id: 'saved_facts',
    label: 'Saved Facts',
    description: 'Explicit facts pinned for reference across chats.',
    icon: 'bookmark',
  },
];

export const LEGACY_SEED_IDS = {
  memories: new Set(['mem-1', 'mem-2', 'mem-3', 'mem-4', 'mem-5']),
  projects: new Set([
    'proj-distributed-systems',
    'proj-q4-platform',
    'proj-launch-ops',
  ]),
  conversations: new Set([
    'conv-distributed-cache',
    'conv-q4-review',
    'conv-rate-limiter',
    'conv-sqlite-vec',
    'conv-launch-brief',
  ]),
  library: new Set([
    'lib-hash-ring',
    'lib-token-bucket',
    'lib-doc-q4-rfc',
    'lib-research-vec',
    'lib-data-latency',
    'lib-visual-ring',
  ]),
};

export const INITIAL_MEMORIES: MemoryItem[] = [];

export const INITIAL_PROJECTS: ProjectItem[] = [];

export const INITIAL_CONVERSATIONS: Conversation[] = [];

export const INITIAL_LIBRARY: LibraryItem[] = [];

export const DEFAULT_SETTINGS: UserSettings = {
  userName: '',
  userEmail: '',
  language: 'English (US)',
  themeContrast: 'charcoal',
  compactMode: false,
  fontSize: 'default',
  defaultModelMode: 'balanced',
  streamResponses: true,
  showReasoningTrace: true,
  customInstructions: '',
  responseTone: 'balanced',
  memoryEnabled: true,
  autoSaveFacts: true,
  voiceAutoSpeak: true,
  voiceRate: 1.12,
  voiceName: 'Zephyr',
};
