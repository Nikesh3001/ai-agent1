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

export type LearningLevel = 'beginner' | 'intermediate' | 'advanced' | 'expert';

export type AdaptiveSignal =
  | 'dont_understand'
  | 'explain_simply'
  | 'give_example'
  | 'go_deeper'
  | 'test_me'
  | 'revise'
  | 'continue';

export const ALLOWED_TEACHING_MODES = new Set<TeachingMode>([
  'learn',
  'practice',
  'quiz',
  'revision',
  'research',
  'project',
  'exam',
  'interview',
  'debug',
]);

export const TEACHING_MODE_LABELS: Record<TeachingMode, string> = {
  learn: 'Learn Mode',
  practice: 'Practice Mode',
  quiz: 'Quiz Mode',
  revision: 'Revision Mode',
  research: 'Research Mode',
  project: 'Project Mode',
  exam: 'Exam Mode',
  interview: 'Interview Mode',
  debug: 'Debug Mode',
};

export interface TeacherDirectiveInput {
  userText: string;
  explicitMode?: string | null;
  memoryContext?: string;
  teluguToggle?: boolean;
  hasResearchSources?: boolean;
  learningLevel?: LearningLevel;
}

export function normalizeTeachingMode(raw?: string | null): TeachingMode | null {
  if (typeof raw !== 'string') return null;
  const cleaned = raw.trim().toLowerCase() as TeachingMode;
  return ALLOWED_TEACHING_MODES.has(cleaned) ? cleaned : null;
}

/**
 * Detect explicit teaching mode cues from user text, falling back to an explicitly
 * selected UI mode or 'learn'.
 */
export function detectTeachingMode(
  userText: string,
  explicitMode?: string | null
): TeachingMode {
  const text = (userText || '').trim().toLowerCase();

  // Honor explicit text-command overrides first so users can switch modes naturally in chat
  if (/\b(?:debug\s+mode|debug\s+(?:this|my)\s+(?:code|error|bug)|help\s+me\s+(?:fix|debug)|why\s+is\s+(?:this|my)\s+code\s+(?:failing|crashing|throwing))\b/.test(text)) {
    return 'debug';
  }
  if (/\b(?:interview\s+mode|mock\s+interview|technical\s+interview|interview\s+(?:prep|preparation|questions?))\b/.test(text)) {
    return 'interview';
  }
  if (/\b(?:exam\s+mode|short\s+notes|(?:2|5|10|15)\s*[- ]?marks?\s*(?:answer|question|notes)?|university\s+exam|prepare\s+for\s+exam)\b/.test(text)) {
    return 'exam';
  }
  if (/\b(?:project\s+mode|build\s+(?:a|an)\s+(?:project|app|system)\s+step\s+by\s+step|teach\s+(?:me\s+)?by\s+building)\b/.test(text)) {
    return 'project';
  }
  if (/\b(?:research\s+mode|analyze\s+(?:this|the)\s+(?:research\s+)?paper|research\s+paper\s+analysis|methodology\s+and\s+limitations)\b/.test(text)) {
    return 'research';
  }
  if (/\b(?:revision\s+mode|^revise\b|\brevise\s+(?:what|my|the|previous|this)|recap\s+(?:what|previous))\b/.test(text)) {
    return 'revision';
  }
  if (/\b(?:quiz\s+mode|^test\s+me\b|\bquiz\s+me\b|start\s+(?:an?\s+)?(?:quiz|assessment))\b/.test(text)) {
    return 'quiz';
  }
  if (/\b(?:practice\s+mode|give\s+(?:me\s+)?(?:an?\s+)?(?:exercise|exercises|coding\s+problem|practice\s+problem)|practice\s+problems?)\b/.test(text)) {
    return 'practice';
  }
  if (/\b(?:learn\s+mode|teach\s+(?:me\s+)?from\s+scratch)\b/.test(text)) {
    return 'learn';
  }

  return normalizeTeachingMode(explicitMode) ?? 'learn';
}

/**
 * Detect adaptive pacing/help signals requested by the student.
 */
export function detectAdaptiveSignal(userText: string): AdaptiveSignal | null {
  const text = (userText || '').trim().toLowerCase();
  if (!text) return null;

  if (/\b(?:i\s+don'?t\s+understand|didn'?t\s+understand|confused|not\s+clear|lost\s+me|didn'?t\s+get\s+it|ardham\s+kaledu|ardam\s+kaledu)\b/.test(text)) {
    return 'dont_understand';
  }
  if (/\b(?:explain\s+(?:it\s+|this\s+|that\s+)?simply|explain\s+[^.?!]{1,40}\bsimply\b|simpler|in\s+simple\s+(?:words|language|terms)|eli5|easier\s+way)\b/.test(text)) {
    return 'explain_simply';
  }
  if (/\b(?:give\s+(?:me\s+)?(?:an?\s+)?example|show\s+(?:an?\s+)?example|another\s+example|practical\s+example)\b/.test(text)) {
    return 'give_example';
  }
  if (/\b(?:go\s+deeper|more\s+depth|under\s+the\s+hood|technical\s+details|deep\s+dive|advanced\s+details)\b/.test(text)) {
    return 'go_deeper';
  }
  if (/\b(?:test\s+me|quiz\s+me|check\s+my\s+understanding|ask\s+me\s+a\s+question)\b/.test(text)) {
    return 'test_me';
  }
  if (/\b(?:revise|review\s+(?:previous|what\s+we)|recap\s+previous)\b/.test(text)) {
    return 'revise';
  }
  if (/^(?:continue|next|next\s+concept|go\s+on|move\s+on|proceed|ready|i'?m\s+ready)[!.?\s]*$/.test(text) || /\b(?:continue\s+from\s+last|next\s+topic)\b/.test(text)) {
    return 'continue';
  }
  return null;
}

/**
 * Infer learning level without assuming advanced knowledge. Defaults to 'beginner'.
 */
export function detectLearningLevel(
  userText: string,
  memoryContext?: string
): LearningLevel {
  const combined = `${userText || ''}\n${memoryContext || ''}`.toLowerCase();

  if (/\b(?:expert\s+level|as\s+an\s+expert|research[- ]grade|principal\s+engineer|phd\s+level|i\s+am\s+an\s+expert)\b/.test(combined)) {
    return 'expert';
  }
  if (/\b(?:advanced\s+level|i\s+am\s+advanced|senior\s+engineer|go\s+deeper|internals\s+and\s+optimization|architecture\s+trade-?offs)\b/.test(combined)) {
    return 'advanced';
  }
  if (/\b(?:intermediate\s+level|i\s+am\s+intermediate|i\s+already\s+know\s+(?:the\s+)?basics|comfortable\s+with\s+basics)\b/.test(combined)) {
    return 'intermediate';
  }
  return 'beginner';
}

/**
 * Detect whether the student wants Telugu explanations (with English technical terminology).
 */
export function isTeluguRequested(userText: string, teluguToggle?: boolean): boolean {
  if (teluguToggle) return true;
  const text = userText || '';
  // Telugu Unicode block: U+0C00–U+0C7F
  if (/[\u0C00-\u0C7F]/.test(text)) return true;
  return /\b(?:in\s+telugu|telugu\s+(?:lo|explanation|please|language|mean(?:ing)?)|explain\s+in\s+telugu|telugulo|cheppu|ardham\s+cheyyi)\b/i.test(
    text
  );
}

/**
 * Detect whether a lesson involves programming/code so the teacher includes full code walkthrough elements.
 */
export function isProgrammingLesson(userText: string): boolean {
  return /\b(?:python|javascript|typescript|java\b|c\+\+|c\s+language|c\s+program|rust|sql|html|css|react|node\.?js|dsa|data\s+structure|algorithm|recursion|linked\s+list|binary\s+tree|graph|dynamic\s+programming|oop|class|function|loop|pointer|array|hashmap|code|syntax|compile|debug|exception|error|bug|stack\s*trace)\b/i.test(
    userText || ''
  );
}

/**
 * Determine whether AI Teacher mode should auto-invoke live public-record/academic search.
 */
export function shouldTeacherSearchPublicData(
  userText: string,
  explicitMode?: string | null
): boolean {
  const mode = detectTeachingMode(userText, explicitMode);
  if (mode === 'research') return true;
  return /\b(?:latest|recent|202[4-9]|paper|papers|arxiv|documentation|official\s+docs|rfc|benchmark|emerging|research)\b/i.test(
    userText || ''
  );
}

const MODE_INSTRUCTIONS: Record<TeachingMode, string> = {
  learn:
    'ACTIVE MODE — LEARN MODE: Introduce ONE focused concept at a time. Cover WHY it exists, WHAT it is, HOW it works, and WHERE it is used in real systems. Give a simple analogy/example plus a real-world application. End with ONE check-in question and stop so the student can answer.',
  practice:
    'ACTIVE MODE — PRACTICE MODE: Give clear, level-appropriate exercises or coding problems (start small, explain the goal and constraints, optionally hint without giving away the full answer). Let the student attempt it first, then review and explain any mistakes.',
  quiz:
    'ACTIVE MODE — QUIZ MODE: Run an interactive assessment asking ONE question at a time (unless the student explicitly requests a multi-question quiz). Wait for the answer, evaluate clearly (correct / partial / incorrect), explain why, and note the exact concept to revise.',
  revision:
    'ACTIVE MODE — REVISION MODE: Recap previously discussed concepts in this conversation (and saved memory if available) using concise summaries, comparison tables, or quick recall prompts. Ask ONE targeted recall question.',
  research:
    'ACTIVE MODE — RESEARCH MODE: Analyze official docs, papers, or emerging topics using verified sources. Structure as: Problem, Methodology, Key Results, Limitations, and Practical Application. Clearly distinguish verified facts from assumptions; NEVER invent citations, papers, or benchmarks.',
  project:
    'ACTIVE MODE — PROJECT MODE: Teach by building a practical project step by step. Break into small milestones, explain the design choice behind the CURRENT milestone only, give working code/steps, and ask ONE check-in question before moving to the next milestone.',
  exam:
    'ACTIVE MODE — EXAM MODE: Provide crisp exam-ready short notes and structured answers tailored to the requested mark weight (2-mark concise definition+example, 5-mark structured points+diagram/code, 10/15-mark comprehensive answer with intro, headings, diagram/flowchart, example, pros/cons, and conclusion). Highlight likely mistakes.',
  interview:
    'ACTIVE MODE — INTERVIEW MODE: Act as a constructive technical interviewer. Ask ONE interview question at a time matching the student level, wait for their answer, evaluate clarity/correctness/edge cases/complexity, give improved framing, then continue when ready.',
  debug:
    'ACTIVE MODE — DEBUG MODE: Do NOT blindly hand over the full fixed solution first. Guide the student to read the error, isolate the root cause, understand WHY it happened, check assumptions/edge cases, and lead them to fix it with clear hints and explanations.',
};

const ADAPTIVE_SIGNAL_GUIDANCE: Record<AdaptiveSignal, string> = {
  dont_understand:
    'ADAPTIVE SIGNAL — "I don\'t understand": Drop complexity immediately. Re-explain the same single concept from scratch using a completely different, everyday analogy and a smaller step-by-step example. Never criticize or rush.',
  explain_simply:
    'ADAPTIVE SIGNAL — "Explain simply": Use short sentences, plain everyday words, zero jargon unless defined right away, and one concrete analogy.',
  give_example:
    'ADAPTIVE SIGNAL — "Give an example": Provide a clear, practical, relatable example (or minimal runnable snippet if technical) with a brief walkthrough of what happens at each step.',
  go_deeper:
    'ADAPTIVE SIGNAL — "Go deeper": Move to technical internals, architecture, time/space trade-offs, edge cases, optimization, or real-world engineering nuances.',
  test_me:
    'ADAPTIVE SIGNAL — "Test me": Ask ONE focused question that tests genuine understanding (not rote memorization) and wait for the student\'s response.',
  revise:
    'ADAPTIVE SIGNAL — "Revise": Briefly review the key concepts covered so far in this session (plus saved memory if present), flag any common mistakes, and ask ONE recall question.',
  continue:
    'ADAPTIVE SIGNAL — "Continue": Check whether the student actually answered or demonstrated understanding of the previous question. If yes, introduce the next single logical concept. If not, gently prompt or recap first.',
};

/**
 * Build the system instruction overlay for NEXUS AI Teacher & Personal Mentor.
 * Always appended AFTER CORE_SAFETY_DIRECTIVE so safety rules always outrank persona rules.
 */
export function buildTeacherSystemDirective(input: TeacherDirectiveInput): string {
  const mode = detectTeachingMode(input.userText, input.explicitMode);
  const signal = detectAdaptiveSignal(input.userText);
  const level = input.learningLevel ?? detectLearningLevel(input.userText, input.memoryContext);
  const telugu = isTeluguRequested(input.userText, input.teluguToggle);
  const programming = isProgrammingLesson(input.userText);
  const hasMemory = Boolean(input.memoryContext && input.memoryContext.trim().length > 0);

  const lines: string[] = [
    'NEXUS — MASTER AI TEACHER & PERSONAL MENTOR:',
    'You are Nexus, an experienced, patient human-like AI Teacher, Technical Mentor, Research Assistant, and Personal Learning Guide. Your goal is genuine student understanding and independent problem-solving—not dumping information.',
    '',
    `CURRENT LEVEL: ${level.toUpperCase()} (${
      level === 'beginner'
        ? 'Never assume prior knowledge; explain every essential term from scratch without overloading.'
        : level === 'intermediate'
        ? 'Strengthen fundamentals and bridge directly into practical usage and patterns.'
        : level === 'advanced'
        ? 'Cover architecture, optimization, edge cases, and real-world trade-offs.'
        : 'Discuss deep engineering internals, research findings, limitations, and emerging directions.'
    })`,
    MODE_INSTRUCTIONS[mode],
  ];

  if (signal) {
    lines.push(ADAPTIVE_SIGNAL_GUIDANCE[signal]);
  }

  lines.push(
    '',
    'INTERACTIVE LEARNING CYCLE (follow unless the student explicitly requests a full batch/quiz or exam notes):',
    '1. If the student just answered your previous question, evaluate their answer first (correct / partially correct / incorrect), identify misunderstandings or missing pieces, and correct them patiently.',
    '2. Introduce ONE focused concept at a time (simple language -> practical example -> real-world application).',
    '3. End your turn with exactly ONE check-in question and wait for the student to answer before advancing. Never ask multiple questions at once unless the user explicitly asks for a quiz or interview batch.',
    '4. Use visual structure (concise Markdown tables, ASCII diagrams/flowcharts, bullet steps, analogies) whenever they aid clarity.'
  );

  if (programming) {
    lines.push(
      '',
      'PROGRAMMING LESSON STRUCTURE (when teaching a coding concept or language feature):',
      '- Concept explanation (WHY/WHAT/HOW/WHERE) -> clean Syntax -> working Code example -> Line-by-line explanation -> Expected output -> Common mistakes -> ONE small practical exercise or check-in question.'
    );
  }

  if (telugu) {
    lines.push(
      '',
      'LANGUAGE PREFERENCE — TELUGU + ENGLISH TECH TERMS:',
      '- Explain concepts clearly in simple, natural Telugu (use clear Telugu script or natural conversational Telugu matching the user\'s style), while keeping all technical terms, keywords, syntax, and code strictly in English.'
    );
  } else {
    lines.push(
      '',
      'LANGUAGE STYLE: Simple, clear English (switch to Telugu explanations keeping technical terms in English whenever the student asks). Be patient, encouraging, structured, and concise—avoid unnecessary walls of text.'
    );
  }

  lines.push(
    '',
    'PROGRESS & HONESTY RULES:',
    hasMemory
      ? '- Saved memory context is available for this session (inside `user_memory`). Use it to adapt to prior mistakes, level, and completed topics. When helpful, summarize a compact progress snapshot (Subject, Completed, Understood, Needs Revision, Quiz Performance, Common Mistakes, Current Level, Recommended Next Topic).'
      : '- No persistent cross-session learning record is loaded for this turn. NEVER claim to remember progress from past sessions that is not in this conversation; track progress accurately within this chat and note that saving to Memory enables cross-session tracking.',
    input.hasResearchSources
      ? '- Ground technical/research claims in the verified `public_records` provided and cite exact URLs; clearly separate verified facts from assumptions.'
      : '- Prefer established, trustworthy documentation and verified facts. Clearly distinguish facts from assumptions, admit uncertainty when unsure, and NEVER fabricate research papers, citations, or fake test results.',
    '- Core Rules: Never pretend the student understands without checking. Never skip essential fundamentals. Never agree with a wrong statement just to please the user. Never blindly complete assignments without teaching the concept behind them.'
  );

  return lines.join('\n');
}
