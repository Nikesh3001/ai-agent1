import {
  toolAllowsExternalSearch,
  type AllowedAgentTool,
} from '../frontend/utils/securityPipeline.ts';

export interface LocalCommandHints {
  windows: string;
  macos: string;
  linux: string;
}

export interface AgentCapabilityResult {
  supported: boolean;
  category?: 'local_app_launch' | 'local_os_control' | 'local_file_access';
  appName?: string;
  reason?: string;
  commands?: LocalCommandHints;
  message?: string;
}

export interface AgentPlanBudget {
  maxSteps: 1 | 2 | 3 | 4;
  planModel: 'gemini-3.5-flash-lite' | 'gemini-4-hydrogen';
  stepModel: 'gemini-3.5-flash-lite' | 'gemini-4-hydrogen';
  planThinking: 'minimal' | 'low' | 'medium';
  stepThinking: 'minimal' | 'low' | 'medium';
  allowPageReads: boolean;
  publicRecordCharCap: number;
  maxPriorChars: number;
  isSimpleGoal: boolean;
}

interface KnownDesktopApp {
  canonical: string;
  aliases: RegExp;
  commands: LocalCommandHints;
}

const KNOWN_DESKTOP_APPS: KnownDesktopApp[] = [
  {
    canonical: 'Microsoft Excel',
    aliases: /\b(?:excel|excle|exel|excell|ms\s*excel|microsoft\s*excel)\b/i,
    commands: {
      windows: 'start excel',
      macos: 'open -a "Microsoft Excel"',
      linux: 'libreoffice --calc',
    },
  },
  {
    canonical: 'Microsoft Word',
    aliases: /\b(?:ms\s*word|microsoft\s*word|winword|\bword\b)\b/i,
    commands: {
      windows: 'start winword',
      macos: 'open -a "Microsoft Word"',
      linux: 'libreoffice --writer',
    },
  },
  {
    canonical: 'Microsoft PowerPoint',
    aliases: /\b(?:powerpoint|power\s*point|powrpoint|ppt|powerpnt)\b/i,
    commands: {
      windows: 'start powerpnt',
      macos: 'open -a "Microsoft PowerPoint"',
      linux: 'libreoffice --impress',
    },
  },
  {
    canonical: 'Notepad',
    aliases: /\b(?:notepad|notpad|note\s*pad)\b/i,
    commands: {
      windows: 'start notepad',
      macos: 'open -a "TextEdit"',
      linux: 'gedit || nano',
    },
  },
  {
    canonical: 'Calculator',
    aliases: /\b(?:calculator|calulator|calculater|calc)\b/i,
    commands: {
      windows: 'start calc',
      macos: 'open -a "Calculator"',
      linux: 'gnome-calculator',
    },
  },
  {
    canonical: 'Visual Studio Code',
    aliases: /\b(?:vs\s*code|vscode|visual\s*studio\s*code)\b/i,
    commands: {
      windows: 'code',
      macos: 'open -a "Visual Studio Code"',
      linux: 'code',
    },
  },
  {
    canonical: 'Google Chrome',
    aliases: /\b(?:google\s*chrome|chrome|chrom)\b/i,
    commands: {
      windows: 'start chrome',
      macos: 'open -a "Google Chrome"',
      linux: 'google-chrome',
    },
  },
  {
    canonical: 'Microsoft Edge',
    aliases: /\b(?:ms\s*edge|microsoft\s*edge|msedge)\b/i,
    commands: {
      windows: 'start msedge',
      macos: 'open -a "Microsoft Edge"',
      linux: 'microsoft-edge',
    },
  },
  {
    canonical: 'File Explorer / Finder',
    aliases: /\b(?:file\s*explorer|windows\s*explorer|explorer|finder)\b/i,
    commands: {
      windows: 'start explorer',
      macos: 'open .',
      linux: 'xdg-open .',
    },
  },
  {
    canonical: 'Command Prompt / Terminal',
    aliases: /\b(?:cmd|command\s*prompt|powershell|terminal|iterm)\b/i,
    commands: {
      windows: 'start cmd',
      macos: 'open -a "Terminal"',
      linux: 'x-terminal-emulator || gnome-terminal',
    },
  },
  {
    canonical: 'Paint',
    aliases: /\b(?:ms\s*paint|mspaint|paint)\b/i,
    commands: {
      windows: 'start mspaint',
      macos: 'open -a "Preview"',
      linux: 'gimp',
    },
  },
  {
    canonical: 'Spotify',
    aliases: /\b(?:spotify|spotfy)\b/i,
    commands: {
      windows: 'start spotify:',
      macos: 'open -a "Spotify"',
      linux: 'spotify',
    },
  },
  {
    canonical: 'Task Manager',
    aliases: /\b(?:task\s*manager|taskmgr|activity\s*monitor)\b/i,
    commands: {
      windows: 'start taskmgr',
      macos: 'open -a "Activity Monitor"',
      linux: 'gnome-system-monitor || htop',
    },
  },
  {
    canonical: 'System Settings / Control Panel',
    aliases: /\b(?:control\s*panel|settings\s*app|system\s*settings)\b/i,
    commands: {
      windows: 'start ms-settings:',
      macos: 'open -a "System Settings"',
      linux: 'gnome-control-center',
    },
  },
];

// Requests asking *how* to do something or asking for code/guides should NOT be blocked as unsupported actions
const HOW_TO_OR_DEV_INTENT_RE =
  /\b(?:how\s+(?:do\s+i|to|can\s+i)|explain|write\s+(?:a|an|some)\s+(?:script|code|python|macro|vba|command|guide|tutorial|function)|python|pandas|openpyxl|javascript|typescript|automate|read\s+an?\s+excel|parse\s+excel|compare|benchmark|research|design|audit|architecture|what\s+is|why\s+does|difference\s+between|formula|pivot\s+table|vlookup|xlookup)\b/i;

const LAUNCH_VERB_RE =
  /(?:^|\b)(?:please\s+|bro\s+|man\s+|hey\s+|nexus\s+|can\s+you\s+|could\s+you\s+|just\s+|now\s+)*(?:open|opne|opn|launch|start|run|execute|boot|fire\s+up)\s+(?:up\s+|the\s+|my\s+|app\s+|application\s+)*(?<target>[a-z0-9._\-\s]{2,40})/i;

const LOCAL_OS_CONTROL_RE =
  /\b(?:shut\s*down|power\s*off|restart|reboot|log\s*off|lock\s+(?:my\s+)?(?:pc|laptop|computer|screen|mac)|sleep\s+(?:my\s+)?(?:pc|laptop|computer|mac)|turn\s+(?:on|off)\s+(?:my\s+)?(?:wifi|wi-fi|bluetooth|hotspot|airplane\s+mode|flashlight)|(?:increase|decrease|mute|unmute|set)\s+(?:my\s+)?(?:volume|brightness)|take\s+a\s+screenshot\s+of\s+my\s+(?:desktop|screen)|empty\s+(?:my\s+)?recycle\s+bin)\b/i;

const LOCAL_FILE_ACTION_RE =
  /\b(?:open|delete|move|rename|copy)\s+(?:the\s+|my\s+)?(?:file|folder|directory|pdf|document|video|photo)\s+(?:at|in|from|on)\s+(?:[a-z]:\\|~\/|\/(?:users|home|desktop|downloads|documents)\b|my\s+(?:desktop|downloads|documents|c\s*drive|computer|laptop|pc))/i;

/**
 * Instant, zero-token preflight check for actions a cloud/browser web app cannot execute
 * on the user's local device (e.g., launching Excel, shutting down PC, deleting C:\ files).
 */
export function classifyAgentCapability(rawGoal: string): AgentCapabilityResult {
  const goal = (rawGoal || '').trim();
  if (!goal) return { supported: true };

  // Never intercept educational, coding, or "how do I..." queries
  if (HOW_TO_OR_DEV_INTENT_RE.test(goal)) {
    return { supported: true };
  }

  // 1. Direct desktop app launch requests (including common typos like "excle")
  const match = goal.match(LAUNCH_VERB_RE);
  if (match && match.groups?.target && goal.length <= 120) {
    const target = match.groups.target.trim();
    const matchedApp = KNOWN_DESKTOP_APPS.find((app) => app.aliases.test(target));
    if (matchedApp) {
      return {
        supported: false,
        category: 'local_app_launch',
        appName: matchedApp.canonical,
        reason: `NEXUS runs in your web browser and cloud server, so it cannot directly launch ${matchedApp.canonical} on your computer.`,
        commands: matchedApp.commands,
        message:
          `I **cannot open ${matchedApp.canonical}** automatically because NEXUS runs in a web browser/cloud environment and does not have permission to launch apps on your computer.\n\n` +
          `Use one of these commands on your device instead:\n\n` +
          `- **Windows (CMD / PowerShell):** \`${matchedApp.commands.windows}\`\n` +
          `- **macOS (Terminal):** \`${matchedApp.commands.macos}\`\n` +
          `- **Linux:** \`${matchedApp.commands.linux}\`\n\n` +
          `*(Or press **Win + S** on Windows / **Cmd + Space** on macOS and type **${matchedApp.canonical}**.)*`,
      };
    }
  }

  // 2. Local OS hardware/power controls
  if (LOCAL_OS_CONTROL_RE.test(goal) && goal.length <= 140) {
    return {
      supported: false,
      category: 'local_os_control',
      reason: 'NEXUS runs in your web browser and cannot control local OS settings, power state, or hardware.',
      message:
        'I **cannot execute local system controls** (power, lock, Wi-Fi, Bluetooth, volume, brightness, or desktop screenshots) because NEXUS runs in a web browser/cloud environment with no access to your device operating system.',
    };
  }

  // 3. Direct local filesystem manipulation
  if (LOCAL_FILE_ACTION_RE.test(goal) && goal.length <= 180) {
    return {
      supported: false,
      category: 'local_file_access',
      reason: 'NEXUS cannot directly open, move, or delete files on your computer filesystem.',
      message:
        'I **cannot directly access or modify files on your computer**. To analyze a file, attach/upload it in Chat instead.',
    };
  }

  return { supported: true };
}

/**
 * Determine if a goal is small/focused enough for a fast 1-2 step plan on the lightweight model.
 */
export function isSimpleAgentGoal(goal: string): boolean {
  const text = (goal || '').trim();
  const wordCount = text.split(/\s+/).filter(Boolean).length;
  const hasDeepComplexity =
    /\b(?:audit|architect(?:ure|ural)?|comprehensive|multi[- ]step|benchmark|end[- ]to[- ]end|roadmap|deep\s+research|compare\s+.+\s+vs|system\s+design|full[- ]stack|migration\s+plan|security\s+review)\b/i.test(
      text
    );
  return wordCount <= 16 && !hasDeepComplexity;
}

/**
 * Compute dynamic model, step-count, thinking, and context budgets per goal
 * so Agent Mode runs fast (seconds, not 20-40s) and uses a fraction of the tokens.
 */
export function resolveAgentPlanBudget(goal: string): AgentPlanBudget {
  const text = (goal || '').trim();
  const simple = isSimpleAgentGoal(text);
  const needsDeepResearch =
    /\b(?:deep\s+research|literature\s+review|systematic\s+review|compare\s+.+\s+vs|audit|architect(?:ure|ural)?|security\s+review|benchmark)\b/i.test(
      text
    );

  if (simple) {
    return {
      maxSteps: 2,
      planModel: 'gemini-3.5-flash-lite',
      stepModel: 'gemini-3.5-flash-lite',
      planThinking: 'minimal',
      stepThinking: 'low',
      allowPageReads: false,
      publicRecordCharCap: 2400,
      maxPriorChars: 1400,
      isSimpleGoal: true,
    };
  }

  if (needsDeepResearch) {
    return {
      maxSteps: 3,
      planModel: 'gemini-3.5-flash-lite',
      stepModel: 'gemini-4-hydrogen',
      planThinking: 'low',
      stepThinking: 'medium',
      allowPageReads: true,
      publicRecordCharCap: 4200,
      maxPriorChars: 2800,
      isSimpleGoal: false,
    };
  }

  return {
    maxSteps: 3,
    planModel: 'gemini-3.5-flash-lite',
    stepModel: 'gemini-3.5-flash-lite',
    planThinking: 'low',
    stepThinking: 'low',
    allowPageReads: false,
    publicRecordCharCap: 3000,
    maxPriorChars: 2200,
    isSimpleGoal: false,
  };
}

/**
 * Tighter search trigger for Agent Mode steps:
 * - Still strictly enforces the security allowlist (`toolAllowsExternalSearch`).
 * - Always searches for Web Search / Deep Research.
 * - For Verification, only searches when the step/goal actually asks to verify live/external facts.
 */
export function shouldAgentStepSearch(
  allowedTool: AllowedAgentTool,
  goal: string,
  stepTitle: string
): boolean {
  if (!toolAllowsExternalSearch(allowedTool)) return false;
  if (allowedTool === 'Web Search' || allowedTool === 'Deep Research') {
    return true;
  }
  // allowedTool === 'Verification': avoid pointless web scrapes for code/local/math verification
  const combined = `${goal} ${stepTitle}`;
  return /\b(?:cite|citation|source|sources|latest|recent|current|202[4-9]|news|law|regulation|sec\s+filing|paper|benchmark|statistics|official\s+docs|https?:\/\/)\b/i.test(
    combined
  );
}

/**
 * Strip redundant trailing Verification boilerplate and cap cumulative prior step context
 * so token usage stays linear instead of exploding quadratically across steps.
 */
export function compactPriorStepOutputs(
  priorOutputs: Array<{ title: string; output: string }>,
  maxTotalChars = 2400,
  maxSteps = 3
): Array<{ title: string; output: string }> {
  const recent = priorOutputs.slice(-maxSteps);
  if (recent.length === 0 || maxTotalChars <= 0) return [];

  const perStepBudget = Math.max(300, Math.floor(maxTotalChars / recent.length));
  const compacted: Array<{ title: string; output: string }> = [];
  let used = 0;

  for (const item of recent) {
    const remaining = maxTotalChars - used;
    if (remaining <= 120) break;

    const cleanTitle = String(item.title || '').trim().slice(0, 100);
    // Drop trailing "---\n**Verification**..." blocks to stop repeating boilerplate across steps
    let body = String(item.output || '')
      .replace(/\n---\s*\n+\*{0,2}Verification\*{0,2}[\s\S]*$/i, '')
      .replace(/\n#{1,3}\s*Verification\b[\s\S]*$/i, '')
      .replace(/\n{3,}/g, '\n\n')
      .trim();

    const limit = Math.min(perStepBudget, remaining);
    if (body.length > limit) {
      body = `${body.slice(0, Math.max(80, limit - 1)).trim()}…`;
    }

    if (cleanTitle && body) {
      compacted.push({ title: cleanTitle, output: body });
      used += cleanTitle.length + body.length;
    }
  }

  return compacted;
}
