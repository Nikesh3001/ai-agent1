# NEXUS AI

An intelligent multimodal AI workspace for reasoning, research, code synthesis, document analysis, voice interaction, and human-approved agent workflows.

---

## Key Features

- **Streaming Multimodal Chat** — Real-time Server-Sent Events (SSE) responses across six capability profiles (`fast`, `balanced`, `reasoning`, `coding`, `creative`, `research`) with text, raster image, PDF, and audio attachments.
- **Agent Mode** — Multi-step task planning and step-by-step execution with human approval and server-validated tool calls.
- **Hybrid Memory & RAG** — Priority-weighted semantic vector search (`gemini-embedding-2` + cosine similarity) with duplicate detection and pre-storage injection screening.
- **Projects & Library** — Isolated workspaces with custom instructions, saved prompts/artifacts, and attachment previews.
- **Voice & Audio** — Browser voice typing (Web Speech API), standalone audio recording (MediaRecorder with playback, pause/resume, and discard), and a Voice Mode modal.
- **Authentication & Cloud Sync** — Firebase Authentication (Email/Password with email verification and password reset, plus Google and GitHub OAuth) with owner-scoped Firestore cloud sync and clean per-account data isolation.
- **Per-User Token Management** — Automatic, server-authoritative token allowance tracking per authenticated user with real provider usage accounting, daily/monthly limits, atomic reservations, idempotency protection, and live usage visibility.
- **Defense-in-Depth Security** — Multi-layer prompt-injection defense, secret redaction, RS256 ID token verification, SSRF protection, file magic-byte verification, rate limiting, CSRF protection, and sandboxed previews.

---

## System Architecture

```text
┌──────────────────────────────────────────────────────────────────────┐
│                     Frontend — React 19 + Vite 8                     │
│  Chat · Agent Mode · Memory · Projects · Library · Voice · Settings  │
│  Firebase Client SDK (Auth + Owner-Scoped Firestore Sync)            │
└───────────────────────────────┬──────────────────────────────────────┘
                                │ HTTPS + Bearer Firebase ID Token
                                ▼
┌──────────────────────────────────────────────────────────────────────┐
│                 Backend API Proxy — Express 4 (server.ts)            │
│  • Security headers (CSP, HSTS, COOP) & same-origin CSRF checks      │
│  • RS256 Firebase ID token verification (Google x509 public certs)   │
│  • Per-route body size limits, rate limiters & concurrency guards    │
│  • Multi-layer input screening, XML data boundaries & output audit   │
└───────┬──────────────────────────┬──────────────────────────┬────────┘
        │                          │                          │
        ▼                          ▼                          ▼
┌───────────────────┐   ┌───────────────────────┐   ┌──────────────────┐
│  Google GenAI     │   │  TokenManager         │   │  Safe Tools      │
│  Interactions API │   │  (server/tokenManager)│   │  • AST Math Eval │
│  • gemini-4-      │   │  • Per-user mutex     │   │  • Web Search    │
│    hydrogen       │   │  • Reserve / Settle / │   │  • SSRF-guarded  │
│  • gemini-3.5-    │   │    Release lifecycle  │   │    URL context   │
│    flash-lite     │   │  • Request-ID         │   └──────────────────┘
│  • gemini-        │   │    idempotency        │
│    embedding-2    │   │  • Atomic JSON ledger │
└───────────────────┘   └───────────────────────┘
```

### Data & Storage Architecture

- **Firebase Authentication** handles Email/Password, Google OAuth, and GitHub OAuth sign-in, email verification, and password resets.
- **Cloud Firestore** stores owner-isolated user profiles, conversations, messages, memories (with embeddings), projects, and feedback under `/users/{userId}/...`. Strict `firestore.rules` enforce verified-owner isolation with a global catch-all deny.
- **Admin User Directory** (`/user_directory/{userId}`) stores non-secret account metadata only (never plaintext passwords) and is readable only by verified admins.
- **Authoritative Token Ledger** (`server/tokenManager.ts`) persists per-user usage balances, active reservations, and recent transactions on the server using atomic write-and-rename persistence (`.data/token-ledger.json`). Firestore `/users/{userId}/usage` and `/users/{userId}/usage_events` rules are locked read-only (`allow create, update, delete: if false`) so clients can never tamper with balances.

---

## Technologies Used

### Frontend
| Technology | Version / Spec | Purpose |
| --- | --- | --- |
| React | `19.0.1` | UI component architecture and hooks |
| TypeScript | `7.0.2` | End-to-end static typing |
| Vite | `8.3.0` | Dev bundling and production builds |
| Tailwind CSS | `4.3.3` (`@tailwindcss/vite`) | Utility-first styling and design system |
| Firebase JS SDK | `13.5.1` | Client authentication and Cloud Firestore sync |
| Web Speech API / MediaRecorder | Browser APIs | Voice typing and standalone audio recording |

### Backend & AI
| Technology | Version / Spec | Purpose |
| --- | --- | --- |
| Node.js | `>= 22` (ESM) | Server runtime with native TypeScript execution |
| Express | `4.21.2` | API proxy, SSE streaming, middleware, static hosting |
| `@google/genai` | `2.4.0` | Google GenAI Interactions API & embeddings |
| `dotenv` | `17.2.3` | Server environment configuration |
| `tsx` | `4.21.0` | Dev server runner and Node test execution |

### AI Models
| Model | Role |
| --- | --- |
| `gemini-4-hydrogen` | Reasoning, coding, research, verification, and Agent Mode planning/steps |
| `gemini-3.5-flash-lite` | Fast/balanced chat turns and automatic conversation titling |
| `gemini-embedding-2` | Semantic memory vector embeddings for hybrid RAG retrieval |

### Testing & Verification
| Tool | Purpose |
| --- | --- |
| `node:test` (via `tsx --test`) | Unit tests for security pipeline, auth/media validation, voice pipeline, and token management |
| TypeScript Compiler (`tsc --noEmit`) | Static type checking (`npm run lint`) |

---

## Automatic User Token Management

Every existing and newly registered Firebase user automatically receives an independent token account (defaulting to `0` used) on their first authenticated request or sign-in:

1. **Pre-flight Check & Reserve** — Before calling the AI provider, the backend acquires a per-user async mutex, rejects duplicate `requestId` replays (`409 DUPLICATE_REQUEST`), checks daily and monthly remaining allowances (`429 TOKEN_LIMIT_EXCEEDED`), and atomically reserves an estimated budget.
2. **Provider Usage Extraction** — Actual usage metadata (`total_input_tokens`, `total_output_tokens`, `total_thought_tokens`, `total_tool_use_tokens`, `total_cached_tokens`, `total_tokens`) is extracted directly from Gemini Interactions API responses and aggregated across multi-round tool calls.
3. **Settle or Release** — Completed requests settle exact provider-reported counts (explicitly labeling fallback estimates as `estimated` if a stream is interrupted before metadata arrives). Failed or pre-LLM blocked requests release the reservation and deduct `0` tokens.
4. **Automatic Resets** — Daily counters reset at `00:00 UTC` each day; monthly counters reset at `00:00 UTC` on the 1st of each month.
5. **UI Visibility** — Displays a compact remaining-tokens meter in the sidebar, a subtle per-message token readout in chat, warning/limit banners when approaching or reaching limits, and full allowance metrics plus recent transaction history in **Settings → Usage**.

> **Note:** On single-instance deployments without an external SQL/IAM-backed server database, the authoritative token ledger is stored on the server filesystem (`.data/token-ledger.json`). It persists across restarts on the same host; for multi-instance or ephemeral-disk deployments, swap the persistence layer for a managed database.

---

## Security Architecture

- **Credential Isolation** — `GEMINI_API_KEY` stays strictly server-side; the browser communicates only through `/api/*` proxy routes.
- **Authentication & Authorization** — Server verifies Firebase ID tokens via `RS256` against cached Google x509 public keys. `GET /api/usage` always requires a verified user token and ignores client-supplied user IDs; mutating methods on `/api/usage*` return `405 Method Not Allowed`.
- **Prompt-Injection Defense** — Unicode NFKC normalization, zero-width character stripping, Base64/hex payload decoding, direct/indirect injection classification, defensive-research disambiguation, and nonce-tagged XML `trust="untrusted_data"` boundaries.
- **Input, Upload & Output Hardening** — Allowlisted MIME types plus binary magic-byte validation (SVG binary uploads blocked), secret/PII redaction across conversation turns, rolling-buffer streaming output auditing, safe markdown URI scheme filtering, and opaque-origin sandboxed iframe code previews.
- **Network & Abuse Protections** — CSP, HSTS, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, same-origin CSRF checks, per-route body size limits, sliding-window rate limiters, AI concurrency guards, and SSRF IP checks (private, loopback, IPv6-mapped, and octal IP blocking).

---

## API Endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/api/health` | Service health and configuration status |
| `GET` | `/api/usage` | Authenticated user's authoritative token usage snapshot & history (read-only) |
| `POST` | `/api/chat` | Streaming (SSE) or unary multimodal AI chat with tool calling and token accounting |
| `POST` | `/api/verify` | Secondary response verification pass |
| `POST` | `/api/agent/plan` | Generates a structured multi-step Agent Mode plan |
| `POST` | `/api/agent/step` | Executes an approved Agent Mode step |
| `POST` | `/api/title` | Auto-generates concise conversation titles |
| `POST` | `/api/memory/embed` | Computes semantic embeddings for memory entries |
| `POST` | `/api/tools/calculate` | Safe AST-based math evaluation and unit conversion |

*All non-`GET` requests to `/api/usage` and `/api/usage/*` return `405 Method Not Allowed`.*

---

## Project Structure

```text
├── server.ts                       # Express API proxy, AI orchestration, SSE streaming
├── server/
│   ├── security.ts                 # Firebase RS256 verification, auth context, timeouts, log scrubbing
│   ├── tokenManager.ts             # Per-user token ledger, mutex, idempotency, usage extraction
│   └── tokenManager.test.ts        # Token manager unit tests
├── src/
│   ├── App.tsx                     # Root workspace state, auth lifecycle, chat & usage integration
│   ├── types.ts                    # Shared TypeScript interfaces
│   ├── lib/firebase.ts             # Firebase client SDK initialization
│   ├── components/
│   │   ├── LoginPage.tsx           # Email/Password, Google & GitHub authentication UI
│   │   ├── Sidebar.tsx             # Navigation, conversations list, compact token meter
│   │   ├── ChatMessageList.tsx     # Message stream with per-message token readout
│   │   ├── Composer.tsx            # Multimodal input, attachments, voice typing & recording
│   │   ├── AgentModeView.tsx       # Human-approved multi-step agent workflow
│   │   ├── MemoryView.tsx          # Memory management and semantic search
│   │   ├── ProjectsView.tsx        # Project workspaces and custom instructions
│   │   ├── LibraryView.tsx         # Saved workspace items
│   │   ├── SettingsView.tsx        # Preferences and Usage allowance dashboard
│   │   ├── VoiceModeModal.tsx      # Interactive voice mode modal
│   │   ├── MarkdownRenderer.tsx    # Safe markdown/code rendering & sandboxed preview
│   │   └── ...
│   └── utils/
│       ├── firestoreSync.ts        # Owner-scoped Cloud Firestore persistence
│       ├── memoryEngine.ts         # Hybrid priority + cosine similarity retrieval
│       ├── securityPipeline.ts     # Prompt-injection screening, XML boundaries, output audit
│       ├── security.ts             # MIME/magic-byte checks, URL/SSRF guards, SVG sanitizer
│       ├── mathEvaluator.ts        # Safe AST math evaluator
│       ├── voiceTyping.ts          # Web Speech API wrapper
│       ├── audioRecorder.ts        # MediaRecorder wrapper
│       └── *.test.ts               # Unit test suites
├── firestore.rules                 # Strict owner-only Firestore security rules
├── firebase-blueprint.json         # Firestore collection & schema definitions
├── .env.example                    # Required and optional environment variables
├── package.json                    # Dependencies and scripts
└── vite.config.ts                  # Vite configuration
```

---

## Environment Variables

Copy `.env.example` to `.env` and configure the following variables (never commit real secrets):

| Variable | Default | Description |
| --- | --- | --- |
| `GEMINI_API_KEY` | — | **Required.** Server-side Google Gemini API key |
| `APP_URL` | — | Public deployment URL for origin/callback checks |
| `REQUIRE_AUTH` | `false` | Set to `true` to enforce verified Firebase ID tokens on all `/api/*` routes |
| `TOKEN_MONTHLY_ALLOWANCE` | `100000` | Per-user monthly token allowance |
| `TOKEN_DAILY_LIMIT` | `25000` | Per-user daily token limit |
| `TOKEN_WARNING_THRESHOLD_PCT` | `80` | Percentage threshold to display usage warning banners |

---

## Development, Build & Testing

```bash
# Install dependencies
npm install

# Start development server (Express + Vite middleware on port 3000)
npm run dev

# Type-check codebase
npm run lint

# Run unit tests
npx tsx --test src/utils/*.test.ts server/*.test.ts

# Build frontend bundle for production
npm run build

# Start production server
npm start
```
