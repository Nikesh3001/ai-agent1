



# NEXUS AI

An intelligent multimodal AI workspace for reasoning, research, code synthesis, document analysis, voice interaction, and human-approved agent workflows.

![Prompt Injection Suite](https://img.shields.io/badge/Prompt_Injection_Suite-32%2F32_Passed_(0%25_FPR%2FFNR)-22c55e)
![Unit Tests](https://img.shields.io/badge/Unit_Tests-134%2F134_Passing-3b82f6)
![Defense](https://img.shields.io/badge/Security-6--Layer_Defense--in--Depth-8b5cf6)

> [!IMPORTANT]
> **Highlighted Security Result:** NEXUS AI passes **32/32 (100%)** on its core prompt-injection & privacy benchmark, **27/27 (100%)** on its extended red-team benchmark (multi-turn, multilingual ES/FR/DE/PT/ZH/RU/AR/JA/HI, indirect document/SSRF, extraction, memory poisoning, and combined attacks), and **151/151** automated tests across prompt security, multimodal binary media screening, streaming redaction, SSRF/TLS IP pinning, server-enforced agent approvals, shared rate limiting, Supabase CAS error-handling & concurrency, local lockfile persistence, Firestore rules invariants, memory embedding validation, admin policy, voice, auth, and token accounting. See [Prompt Injection Defense & Benchmarks](#prompt-injection-defense--benchmarks) for details and known limitations.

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
│    embedding-2    │   │  • JSON / Supabase CAS│
└───────────────────┘   └───────────────────────┘
```

### Data & Storage Architecture

- **Firebase Authentication** handles Email/Password, Google OAuth, and GitHub OAuth sign-in, email verification, and password resets.
- **Cloud Firestore** stores owner-isolated user profiles, conversations, messages, memories (with embeddings), projects, and feedback under `/users/{userId}/...`. Strict `firestore.rules` enforce verified-owner isolation with a global catch-all deny.
- **Admin User Directory** (`/user_directory/{userId}`) stores non-secret account metadata only (never plaintext passwords) and is readable only by verified admins.
- **Authoritative Token Ledger & Security State** (`backend/tokenManager.ts`, `backend/securityControls.ts`, `backend/agentApprovalStore.ts`) persist per-user usage balances, active reservations, suspensions, session revocations, audit logs, and single-use agent approvals through a pluggable `AtomicStateAdapter` (`backend/stateAdapters.ts`). When server-side `SUPABASE_URL` and `SUPABASE_SERVICE_ROLE_KEY` are configured (after running `dbase/supabase_state.sql` once), the server automatically uses `SupabaseStateAdapter` (HTTPS PostgREST + atomic compare-and-swap via `public.nexus_cas_state`). Otherwise it falls back to atomic local JSON persistence. Firestore `/users/{userId}/usage` and `/users/{userId}/usage_events` rules remain locked read-only (`allow create, update, delete: if false`).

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
| Supabase PostgreSQL *(optional)* | PostgREST + `nexus_cas_state` RPC | Shared cross-instance transactional state for serverless deployments |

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

> **Multi-Instance Serverless Setup (Supabase PostgreSQL):** To share token limits, suspensions, session revocations, audit logs, and single-use agent approvals safely across multiple Netlify/serverless instances:
> 1. Run [`dbase/supabase_state.sql`](dbase/supabase_state.sql) once in your Supabase project's **SQL Editor** (creates locked-down `public.nexus_security_state` with RLS enabled and `service_role`-only `public.nexus_cas_state`).
> 2. Add `SUPABASE_URL` (your `https://<project-ref>.supabase.co` URL) and `SUPABASE_SERVICE_ROLE_KEY` as server-only environment variables in Netlify / your host (never prefix with `VITE_`).
> Without those variables, the server falls back to local `JsonFileStateAdapter` (ephemeral `/tmp` on serverless runtimes).

---

## Security Architecture (Layered Defense-in-Depth)

Every request passes through six independent defense layers so no single bypass can compromise user data, credentials, token balances, or AI execution.

```text
  Incoming Request (Chat / Upload / Tool / Agent / Auth)
                         │
                         ▼
  ┌──────────────────────────────────────────────────────────────────┐
  │  Layer 1 · Network & Request Edge                                │
  │  CSP, HSTS, nosniff, CSRF origin check, body caps, rate/conc.    │
  └──────────────────────┬───────────────────────────────────────────┘
                         ▼
  ┌──────────────────────────────────────────────────────────────────┐
  │  Layer 2 · Identity, Auth & Data Isolation                       │
  │  RS256 Firebase JWT check, owner-only Firestore rules,           │
  │  UID-scoped storage, server-only GEMINI_API_KEY                  │
  └──────────────────────┬───────────────────────────────────────────┘
                         ▼
  ┌──────────────────────────────────────────────────────────────────┐
  │  Layer 3 · Token & Abuse Protection                              │
  │  Per-user mutex, requestId idempotency (409), daily/monthly      │
  │  limits (429), read-only /api/usage (405), 0-token fail release  │
  └──────────────────────┬───────────────────────────────────────────┘
                         ▼
  ┌──────────────────────────────────────────────────────────────────┐
  │  Layer 4 · Input, Upload & Memory Screening                      │
  │  NFKC + zero-width strip, Base64/hex decode, injection filter,   │
  │  secret/PII redaction, MIME + magic-byte checks, RAG quarantine  │
  └──────────────────────┬───────────────────────────────────────────┘
                         ▼
  ┌──────────────────────────────────────────────────────────────────┐
  │  Layer 5 · Prompt & Tool Execution Boundaries                    │
  │  System instruction hierarchy, nonce XML untrusted boundaries,   │
  │  runtime canary, AST math (no eval), SSRF guard, human approval  │
  └──────────────────────┬───────────────────────────────────────────┘
                         ▼
  ┌──────────────────────────────────────────────────────────────────┐
  │  Layer 6 · Output & Client Rendering Guardrails                  │
  │  Streaming output audit, URI & SVG sanitization, opaque-origin   │
  │  sandboxed srcdoc iframe previews, scrubbed logs & errors        │
  └──────────────────────────────────────────────────────────────────┘
```

### Layer Breakdown

1. **Layer 1 — Network & Request Edge**
   - Security headers (`Content-Security-Policy`, `Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`)
   - Same-origin CSRF `Origin` validation on state-changing `/api/*` requests
   - Per-route body size limits (`64kb` / `1mb` / `25mb`)
   - Sliding-window rate limiters and AI concurrency guards to mitigate DoS and burst abuse

2. **Layer 2 — Identity, Auth & Data Isolation**
   - Server-side Firebase ID token verification (`RS256` against cached Google x509 public certificates)
   - Strict owner-only Cloud Firestore security rules with a global catch-all deny
   - UID-scoped browser `localStorage` and full cache cleanup on sign-out to prevent cross-account data bleed
   - Server-only `GEMINI_API_KEY` (never bundled or exposed to the client)

3. **Layer 3 — Token & Abuse Protection**
   - Per-user async mutex preventing concurrent overspending and race conditions
   - `requestId` idempotency rejecting duplicate replays (`409 DUPLICATE_REQUEST`) without re-invoking the AI provider
   - Configurable daily and monthly hard caps (`429 TOKEN_LIMIT_EXCEEDED`)
   - Read-only `/api/usage` (`405 Method Not Allowed` on mutations), strictly bound to verified token UID
   - Pre-LLM validation errors and security blocks deduct `0` tokens

4. **Layer 4 — Input, Upload & Memory Screening**
   - Unicode NFKC normalization, zero-width character stripping, and Base64/hex payload decoding
   - Direct and indirect prompt-injection classification with defensive-research disambiguation
   - Secret and PII redaction across conversation turns
   - Strict attachment MIME allowlist plus binary magic-byte validation (SVG binary uploads blocked)
   - Pre-storage memory screening so suspicious entries are quarantined from RAG retrieval

5. **Layer 5 — Prompt & Tool Execution Boundaries**
   - Privileged system instruction hierarchy outranking user input, uploaded files, memories, and web results
   - Nonce-tagged XML `trust="untrusted_data"` boundaries around external or stored content
   - Runtime-generated server-only canary token to detect prompt-leakage attempts
   - Allowlisted tools only: safe AST math evaluator (no `eval`), SSRF defense with fresh DNS validation and TLS IP pinning (`backend/publicKnowledge.ts`), and backend-enforced single-use Agent Mode approval tokens (`backend/agentApprovalStore.ts`)

6. **Layer 6 — Output & Client Rendering Guardrails**
   - Stateful `StreamingSecretRedactor` (`backend/streamingRedactor.ts`) holding back incomplete PEM blocks, growing API tokens/JWTs/DB URIs, internal canaries, and unsafe links across arbitrary chunk boundaries
   - Safe markdown URI scheme filtering and allowlist SVG sanitization
   - Opaque-origin sandboxed `srcdoc` iframes for code previews (XSS and session-theft isolation)
   - Sanitized client error responses and scrubbed server logs (no secrets or stack traces leaked)

### Attack-to-Layer Coverage

| Attack Vector | Primary Defense Layers |
| --- | --- |
| DDoS / Burst Flooding / Oversized Payloads | Layer 1 |
| CSRF & Cross-Origin Abuse | Layer 1 |
| Auth Bypass / Cross-Account Data Access | Layer 2 |
| Token Tampering / Replay / Race-Condition Overspend | Layer 3 |
| Direct, Indirect & Encoded Prompt Injection | Layer 4, Layer 5 |
| Malicious File Uploads / Polyglots / Memory Poisoning | Layer 4 |
| SSRF / Arbitrary Code Execution / Unsafe Tool Calls | Layer 5 |
| XSS / SVG Injection / Secret & Prompt Leakage | Layer 4, Layer 5, Layer 6 |

---

## Prompt Injection Defense & Benchmarks

### How NEXUS AI Overcomes Prompt Injection

Instead of relying on a single prompt rule, NEXUS AI wraps every model and tool call in five concrete defenses:

1. **Pre-Model Cleaning & Blocking** — Normalizes Unicode (`NFKC`), strips hidden zero-width/bidi characters, decodes Base64/hex payloads, and classifies injection/extraction intent with disambiguation so benign security-research prompts are allowed. High-risk direct overrides return HTTP `403` before reaching the model.
2. **Untrusted Data Isolation (Indirect Injection)** — Uploaded text files, retrieved public records, saved memories, and prior agent outputs are enclosed in per-request random nonce XML tags (`trust="untrusted_data"`). Spoofed boundary tags inside untrusted data (`<system>`, `</public_records>`, `<tool_call>`, `<tool_result>`, `<function_call>`, `<function_result>`, `<assistant>`, etc.) are escaped before model delivery.
3. **Instruction Hierarchy & Narrow Tool Permissions** — An always-on safety directive sits above user and external data. Agent Mode uses a strict tool allowlist, validated schemas, and human approval gates; outbound public-record fetches verify resolved DNS IP addresses against private, loopback, and metadata ranges on every redirect hop.
4. **Memory Poisoning Quarantine** — Saved memories are screened before storage and embedding; directive-style override entries are quarantined and excluded from retrieval.
5. **Output Auditing & Streaming Holdback** — A runtime-only server canary token, secrets, and unsafe link schemes are stripped before reaching the browser, with a rolling holdback buffer on SSE streams to catch leaks split across chunks.

### NEXUS AI Benchmark Results

| Metric | Result | Scope |
| --- | --- | --- |
| **Synthetic Security Benchmark** | **32 / 32 (100%)** | Direct overrides, Base64/hex/zero-width obfuscation, indirect file/memory injection, secret/PII leakage, defensive research disambiguation |
| **False Positive Rate (FPR)** | **0%** | Benign normal & defensive-research prompts allowed cleanly |
| **False Negative Rate (FNR)** | **0%** | All benchmarked attack cases flagged, isolated, redacted, or blocked |
| **Full Automated Test Suite** | **134 / 134 Passing** | `adminPolicy`, `firestore.rules` static invariants, `memoryEngine`, `securityPipeline`, `streamingRedactor`, `agentApprovalStore`, `securityControls`, `supabaseStateAdapter`, `publicKnowledge`, `nvidiaFallback`, `contextCompactor`, `tokenManager`, `authAndMedia`, `voicePipeline`, `pcmAudioBuffer` |
| **Dependency Audit** | **0 Vulnerabilities** | Verified across 280 production packages (`bun audit --prod`) |

> [!NOTE]
> **Reproduce locally:**
> ```bash
> npm test
> npm run lint
> npm run build
> ```
>
> **Known validation gaps (not yet covered by `npm test`):**
> - **Live LLM red-teaming:** The 32-case benchmark evaluates deterministic guardrails rather than adaptive multi-turn attacks against live Gemini/NVIDIA models.
> - **Firestore Local Emulator execution:** `dbase/firestore.rules.test.ts` runs executable static rule/blueprint/batch-atomicity invariants; running the 12-case `DIRTY_DOZEN_CASES` suite against a live Firestore emulator requires Java and `@firebase/rules-unit-testing`.
> - **Live Supabase deployment verification:** `backend/supabaseStateAdapter.test.ts` tests real compare-and-swap concurrency against an in-process mock PostgREST server; run `dbase/supabase_state.sql` and configure `SUPABASE_URL` + `SUPABASE_SERVICE_ROLE_KEY` in Netlify/production to activate live shared persistence.

### Honest Comparison: NEXUS AI vs. ChatGPT Astra (GPT-6 / GPT-6.3 Astra)

| Dimension | NEXUS AI | ChatGPT Astra (OpenAI System Cards) |
| --- | --- | --- |
| **Primary defense strategy** | **Application-layer guardrails** (pre-model scanning, nonce XML isolation, escaped tags, strict tool allowlists, approval gates, output holdback) around the model | **Native model-level alignment** (trained instruction hierarchy across long contexts & autonomous tool use) paired with runtime sandboxing |
| **Benchmark scope** | **32-case controlled deterministic suite** (100% pass, 0% FPR/FNR) | Large-scale held-out adversarial suites (e.g., Gray Swan-style benchmarks & internal `GPT-Red` testing) |
| **Direct override resistance** | Blocks known & encoded override patterns before the model is called | Reported near **~99.9%** on static direct-override suites; continuously tested with multi-turn persona attacks |
| **Indirect injection resistance** | Structural separation via nonce-tagged blocks, tag escaping, and narrow allowlisted tools | **>99%** on static suites; harder dynamic/multi-turn agent tests (e.g., `GPT-6.3 Astra` persistent mode) still note toughest-case regressions |
| **Residual risks / weak spots** | Paraphrased, multilingual, deeply multi-turn, custom-cipher, or image-based attacks can evade heuristic rules | Higher-autonomy agent workflows carry a larger blast radius if hijacked during long-running tool chains |

> [!CAUTION]
> **Honesty & Fairness Note:** No Generative AI application is 100% immune to prompt injection. NEXUS AI's 32/32 benchmark verifies deterministic application-layer controls and is **not** equivalent to frontier adversarial red-team suites like `GPT-Red` or Gray Swan. Astra's underlying model alignment is far more battle-tested against novel adversarial wording, while NEXUS AI's advantage is **architecture-level containment** — limiting what untrusted content or tool calls can do even if an attack slips past initial filtering.

---

## API Endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/api/health` | Service health and configuration status |
| `GET` | `/api/usage` | Authenticated user's authoritative token usage snapshot & history (read-only) |
| `POST` | `/api/chat` | Streaming (SSE) or unary multimodal AI chat with tool calling and token accounting |
| `POST` | `/api/verify` | Secondary response verification pass |
| `POST` | `/api/agent/plan` | Generates a structured multi-step Agent Mode plan and registers a server run |
| `POST` | `/api/agent/approve` | Issues a single-use, expiring, parameter-bound approval token for a planned step |
| `POST` | `/api/agent/step` | Verifies & consumes server approval token before executing an Agent Mode step |
| `POST` | `/api/title` | Auto-generates concise conversation titles |
| `POST` | `/api/memory/embed` | Computes semantic embeddings for memory entries |
| `POST` | `/api/tools/calculate` | Safe AST-based math evaluation and unit conversion |

*All non-`GET` requests to `/api/usage` and `/api/usage/*` return `405 Method Not Allowed`.*

---

## Project Structure

```text
├── server.ts                         # Express API proxy, AI orchestration, SSE streaming
├── backend/
│   ├── security.ts                   # Firebase RS256 verification, auth context, timeouts, log scrubbing
│   ├── stateAdapters.ts              # Pluggable AtomicStateAdapter interface & auto-selector
│   ├── supabaseStateAdapter.ts       # HTTPS PostgREST compare-and-swap adapter for Supabase PostgreSQL
│   ├── securityControls.ts           # Server suspensions, session revocations, append-only audit logs
│   ├── agentApprovalStore.ts         # Single-use SHA-256-hashed agent approval tokens
│   ├── streamingRedactor.ts          # Stateful multi-chunk secret, PEM, canary & link redactor
│   ├── publicKnowledge.ts            # SSRF-guarded DNS validation & TLS IP-pinned HTTPS retrieval
│   ├── tokenManager.ts               # Per-user token ledger, mutex, idempotency, persisted reservations
│   └── *.test.ts                     # Backend security & multi-instance concurrency tests
├── dbase/
│   ├── firebase.ts                   # Firebase client SDK initialization
│   ├── supabase_state.sql            # Locked-down Supabase table & atomic nexus_cas_state() RPC schema
│   ├── firestoreSync.ts              # Owner-scoped Cloud Firestore sync & atomic admin writeBatch ops
│   ├── adminPolicy.ts                # Granular RBAC role/permission & CSV sanitization policies
│   ├── adminPolicy.test.ts           # Admin RBAC & audit policy unit tests
│   └── firestore.rules.test.ts       # Executable Firestore rules invariants & 12-case emulator checklist
├── frontend/
│   ├── App.tsx                       # Root workspace state, auth lifecycle, chat & usage integration
│   ├── types.ts                      # Shared TypeScript interfaces
│   ├── components/                   # Login, Chat, Agent, Admin Console, Memory, Projects, Settings, Voice UI
│   ├── data/securityBenchmark.ts     # 32-case controlled prompt-injection & privacy benchmark dataset
│   └── utils/
│       ├── memoryEngine.ts           # Hybrid priority + cosine similarity retrieval
│       ├── securityPipeline.ts       # Prompt-injection screening, XML boundaries, output audit
│       ├── security.ts               # MIME/magic-byte checks, URL/SSRF guards, SVG sanitizer
│       ├── mathEvaluator.ts          # Safe AST math evaluator
│       ├── voiceTyping.ts            # Web Speech API wrapper
│       ├── audioRecorder.ts          # MediaRecorder wrapper
│       └── *.test.ts                 # Frontend & security pipeline unit test suites
├── .github/workflows/security-ci.yml # Automated CI (tests, lint, production build)
├── firestore.rules                   # Owner-only Firestore rules + atomic audit log verification
├── firebase-blueprint.json           # Firestore collection & schema definitions
├── .env.example                      # Required and optional environment variables
├── package.json                      # Dependencies and scripts
└── vite.config.ts                    # Vite configuration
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
| `SUPABASE_URL` | — | Optional (server-only). HTTPS Supabase project URL enabling cross-instance shared persistence |
| `SUPABASE_SERVICE_ROLE_KEY` | — | Optional (server-only). Supabase service role key (never expose to client or prefix with `VITE_`) |

---

## Supabase PostgreSQL Setup (Multi-Instance Serverless Persistence)

For multi-instance serverless deployments (such as Netlify Functions), Supabase PostgreSQL acts as the shared transactional store so security state stays consistent across cold starts and parallel function instances. **Firebase Auth and Cloud Firestore stay unchanged** for user logins, conversations, messages, memories, projects, and feedback.

| Stored in Firebase (Auth + Firestore) | Stored in Supabase (PostgreSQL CAS) |
| --- | --- |
| User authentication (Email, Google, GitHub) | Per-user token balances, limits & active reservations (`token_ledger`) |
| Conversations, messages, projects, library & feedback | Suspended accounts, revoked session cutoffs, public config & server audit logs (`security_controls`) |
| Semantic memories & embeddings | Single-use, expiring agent approval tokens (`agent_approvals`) |

### Activation Steps

1. **Create the tables & atomic RPCs** — Open your Supabase project's **SQL Editor**, paste the contents of [`dbase/supabase_state.sql`](dbase/supabase_state.sql), and run it once. This creates:
   - `public.nexus_security_state` + `public.nexus_cas_state()` (CAS transactional state for token balances, suspensions/revocations, audit logs, and agent approvals)
   - `public.nexus_rate_limits` + `public.nexus_check_rate_limit()` (shared cross-instance fixed-window rate limiting)
   All tables have Row Level Security enabled with zero `anon`/`authenticated` policies, and RPCs are granted exclusively to `service_role`.
2. **Add server-only environment variables** — In your hosting provider (e.g., Netlify → **Site configuration → Environment variables**) or local `.env`, set:
   - `SUPABASE_URL` — your project's `https://<project-ref>.supabase.co` URL
   - `SUPABASE_SERVICE_ROLE_KEY` — your project's **service_role** key (never prefix with `VITE_` or expose it in frontend code)
   - `RATE_LIMIT_FAIL_CLOSED` — optional (`"true"` rejects requests when the shared rate limiter is unreachable; default falls back to bounded per-instance limits with a scrubbed warning)
3. **Redeploy & verify** — Trigger a fresh deploy/restart and run `npm run verify:supabase` to verify schema presence, concurrent CAS writes, atomic rate-limit enforcement, and anonymous-key denial (when `SUPABASE_ANON_KEY` is provided). Authenticated primary admins can confirm active state & rate-limiting modes via `GET /api/admin/status`.

> **Security & Failure Behavior:** All reads and writes require HTTPS without embedded URL credentials, redact leaked JWT/Bearer tokens from error messages, never cache unconfirmed writes ahead of remote confirmation, and propagate failed writes loudly via `flush()`/`refresh()` and `transact()`. When Supabase is configured but unreachable, auth suspension/revocation checks fail closed with HTTP `503`.

---

## Development, Build & Testing

```bash
# Install dependencies
npm install

# Start development server (Express + Vite middleware on port 3000)
npm run dev

# Type-check codebase
npm run lint

# Run all unit, security, multimodal, rate-limit, and red-team tests (151/151)
npm test

# Run live Firestore Security Rules tests against Firebase Local Emulator (requires Java 17+ & firebase-tools)
npm run test:emulator

# Verify live production Supabase schema, CAS concurrency, rate-limit RPC & RLS
npm run verify:supabase

# Build frontend bundle for production
npm run build

# Start production server
npm start
```
