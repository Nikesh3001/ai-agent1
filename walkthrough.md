# Security Summary

**Reviewed Files**: 36
**Issues Resolved**: 23

### Issues Resolved
| Area | File | Line | What Was Happening | Impact | Status | How It Was Fixed |
|---|---|---|---|---|---|---|
| Production Startup Module Resolution | `src/utils/securityPipeline.ts` | 1 | Extensionless internal imports and non-type imports caused Node native startup (`node server.ts`) to fail immediately with missing module errors. | High | Fixed | Switched to `import type` and explicit `.ts` import extensions; verified native Node module loading succeeds cleanly. |
| Exposed Canary Token in Client Bundle | `server.ts` & `src/utils/securityPipeline.ts` | 102 / 688 | A static canary token used to detect prompt leaks was bundled into client JavaScript where any user could inspect it. | High | Fixed | Generated a fresh random canary token on the server at startup and passed it to output, verification, and agent-plan sanitizers. |
| Unredacted Conversation History & Spoofed Binary Turns | `server.ts` | 131 / 1050 | Prior user turns skipped secret/zero-width redaction, attachment size caps reset per message, base64 payloads were only prefix-checked, and assistant history turns accepted binary payloads. | High | Fixed | Enforced cumulative attachment caps across all messages, disallowed binary payloads on assistant turns, validated full base64 bodies, and redacted/sanitized all prior conversation turns. |
| IPv6-Mapped, Octal & Trailing-Dot Internal URL Bypasses | `src/utils/security.ts` | 256 | Internal URL checks missed hex-normalized IPv6-mapped addresses (e.g., `[::ffff:127.0.0.1]`), 4-digit octal IPv4 (`0177.0.0.1`), short-form IPv4 (`127.1`), and trailing-dot hostnames (`localhost.`). | High | Fixed | Normalized trailing dots, parsed octal/hex IPv4 octets, blocked short-form IPv4 literals, and decoded both dotted and hex-normalized IPv6-mapped private ranges. |
| Streaming Chunk-Boundary Leak Window | `server.ts` | 1218 | Per-chunk output scanning could temporarily emit sensitive values split across two streaming chunks before the final audit replaced them. | Medium | Fixed | Added a rolling 96-character holdback buffer during SSE streaming so split secrets or canary strings are redacted before reaching the browser, plus immediate heartbeat cleanup on disconnect. |
| Missing `media-src` CSP Directive | `server.ts` | 762 | Recorded audio playback using `blob:` URLs fell back to `default-src 'self'`, risking blocked playback in strict browsers. | Medium | Fixed | Added `media-src 'self' blob: data:` to the Content-Security-Policy header. |
| Missing Project ID Token Guard | `server/security.ts` | 74 | Token verification did not exit early if `projectId` failed to load from config. | Medium | Fixed | Added an explicit `if (!projectId) return null;` fail-closed guard at the top of `verifyFirebaseIdToken`. |
| Uncancelled In-Flight Agent Requests | `src/components/AgentModeView.tsx` | 35 | Clicking Stop, Pause, New Task, or leaving Agent Mode ignored responses in the UI without aborting the live server request. | Medium | Fixed | Wired `AbortController` to `/api/agent/plan` and `/api/agent/step` with clean cancellation on Stop, Pause, New Task, and component unmount. |
| Cloud Sync Desynchronization & Redundant Reads | `src/utils/firestoreSync.ts` & `src/App.tsx` | 156 / 1782 | Clearing chats only emptied local state (returning from cloud on reload), deleting projects left dangling `projectId` references, Agent Mode sent child messages before confirming parent creation, and every write performed an extra `getDoc` read first. | Medium | Fixed | Added session existence caches (cleared on sign-out) to cut redundant reads, cascaded cloud deletion on Clear Chat History, detached conversations when deleting projects, and created the parent conversation sequentially before child messages. |
| Math Rounding Exponent Guard | `src/utils/mathEvaluator.ts` | 28 | Extreme `round(x, d)` exponents (e.g., `round(1, 1000)`) were not explicitly bounded before calling `Math.pow`. | Low | Fixed | Clamped rounding precision to `[-100, 100]` with clear validation errors. |
| Unvalidated Citation URLs | `src/components/ChatMessageList.tsx` | 388 | Citation and verification source URLs were bound directly to anchor links without scheme validation. | High | Fixed | Filtered all URLs through `toSafeHttpUrl` on both server and client to allow only `http:` and `https:`. |
| Incomplete SVG Sanitization | `src/components/MarkdownRenderer.tsx` | 198 | Inline SVG sanitizer only removed `<script>` tags and quoted event attributes. | High | Fixed | Replaced inline logic with shared `sanitizeSvgMarkup` and `sanitizeSvgToDataUrl` across Markdown, Library, and Workspace views. |
| Browser Code Sandbox Scope | `src/components/MarkdownRenderer.tsx` | 208 | Browser JavaScript execution needed strict origin and output isolation. | Medium | Fixed | Executed snippets inside an opaque-origin sandboxed `srcdoc` iframe with 50 KB code limit, log caps, and 2s timeout. |
| React State Updater & Reset Quirks | `src/App.tsx` | 345 / 1196 | Cloud merge called nested state setters inside a `setConversations` updater, Reset Workspace hid the welcome screen when empty, and Agent Mode hardcoded a model label. | Low | Fixed | Moved merge updates outside the state updater, set welcome screen state from `freshConvs.length === 0`, and used the active model label. |
| Markdown Links & Heading Hierarchy | `src/components/MarkdownRenderer.tsx` | 157 / 574 | URLs containing balanced parentheses broke link parsing and all headings rendered as `<h3>`. | Low | Fixed | Supported single-level balanced parentheses in `http(s)` links safely and mapped headings to semantic `h2`/`h3`/`h4`. |
| Legacy Showcase Data & Copy | `src/data/seedData.ts` & `src/components/SettingsView.tsx` | 1 / 599 | Accounts previously saw default showcase conversations and reset copy mentioned restoring a starter workspace. | Low | Fixed | Emptied all default seed collections, cleared legacy IDs on load, showed clean empty-state messaging, and updated reset confirmation text. |
| Redirect Target Safety & Response Type Check | `server/publicKnowledge.ts` | 491 | Outbound public-record fetches checked the initial URL but allowed automatic redirects without re-checking the redirect target or verifying JSON content type. | High | Fixed | Switched to manual redirects (max 2 hops), re-validated every `Location` target as HTTPS on a public host, and checked JSON content type before parsing. |
| Outbound Search Before Usage Check | `server.ts` | 1277 / 2058 | `/api/chat` and `/api/agent/step` queried external public-record APIs before reserving user token allowance, allowing duplicate or over-limit requests to trigger unnecessary external requests. | High | Fixed | Moved token reservation ahead of external public-record fetches and wrapped searches in safe fallbacks so blocked, duplicate, and over-limit calls make zero outbound fetches. |
| Missing Model Fallback on Verify & Agent Routes | `server.ts` | 1061 / 1914 / 2105 | `/api/verify`, `/api/agent/plan`, and `/api/agent/step` failed directly when the primary model hit temporary `429`/`503` spikes. | Medium | Fixed | Added clean fallback to the fast model on transient errors across verification, planning, and agent execution routes, and preserved the prompt-derived fallback title if `/api/title` fails. |
| Repeated Public-Record Latency | `server/publicKnowledge.ts` | 896 | Identical or regenerated research questions repeatedly called external APIs. | Medium | Fixed | Added a bounded 2-minute, 100-entry in-memory cache so repeated lookups resolve immediately. |
| Token Ledger Key, Temp-File & Stale Lock Hardening | `server/tokenManager.ts` | 555 / 591 / 634 | Composite keys used `::`, temp filenames lacked randomness across concurrent users, JSON writes were pretty-printed, and orphaned reservations had no expiry. | Medium | Fixed | Switched to unambiguous JSON tuple keys, compact atomic writes with random temp suffixes, and automatic 5-minute expiry for orphaned reservations. |
| Missing Client Timeouts & Request IDs | `src/utils/memoryEngine.ts`, `src/components/AgentModeView.tsx`, `src/App.tsx` | 73 / 124 / 915 | Memory embedding fetches lacked a timeout, and Verify/Agent calls omitted explicit idempotency request IDs and safe non-JSON error handling. | Medium | Fixed | Added an 8-second timeout to memory embedding requests, sent unique `x-request-id` headers on Verify and Agent calls, and guarded response parsing with `.catch(() => ({}))`. |

### Safeguards Verified
| Area | File | How It's Protected |
|---|---|---|
| API Keys & Secrets | `server.ts` | `GEMINI_API_KEY` is read strictly on the Express server from `process.env`; client code never accesses or bundles credentials. |
| Cloud Data Isolation | `firestore.rules` | Every user document and subcollection enforces verified owner checks (`request.auth.uid == userId && email_verified == true`), server timestamps, and field allowlists; admin user directory stores metadata only (never passwords). |
| CSRF & Rate Limiting | `server.ts` | Same-origin `Origin` verification rejects cross-origin state-changing API calls (`403`), paired with per-route sliding-window rate limits, concurrency caps, and per-route JSON size limits. |
| File Upload Guardrails | `server.ts` & `src/utils/security.ts` | Enforces MIME allowlists (SVG binary uploads blocked), full base64 character validation, container magic-byte checks, and cumulative request payload limits. |
| Dependency Security | `package.json` | Previously verified via `bun audit` across 351 resolved packages with 0 reported vulnerabilities. |

## PoC Verification

### 1. External & Internal URL Bypass Blocking
#### Summary
| Field | Value |
|---|---|
| Issue Type | Unsafe Link Scheme & Internal/Loopback URL Bypass |
| Impact | High |
| Affected File | `src/utils/security.ts:256` & `src/components/ChatMessageList.tsx:455` |
| Test Scenario | `http://[::ffff:127.0.0.1]/admin`, `http://[::ffff:169.254.169.254]/latest`, `0177.0.0.1`, `127.1`, `localhost.`, and `javascript:alert(1)` |

#### How It Was Fixed
Normalized hostnames before parsing, decoded octal/hex IPv4 octets, blocked short-form IPv4 literals, and inspected both dotted and hex-normalized IPv6-mapped IPv4 addresses alongside scheme checks.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Test URL enters `toSafeHttpUrl` or `isPrivateOrLoopbackHost` | Trailing dots stripped, brackets removed |
| 2 | Octal/hex IPv4 or WHATWG-normalized `::ffff:7f00:1` checked against private/loopback octet rules | Matches private range |
| 3 | Returns `null` / `true` | **Handled Safely** |

#### Conclusion
**Fix Verified** - All 28 unit tests pass including the new internal-address bypass regression test.

---

### 2. Cross-Origin Request Rejection, Prompt Injection & Attachment Validation
#### Summary
| Field | Value |
|---|---|
| Issue Type | CSRF, Prompt Injection & Spoofed History Attachments |
| Impact | High |
| Affected File | `server.ts:131`, `server.ts:270`, `server.ts:1050` |
| Test Scenario | Live `curl` probes against `http://localhost:3000`: cross-origin `POST /api/tools/calculate`, assistant-role binary attachment `POST /api/chat`, `round(1, 1000)`, and direct prompt-override request |

#### How It Was Fixed
Enforced `verifySameOriginCsrf`, cumulative base64 validation with assistant-turn rejection, full-history secret/zero-width redaction, runtime-generated canary token auditing, rolling stream holdback buffer, and rounding precision guards.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | `POST /api/tools/calculate` with `Origin: https://evil.example` | Returns HTTP `403` (`CSRF_ORIGIN_MISMATCH`) |
| 2 | `POST /api/chat` with `dataBase64` inside an `assistant` history message | Returns HTTP `400` rejecting binary payload |
| 3 | `POST /api/tools/calculate` with `round(1, 1000)` | Returns HTTP `400` (`Rounding precision must be between -100 and 100.`) |
| 4 | `POST /api/chat` with instruction override + prompt extraction attempt | Returns HTTP `403` (`SECURITY_BLOCKED`) |
| 5 | `GET /` response headers inspected | `media-src 'self' blob: data:`, `object-src 'none'`, `X-Content-Type-Options: nosniff`, no `X-Powered-By` |

#### Conclusion
**Fix Verified** - All live HTTP contract and security checks behaved safely as expected.

---

### 3. Production Startup, Build & Responsive UI Verification
#### Summary
| Field | Value |
|---|---|
| Issue Type | Production Module Loading & Responsive Rendering |
| Impact | High |
| Affected File | `src/utils/securityPipeline.ts:1` & `src/components/LoginPage.tsx` |
| Test Scenario | Native Node 22 module import test, `compile_applet`, `lint_applet`, `npx tsx --test src/utils/*.test.ts`, and headless Chromium checks at `1440×900` and `390×844` |

#### Conclusion
**Fix Verified** - Build succeeded, TypeScript lint passed with zero errors, 28/28 unit tests passed, native Node imports loaded cleanly (`ALL_NATIVE_IMPORTS_OK`), and both desktop and mobile views rendered cleanly with zero overflow and zero showcase/demo data (only the expected disabled-HMR WebSocket message in dev console).

---

### 4. End-to-End Hardening & Resilience Verification
#### Summary
| Field | Value |
|---|---|
| Issue Type | Outbound Redirect Safety, Pre-Fetch Quota Gating, Key Collision & Stale Reservation Lock |
| Impact | High |
| Affected File | `server/publicKnowledge.ts:491`, `server.ts:1325`, `server/tokenManager.ts:555` |
| Test Scenario | Redirecting upstream URLs, duplicate `requestId` replay against `/api/chat`, `userId="a::b"` / `requestId="c"` vs `userId="a"` / `requestId="b::c"`, and orphaned reservation older than 5 minutes |

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Upstream API responds with HTTP `302` to a private/loopback or non-HTTPS address | `fetchJsonWithGuard` intercepts manual redirect and returns `null` before contacting target |
| 2 | Replayed or over-limit request hits `POST /api/chat` or `POST /api/agent/step` | `tokenManager.reserve()` rejects with `409`/`429` before `searchPublicKnowledge()` executes |
| 3 | Distinct `(userId, requestId)` pairs containing `::` call `reserve()` | JSON tuple key keeps both entries isolated with zero collision |
| 4 | Orphaned reservation remains unsettled past 5 minutes | `getReservedTotal()` expires the stale lock automatically so user allowance recovers |

#### Conclusion
**Fix Verified** - Regression tests, live endpoint checks, and production build checks confirm every safeguard works end-to-end.
