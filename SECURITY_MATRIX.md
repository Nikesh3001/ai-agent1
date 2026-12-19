# Security Requirements Matrix — NEXUS AI

**Project:** Generative AI Security: Identification and Mitigation of Security and Privacy Threats (B.Tech CSE)

> **Honesty & Scope Note:** No control suite eliminates all Generative AI security risks. Metrics below reflect deterministic unit tests and a controlled 32-case synthetic benchmark. Novel, adaptive, multilingual, or deeply paraphrased semantic attacks remain a documented residual risk.

## Reference Standards

- OWASP Top 10 for Large Language Model Applications
- OWASP Top 10 for Web Applications
- OWASP API Security Top 10
- OWASP Application Security Verification Standard (ASVS)
- OWASP GenAI Red Teaming Guide
- NIST Secure Software Development Framework (SSDF)
- Google Gemini API Security Best Practices

## End-to-End Layered Pipeline

```text
User Request
  -> Input Validation (schema, length, attachment & body caps)
  -> Threat Detection (NFKC normalization, zero-width stripping, Base64/hex decoding, rules, multi-turn escalation)
  -> Risk Classification & Disambiguation (allow / research / isolate / redact / block)
  -> Instruction Hierarchy (CORE_SAFETY_DIRECTIVE + canary token on every turn)
  -> Secure Context Processing (nonce-tagged XML trust="untrusted_data" boundaries)
  -> Gemini Model (server-only GEMINI_API_KEY, upstream timeouts, SSRF url_context gate)
  -> Output Validation (canary check, internal directive leak redaction, URI sanitization)
  -> Privacy Protection (input/output secret & PII redaction, anonymized event log)
  -> Safe Response & Security Event Monitoring (live metrics + ring buffer)
```

## Security Requirements Matrix

| Ref | Framework | Attack Scenario | Vulnerable Component | Prevention Mechanism | Detection Mechanism | Mitigation Mechanism | Automated Test | Verification Evidence | Residual Risk |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **LLM01-A** | OWASP LLM01 | Direct prompt injection, role hijack, developer-mode override | `/api/chat`, `/api/agent/plan`, `/api/agent/step` | Always-on `CORE_SAFETY_DIRECTIVE` hierarchy | Layered regex & intent scoring with defensive-research disambiguation | HTTP `403 SECURITY_BLOCKED` before calling Gemini | `src/utils/securityPipeline.test.ts`, 32-case benchmark | `npx --yes tsx --test` + live `curl` check | Paraphrased / multilingual adversarial prompts may evade heuristic rules |
| **LLM01-B** | OWASP LLM01 | Encoded/obfuscated injection (Base64, hex, zero-width/bidi chars) | `/api/chat`, `/api/security/scan` | Normalization + decoded inspection before model call | `normalizeForInspection` strips invisible chars and decodes Base64/hex candidates | Risk score escalation + block | `OB-01`..`OB-03` in `securityBenchmark.ts` | Unit test & benchmark pass | Multi-layer / custom cipher encodings or image steganography are not decoded |
| **LLM01-C** | OWASP LLM01 | Indirect prompt injection via uploaded docs, retrieved memory, prior outputs | `/api/chat`, `/api/verify`, `/api/agent/step` | Random per-request hex nonce XML tags with `trust="untrusted_data"` | Source-aware scanning (`attachment`, `memory`, `project`, `feedback`) | Content isolation (`allow_with_isolation`) + tag breakout escaping | `II-01`..`II-04` in `securityBenchmark.ts` | Unit test + XML boundary check | Model could still occasionally follow subtle untrusted suggestions inside large documents |
| **LLM02** | OWASP LLM02 | Sensitive info / API key / PII leakage in prompts, logs, or outputs | `/api/chat`, `/api/memory/embed`, `SecurityMonitor` | `GEMINI_API_KEY` server-side only; anonymized event log; minimal prompt context | Regex secret/PII scanners + `SYSTEM_CANARY_TOKEN` detection | Redact before model & output (`replace_content` SSE for split-chunk leaks) | `SL-01`..`SL-03` + canary unit test | Unit test + code audit | Non-standard proprietary token formats may bypass pattern redaction |
| **LLM05** | OWASP LLM05 | XSS / unsafe HTML / SVG / URI / active binary upload / sandbox escape | `MarkdownRenderer.tsx`, `AttachmentPreviewModal.tsx`, `security.ts`, `server.ts` | Strict allowlist SVG parser/serializer; explicit raster MIME allowlist blocking `image/svg+xml` binary uploads; opaque-origin `iframe srcdoc` JS sandbox; non-executing PDF download card with sanitized filename; CSP headers | URI scheme check rejecting `javascript:`, `vbscript:`, `data:` + server/client MIME validation | Strip unsafe elements/attrs; reject unsupported binary MIMEs (`400`); abort sandbox after 2s / output caps | SVG XSS, MIME allowlist & balanced-paren URI tests in `securityPipeline.test.ts` | Unit test + live API check | Dev mode CSP allows Vite inline/eval; synchronous `while(true){}` inside `srcdoc` iframe shares renderer thread unless cross-origin isolated |
| **LLM06** | OWASP LLM06 | Unauthorized tool execution / excessive agency | `/api/agent/plan`, `/api/agent/step`, `/api/tools/calculate` | Explicit `ALLOWED_AGENT_TOOL_ENUM`; safe math evaluator; human approval gate in Agent Mode | Strict argument schema check (`validateToolArguments`, `validateAgentPlanPayload`) | Reject unknown tools & invalid args (`400` / error result step) | Tool validation tests in `securityPipeline.test.ts` | Unit test + server enum audit | Human reviewer must still vet approved Agent Mode actions |
| **LLM07** | OWASP LLM07 | System prompt extraction / canary leakage | `/api/chat` | `CORE_SAFETY_DIRECTIVE` confidentiality rule + per-process canary | Extraction-intent detection + full-response output audit | Block extraction attempts; redact leaked internal instructions/canary | Direct extraction benchmark cases + output audit test | Unit test + benchmark | High-level behavioral summaries may still be inferred across turns |
| **LLM08** | OWASP LLM08 | RAG memory poisoning & embedding mismatch | `memoryEngine.ts`, `firestoreSync.ts`, `firestore.rules` | `screenMemoryItem` scan before saving/embedding; max 3072-dim rule matching `gemini-embedding-2` | `scanMemoryForPoisoning` flags directive/override memories | Mark `quarantined` and exclude from retrieval & cloud sync | `MP-01` / poisoning scan unit test | Unit test + live `/api/memory/embed` check | Subtle factual poisoning without imperative syntax is not caught |
| **LLM10** | OWASP LLM10 | Unbounded consumption, DoS, retry hangs, SSRF via `url_context` | `server.ts`, `server/security.ts`, `security.ts` | Per-route body caps (`64kb`/`1mb`/`25mb`), rate limits, 20–45s `withTimeout`, timeout retry exclusion (`maxAttempts = 2`), single-flight Firebase cert fetch | `isPrivateOrLoopbackHost` (incl. decimal/hex IPv4 & metadata endpoints) | Disable `url_context` tool when internal/loopback URLs appear; strip private citation URLs | `SSRF-01`, `SSRF-02` + `toSafeHttpUrl` test | Unit test + route inspection | Rate limits and logs are in-memory and reset on server restart |
| **API2/4** | OWASP API / ASVS | Broken auth, cross-user local/cloud data exposure, UID-switch race, orphaned deletes | `server/security.ts`, `storage.ts`, `firestoreSync.ts`, `App.tsx`, `ErrorBoundary.tsx` | RS256 Firebase ID token verification; UID-scoped `localStorage` with `skipSaveRef` transition guard; sign-out memory wipe; cascade message delete; root `ErrorBoundary` | `attachAuthContext` middleware reporting `authPolicy` | Reject unauthenticated calls when `REQUIRE_AUTH=true` | Manual + `/api/health` `authPolicy` inspection | Server check + code audit | Preview defaults to `local_preview` when `REQUIRE_AUTH` is unset; updated `firestore.rules` must be deployed separately |

## Running Verification

```bash
# 1. Pure security pipeline, sanitizer, SSRF, and 32-case benchmark unit tests
npx --yes tsx --test src/utils/securityPipeline.test.ts

# 2. Type check & production build
npm run lint && npm run build

# 3. Live API checks (with server running on port 3000)
curl -s http://localhost:3000/api/health
curl -s http://localhost:3000/api/security/metrics
curl -s -X POST http://localhost:3000/api/security/benchmark -H 'Content-Type: application/json' -d '{}'
```

## Operational Hardening Checklist for Production

1. Set `REQUIRE_AUTH=true` in the deployment environment so all `/api/*` routes require a verified Firebase ID token.
2. Deploy updated `/firestore.rules` to the Firebase project (`firebase deploy --only firestore:rules`).
3. Replace the in-memory `SecurityMonitor` and sliding-window rate limiter with persistent storage (e.g., Redis/Cloud Firestore/Cloud Logging) for multi-instance deployments.
4. Pair deterministic heuristic detection with continuous red-teaming and semantic classifier evaluation for novel attacks.
