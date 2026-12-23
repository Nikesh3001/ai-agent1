# Deploying NEXUS AI to Netlify (from VS Code)

This project is pre-configured for Netlify with a Vite frontend build (`dist`) and a serverless Express API (`netlify/functions/api.ts`).

## 1. Deploy from VS Code

Open the integrated terminal in VS Code inside this project folder:

```bash
npm install
npm run build
npx netlify login
npx netlify init
```

- When prompted by `netlify init`, keep the defaults from `netlify.toml`:
  - Build command: `npm run build`
  - Publish directory: `dist`
  - Functions directory: `netlify/functions`
- To deploy manually from your terminal at any time:

```bash
npx netlify deploy --prod
```

*(Or push to GitHub and connect the repository in Netlify — `netlify.toml` handles the rest automatically.)*

## 2. Environment Variables (Netlify Site Settings)

Add these under **Site configuration → Environment variables** (server-side only — do **not** prefix API keys with `VITE_`):

| Variable | Required | Purpose |
| --- | --- | --- |
| `GEMINI_API_KEY` | Yes | Primary Gemini API key for chat, research, and voice TTS. |
| `NVIDIA_API_KEY` | Recommended | Automatic fallback when Gemini returns `402`, `403`, `429`, or times out. |
| `NVIDIA_MODEL` | Optional | Defaults to `meta/llama-3.3-70b-instruct`. |
| `NVIDIA_BASE_URL` | Optional | Defaults to `https://integrate.api.nvidia.com/v1`. |
| `REQUIRE_AUTH` | Optional | Set to `true` to require verified Firebase ID tokens on all `/api/*` routes. |
| `ALLOWED_ORIGINS` | Optional | Comma-separated custom domains (e.g. `https://app.yourdomain.com`). Netlify's `URL`, `DEPLOY_URL`, and `DEPLOY_PRIME_URL` are already trusted automatically. |
| `TOKEN_MONTHLY_ALLOWANCE` | Optional | Defaults to `100000`. |
| `TOKEN_DAILY_LIMIT` | Optional | Defaults to `25000`. |
| `TOKEN_WARNING_THRESHOLD_PCT` | Optional | Defaults to `80`. |

After adding or changing environment variables, trigger a **new deploy** in Netlify so the serverless function picks them up.

## 3. Firebase Authorized Domains (Prevents Auth Errors)

In **Firebase Console → Authentication → Settings → Authorized domains**, add:
- Your Netlify domain (for example, `your-site-name.netlify.app`)
- Any custom domain you attach to the site

This prevents `auth/unauthorized-domain` errors during Google or GitHub sign-in.

## 4. What Prevents 402 / 403 / Runtime Errors on Netlify

- **No `403 CSRF_ORIGIN_MISMATCH`:** `server.ts` automatically trusts Netlify's `URL`, `DEPLOY_URL`, `DEPLOY_PRIME_URL`, `SITE_URL`, and any custom hosts listed in `ALLOWED_ORIGINS` (strict host matching, no wildcard `*`).
- **No `402` / `403` / `429` outages:** Server routes automatically fall back to `NVIDIA_API_KEY` if Gemini hits quota, billing, permission, or transient errors.
- **No read-only filesystem crashes (`EROFS` / `EACCES`):** In serverless runtimes, `server/tokenManager.ts` stores the token ledger in `/tmp/nexus-token-ledger.json` instead of `.data/`.
- **Clean API & SPA routing:** `netlify.toml` proxies `/api/*` to `/.netlify/functions/api/:splat` and falls back all other routes to `index.html`.
- **Safe OAuth popups & Worklets:** `Cross-Origin-Opener-Policy: same-origin-allow-popups` and `/audio-worklet/*` JS headers are configured in `netlify.toml`.
- **Note on `/tmp` state:** Serverless functions are stateless across cold starts, so in-memory rate limits and the `/tmp` token ledger reset when a container recycles. User conversations, memories, and settings persist safely in Cloud Firestore.
