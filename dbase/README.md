# Project Folder Layout (`frontend`, `backend`, `dbase`)

- **`frontend/`** — React UI (`.tsx`), Tailwind styles (`.css`), browser utilities (`.ts`), seed data, and frontend tests.
- **`backend/`** — Express API helper modules, AI orchestration, token manager, security pipeline, and backend tests (`.ts`).
- **`dbase/`** — Firebase Auth/Firestore SDK client (`firebase.ts`), Firestore CRUD & admin sync (`firestoreSync.ts`), admin RBAC policy helpers (`adminPolicy.ts` / `.test.ts`), and Firestore security rules tests (`firestore.rules.test.ts`).

### Required Root Files (kept at project root for build & deploy tooling)
- `index.html`, `vite.config.ts`, `tsconfig.json`, `package.json`, `bun.lock`, `eslint.config.js` — Vite/TypeScript/package toolchain.
- `server.ts` & `netlify/functions/api.ts` — Express and Netlify Functions entry points.
- `firestore.rules`, `firebase-blueprint.json`, `firebase-applet-config.json` — Database security rules, schema blueprint, and Firebase config required at the repo root by Firebase deployment and Netlify bundling.
