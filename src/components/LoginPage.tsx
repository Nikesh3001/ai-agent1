import React, { useState } from 'react';
import { formatAuthError, signInWithGitHub, signInWithGoogle } from '../lib/firebase';

interface LoginPageProps {
  onSuccess: () => void;
  onContinueLocal: () => void;
}

export const LoginPage: React.FC<LoginPageProps> = ({ onSuccess, onContinueLocal }) => {
  const [loadingProvider, setLoadingProvider] = useState<'google' | 'github' | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [errorCode, setErrorCode] = useState<string | null>(null);

  const handleProviderSignIn = async (provider: 'google' | 'github') => {
    setErrorMessage(null);
    setErrorCode(null);
    setLoadingProvider(provider);
    try {
      if (provider === 'google') {
        await signInWithGoogle();
      } else {
        await signInWithGitHub();
      }
      onSuccess();
    } catch (err) {
      const code =
        err && typeof err === 'object' && 'code' in err
          ? String((err as { code?: unknown }).code || '')
          : '';
      setErrorCode(code || null);
      setErrorMessage(formatAuthError(err, provider === 'google' ? 'Google' : 'GitHub'));
    } finally {
      setLoadingProvider(null);
    }
  };

  return (
    <div className="min-h-dvh w-full bg-surface-container-lowest text-on-surface flex flex-col lg:flex-row">
      {/* Left Brand & Security Architecture Panel */}
      <section className="order-2 lg:order-1 relative lg:w-[46%] xl:w-[48%] px-6 sm:px-10 lg:px-14 py-10 lg:py-14 flex flex-col justify-between bg-surface-container-low border-t lg:border-t-0 lg:border-r border-outline-variant overflow-hidden">
        {/* Subtle ambient accent */}
        <div
          aria-hidden="true"
          className="pointer-events-none absolute -top-28 -left-24 w-80 h-80 rounded-full bg-primary-container/15 blur-3xl"
        />
        <div
          aria-hidden="true"
          className="pointer-events-none absolute -bottom-24 -right-24 w-80 h-80 rounded-full bg-secondary-container/15 blur-3xl"
        />

        <div className="relative z-10 flex items-center gap-2.5">
          <div className="w-9 h-9 rounded-md bg-primary-container flex items-center justify-center shrink-0">
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" aria-hidden="true">
              <path
                d="M12 3L20 7.5V16.5L12 21L4 16.5V7.5L12 3Z"
                stroke="#EDE0FF"
                strokeWidth="1.8"
                strokeLinejoin="round"
              />
              <circle cx="12" cy="12" r="2.5" fill="#ADC6FF" />
            </svg>
          </div>
          <span className="font-headline text-xl font-semibold tracking-tight text-on-surface">
            NEXUS AI
          </span>
        </div>

        <div className="relative z-10 my-10 lg:my-0 flex flex-col gap-6 max-w-md">
          <div className="flex flex-col gap-3">
            <div className="inline-flex items-center gap-2 text-xs font-mono text-success">
              <span className="relative flex h-2 w-2" aria-hidden="true">
                <span className="nexus-pulse-ring absolute inline-flex h-full w-full rounded-full bg-success opacity-75" />
                <span className="relative inline-flex rounded-full h-2 w-2 bg-success nexus-glow-emerald" />
              </span>
              <span>OWASP LLM defense pipeline active</span>
            </div>
            <h1 className="font-headline text-3xl sm:text-4xl font-semibold leading-tight text-on-surface">
              Your workspace, protected by default.
            </h1>
            <p className="font-body text-sm sm:text-base leading-relaxed text-on-surface-variant">
              Sign in to sync conversations, projects, and screened long-term memory across devices with per-user isolation and verified token auth.
            </p>
          </div>

          <ul className="flex flex-col gap-3.5 text-sm text-on-surface-variant border-t border-outline-variant/60 pt-6">
            <li className="flex items-start gap-3">
              <span className="material-symbols-outlined text-[18px] text-success mt-0.5 shrink-0" aria-hidden="true">
                verified_user
              </span>
              <span>
                <strong className="text-on-surface font-medium">RS256 token verification</strong> — Firebase ID tokens are validated server-side against Google public certificates.
              </span>
            </li>
            <li className="flex items-start gap-3">
              <span className="material-symbols-outlined text-[18px] text-primary mt-0.5 shrink-0" aria-hidden="true">
                shield
              </span>
              <span>
                <strong className="text-on-surface font-medium">Layered prompt protection</strong> — Direct/indirect injection detection, secret redaction, and nonce-tagged XML data isolation.
              </span>
            </li>
            <li className="flex items-start gap-3">
              <span className="material-symbols-outlined text-[18px] text-secondary mt-0.5 shrink-0" aria-hidden="true">
                lock
              </span>
              <span>
                <strong className="text-on-surface font-medium">UID-scoped isolation</strong> — Local storage and cloud documents stay strictly separated per signed-in account.
              </span>
            </li>
          </ul>
        </div>

        <div className="relative z-10 text-xs text-on-surface-variant/80 flex flex-wrap items-center gap-2">
          <span>Server-side Gemini proxy</span>
          <span aria-hidden="true">·</span>
          <span>Stateless inference</span>
          <span aria-hidden="true">·</span>
          <span>Zero API keys in browser</span>
        </div>
      </section>

      {/* Right Authentication Surface */}
      <main className="order-1 lg:order-2 flex-1 flex flex-col items-center justify-center px-6 sm:px-10 py-10 sm:py-12">
        <div className="w-full max-w-sm flex flex-col gap-6">
          <div className="lg:hidden flex items-center justify-between gap-2 pb-4 border-b border-outline-variant/60">
            <div className="flex items-center gap-2.5">
              <div className="w-8 h-8 rounded-md bg-primary-container flex items-center justify-center shrink-0">
                <svg width="18" height="18" viewBox="0 0 24 24" fill="none" aria-hidden="true">
                  <path
                    d="M12 3L20 7.5V16.5L12 21L4 16.5V7.5L12 3Z"
                    stroke="#EDE0FF"
                    strokeWidth="1.8"
                    strokeLinejoin="round"
                  />
                  <circle cx="12" cy="12" r="2.5" fill="#ADC6FF" />
                </svg>
              </div>
              <span className="font-headline text-lg font-semibold tracking-tight text-on-surface">
                NEXUS AI
              </span>
            </div>
            <div className="inline-flex items-center gap-1.5 text-[11px] font-mono text-success">
              <span className="relative flex h-2 w-2" aria-hidden="true">
                <span className="nexus-pulse-ring absolute inline-flex h-full w-full rounded-full bg-success opacity-75" />
                <span className="relative inline-flex rounded-full h-2 w-2 bg-success nexus-glow-emerald" />
              </span>
              <span>Protected</span>
            </div>
          </div>

          <div className="flex flex-col gap-1.5">
            <h2 className="font-headline text-2xl font-semibold text-on-surface">
              Sign in to continue
            </h2>
            <p className="text-sm text-on-surface-variant">
              Choose an identity provider to unlock cloud sync and verified API requests.
            </p>
          </div>

          {errorMessage && (
            <div
              role="alert"
              className="p-3.5 rounded-lg bg-error-container/40 border border-error/40 text-xs text-on-error-container flex flex-col gap-1.5 leading-relaxed"
            >
              <div className="flex items-start gap-2">
                <span className="material-symbols-outlined text-base text-error shrink-0 mt-0.5" aria-hidden="true">
                  error
                </span>
                <span>{errorMessage}</span>
              </div>
              {errorCode === 'auth/operation-not-allowed' && (
                <p className="pl-6 text-[11px] text-on-error-container/85">
                  Configure your GitHub OAuth App Client ID and Secret, copy the Firebase callback URL, and enable GitHub under Authentication → Sign-in method.
                </p>
              )}
            </div>
          )}

          <div className="flex flex-col gap-3">
            <button
              type="button"
              onClick={() => void handleProviderSignIn('google')}
              disabled={loadingProvider !== null}
              className="w-full h-11 px-4 rounded-lg bg-surface-container border border-outline-variant hover:bg-surface-container-high hover:border-outline text-sm font-medium text-on-surface flex items-center justify-center gap-3 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary disabled:opacity-60 disabled:cursor-not-allowed"
            >
              <svg width="18" height="18" viewBox="0 0 24 24" aria-hidden="true">
                <path
                  fill="#EA4335"
                  d="M12 10.2v3.9h5.5c-.24 1.26-.96 2.33-2.04 3.04l3.3 2.56c1.92-1.77 3.03-4.38 3.03-7.48 0-.72-.06-1.41-.19-2.02H12z"
                />
                <path
                  fill="#4285F4"
                  d="M12 22c2.75 0 5.06-.91 6.75-2.46l-3.3-2.56c-.91.61-2.08.97-3.45.97-2.65 0-4.9-1.79-5.7-4.2H2.89v2.64A10 10 0 0012 22z"
                />
                <path
                  fill="#FBBC05"
                  d="M6.3 13.75a5.98 5.98 0 010-3.5V7.61H2.89a10 10 0 000 8.78l3.41-2.64z"
                />
                <path
                  fill="#34A853"
                  d="M12 6.05c1.5 0 2.84.51 3.9 1.52l2.92-2.92C17.05 2.99 14.74 2 12 2A10 10 0 002.89 7.61l3.41 2.64c.8-2.41 3.05-4.2 5.7-4.2z"
                />
              </svg>
              <span>
                {loadingProvider === 'google' ? 'Connecting to Google…' : 'Continue with Google'}
              </span>
            </button>

            <button
              type="button"
              onClick={() => void handleProviderSignIn('github')}
              disabled={loadingProvider !== null}
              className="w-full h-11 px-4 rounded-lg bg-surface-container border border-outline-variant hover:bg-surface-container-high hover:border-outline text-sm font-medium text-on-surface flex items-center justify-center gap-3 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary disabled:opacity-60 disabled:cursor-not-allowed"
            >
              <svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
                <path d="M12 2C6.48 2 2 6.59 2 12.25c0 4.53 2.87 8.37 6.84 9.73.5.09.68-.22.68-.49 0-.24-.01-.88-.01-1.73-2.78.62-3.37-1.37-3.37-1.37-.45-1.18-1.11-1.5-1.11-1.5-.91-.64.07-.62.07-.62 1 .07 1.53 1.06 1.53 1.06.9 1.57 2.35 1.12 2.92.85.09-.66.35-1.12.64-1.38-2.22-.26-4.56-1.14-4.56-5.08 0-1.12.39-2.04 1.03-2.76-.1-.26-.45-1.31.1-2.73 0 0 .84-.28 2.75 1.05A9.3 9.3 0 0112 6.84c.85 0 1.71.12 2.51.35 1.91-1.33 2.75-1.05 2.75-1.05.55 1.42.2 2.47.1 2.73.64.72 1.03 1.64 1.03 2.76 0 3.95-2.34 4.82-4.57 5.07.36.32.68.94.68 1.9 0 1.37-.01 2.48-.01 2.82 0 .27.18.59.69.49A10.22 10.22 0 0022 12.25C22 6.59 17.52 2 12 2z" />
              </svg>
              <span>
                {loadingProvider === 'github' ? 'Connecting to GitHub…' : 'Continue with GitHub'}
              </span>
            </button>
          </div>

          <div className="flex items-center gap-3 text-[11px] text-on-surface-variant/80">
            <span className="flex-1 h-px bg-outline-variant/60" aria-hidden="true" />
            <span>or</span>
            <span className="flex-1 h-px bg-outline-variant/60" aria-hidden="true" />
          </div>

          <button
            type="button"
            onClick={onContinueLocal}
            className="w-full h-10 px-4 rounded-lg bg-transparent border border-outline-variant/70 hover:bg-surface-container text-xs font-medium text-on-surface-variant hover:text-on-surface transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
          >
            Continue in Local Workspace
          </button>

          <p className="text-[11px] leading-relaxed text-on-surface-variant/80 text-center">
            Cloud sync requires a verified account email. Local Workspace keeps your data strictly in this browser.
          </p>
        </div>
      </main>
    </div>
  );
};
