import React, { useEffect, useState } from 'react';
import {
  formatAuthError,
  requestPasswordReset,
  signInWithEmail,
  signInWithGitHub,
  signInWithGoogle,
  signUpWithEmail,
} from '../../dbase/firebase';
import {
  getPasswordStrength,
  validateEmailFormat,
  validateLoginForm,
  validateSignUpForm,
} from '../utils/authValidation';
import { recordUserDirectoryEntry } from '../../dbase/firestoreSync';

interface LoginPageProps {
  onSuccess: () => void;
}

type AuthMode = 'login' | 'signup' | 'forgot';

export const LoginPage: React.FC<LoginPageProps> = ({ onSuccess }) => {
  const [mode, setMode] = useState<AuthMode>('login');
  const [fullName, setFullName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [rememberMe, setRememberMe] = useState(true);
  const [showPassword, setShowPassword] = useState(false);
  const [showConfirmPassword, setShowConfirmPassword] = useState(false);

  const [loadingAction, setLoadingAction] = useState<
    'email' | 'google' | 'github' | 'reset' | null
  >(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [errorCode, setErrorCode] = useState<string | null>(null);
  const [successMessage, setSuccessMessage] = useState<string | null>(null);
  const [fieldErrors, setFieldErrors] = useState<{
    fullName?: string;
    email?: string;
    password?: string;
    confirmPassword?: string;
  }>({});
  const [signupsEnabled, setSignupsEnabled] = useState(true);
  const [maintenanceBanner, setMaintenanceBanner] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    fetch('/api/config/public')
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (cancelled || !data || typeof data !== 'object') return;
        if (data.signupsEnabled === false) {
          setSignupsEnabled(false);
          setMode((curr) => (curr === 'signup' ? 'login' : curr));
        }
        if (data.maintenanceMode === true && typeof data.maintenanceMessage === 'string') {
          setMaintenanceBanner(data.maintenanceMessage);
        }
      })
      .catch(() => undefined);
    return () => {
      cancelled = true;
    };
  }, []);

  const isBusy = loadingAction !== null;
  const passwordStrength = getPasswordStrength(password);

  const extractAuthCode = (err: unknown): string => {
    if (err && typeof err === 'object' && 'code' in err) {
      return String((err as { code?: unknown }).code || '');
    }
    return '';
  };

  const switchMode = (nextMode: AuthMode) => {
    if (isBusy) return;
    if (nextMode === 'signup' && !signupsEnabled) {
      setErrorMessage('New account registration is currently closed by the administrator.');
      return;
    }
    setMode(nextMode);
    setErrorMessage(null);
    setErrorCode(null);
    setSuccessMessage(null);
    setFieldErrors({});
    setShowPassword(false);
    setShowConfirmPassword(false);
    if (nextMode !== 'signup') {
      setConfirmPassword('');
    }
  };

  const handleProviderSignIn = async (provider: 'google' | 'github') => {
    if (isBusy) return;
    setErrorMessage(null);
    setErrorCode(null);
    setSuccessMessage(null);
    setFieldErrors({});
    setLoadingAction(provider);
    try {
      const signedInUser =
        provider === 'google'
          ? await signInWithGoogle(rememberMe)
          : await signInWithGitHub(rememberMe);
      if (!signedInUser?.uid) {
        throw new Error('Unable to verify your session. Please try again.');
      }
      void recordUserDirectoryEntry(signedInUser).catch(() => undefined);
      onSuccess();
    } catch (err) {
      const code = extractAuthCode(err);
      setErrorCode(code || null);
      setErrorMessage(formatAuthError(err, provider === 'google' ? 'Google' : 'GitHub'));
    } finally {
      setLoadingAction(null);
    }
  };

  const handleEmailSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (isBusy) return;
    setErrorMessage(null);
    setErrorCode(null);
    setSuccessMessage(null);

    if (mode === 'forgot') {
      const emailErr = validateEmailFormat(email);
      if (emailErr) {
        setFieldErrors({ email: emailErr });
        return;
      }
      setFieldErrors({});
      setLoadingAction('reset');
      try {
        await requestPasswordReset(email);
        setSuccessMessage(
          `If an account exists for ${email.trim().toLowerCase()}, a password reset link has been sent. Check your inbox and spam folder.`
        );
      } catch (err) {
        const code = extractAuthCode(err);
        setErrorCode(code || null);
        setErrorMessage(formatAuthError(err, 'Email'));
      } finally {
        setLoadingAction(null);
      }
      return;
    }

    if (mode === 'signup') {
      if (!signupsEnabled) {
        setErrorMessage('New account registration is currently closed by the administrator.');
        return;
      }
      const validation = validateSignUpForm({
        fullName,
        email,
        password,
        confirmPassword,
      });
      if (!validation.ok) {
        setFieldErrors(validation.errors);
        return;
      }
      setFieldErrors({});
      setLoadingAction('email');
      try {
        const { user, verificationSent } = await signUpWithEmail({
          fullName,
          email,
          password,
          rememberMe,
        });
        if (!user?.uid) {
          throw new Error('Unable to verify your new account session. Please try logging in.');
        }
        void recordUserDirectoryEntry(user).catch(() => undefined);
        if (verificationSent) {
          setSuccessMessage(
            'Account created. We sent a verification link to your email to enable cloud sync.'
          );
        }
        onSuccess();
      } catch (err) {
        const code = extractAuthCode(err);
        setErrorCode(code || null);
        setErrorMessage(formatAuthError(err, 'Email'));
      } finally {
        setLoadingAction(null);
      }
      return;
    }

    const validation = validateLoginForm({ email, password });
    if (!validation.ok) {
      setFieldErrors(validation.errors);
      return;
    }
    setFieldErrors({});
    setLoadingAction('email');
    try {
      const signedInUser = await signInWithEmail({ email, password, rememberMe });
      if (!signedInUser?.uid) {
        throw new Error('Unable to verify your session. Please try again.');
      }
      void recordUserDirectoryEntry(signedInUser).catch(() => undefined);
      onSuccess();
    } catch (err) {
      const code = extractAuthCode(err);
      setErrorCode(code || null);
      setErrorMessage(formatAuthError(err, 'Email'));
    } finally {
      setLoadingAction(null);
    }
  };

  return (
    <div className="min-h-dvh w-full overflow-x-hidden bg-surface-container-lowest text-on-surface flex flex-col">
      <main className="flex-1 w-full flex flex-col items-center pl-[max(1rem,env(safe-area-inset-left))] pr-[max(1rem,env(safe-area-inset-right))] pt-[max(1rem,env(safe-area-inset-top))] pb-[max(1rem,env(safe-area-inset-bottom))] sm:pl-[max(1.5rem,env(safe-area-inset-left))] sm:pr-[max(1.5rem,env(safe-area-inset-right))] sm:pt-[max(2rem,env(safe-area-inset-top))] sm:pb-[max(2rem,env(safe-area-inset-bottom))] lg:pl-[max(3rem,env(safe-area-inset-left))] lg:pr-[max(3rem,env(safe-area-inset-right))] lg:pt-[max(2.5rem,env(safe-area-inset-top))] lg:pb-[max(2.5rem,env(safe-area-inset-bottom))]">
        <div className="w-full max-w-[420px] sm:max-w-[460px] lg:max-w-[920px] xl:max-w-[980px] my-auto grid grid-cols-1 lg:grid-cols-[minmax(0,1fr)_minmax(390px,430px)] lg:gap-12 xl:gap-16 items-center">
          {/* Desktop / Laptop Brand Column */}
          <aside
            aria-label="NEXUS AI"
            className="hidden lg:flex items-center justify-center min-w-0 pr-2 animate-fade-slide-up"
          >
            <div className="flex items-center gap-3.5">
              <div className="w-12 h-12 rounded-xl bg-primary-container flex items-center justify-center shrink-0">
                <svg width="26" height="26" viewBox="0 0 24 24" fill="none" aria-hidden="true">
                  <path
                    d="M12 3L20 7.5V16.5L12 21L4 16.5V7.5L12 3Z"
                    stroke="#EDE0FF"
                    strokeWidth="1.8"
                    strokeLinejoin="round"
                  />
                  <circle cx="12" cy="12" r="2.5" fill="#ADC6FF" />
                </svg>
              </div>
              <span className="font-headline text-3xl xl:text-4xl font-semibold tracking-tight text-on-surface">
                NEXUS AI
              </span>
            </div>
          </aside>

          {/* Auth Card */}
          <div className="w-full min-w-0 flex flex-col gap-4 sm:gap-5 rounded-2xl bg-surface-container-low border border-outline-variant p-4 min-[380px]:p-5 sm:p-7 animate-fade-slide-up-delayed">
            {/* Compact Brand Header (Mobile / Tablet) */}
            <div className="flex lg:hidden items-center gap-2.5 pb-3.5 border-b border-outline-variant/60">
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

            {/* Login / Sign Up Mode Switcher */}
            {mode !== 'forgot' && (
              <div
                role="tablist"
                aria-label="Authentication mode"
                className="grid grid-cols-2 p-1 rounded-lg bg-surface-container border border-outline-variant/70 gap-1"
              >
                <button
                  type="button"
                  role="tab"
                  aria-selected={mode === 'login'}
                  disabled={isBusy}
                  onClick={() => switchMode('login')}
                  className={`h-10 sm:h-9 rounded-md text-sm font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary disabled:opacity-60 ${
                    mode === 'login'
                      ? 'bg-primary-container text-on-primary-container'
                      : 'text-on-surface-variant hover:text-on-surface hover:bg-surface-container-high'
                  }`}
                >
                  Login
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={mode === 'signup'}
                  disabled={isBusy || !signupsEnabled}
                  title={!signupsEnabled ? 'New sign-ups are currently closed.' : undefined}
                  onClick={() => switchMode('signup')}
                  className={`h-10 sm:h-9 rounded-md text-sm font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary disabled:opacity-50 ${
                    mode === 'signup'
                      ? 'bg-primary-container text-on-primary-container'
                      : 'text-on-surface-variant hover:text-on-surface hover:bg-surface-container-high'
                  }`}
                >
                  Sign Up
                </button>
              </div>
            )}

            {maintenanceBanner && (
              <div
                role="status"
                className="p-2.5 rounded-lg bg-surface-container-high border border-warning/50 text-xs text-on-surface flex items-start gap-2"
              >
                <span className="material-symbols-outlined text-base text-warning shrink-0" aria-hidden="true">
                  engineering
                </span>
                <span className="leading-snug">{maintenanceBanner}</span>
              </div>
            )}

            {!signupsEnabled && (
              <p className="text-[11px] text-on-surface-variant leading-snug">
                New account registration is currently closed by the administrator. Existing accounts can still log in.
              </p>
            )}

            <div key={mode} className="flex flex-col gap-4 sm:gap-5 animate-fade-slide-up-soft">
            {/* Heading */}
            <div className="flex flex-col gap-1">
              <h1 className="font-headline text-xl sm:text-2xl font-semibold text-on-surface leading-tight">
                {mode === 'login'
                  ? 'Welcome back'
                  : mode === 'signup'
                  ? 'Create your account'
                  : 'Reset your password'}
              </h1>
              <p className="text-[13px] sm:text-sm text-on-surface-variant leading-snug">
                {mode === 'login'
                  ? 'Sign in to access your conversations and synced workspace.'
                  : mode === 'signup'
                  ? 'Sign up with email or Google to get started with NEXUS AI.'
                  : 'Enter your email address and we will send you a password reset link.'}
              </p>
            </div>

            {/* Alerts */}
            {errorMessage && (
              <div
                role="alert"
                className="p-3 rounded-lg bg-error-container/40 border border-error/40 text-xs text-on-error-container flex flex-col gap-1.5 leading-relaxed break-words"
              >
                <div className="flex items-start gap-2 min-w-0">
                  <span
                    className="material-symbols-outlined text-base text-error shrink-0 mt-0.5"
                    aria-hidden="true"
                  >
                    error
                  </span>
                  <span className="min-w-0">{errorMessage}</span>
                </div>
                {errorCode === 'auth/operation-not-allowed' && (
                  <p className="pl-6 text-[11px] text-on-error-container/85">
                    Enable this sign-in method in Firebase Console → Authentication → Sign-in method.
                  </p>
                )}
                {errorCode === 'auth/email-already-in-use' && mode === 'signup' && (
                  <div className="pl-6 flex flex-wrap gap-3 pt-0.5">
                    <button
                      type="button"
                      onClick={() => switchMode('login')}
                      className="text-[11px] font-medium text-primary hover:underline"
                    >
                      Go to Login
                    </button>
                    <button
                      type="button"
                      onClick={() => switchMode('forgot')}
                      className="text-[11px] font-medium text-primary hover:underline"
                    >
                      Reset password
                    </button>
                  </div>
                )}
                {(errorCode === 'auth/invalid-credential' ||
                  errorCode === 'auth/invalid-login-credentials' ||
                  errorCode === 'auth/wrong-password' ||
                  errorCode === 'auth/user-not-found') &&
                  mode === 'login' && (
                    <div className="pl-6 flex flex-wrap gap-3 pt-0.5">
                      <button
                        type="button"
                        onClick={() => switchMode('forgot')}
                        className="text-[11px] font-medium text-primary hover:underline"
                      >
                        Reset password
                      </button>
                      <button
                        type="button"
                        disabled={isBusy}
                        onClick={() => void handleProviderSignIn('google')}
                        className="text-[11px] font-medium text-primary hover:underline disabled:opacity-60"
                      >
                        Continue with Google
                      </button>
                    </div>
                  )}
              </div>
            )}

            {successMessage && (
              <div
                role="status"
                className="p-3 rounded-lg bg-surface-container border border-secondary/40 text-xs text-on-surface flex items-start gap-2 leading-relaxed break-words"
              >
                <span
                  className="material-symbols-outlined text-base text-secondary shrink-0 mt-0.5"
                  aria-hidden="true"
                >
                  check_circle
                </span>
                <span className="min-w-0">{successMessage}</span>
              </div>
            )}

            {/* Email/Password Form */}
            <form onSubmit={handleEmailSubmit} noValidate className="flex flex-col gap-3 sm:gap-3.5">
              {mode === 'signup' && (
                <div className="flex flex-col gap-1.5">
                  <label htmlFor="auth-full-name" className="text-xs font-medium text-on-surface">
                    Full name
                  </label>
                  <input
                    id="auth-full-name"
                    name="fullName"
                    type="text"
                    autoComplete="name"
                    required
                    disabled={isBusy}
                    value={fullName}
                    onChange={(e) => {
                      setFullName(e.target.value);
                      if (fieldErrors.fullName) {
                        setFieldErrors((prev) => ({ ...prev, fullName: undefined }));
                      }
                    }}
                    placeholder="Alex Morgan"
                    aria-invalid={Boolean(fieldErrors.fullName)}
                    className={`w-full h-11 sm:h-10 px-3 rounded-lg bg-surface-container border text-base sm:text-sm text-on-surface placeholder:text-on-surface-variant/70 focus:outline-none focus:ring-2 focus:ring-primary disabled:opacity-60 ${
                      fieldErrors.fullName ? 'border-error' : 'border-outline-variant'
                    }`}
                  />
                  {fieldErrors.fullName && (
                    <p className="text-[11px] text-error">{fieldErrors.fullName}</p>
                  )}
                </div>
              )}

              <div className="flex flex-col gap-1.5">
                <label htmlFor="auth-email" className="text-xs font-medium text-on-surface">
                  Email address
                </label>
                <input
                  id="auth-email"
                  name="email"
                  type="email"
                  inputMode="email"
                  autoComplete="email"
                  autoCapitalize="none"
                  autoCorrect="off"
                  spellCheck={false}
                  required
                  disabled={isBusy}
                  value={email}
                  onChange={(e) => {
                    setEmail(e.target.value);
                    if (fieldErrors.email) {
                      setFieldErrors((prev) => ({ ...prev, email: undefined }));
                    }
                  }}
                  placeholder="you@example.com"
                  aria-invalid={Boolean(fieldErrors.email)}
                  className={`w-full h-11 sm:h-10 px-3 rounded-lg bg-surface-container border text-base sm:text-sm text-on-surface placeholder:text-on-surface-variant/70 focus:outline-none focus:ring-2 focus:ring-primary disabled:opacity-60 ${
                    fieldErrors.email ? 'border-error' : 'border-outline-variant'
                  }`}
                />
                {fieldErrors.email && (
                  <p className="text-[11px] text-error">{fieldErrors.email}</p>
                )}
              </div>

              {mode !== 'forgot' && (
                <div className="flex flex-col gap-1.5">
                  <div className="flex items-center justify-between gap-2 flex-wrap">
                    <label htmlFor="auth-password" className="text-xs font-medium text-on-surface">
                      Password
                    </label>
                    {mode === 'login' && (
                      <button
                        type="button"
                        disabled={isBusy}
                        onClick={() => switchMode('forgot')}
                        className="text-xs text-primary hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary rounded disabled:opacity-60"
                      >
                        Forgot password?
                      </button>
                    )}
                  </div>
                  <div className="relative">
                    <input
                      id="auth-password"
                      name="password"
                      type={showPassword ? 'text' : 'password'}
                      autoComplete={mode === 'signup' ? 'new-password' : 'current-password'}
                      required
                      disabled={isBusy}
                      value={password}
                      onChange={(e) => {
                        setPassword(e.target.value);
                        if (fieldErrors.password) {
                          setFieldErrors((prev) => ({ ...prev, password: undefined }));
                        }
                      }}
                      placeholder={
                        mode === 'signup' ? '8+ chars, A-Z, a-z & 0-9' : 'Enter password'
                      }
                      aria-invalid={Boolean(fieldErrors.password)}
                      className={`w-full h-11 sm:h-10 pl-3 pr-11 rounded-lg bg-surface-container border text-base sm:text-sm text-on-surface placeholder:text-on-surface-variant/70 focus:outline-none focus:ring-2 focus:ring-primary disabled:opacity-60 ${
                        fieldErrors.password ? 'border-error' : 'border-outline-variant'
                      }`}
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassword((v) => !v)}
                      aria-label={showPassword ? 'Hide password' : 'Show password'}
                      className="absolute right-1.5 top-1/2 -translate-y-1/2 w-8 h-8 sm:w-7 sm:h-7 rounded-md inline-flex items-center justify-center text-on-surface-variant hover:text-on-surface hover:bg-surface-container-high transition-colors"
                    >
                      <span className="material-symbols-outlined text-[18px]" aria-hidden="true">
                        {showPassword ? 'visibility_off' : 'visibility'}
                      </span>
                    </button>
                  </div>
                  {mode === 'signup' && password.length > 0 && (
                    <div className="flex items-center justify-between gap-2 pt-0.5">
                      <div className="flex gap-1 flex-1" aria-hidden="true">
                        {[1, 2, 3, 4].map((level) => (
                          <div
                            key={level}
                            className={`h-1 flex-1 rounded-full transition-colors ${
                              passwordStrength.score >= level
                                ? passwordStrength.score <= 1
                                  ? 'bg-error'
                                  : passwordStrength.score === 2
                                  ? 'bg-amber-400'
                                  : passwordStrength.score === 3
                                  ? 'bg-secondary'
                                  : 'bg-emerald-400'
                                : 'bg-outline-variant/40'
                            }`}
                          />
                        ))}
                      </div>
                      <span className="text-[11px] text-on-surface-variant shrink-0">
                        {passwordStrength.label}
                      </span>
                    </div>
                  )}
                  {fieldErrors.password && (
                    <p className="text-[11px] text-error">{fieldErrors.password}</p>
                  )}
                </div>
              )}

              {mode === 'signup' && (
                <div className="flex flex-col gap-1.5">
                  <label
                    htmlFor="auth-confirm-password"
                    className="text-xs font-medium text-on-surface"
                  >
                    Confirm password
                  </label>
                  <div className="relative">
                    <input
                      id="auth-confirm-password"
                      name="confirmPassword"
                      type={showConfirmPassword ? 'text' : 'password'}
                      autoComplete="new-password"
                      required
                      disabled={isBusy}
                      value={confirmPassword}
                      onChange={(e) => {
                        setConfirmPassword(e.target.value);
                        if (fieldErrors.confirmPassword) {
                          setFieldErrors((prev) => ({ ...prev, confirmPassword: undefined }));
                        }
                      }}
                      placeholder="Re-enter your password"
                      aria-invalid={Boolean(fieldErrors.confirmPassword)}
                      className={`w-full h-11 sm:h-10 pl-3 pr-11 rounded-lg bg-surface-container border text-base sm:text-sm text-on-surface placeholder:text-on-surface-variant/70 focus:outline-none focus:ring-2 focus:ring-primary disabled:opacity-60 ${
                        fieldErrors.confirmPassword ? 'border-error' : 'border-outline-variant'
                      }`}
                    />
                    <button
                      type="button"
                      onClick={() => setShowConfirmPassword((v) => !v)}
                      aria-label={
                        showConfirmPassword ? 'Hide confirm password' : 'Show confirm password'
                      }
                      className="absolute right-1.5 top-1/2 -translate-y-1/2 w-8 h-8 sm:w-7 sm:h-7 rounded-md inline-flex items-center justify-center text-on-surface-variant hover:text-on-surface hover:bg-surface-container-high transition-colors"
                    >
                      <span className="material-symbols-outlined text-[18px]" aria-hidden="true">
                        {showConfirmPassword ? 'visibility_off' : 'visibility'}
                      </span>
                    </button>
                  </div>
                  {fieldErrors.confirmPassword && (
                    <p className="text-[11px] text-error">{fieldErrors.confirmPassword}</p>
                  )}
                </div>
              )}

              {mode !== 'forgot' && (
                <label className="flex items-center gap-2.5 text-xs text-on-surface-variant select-none cursor-pointer w-fit py-0.5">
                  <input
                    type="checkbox"
                    checked={rememberMe}
                    disabled={isBusy}
                    onChange={(e) => setRememberMe(e.target.checked)}
                    className="w-4 h-4 rounded border-outline-variant bg-surface-container text-primary focus:ring-primary shrink-0"
                  />
                  <span>Keep me signed in on this device</span>
                </label>
              )}

              <button
                type="submit"
                disabled={isBusy}
                className="w-full h-11 sm:h-10 px-4 rounded-lg bg-primary-container text-on-primary-container hover:bg-primary hover:text-on-primary text-sm font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary disabled:opacity-60 disabled:cursor-not-allowed mt-0.5"
              >
                {loadingAction === 'email'
                  ? mode === 'signup'
                    ? 'Creating account…'
                    : 'Signing in…'
                  : loadingAction === 'reset'
                  ? 'Sending reset link…'
                  : mode === 'signup'
                  ? 'Create Account'
                  : mode === 'forgot'
                  ? 'Send Reset Link'
                  : 'Login'}
              </button>

              {mode === 'forgot' && (
                <button
                  type="button"
                  disabled={isBusy}
                  onClick={() => switchMode('login')}
                  className="w-full h-10 sm:h-9 text-xs font-medium text-on-surface-variant hover:text-on-surface transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary rounded-md"
                >
                  ← Back to Login
                </button>
              )}
            </form>

            {/* OAuth Providers */}
            {mode !== 'forgot' && (
              <>
                <div className="flex items-center gap-3">
                  <div className="h-px flex-1 bg-outline-variant/60" />
                  <span className="text-[11px] uppercase tracking-wider text-on-surface-variant">
                    or
                  </span>
                  <div className="h-px flex-1 bg-outline-variant/60" />
                </div>

                <div className="flex flex-col gap-2.5">
                  <button
                    type="button"
                    onClick={() => void handleProviderSignIn('google')}
                    disabled={isBusy}
                    className="w-full h-11 sm:h-10 px-4 rounded-lg bg-surface-container border border-outline-variant hover:bg-surface-container-high hover:border-outline text-sm font-medium text-on-surface flex items-center justify-center gap-2.5 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary disabled:opacity-60 disabled:cursor-not-allowed"
                  >
                    <svg width="17" height="17" viewBox="0 0 24 24" aria-hidden="true" className="shrink-0">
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
                    <span className="truncate">
                      {loadingAction === 'google'
                        ? 'Connecting to Google…'
                        : mode === 'signup'
                        ? 'Sign up with Google'
                        : 'Continue with Google'}
                    </span>
                  </button>

                  <button
                    type="button"
                    onClick={() => void handleProviderSignIn('github')}
                    disabled={isBusy}
                    className="w-full h-11 sm:h-10 px-4 rounded-lg bg-surface-container border border-outline-variant hover:bg-surface-container-high hover:border-outline text-sm font-medium text-on-surface flex items-center justify-center gap-2.5 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary disabled:opacity-60 disabled:cursor-not-allowed"
                  >
                    <svg
                      width="17"
                      height="17"
                      viewBox="0 0 24 24"
                      fill="currentColor"
                      aria-hidden="true"
                      className="shrink-0"
                    >
                      <path d="M12 2C6.48 2 2 6.59 2 12.25c0 4.53 2.87 8.37 6.84 9.73.5.09.68-.22.68-.49 0-.24-.01-.88-.01-1.73-2.78.62-3.37-1.37-3.37-1.37-.45-1.18-1.11-1.5-1.11-1.5-.91-.64.07-.62.07-.62 1 .07 1.53 1.06 1.53 1.06.9 1.57 2.35 1.12 2.92.85.09-.66.35-1.12.64-1.38-2.22-.26-4.56-1.14-4.56-5.08 0-1.12.39-2.04 1.03-2.76-.1-.26-.45-1.31.1-2.73 0 0 .84-.28 2.75 1.05A9.3 9.3 0 0112 6.84c.85 0 1.71.12 2.51.35 1.91-1.33 2.75-1.05 2.75-1.05.55 1.42.2 2.47.1 2.73.64.72 1.03 1.64 1.03 2.76 0 3.95-2.34 4.82-4.57 5.07.36.32.68.94.68 1.9 0 1.37-.01 2.48-.01 2.82 0 .27.18.59.69.49A10.22 10.22 0 0022 12.25C22 6.59 17.52 2 12 2z" />
                    </svg>
                    <span className="truncate">
                      {loadingAction === 'github'
                        ? 'Connecting to GitHub…'
                        : 'Continue with GitHub'}
                    </span>
                  </button>
                </div>
              </>
            )}

            {/* Switch Mode Footer Link */}
            {mode !== 'forgot' && (
              <p className="text-xs text-on-surface-variant text-center pt-1">
                {mode === 'login' ? (
                  <>
                    Don&apos;t have an account?{' '}
                    <button
                      type="button"
                      disabled={isBusy}
                      onClick={() => switchMode('signup')}
                      className="text-primary font-medium hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary rounded"
                    >
                      Sign Up
                    </button>
                  </>
                ) : (
                  <>
                    Already have an account?{' '}
                    <button
                      type="button"
                      disabled={isBusy}
                      onClick={() => switchMode('login')}
                      className="text-primary font-medium hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary rounded"
                    >
                      Login
                    </button>
                  </>
                )}
              </p>
            )}
            </div>
          </div>
        </div>
      </main>
    </div>
  );
};
