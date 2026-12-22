import { initializeApp } from 'firebase/app';
import {
  browserLocalPersistence,
  browserSessionPersistence,
  createUserWithEmailAndPassword,
  getAuth,
  getRedirectResult,
  GithubAuthProvider,
  GoogleAuthProvider,
  inMemoryPersistence,
  sendEmailVerification,
  sendPasswordResetEmail,
  setPersistence,
  signInWithEmailAndPassword,
  signInWithPopup,
  signOut,
  updateProfile,
  User,
} from 'firebase/auth';
import { doc, getDocFromServer, getFirestore } from 'firebase/firestore';
import firebaseConfig from '../../firebase-applet-config.json';

const app = initializeApp(firebaseConfig);
export const db = getFirestore(app, firebaseConfig.firestoreDatabaseId);
export const auth = getAuth(app);
export const googleProvider = new GoogleAuthProvider();
export const githubProvider = new GithubAuthProvider();
githubProvider.addScope('user:email');

export enum OperationType {
  CREATE = 'create',
  UPDATE = 'update',
  DELETE = 'delete',
  LIST = 'list',
  GET = 'get',
  WRITE = 'write',
}

export interface FirestoreDiagnostics {
  projectId: string;
  databaseId: string;
  errorCode?: string | null;
  tokenEmailVerified?: boolean | null;
  tokenSubMatches?: boolean | null;
  signInProvider?: string | null;
}

export interface FirestoreErrorInfo {
  error: string;
  operationType: OperationType;
  path: string | null;
  authInfo: {
    userId?: string | null;
    email?: string | null;
    emailVerified?: boolean | null;
    isAnonymous?: boolean | null;
    tenantId?: string | null;
    providerInfo?: {
      providerId?: string | null;
      email?: string | null;
    }[];
  };
  diagnostics?: FirestoreDiagnostics;
}

export function handleFirestoreError(
  error: unknown,
  operationType: OperationType,
  path: string | null,
  diagnostics?: Partial<FirestoreDiagnostics>
): never {
  const errorCode =
    error && typeof error === 'object' && 'code' in error
      ? String((error as { code?: unknown }).code || '')
      : null;

  const errInfo: FirestoreErrorInfo = {
    error: error instanceof Error ? error.message : String(error),
    authInfo: {
      userId: auth.currentUser?.uid,
      email: auth.currentUser?.email ? '[redacted]' : null,
      emailVerified: auth.currentUser?.emailVerified,
      isAnonymous: auth.currentUser?.isAnonymous,
      tenantId: auth.currentUser?.tenantId,
      providerInfo:
        auth.currentUser?.providerData?.map((provider) => ({
          providerId: provider.providerId,
          email: provider.email ? '[redacted]' : null,
        })) || [],
    },
    operationType,
    path,
    diagnostics: {
      projectId: firebaseConfig.projectId,
      databaseId: firebaseConfig.firestoreDatabaseId,
      errorCode,
      ...diagnostics,
    },
  };
  console.error('Firestore Error: ', JSON.stringify(errInfo));
  throw new Error(JSON.stringify(errInfo));
}

export async function testConnection(): Promise<void> {
  try {
    await getDocFromServer(doc(db, 'test', 'connection'));
  } catch (error) {
    if (error instanceof Error && error.message.includes('the client is offline')) {
      console.error('Please check your Firebase configuration.');
    }
  }
}

void testConnection();

export async function applyAuthPersistence(rememberMe: boolean): Promise<void> {
  const preferred = rememberMe ? browserLocalPersistence : browserSessionPersistence;
  try {
    await setPersistence(auth, preferred);
  } catch {
    // Embedded iframes or private browsing modes can block web storage; fall back cleanly.
    try {
      await setPersistence(auth, inMemoryPersistence);
    } catch {
      // Proceed with Firebase's default active persistence.
    }
  }
}

export async function signInWithGoogle(rememberMe = true): Promise<User> {
  await applyAuthPersistence(rememberMe);
  const result = await signInWithPopup(auth, googleProvider);
  return result.user;
}

export async function signInWithGitHub(rememberMe = true): Promise<User> {
  await applyAuthPersistence(rememberMe);
  const result = await signInWithPopup(auth, githubProvider);
  return result.user;
}

export async function signUpWithEmail(params: {
  fullName: string;
  email: string;
  password: string;
  rememberMe?: boolean;
}): Promise<{ user: User; verificationSent: boolean }> {
  await applyAuthPersistence(params.rememberMe ?? true);
  const normalizedEmail = params.email.trim().toLowerCase();
  const result = await createUserWithEmailAndPassword(
    auth,
    normalizedEmail,
    params.password
  );
  const trimmedName = params.fullName.trim();
  if (trimmedName) {
    try {
      await updateProfile(result.user, { displayName: trimmedName });
      await result.user.getIdToken(true);
    } catch {
      // Account is already created; profile name syncs on next refresh.
    }
  }
  let verificationSent = false;
  try {
    await sendEmailVerification(result.user);
    verificationSent = true;
  } catch {
    // User account is still created; verification can be resent from the workspace banner.
  }
  return { user: auth.currentUser ?? result.user, verificationSent };
}

export async function signInWithEmail(params: {
  email: string;
  password: string;
  rememberMe?: boolean;
}): Promise<User> {
  await applyAuthPersistence(params.rememberMe ?? true);
  const normalizedEmail = params.email.trim().toLowerCase();
  const result = await signInWithEmailAndPassword(
    auth,
    normalizedEmail,
    params.password
  );
  return auth.currentUser ?? result.user;
}

export async function requestPasswordReset(email: string): Promise<void> {
  await sendPasswordResetEmail(auth, email.trim().toLowerCase());
}

export async function resendVerificationEmail(user: User): Promise<void> {
  await sendEmailVerification(user);
}

export async function consumeOAuthRedirectResult(): Promise<User | null> {
  try {
    const result = await getRedirectResult(auth);
    return result?.user ?? null;
  } catch {
    return null;
  }
}

export async function signOutUser(): Promise<void> {
  await signOut(auth);
}

export function formatAuthError(
  err: unknown,
  providerLabel: 'Google' | 'GitHub' | 'Email'
): string {
  const code =
    err && typeof err === 'object' && 'code' in err
      ? String((err as { code?: unknown }).code || '')
      : '';
  switch (code) {
    case 'auth/popup-closed-by-user':
    case 'auth/cancelled-popup-request':
      return `${providerLabel} sign-in window was closed before completing.`;
    case 'auth/popup-blocked':
      return `Browser blocked the ${providerLabel} sign-in popup. Allow popups for this site and try again.`;
    case 'auth/operation-not-allowed':
      return `${providerLabel} sign-in is not yet enabled in Firebase Console (Authentication → Sign-in method → ${
        providerLabel === 'Email' ? 'Email/Password' : providerLabel
      }).`;
    case 'auth/email-already-in-use':
      return 'An account with this email already exists. Switch to Login or reset your password.';
    case 'auth/invalid-email':
      return 'Please enter a valid email address.';
    case 'auth/weak-password':
      return 'Password is too weak. Use at least 8 characters with uppercase, lowercase, and a number.';
    case 'auth/invalid-credential':
    case 'auth/invalid-login-credentials':
    case 'auth/wrong-password':
    case 'auth/user-not-found':
      return 'Incorrect email or password. If you originally signed in with Google or GitHub, use that button below or click "Forgot password?" to set a password.';
    case 'auth/missing-password':
      return 'Please enter your password.';
    case 'auth/missing-email':
      return 'Please enter your email address.';
    case 'auth/user-disabled':
      return 'This account has been disabled. Contact support for help.';
    case 'auth/too-many-requests':
      return 'Too many attempts. Please wait a few minutes before trying again.';
    case 'auth/account-exists-with-different-credential':
    case 'auth/credential-already-in-use':
      return 'An account already exists with this email using a different sign-in provider. Sign in with the original provider first.';
    case 'auth/unauthorized-domain':
      return 'This domain is not authorized for Firebase sign-in. Add it under Firebase Console → Authentication → Settings → Authorized domains.';
    case 'auth/network-request-failed':
      return 'Network error while contacting the authentication server. Check your connection and retry.';
    default:
      return err instanceof Error && err.message
        ? err.message.replace(/^Firebase:\s*/i, '')
        : `Unable to complete ${providerLabel} authentication. Please try again.`;
  }
}

