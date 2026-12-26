/**
 * Pure authentication form validation helpers.
 * Decoupled from React/Firebase so validation rules are deterministic and unit-testable.
 */

export interface AuthValidationResult {
  ok: boolean;
  errors: {
    fullName?: string;
    email?: string;
    password?: string;
    confirmPassword?: string;
  };
}

export interface PasswordStrength {
  score: 0 | 1 | 2 | 3 | 4;
  label: 'Too weak' | 'Weak' | 'Fair' | 'Strong';
}

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

export function validateEmailFormat(rawEmail: string): string | null {
  const email = (rawEmail || '').trim();
  if (!email) return 'Email address is required.';
  if (email.length > 254) return 'Email address is too long.';
  if (!EMAIL_RE.test(email)) return 'Enter a valid email address (for example, name@example.com).';
  return null;
}

export function validatePasswordStrength(password: string): string | null {
  if (!password) return 'Password is required.';
  if (password.length < 8) return 'Password must be at least 8 characters long.';
  if (password.length > 128) return 'Password must be 128 characters or fewer.';
  if (!/[a-z]/.test(password)) return 'Password must include at least one lowercase letter.';
  if (!/[A-Z]/.test(password)) return 'Password must include at least one uppercase letter.';
  if (!/\d/.test(password)) return 'Password must include at least one number.';
  return null;
}

export function getPasswordStrength(password: string): PasswordStrength {
  if (!password) return { score: 0, label: 'Too weak' };
  let score = 0;
  if (password.length >= 8) score += 1;
  if (/[a-z]/.test(password) && /[A-Z]/.test(password)) score += 1;
  if (/\d/.test(password)) score += 1;
  if (/[^a-zA-Z0-9]/.test(password) || password.length >= 12) score += 1;

  const clamped = Math.min(4, Math.max(0, score)) as 0 | 1 | 2 | 3 | 4;
  const label: PasswordStrength['label'] =
    clamped <= 1 ? 'Too weak' : clamped === 2 ? 'Weak' : clamped === 3 ? 'Fair' : 'Strong';
  return { score: clamped, label };
}

export function validateSignUpForm(fields: {
  fullName: string;
  email: string;
  password: string;
  confirmPassword: string;
}): AuthValidationResult {
  const errors: AuthValidationResult['errors'] = {};
  const name = (fields.fullName || '').trim();
  if (!name) {
    errors.fullName = 'Full name is required.';
  } else if (name.length < 2) {
    errors.fullName = 'Full name must be at least 2 characters.';
  } else if (name.length > 120) {
    errors.fullName = 'Full name must be 120 characters or fewer.';
  }

  const emailErr = validateEmailFormat(fields.email);
  if (emailErr) errors.email = emailErr;

  const passwordErr = validatePasswordStrength(fields.password);
  if (passwordErr) errors.password = passwordErr;

  if (!fields.confirmPassword) {
    errors.confirmPassword = 'Please confirm your password.';
  } else if (fields.password !== fields.confirmPassword) {
    errors.confirmPassword = 'Passwords do not match.';
  }

  return { ok: Object.keys(errors).length === 0, errors };
}

export function validateLoginForm(fields: {
  email: string;
  password: string;
}): AuthValidationResult {
  const errors: AuthValidationResult['errors'] = {};
  const emailErr = validateEmailFormat(fields.email);
  if (emailErr) errors.email = emailErr;

  if (!fields.password) {
    errors.password = 'Password is required.';
  }

  return { ok: Object.keys(errors).length === 0, errors };
}
