import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

// Verification specification for Firestore Security Rules invariants (used for emulator suites too)
export const DIRTY_DOZEN_CASES = [
  { name: 'Unauthenticated read on user profile', expected: 'PERMISSION_DENIED' },
  { name: 'Cross-user read on memories subcollection', expected: 'PERMISSION_DENIED' },
  { name: 'Unverified email write attempt', expected: 'PERMISSION_DENIED' },
  { name: 'Ghost field injection on create', expected: 'PERMISSION_DENIED' },
  { name: 'Identity spoofing via mismatched ownerId', expected: 'PERMISSION_DENIED' },
  { name: 'Mutating immutable createdAt/ownerId on update', expected: 'PERMISSION_DENIED' },
  { name: 'Client-forged timestamp != request.time', expected: 'PERMISSION_DENIED' },
  { name: 'Invalid document ID path variable', expected: 'PERMISSION_DENIED' },
  { name: 'Oversized memory content exceeding 4000 chars', expected: 'PERMISSION_DENIED' },
  { name: 'Oversized or non-numeric embedding array', expected: 'PERMISSION_DENIED' },
  { name: 'Orphaned message without existing parent conversation', expected: 'PERMISSION_DENIED' },
  { name: 'Shadow update adding unlisted keys', expected: 'PERMISSION_DENIED' },
] as const;

const ROOT_DIR = process.cwd();
const rules = fs.readFileSync(path.join(ROOT_DIR, 'firestore.rules'), 'utf8');
const blueprint = JSON.parse(
  fs.readFileSync(path.join(ROOT_DIR, 'firebase-blueprint.json'), 'utf8')
) as {
  entities: Record<
    string,
    { properties?: Record<string, { enum?: string[] }> }
  >;
};
const syncSource = fs.readFileSync(path.join(ROOT_DIR, 'dbase', 'firestoreSync.ts'), 'utf8');

function extractMatchBlock(source: string, headerPattern: RegExp): string {
  const match = headerPattern.exec(source);
  assert.ok(match, `Expected Firestore rules block matching ${headerPattern}`);
  const openIdx = source.indexOf('{', match.index + match[0].length);
  assert.notEqual(openIdx, -1, 'Expected opening brace for match block');
  let depth = 0;
  for (let i = openIdx; i < source.length; i++) {
    if (source[i] === '{') depth += 1;
    else if (source[i] === '}') depth -= 1;
    if (depth === 0) return source.slice(match.index, i + 1);
  }
  throw new Error(`Unclosed block for ${headerPattern}`);
}

describe('firestore.rules static security invariants', () => {
  it('enforces a root global catch-all deny', () => {
    assert.match(rules, /match \/\{document=\*\*\}\s*\{\s*allow read, write: if false;\s*\}/);
  });

  it('prevents bare isAdmin() audit log forging and binds every action atomically', () => {
    const auditBlock = extractMatchBlock(rules, /match \/admin_audit_logs\/\{logId\}/);
    assert.doesNotMatch(auditBlock, /\bisAdmin\(\)/, 'Audit log create must not accept bare isAdmin()');
    assert.doesNotMatch(auditBlock, /\bisSignedIn\(\)/, 'Audit log create must not accept bare isSignedIn()');
    assert.match(auditBlock, /isValidId\(logId\)/);
    assert.match(auditBlock, /isValidAdminAuditLog\(incoming\(\)\)/);
    assert.match(auditBlock, /incoming\(\)\.createdAt == request\.time/);
    assert.match(auditBlock, /isAuthorizedAtomicAuditEvent\(incoming\(\)\)/);
    assert.match(auditBlock, /allow update, delete: if false;/);

    const helperBlock = extractMatchBlock(rules, /function isAuthorizedAtomicAuditEvent\(data\)/);
    const expectedActions: Array<{ action: string; guard: RegExp; atomicity: RegExp }> = [
      {
        action: 'USER_DELETED',
        guard: /hasAdminPermission\('deleteUsers'\)/,
        atomicity: /!existsAfter\(\/databases\/\$\(database\)\/documents\/user_directory\/\$\(data\.targetUid\)\)/,
      },
      {
        action: 'USER_SUSPENDED',
        guard: /hasAdminPermission\('suspendUsers'\)/,
        atomicity: /getAfter\(\/databases\/\$\(database\)\/documents\/admin_user_controls\/\$\(data\.targetUid\)\)\.data\.suspended == true/,
      },
      {
        action: 'USER_RESTORED',
        guard: /hasAdminPermission\('suspendUsers'\)/,
        atomicity: /getAfter\(\/databases\/\$\(database\)\/documents\/admin_user_controls\/\$\(data\.targetUid\)\)\.data\.suspended == false/,
      },
      {
        action: 'SETTINGS_UPDATED',
        guard: /hasAdminPermission\('manageSettings'\)/,
        atomicity: /getAfter\(\/databases\/\$\(database\)\/documents\/admin_settings\/platform\)\.data\.updatedAt == request\.time/,
      },
      {
        action: 'ADMIN_GRANTED',
        guard: /isSuperAdmin\(\)/,
        atomicity: /!exists\(\/databases\/\$\(database\)\/documents\/admin_roles\/\$\(data\.targetUid\)\)/,
      },
      {
        action: 'ADMIN_ROLE_UPDATED',
        guard: /isSuperAdmin\(\)/,
        atomicity: /getAfter\(\/databases\/\$\(database\)\/documents\/admin_roles\/\$\(data\.targetUid\)\)\.data\.updatedAt == request\.time/,
      },
      {
        action: 'ADMIN_REVOKED',
        guard: /isSuperAdmin\(\)/,
        atomicity: /!existsAfter\(\/databases\/\$\(database\)\/documents\/admin_roles\/\$\(data\.targetUid\)\)/,
      },
    ];

    for (const spec of expectedActions) {
      assert.ok(helperBlock.includes(`'${spec.action}'`), `Missing action branch: ${spec.action}`);
      assert.match(helperBlock, spec.guard, `Missing permission guard for ${spec.action}`);
      assert.match(helperBlock, spec.atomicity, `Missing atomic batch check for ${spec.action}`);
    }

    // Server-only / removed standalone actions must NOT be client-writable in Firestore rules
    for (const forbidden of ['SESSION_REVOKED', 'TOKENS_RESET', 'BULK_UNVERIFIED_DELETED']) {
      assert.ok(
        !rules.includes(`'${forbidden}'`),
        `Direct client audit log action ${forbidden} must be disallowed in firestore.rules`
      );
    }
  });

  it('keeps AdminAuditLogRecord blueprint enum synchronized with firestore.rules', () => {
    const bpEnum = blueprint.entities.AdminAuditLogRecord?.properties?.action?.enum ?? [];
    const fnBlock = extractMatchBlock(rules, /function isValidAdminAuditLog\(data\)/);
    const listMatch = fnBlock.match(/data\.action in \[([\s\S]*?)\]/);
    assert.ok(listMatch, 'Expected action allowlist in isValidAdminAuditLog');
    const ruleActions = Array.from(listMatch[1].matchAll(/'([A-Z_]+)'/g)).map((m) => m[1]);
    assert.deepEqual([...ruleActions].sort(), [...bpEnum].sort());
  });

  it('commits every client admin mutation atomically via writeBatch with no standalone audit writes', () => {
    assert.match(syncSource, /\bwriteBatch\b/);
    assert.doesNotMatch(
      syncSource,
      /export\s+async\s+function\s+writeAdminAuditLog/,
      'Standalone client writeAdminAuditLog must not be exported'
    );
    assert.doesNotMatch(
      syncSource,
      /setDoc\(\s*doc\(\s*db,\s*'admin_audit_logs'/,
      'admin_audit_logs must only be written inside writeBatch'
    );
    const batchCommitCount = (syncSource.match(/await batch\.commit\(\)/g) ?? []).length;
    assert.equal(batchCommitCount, 6, 'Expected 6 atomic admin batch commits (suspend/restore, delete, settings, grant, update role, revoke role)');
  });

  it('enforces owner isolation, read-only token usage ledgers, and parent checks on messages', () => {
    for (const sub of ['memories', 'conversations', 'messages', 'projects', 'feedback']) {
      const re = new RegExp(`match \\/${sub}\\/\\{[^}]+\\}`);
      const block = extractMatchBlock(rules, re);
      assert.match(block, /isVerifiedOwner\(userId\)/, `${sub} must require isVerifiedOwner`);
      assert.match(block, /resource\.data\.ownerId == request\.auth\.uid/, `${sub} list must scope ownerId`);
    }

    const msgBlock = extractMatchBlock(rules, /match \/messages\/\{messageId\}/);
    assert.match(msgBlock, /exists\(\/databases\/\$\(database\)\/documents\/users\/\$\(userId\)\/conversations\/\$\(conversationId\)\)/);

    for (const ledger of ['usage', 'usage_events']) {
      const block = extractMatchBlock(rules, new RegExp(`match \\/${ledger}\\/\\{[^}]+\\}`));
      assert.match(block, /allow create, update, delete: if false;/, `${ledger} must be strictly read-only for clients`);
    }
  });

  it('protects primary super admin and enforces strict field/ID/size constraints', () => {
    assert.match(rules, /function isValidId\(id\)/);
    assert.match(rules, /data\.content\.size\(\) <= 4000/);
    assert.match(rules, /data\.embedding\.size\(\) <= 3072/);
    assert.match(rules, /incoming\(\)\.createdAt == request\.time/);
    assert.match(rules, /incoming\(\)\.ownerId == existing\(\)\.ownerId/);
    assert.match(rules, /incoming\(\)\.diff\(existing\(\)\)\.affectedKeys\(\)\.hasOnly/);
    assert.match(rules, /!isProtectedSuperAdminUid\(userId\)/);
    assert.match(rules, /allow delete: if false;/, 'admin_settings delete must remain denied');
  });

  it('keeps the 12-case emulator checklist available for Java-enabled environments', () => {
    assert.equal(DIRTY_DOZEN_CASES.length, 12);
    assert.ok(DIRTY_DOZEN_CASES.every((c) => c.expected === 'PERMISSION_DENIED'));
  });
});
