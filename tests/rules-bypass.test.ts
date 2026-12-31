import { describe, expect, it } from 'vitest';
import { auditFirestoreRules } from '../src/analyzers/rules-analyzer.js';
import type { AuditFinding } from '../src/types.js';

const HELPERS = `
    function isSignedIn() { return request.auth != null; }
    function isAdmin() { return request.auth.token.admin == true; }
    function isUser(id) { return request.auth.uid == id; }`;

function ruleset(body: string, helpers = HELPERS): string {
  return `rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {${helpers}
${body}
  }
}
`;
}

function audit(body: string, helpers?: string): AuditFinding[] {
  return auditFirestoreRules(ruleset(body, helpers)).findings;
}

function ids(findings: AuditFinding[]): string[] {
  return findings.map((f) => f.ruleId);
}

/** Rule IDs for a single `allow` in /posts, or in the collection given. */
function check(allow: string, collection = 'posts', id = 'postId'): string[] {
  return ids(audit(`match /${collection}/{${id}} { ${allow} }`));
}

const ACCESS_RULES = ['FS-RULE-001', 'FS-RULE-002', 'FS-RULE-004', 'FS-RULE-009', 'FS-RULE-015', 'FS-RULE-016'];

function expectNoAccessFinding(found: string[]): void {
  expect(found.filter((id) => ACCESS_RULES.includes(id))).toEqual([]);
}

describe('helper function expansion', () => {
  it('decides by the argument at the call site, not by the parameter name', () => {
    expectNoAccessFinding(check('allow update: if isUser(resource.data.ownerId);'));
    // Comparing the caller with the caller only proves that someone is signed in.
    expect(check('allow update: if isUser(request.auth.uid);')).toContain('FS-RULE-004');
  });

  it('passes a literal argument through to the condition', () => {
    const helpers = 'function when(flag) { return flag; }';
    const body = (arg: string) => `match /posts/{p} { allow read: if when(${arg}); }`;
    expect(ids(audit(body('true'), helpers))).toContain('FS-RULE-001');
    expect(audit(body('false'), helpers)).toEqual([]);
  });

  it('substitutes swapped names at the same time', () => {
    const helpers = `
    function pick(a, b) { return a; }
    function swap(a, b) { return pick(b, a); }`;
    const body = (args: string) => `match /posts/{p} { allow read: if swap(${args}); }`;
    expect(ids(audit(body('false, true'), helpers))).toContain('FS-RULE-001');
    expect(audit(body('true, false'), helpers)).toEqual([]);
  });

  it('leaves fields, strings, and path segments alone when they share a parameter name', () => {
    const helpers = `
    function isMember(users) {
      return exists(/databases/$(database)/documents/users/$(users)) && resource.data.users == 'users';
    }`;
    const [finding] = audit(
      `match /docs/{d} { allow update: if isMember(request.auth.uid) || request.auth.uid != null; }`,
      helpers,
    ).filter((f) => f.ruleId === 'FS-RULE-004');
    expect(finding?.message).toContain('`request.auth.uid != null`');
    expectNoAccessFinding(ids(audit(`match /docs/{d} { allow update: if isMember(request.auth.uid); }`, helpers)));
  });

  it('keeps the grouping of an argument that contains ||', () => {
    const helpers = 'function both(a, b) { return a && b; }';
    const strong = 'request.auth.uid == resource.data.ownerId';
    const body = `match /docs/{d} { allow update: if both(${strong}, resource.data.a == 1 || request.auth != null); }`;
    expectNoAccessFinding(ids(audit(body, helpers)));
  });

  it('reads arguments with nested calls and commas', () => {
    const helpers = 'function first(a, b) { return a; }';
    const body = `match /posts/{p} {
      allow read: if first(true, get(/databases/$(database)/documents/x/$(p)).data.tags.hasAny(['a', 'b)']));
    }`;
    expect(ids(audit(body, helpers))).toContain('FS-RULE-001');
  });

  it('expands let bindings', () => {
    const helpers = `
    function isEditor() {
      let user = get(/databases/$(database)/documents/users/$(request.auth.uid)).data;
      return user.role == 'editor';
    }
    function anyone() { let auth = request.auth; return auth != null; }`;
    expectNoAccessFinding(ids(audit('match /{doc=**} { allow update: if isEditor(); }', helpers)));
    expect(ids(audit('match /docs/{d} { allow update: if anyone(); }', helpers))).toContain('FS-RULE-004');
  });

  it('uses the helper from the nearest enclosing block', () => {
    const findings = audit(
      `match /a/{x} {
      function canRead() { return true; }
      allow read: if canRead();
    }
    match /b/{x} {
      function canRead() { return false; }
      allow read: if canRead();
    }`,
    );
    expect(findings.map((f) => [f.ruleId, f.matchPath])).toEqual([
      ['FS-RULE-001', '/databases/{database}/documents/a/{x}'],
    ]);
  });

  it('reports recursive helpers instead of passing them', () => {
    expect(ids(audit('match /posts/{p} { allow read: if loop(); }', 'function loop() { return loop(); }'))).toEqual([
      'FS-RULE-016',
    ]);
  });
});

describe('|| bypasses', () => {
  it('flags a signed-in branch next to an admin check and names it', () => {
    const [finding] = audit('match /posts/{p} { allow update: if isAdmin() || isSignedIn(); }').filter(
      (f) => f.ruleId === 'FS-RULE-004',
    );
    expect(finding).toMatchObject({ severity: 'high', line: 7 });
    expect(finding?.message).toContain('The `||` branch `request.auth != null` is enough on its own.');
  });

  it.each([
    ['isSignedIn() || isAdmin()', 'the weak branch comes first'],
    ['isAdmin() || (isUser(postId) || isSignedIn())', 'the weak branch is nested'],
    ['isAdmin() && isUser(postId) || isSignedIn()', '&& binds tighter than ||'],
    ['(isAdmin() || isSignedIn()) && resource.data.open == true', 'the group is combined with a non-auth check'],
    ['isAdmin() ? true : isSignedIn()', 'a conditional hides the branch'],
    ['(isAdmin() || isSignedIn()) == true', 'a comparison hides the group'],
    ['!(!isAdmin() && !isSignedIn())', 'a negated && acts as ||'],
    ['debug(isAdmin() || isSignedIn())', 'the built-in debug() returns its argument'],
    ['isAdmin() || request.auth.uid != null', 'the uid is only compared with null'],
    ['isAdmin() || request.auth.uid != resource.data.blockedId', 'everyone but one user gets in'],
    ['isAdmin() || !request.auth.token.banned', 'everyone who is not banned gets in'],
    ['isAdmin() || request.auth.token.email_verified == true', 'any verified account gets in'],
    ['isAdmin()||isSignedIn()', 'there is no whitespace'],
  ])('flags an update when `%s` (%s)', (condition) => {
    expect(check(`allow update: if ${condition};`)).toContain('FS-RULE-004');
  });

  it.each([
    'isAdmin() || true',
    'true || isAdmin()',
    'isAdmin() || (false || true)',
    "isAdmin() || 'a' == 'a'",
    'isAdmin() || 1 == 1',
    '!(isAdmin() && false)',
  ])('flags `%s` as public access', (condition) => {
    const findings = audit(`match /posts/{p} { allow read: if ${condition}; }`);
    expect(ids(findings)).toEqual(['FS-RULE-001']);
  });

  it('says that a branch is always true when that is the cause', () => {
    const [finding] = audit('match /posts/{p} { allow read: if isAdmin() || true; }');
    expect(finding?.message).toContain('one `||` branch is always true');
  });

  it('flags a masked read on a sensitive collection and on one the rule itself guards', () => {
    expect(check('allow read: if isAdmin() || isSignedIn();', 'users')).toContain('FS-RULE-009');
    expect(check('allow read: if isAdmin() || isSignedIn();', 'recipes')).toContain('FS-RULE-009');
    // With no stronger branch, a collection that is not sensitive by name stays readable.
    expect(check('allow read: if isSignedIn();', 'recipes')).toEqual([]);
  });

  it('flags a weak branch on a recursive wildcard', () => {
    expect(ids(audit('match /{doc=**} { allow delete: if isAdmin() || isSignedIn(); }'))).toContain('FS-RULE-002');
  });

  it('flags an unverified email in one branch when another branch verifies it', () => {
    const email = "request.auth.token.email == 'a@example.com'";
    const verified = `${email} && request.auth.token.email_verified == true`;
    expect(check(`allow read: if (${verified}) || ${email};`)).toContain('FS-RULE-005');
    expect(check(`allow read: if (${verified}) || (${verified});`)).not.toContain('FS-RULE-005');
  });

  it.each([
    'isAdmin() || isUser(resource.data.ownerId)',
    'isSignedIn() && (isAdmin() || isUser(resource.data.ownerId))',
    'isAdmin() || request.auth.uid in resource.data.members',
    'isAdmin() || resource.data.members.hasAny([request.auth.uid])',
    "isAdmin() || resource.data.roles[request.auth.uid] in ['owner', 'writer']",
    'isAdmin() || exists(/databases/$(database)/documents/members/$(request.auth.uid))',
    'isSignedIn() ? isAdmin() : false',
  ])('stays quiet when every way in is strong: `%s`', (condition) => {
    expectNoAccessFinding(check(`allow update: if ${condition};`));
  });

  it('stays quiet on a read of public documents next to an owner check', () => {
    expect(check('allow read: if resource.data.public == true || isUser(userId);', 'users', 'userId')).toEqual([]);
  });
});

describe('spoofed owner on create', () => {
  const title = "request.resource.data.title is string";

  it.each([
    ['isSignedIn()', 'only a sign-in check'],
    [`isSignedIn() && ${title}`, 'validated fields but no owner'],
    [`isSignedIn() && request.resource.data.ownerId is string`, 'the owner is checked for type only'],
    ['isSignedIn() && request.resource.data.ownerId != null', 'the owner is checked for presence only'],
    ['isAdmin() || isSignedIn()', 'an admin branch hides the weak one'],
    [
      'isSignedIn() && exists(/databases/$(database)/documents/members/$(request.auth.uid))',
      'membership does not say who the author is',
    ],
  ])('flags create when `%s` (%s)', (condition) => {
    expect(check(`allow create: if ${condition};`)).toContain('FS-RULE-015');
  });

  it('flags allow write, because write includes create', () => {
    expect(check('allow write: if isSignedIn();')).toContain('FS-RULE-015');
  });

  it('flags a user document that any signed-in user can create', () => {
    const findings = audit(`match /users/{userId} { allow create: if isSignedIn() && ${title}; }`);
    const finding = findings.find((f) => f.ruleId === 'FS-RULE-015');
    expect(finding?.severity).toBe('high');
    expect(finding?.recommendation).toContain('request.auth.uid == userId');
  });

  it('recommends the owner field that the rules already use', () => {
    const findings = audit(`match /listings/{id} {
      allow create: if isSignedIn();
      allow update: if resource.data.sellerRef == request.auth.uid;
    }`);
    const finding = findings.find((f) => f.ruleId === 'FS-RULE-015');
    expect(finding?.recommendation).toContain('request.resource.data.sellerRef == request.auth.uid');
  });

  it.each([
    ['posts', 'postId', 'isSignedIn() && request.resource.data.authorId == request.auth.uid'],
    ['posts', 'postId', 'request.auth.uid == request.resource.data.authorId'],
    ['posts', 'postId', 'isUser(request.resource.data.authorId)'],
    ['posts', 'postId', 'isAdmin()'],
    ['posts', 'postId', "isSignedIn() && request.auth.uid in ['uid-of-the-editor']"],
    ['posts', 'postId', 'exists(/databases/$(database)/documents/admins/$(request.auth.uid))'],
    ['chats', 'chatId', 'request.auth.uid in request.resource.data.members'],
    ['users', 'userId', 'isUser(userId)'],
    // The document cannot hold an owner field, so there is no owner to forge.
    ['posts', 'postId', "isSignedIn() && request.resource.data.keys().hasOnly(['title', 'body'])"],
  ])('stays quiet on /%s/{%s} when `%s`', (collection, id, condition) => {
    expect(check(`allow create: if ${condition};`, collection, id)).not.toContain('FS-RULE-015');
  });

  it('stays quiet when the test needs an existing document, which create never has', () => {
    expect(check('allow write: if request.auth.uid in resource.data.members;', 'chats')).not.toContain('FS-RULE-015');
  });

  it('stays quiet on collections that show no sign of an owner', () => {
    expect(check('allow create: if isSignedIn();', 'pageviews', 'id')).not.toContain('FS-RULE-015');
  });
});

describe('firestore-guard-disable-next-line', () => {
  const open = (comment: string, eol = '\n') =>
    ids(
      auditFirestoreRules(
        ruleset(`    match /{doc=**} {\n      ${comment}\n      allow read: if true;\n    }`).replaceAll('\n', eol),
      ).findings,
    );

  it('drops only the named rule', () => {
    expect(open('// nothing here')).toEqual(['FS-RULE-001', 'FS-RULE-002']);
    expect(open('// firestore-guard-disable-next-line FS-RULE-001')).toEqual(['FS-RULE-002']);
    expect(open('// firestore-guard-disable-next-line FS-RULE-010')).toEqual(['FS-RULE-001', 'FS-RULE-002']);
  });

  it('accepts several IDs, a reason, and Windows line endings', () => {
    expect(open('// firestore-guard-disable-next-line FS-RULE-001, FS-RULE-002')).toEqual([]);
    expect(open('//firestore-guard-disable-next-line FS-RULE-001,FS-RULE-002 public landing page')).toEqual([]);
    expect(open('// firestore-guard-disable-next-line FS-RULE-001, FS-RULE-002', '\r\n')).toEqual([]);
  });

  it('raises the score with the finding gone', () => {
    const body = '    match /pages/{p} {\n      // firestore-guard-disable-next-line FS-RULE-001\n      allow read: if true;\n    }';
    expect(auditFirestoreRules(ruleset(body)).summary).toMatchObject({ score: 100, total: 0 });
  });

  it.each([
    ['// firestore-guard-disable-next-line', 'no rule ID'],
    ['// firestore-guard-disable-next-line all', 'not a rule ID'],
    ['// firestore-guard-disable-next-line FS-RULE-0010', 'too many digits'],
    ['// firestore-guard-disable-next-line FS-RULE-001x', 'trailing characters'],
    ['// see firestore-guard-disable-next-line FS-RULE-001', 'the directive does not start the comment'],
    ['/* // firestore-guard-disable-next-line FS-RULE-001 */', 'inside a block comment'],
    ["function s() { return '// firestore-guard-disable-next-line FS-RULE-001'; }", 'inside a string'],
    ['// firestore-guard-disable-next-line FS-RULE-001\n', 'a blank line in between'],
    ['// firestore-guard-disable-next-line FS-RULE-001\n      // another comment', 'a comment in between'],
  ])('ignores `%s` (%s)', (comment) => {
    expect(open(comment)).toContain('FS-RULE-001');
  });

  it('covers one statement and not the one after it', () => {
    const findings = audit(`match /pages/{p} {
      // firestore-guard-disable-next-line FS-RULE-001
      allow get: if true;
      allow list: if true;
    }`);
    expect(findings.map((f) => f.snippet)).toEqual(['allow list: if true;']);
  });

  it('above a match line, covers the allow statements of that block but not nested blocks', () => {
    const findings = audit(`// firestore-guard-disable-next-line FS-RULE-001
    match /pages/{p} {
      allow get: if true;
      match /private/{x} {
        allow get: if true;
      }
    }`);
    expect(findings.map((f) => f.matchPath)).toEqual(['/databases/{database}/documents/pages/{p}/private/{x}']);
  });

  it('works above a legacy rules_version line', () => {
    const rules = ruleset('').replace("'2'", "'1'");
    expect(ids(auditFirestoreRules(rules).findings)).toEqual(['FS-RULE-003']);
    const suppressed = `// firestore-guard-disable-next-line FS-RULE-003\n${rules}`;
    expect(auditFirestoreRules(suppressed).findings).toEqual([]);
  });
});

describe('syntax that used to hide a rule', () => {
  it.each([
    ['allow read, write: if(true);', 'no space after if'],
    ['allow read : if true;', 'a space before the colon'],
    ["allow read: if request.auth.token.x == ';' || true;", 'a semicolon in a string'],
    ['allow read: if /* why? ; */ true;', 'a comment in the condition'],
    ['allow\n read\n :\n if\n true\n ;', 'one word per line'],
    ['allow read: if true', 'a missing semicolon'],
  ])('still flags `%s` (%s)', (allow) => {
    expect(check(allow)).toContain('FS-RULE-001');
  });

  it.each([
    ['match /posts/{p} { allow read if true; }', 'a missing colon'],
    ['match /posts/{ p } { allow read: if true; }', 'spaces in a wildcard'],
    ['matches /posts/{p} { allow read: if true; }', 'a misspelled match'],
    ['match /posts/{p} { allow read: if true;', 'a missing brace'],
    ['match /posts/{p} { allow read: if (isAdmin(); }', 'an unclosed parenthesis'],
  ])('reports what it cannot read: `%s` (%s)', (body) => {
    expect(ids(audit(body))).toContain('FS-RULE-016');
  });

  it('counts a repeated lookup once, as Firestore bills it', () => {
    const helpers = `
    function me() { return get(/databases/$(database)/documents/users/$(request.auth.uid)).data; }`;
    const same = 'me().a == 1 && me().b == 2 && me().c == 3';
    expect(ids(audit(`match /docs/{d} { allow get: if ${same}; }`, helpers))).not.toContain('FS-RULE-012');
  });
});

describe('hostile input', () => {
  const doublingHelpers = Array.from(
    { length: 19 },
    (_, i) => `function f${i + 1}(a) { return f${i}(a) || f${i}(a); }`,
  ).join('\n');

  it.each([
    ['a long path segment', `match /${'a'.repeat(200_000)} ;`, ''],
    ['deep parentheses', `match /a/{x} { allow read: if ${'('.repeat(50_000)}true${')'.repeat(50_000)}; }`, ''],
    ['whitespace after allow', `match /a/{x} { allow ${' '.repeat(200_000)}}`, ''],
    ['helpers that double 19 times', 'match /a/{x} { allow read: if f19(1); }', `${doublingHelpers} function f0(a) { return a; }`],
  ])(
    'finishes and does not score 100 on %s',
    (_name, body, helpers) => {
      expect(auditFirestoreRules(ruleset(body, helpers)).summary.score).toBeLessThan(100);
    },
    20_000,
  );
});
