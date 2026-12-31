import { describe, expect, it } from 'vitest';
import { auditFirestoreRules } from '../src/analyzers/rules-analyzer.js';

describe('auditFirestoreRules', () => {
  it('scores a well-hardened ruleset cleanly', () => {
    const secureRules = `
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    function isOwner(userId) {
      return request.auth != null && request.auth.uid == userId;
    }

    match /users/{userId} {
      allow get: if isOwner(userId);
      allow create: if isOwner(userId)
        && request.resource.data.keys().hasOnly(['displayName', 'bio'])
        && request.resource.data.displayName is string
        && request.resource.data.displayName.size() <= 80;
      allow update: if isOwner(userId)
        && request.resource.data.diff(resource.data).affectedKeys().hasOnly(['displayName', 'bio'])
        && request.resource.data.displayName is string
        && request.resource.data.displayName.size() <= 80;
      allow delete: if isOwner(userId);
    }

    match /{document=**} {
      allow read, write: if false;
    }
  }
}
`;
    const report = auditFirestoreRules(secureRules, 'firestore.rules');
    expect(report.summary.score).toBe(100);
    expect(report.summary.grade).toBe('A');
    expect(report.findings).toHaveLength(0);
  });

  it('flags unrestricted public access, recursive wildcard, and missing rules_version', () => {
    const openRules = `
service cloud.firestore {
  match /databases/{database}/documents {
    match /{document=**} {
      allow read, write: if true;
    }
  }
}
`;
    const report = auditFirestoreRules(openRules);
    const ids = report.findings.map((f) => f.ruleId);
    expect(ids).toContain('FS-RULE-001');
    expect(ids).toContain('FS-RULE-002');
    expect(ids).toContain('FS-RULE-003');
    expect(report.summary.grade).toBe('F');
  });

  it('expands helper functions to catch broad authenticated writes and sensitive collection reads', () => {
    const rules = `
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    function isSignedIn() {
      return request.auth != null;
    }
    match /users/{userId} {
      allow read: if isSignedIn();
      allow write: if isSignedIn();
    }
  }
}
`;
    const report = auditFirestoreRules(rules);
    const ids = report.findings.map((f) => f.ruleId);
    expect(ids).toContain('FS-RULE-004');
    expect(ids).toContain('FS-RULE-009');
    expect(ids).toContain('FS-RULE-010');
    expect(ids).toContain('FS-RULE-013');
  });

  it('detects unverified email check and allows verified email check', () => {
    const unverified = `
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /admin/{docId} {
      allow read: if request.auth.token.email == 'admin@example.com';
    }
  }
}
`;
    const verified = `
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /admin/{docId} {
      allow read: if request.auth.token.email == 'admin@example.com'
        && request.auth.token.email_verified == true;
    }
  }
}
`;
    expect(auditFirestoreRules(unverified).findings.map((f) => f.ruleId)).toContain('FS-RULE-005');
    expect(auditFirestoreRules(verified).findings.map((f) => f.ruleId)).not.toContain('FS-RULE-005');
  });

  it('detects create vs update validation bypass and unprotected sensitive role field', () => {
    const rules = `
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /users/{userId} {
      allow create: if request.auth.uid == userId
        && request.resource.data.role == 'member'
        && request.resource.data.name is string;
      allow update: if request.auth.uid == userId;
    }
  }
}
`;
    const report = auditFirestoreRules(rules);
    const ids = report.findings.map((f) => f.ruleId);
    expect(ids).toContain('FS-RULE-006');
    expect(ids).toContain('FS-RULE-007');
  });

  it('detects hasOnly() without ownership check, time-bomb rules, and excessive get() calls', () => {
    const rules = `
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /posts/{postId} {
      allow update: if request.auth != null
        && request.resource.data.diff(resource.data).affectedKeys().hasOnly(['likes']);
      allow list: if get(/databases/$(database)/documents/a/1).data.ok == true
        && get(/databases/$(database)/documents/b/2).data.ok == true
        && exists(/databases/$(database)/documents/c/3);
    }
    match /temp/{docId} {
      allow read: if request.time < timestamp.date(2024, 1, 1);
    }
  }
}
`;
    const report = auditFirestoreRules(rules);
    const ids = report.findings.map((f) => f.ruleId);
    expect(ids).toContain('FS-RULE-008');
    expect(ids).toContain('FS-RULE-011');
    expect(ids).toContain('FS-RULE-012');
  });

  it('handles empty input gracefully', () => {
    const report = auditFirestoreRules('   ');
    expect(report.findings.map((f) => f.ruleId)).toContain('FS-RULE-014');
  });
});

describe('every rule reports its pattern on the right line and stays quiet on the fix', () => {
  const owner = 'request.auth.uid == userId';
  const typed = 'request.resource.data.name is string';
  const lookup = (id: string) => `exists(/databases/$(database)/documents/x/${id})`;
  const audit = (allows: string, path = '/users/{userId}') =>
    auditFirestoreRules(`rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match ${path} {
      ${allows}
    }
  }
}`).findings.map((f) => `${f.ruleId} ${f.severity} ${f.line}`);

  it.each<[string, string, string, string?]>([
    ['FS-RULE-001 critical 5', 'allow read;', 'allow get: if false;'],
    ['FS-RULE-002 critical 5', 'allow write: if resource.data.a == 1;', `allow write: if ${owner};`, '/{doc=**}'],
    ['FS-RULE-004 high 5', `allow delete: if request.auth != null;`, `allow delete: if ${owner};`],
    [
      'FS-RULE-005 high 5',
      "allow get: if request.auth.token.email == 'a@b.c';",
      "allow get: if request.auth.token.email == 'a@b.c' && request.auth.token.email_verified;",
    ],
    [
      'FS-RULE-006 high 6',
      `allow create: if ${owner} && ${typed};\n      allow update: if ${owner};`,
      `allow create: if ${owner} && ${typed};\n      allow update: if ${owner} && ${typed};`,
    ],
    [
      'FS-RULE-007 high 5',
      `allow update: if ${owner} && ${typed} && request.resource.data.role == 'member';`,
      `allow update: if ${owner} && ${typed} && request.resource.data.role == resource.data.role && resource.data.role == request.resource.data.role;`,
    ],
    [
      'FS-RULE-007 high 6',
      `allow create: if ${owner} && ${typed} && request.resource.data.tier == 'free';\n      allow update: if ${owner} && ${typed};`,
      `allow create: if ${owner} && ${typed} && request.resource.data.tier == 'free';\n      allow update: if ${owner} && ${typed} && request.resource.data.tier == resource.data.tier;`,
    ],
    [
      'FS-RULE-008 medium 5',
      "allow update: if request.auth != null && request.resource.data.keys().hasOnly(['a']);",
      `allow update: if ${owner} && request.resource.data.keys().hasOnly(['a']);`,
    ],
    ['FS-RULE-009 medium 5', 'allow list: if request.auth != null;', `allow list: if ${owner};`],
    ['FS-RULE-010 medium 5', `allow create: if ${owner};`, `allow create: if ${owner} && ${typed};`],
    ['FS-RULE-010 medium 5', `allow update: if ${owner};`, `allow delete: if ${owner};`],
    [
      'FS-RULE-011 medium 5',
      'allow get: if request.time < timestamp.date(2020, 1, 1);',
      'allow get: if request.time > timestamp.date(2020, 1, 1);',
    ],
    [
      'FS-RULE-012 low 5',
      `allow get: if ${lookup('1')} && ${lookup('2')} && ${lookup('3')};`,
      `allow get: if ${lookup('1')} && ${lookup('2')} && ${lookup('1')};`,
    ],
    ['FS-RULE-012 low 5', `allow list: if ${lookup('1')};`, `allow get: if ${lookup('1')};`],
    [
      'FS-RULE-013 low 5',
      `allow write: if ${owner} && ${typed};`,
      `allow create, update, delete: if ${owner} && ${typed};`,
    ],
    ['FS-RULE-015 high 5', 'allow create: if request.auth != null;', `allow create: if ${owner};`],
    ['FS-RULE-016 high 5', 'allow get if true;', `allow get: if ${owner};`],
  ])('%s: %s', (expected, trigger, fixed, path) => {
    expect(audit(trigger, path)).toContain(expected);
    const ruleId = expected.split(' ')[0]!;
    expect(audit(fixed, path).filter((f) => f.startsWith(ruleId))).toEqual([]);
  });

  it('says whether a time-bomb rule has expired', () => {
    const titleFor = (year: number) =>
      auditFirestoreRules(`rules_version = '2';
service cloud.firestore { match /databases/{database}/documents { match /a/{b} {
  allow get: if request.time < timestamp.date(${year}, 1, 1); } } }`).findings[0]?.title;
    expect(titleFor(2020)).toContain('Expired');
    expect(titleFor(9999)).toContain('Temporary');
  });

  it('reports rules_version problems on the line that has them', () => {
    const body = 'service cloud.firestore { match /databases/{database}/documents { } }';
    const find = (rules: string) => auditFirestoreRules(rules).findings.map((f) => `${f.ruleId} ${f.line}`);
    expect(find(body)).toEqual(['FS-RULE-003 1']);
    expect(find(`// header\n\nrules_version = '1';\n${body}`)).toEqual(['FS-RULE-003 3']);
    expect(find("rules_version = '2';")).toEqual(['FS-RULE-014 1']);
  });
});

describe('text that is not a complete rules file gets no grade', () => {
  const complete = `rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    // A brace in a comment { or in a string is not a block.
    match /a/{b} { allow read: if request.auth.uid == b && resource.data.x != '{'; }
    match /c/{d} { allow read, write: if true; }
  }
}`;
  const graded = (rules: string) => {
    const { score, grade } = auditFirestoreRules(rules).summary;
    expect(score === null).toBe(grade === null);
    return score !== null;
  };

  it('wherever the file is cut off, at its end or at its start', () => {
    expect(graded(complete)).toBe(true);
    const cutAtEnd = Array.from({ length: complete.length }, (_, end) => complete.slice(0, end));
    const service = complete.indexOf('service');
    const cutAtStart = Array.from({ length: complete.length - service }, (_, n) => complete.slice(service + 1 + n));
    expect([...cutAtEnd, ...cutAtStart].filter(graded)).toEqual([]);
  });

  it.each([
    ['nothing', ' \n\t'],
    ['plain words', 'hello, this is not a rules file'],
    ['one statement', 'allow read, write: if true;'],
    ['a match block alone', 'match /a/{b} { allow read: if false; }'],
    ['Realtime Database rules', '{"rules":{".read":true,".write":true}}'],
    ['Storage rules', "rules_version = '2';\nservice firebase.storage { match /b/{b}/o { allow read: if false; } }"],
    ['a service block that a missing semicolon hides', complete.replace("'2';", "'2'")],
    ['an open block after the service block', `${complete}\nmatch /e/{f} { allow read, write: if true;`],
    ['an open brace after the service block', `${complete}\n{`],
  ])('%s', (_name, rules) => {
    expect(graded(rules)).toBe(false);
    expect(auditFirestoreRules(rules).findings.length).toBeGreaterThan(0);
  });

  it('keeps the grade of a complete file that denies everything', () => {
    const empty = auditFirestoreRules("rules_version = '2';\nservice cloud.firestore {\n}");
    expect(empty.summary).toMatchObject({ score: 100, grade: 'A' });
    expect(empty.findings.map((f) => f.ruleId)).toEqual(['FS-RULE-014']);
  });

  it('cannot be talked into a grade by a suppression comment', () => {
    const cut = complete.slice(0, -2).replace('service', '// firestore-guard-disable-next-line FS-RULE-016\nservice');
    expect(graded(cut)).toBe(false);
  });
});
