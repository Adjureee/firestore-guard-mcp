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
