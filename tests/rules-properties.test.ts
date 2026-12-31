import { describe, expect, it } from 'vitest';
import { auditFirestoreRules } from '../src/analyzers/rules-analyzer.js';

/**
 * Properties recorded in verify/ledger.tsv. The first one is exhaustive over a small grammar:
 * it compares the analyzer with a brute force evaluation of every expression.
 */

interface World {
  caller: string | null;
  storedOwner: string;
  /** Owner in the document being written. The caller picks it. */
  incomingOwner: string;
  open: boolean;
}

interface Expression {
  text: string;
  allows: (world: World) => boolean;
  /** `!` or a conditional, which can make branches contradict each other. */
  negates: boolean;
}

const worlds = (caller: string | null, storedOwner: string): World[] =>
  ['me', 'them'].flatMap((incomingOwner) =>
    [true, false].map((open) => ({ caller, storedOwner, incomingOwner, open })),
  );
const OUTSIDERS = [...worlds(null, 'them'), ...worlds('me', 'them')];
const EVERYONE = [...OUTSIDERS, ...worlds('me', 'me')];

const ATOMS: Expression[] = [
  { text: 'true', allows: () => true, negates: false },
  { text: 'false', allows: () => false, negates: false },
  { text: 'request.auth != null', allows: (w) => w.caller !== null, negates: false },
  { text: 'request.auth.uid == resource.data.ownerId', allows: (w) => w.caller === w.storedOwner, negates: false },
  { text: 'resource.data.open == true', allows: (w) => w.open, negates: false },
  { text: 'request.resource.data.ownerId == request.auth.uid', allows: (w) => w.caller === w.incomingOwner, negates: false },
  { text: 'request.resource.data.ownerId == resource.data.ownerId', allows: (w) => w.incomingOwner === w.storedOwner, negates: false },
];

function* combine(parts: Expression[], others = parts): Generator<Expression> {
  for (const a of parts) {
    yield { text: `!(${a.text})`, allows: (w) => !a.allows(w), negates: true };
    for (const b of others) {
      const negates = a.negates || b.negates;
      yield { text: `(${a.text}) && (${b.text})`, allows: (w) => a.allows(w) && b.allows(w), negates };
      yield { text: `(${a.text}) || (${b.text})`, allows: (w) => a.allows(w) || b.allows(w), negates };
    }
  }
}

function* conditionals(parts: Expression[]): Generator<Expression> {
  for (const a of parts)
    for (const b of parts)
      for (const c of parts) {
        yield {
          text: `${a.text} ? ${b.text} : ${c.text}`,
          allows: (w) => (a.allows(w) ? b.allows(w) : c.allows(w)),
          negates: true,
        };
      }
}

function audit(condition: string, helpers = '') {
  return auditFirestoreRules(`rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    ${helpers}
    match /things/{id} {
      allow update: if ${condition};
    }
  }
}`).findings;
}

describe('no-false-pass: every small expression against brute force', () => {
  const small = [...ATOMS, ...combine(ATOMS)];
  const choices = [...conditionals(ATOMS)];
  const expressions = [...small, ...combine(small), ...choices, ...combine(choices, ATOMS)];

  it('covers the whole grammar', () => {
    expect(small).toHaveLength(7 + 7 + 2 * 7 * 7);
    expect(choices).toHaveLength(7 ** 3);
    expect(expressions).toHaveLength(112 + 112 + 2 * 112 * 112 + 343 + 343 + 2 * 343 * 7);
  });

  it('flags an expression whenever a non-owner gets in, and only then', () => {
    const wrong: string[] = [];
    for (const expression of expressions) {
      const found = new Set(audit(expression.text).map((f) => f.ruleId));
      const flagged = found.has('FS-RULE-001') || found.has('FS-RULE-004');
      const lets = OUTSIDERS.some((world) => expression.allows(world));
      const isPublic = EVERYONE.every((world) => expression.allows(world));

      if (lets && !flagged) wrong.push(`missed: ${expression.text}`);
      if (found.has('FS-RULE-001') && !isPublic) wrong.push(`not public: ${expression.text}`);
      if (found.has('FS-RULE-016')) wrong.push(`unread: ${expression.text}`);
      // With negation, two branches can rule each other out. The analyzer does not look for that.
      if (!lets && flagged && !expression.negates) wrong.push(`false alarm: ${expression.text}`);
    }
    expect(wrong).toEqual([]);
  }, 60_000);
});

describe('helper-equals-inline: a helper call gives the same findings as its body written out', () => {
  const bodies = [
    (x: string) => `request.auth.uid == ${x}`,
    (x: string) => `request.auth != null && ${x} == 'a'`,
    (x: string) => `request.auth.token.admin == true || ${x} != null`,
    (x: string) => `resource.data.x == ${x} && resource.data.id is string`,
    (x: string) => `exists(/databases/$(database)/documents/x/$(${x}))`,
    // The message quotes the weak branch, so this one also compares the path after expansion.
    (x: string) => `request.auth.token.admin == true || !exists(/databases/$(database)/documents/x/$(${x}))`,
  ];
  const args = ['id', 'request.auth.uid', 'resource.data.ownerId', 'request.resource.data.ownerId', "'x'", 'null'];
  // Names chosen to clash with fields, path segments, and the argument itself.
  const params = ['id', 'x', 'data', 'uid', 'ownerId', 'documents'];

  const summary = (condition: string, helpers = '') =>
    audit(condition, helpers).map((f) => [f.ruleId, f.severity, f.message]);

  it.each(bodies.map((body) => [body('…'), body] as const))('%s', (_name, body) => {
    for (const arg of args) {
      const expected = summary(body(arg));
      for (const param of params) {
        const helper = `function h(${param}) { return ${body(param)}; }`;
        const viaLet = `function h(${param}) { let v = ${param}; return ${body('v')}; }`;
        const nested = `${helper} function g(${param}) { return h(${param}); }`;
        expect(summary(`h(${arg})`, helper)).toEqual(expected);
        expect(summary(`h(${arg})`, viaLet)).toEqual(expected);
        expect(summary(`g(${arg})`, nested)).toEqual(expected);
      }
    }
  });
});

describe('exact-suppression: a directive removes the named rule from the next line and nothing else', () => {
  const lines = [
    "rules_version = '2';",
    'service cloud.firestore {',
    'match /databases/{database}/documents {',
    'match /users/{userId} {',
    'allow read, write: if request.auth != null;',
    "allow create: if request.auth.token.email == 'a@b.c' && request.resource.data.role == 'x';",
    'allow update: if request.auth != null && request.resource.data.diff(resource.data).size() > 0;',
    'match /notes/{noteId} {',
    'allow read, write: if true;',
    'allow write: if request.time < timestamp.date(2020, 1, 1);',
    '}',
    '}',
    '}',
    '}',
  ];
  const plain = auditFirestoreRules(lines.join('\n')).findings;
  const ruleIds = [...new Set(plain.map((f) => f.ruleId)), 'FS-RULE-014'];

  it('starts from a file with many findings', () => {
    expect(ruleIds.length).toBeGreaterThan(8);
  });

  it.each(lines.map((text, index) => [index + 1, text] as const))('above line %i: %s', (line, text) => {
    for (const ruleId of ruleIds) {
      const withDirective = [...lines];
      withDirective.splice(line - 1, 0, `// firestore-guard-disable-next-line ${ruleId}`);
      const actual = auditFirestoreRules(withDirective.join('\n')).findings;

      const matchPath = { 4: '/users/{userId}', 8: '/users/{userId}/notes/{noteId}' }[line];
      const expected = plain
        .filter((f) => {
          if (f.ruleId !== ruleId) return true;
          return text.startsWith('match') ? !matchPath || !f.matchPath?.endsWith(matchPath) : f.line !== line;
        })
        .map((f) => ({ ...f, line: f.line! >= line ? f.line! + 1 : f.line }));
      expect(actual).toEqual(expected);
    }
  });
});
