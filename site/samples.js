/** Example inputs for the playground and the before/after comparison. Every score shown for them is computed live. */

const VULNERABLE_RULES = `rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    function isSignedIn() {
      return request.auth != null;
    }
    function isAdmin() {
      return request.auth.token.admin == true;
    }

    match /users/{userId} {
      allow get: if request.auth.uid == userId;
      allow create: if request.auth.uid == userId
        && request.resource.data.role == 'member'
        && request.resource.data.displayName is string;
      allow update: if request.auth.uid == userId;
    }

    match /posts/{postId} {
      allow read: if true;
      allow create: if isSignedIn()
        && request.resource.data.title is string;
      allow delete: if isAdmin();
    }
  }
}`;

const HARDENED_RULES = `rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    function isOwner(userId) {
      return request.auth != null && request.auth.uid == userId;
    }

    function validName() {
      return request.resource.data.displayName is string
        && request.resource.data.displayName.size() <= 80;
    }

    match /users/{userId} {
      allow get: if isOwner(userId);
      allow create: if isOwner(userId)
        && request.resource.data.keys().hasOnly(['displayName', 'role'])
        && request.resource.data.role == 'member'
        && validName();
      allow update: if isOwner(userId)
        && request.resource.data.diff(resource.data)
          .affectedKeys().hasOnly(['displayName'])
        && validName();
      allow delete: if false;
    }

    match /{document=**} {
      allow read, write: if false;
    }
  }
}`;

const SUPPRESSED_RULES = `rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    // The landing page is public on purpose. The comment below turns off
    // one rule for one statement. Delete it and the finding comes back.
    match /landing/{section} {
      // firestore-guard-disable-next-line FS-RULE-001 public marketing copy
      allow read: if true;
      allow write: if false;
    }

    match /profiles/{userId} {
      allow get: if request.auth.uid == userId;
    }
  }
}`;

const REDUNDANT_INDEXES = JSON.stringify(
  {
    indexes: [
      {
        collectionGroup: 'orders',
        queryScope: 'COLLECTION',
        fields: [
          { fieldPath: 'userId', order: 'ASCENDING' },
          { fieldPath: 'status', order: 'ASCENDING' },
        ],
      },
      {
        collectionGroup: 'orders',
        queryScope: 'COLLECTION',
        fields: [
          { fieldPath: 'userId', order: 'ASCENDING' },
          { fieldPath: 'status', order: 'ASCENDING' },
          { fieldPath: 'createdAt', order: 'DESCENDING' },
        ],
      },
      {
        collectionGroup: 'posts',
        queryScope: 'COLLECTION',
        fields: [{ fieldPath: 'authorId', order: 'ASCENDING' }],
      },
    ],
    fieldOverrides: [
      {
        collectionGroup: 'comments',
        fieldPath: 'createdAt',
        indexes: [{ order: 'DESCENDING', queryScope: 'COLLECTION_GROUP' }],
      },
    ],
  },
  null,
  2,
);

export const PRESETS = {
  vulnerable: { mode: 'rules', content: VULNERABLE_RULES },
  hardened: { mode: 'rules', content: HARDENED_RULES },
  suppressed: { mode: 'rules', content: SUPPRESSED_RULES },
  redundant: { mode: 'indexes', content: REDUNDANT_INDEXES },
};

const gateFile = (match, allow) => `rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match ${match} {
      ${allow}
    }
  }
}`;

/** The three rules files at the gate, from open to closed. */
export const GATES = {
  test: gateFile('/{document=**}', 'allow read, write: if true;'),
  signedIn: gateFile('/users/{userId}', 'allow read, write: if request.auth != null;'),
  owner: gateFile('/users/{userId}', 'allow read, delete: if request.auth.uid == userId;'),
};

export const BEFORE = `rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /projects/{projectId} {
      allow get: if resource.data.ownerId == request.auth.uid;

      allow create: if request.auth != null
        && request.resource.data.ownerId is string
        && request.resource.data.name is string
        && request.resource.data.name.size() <= 80;

      allow update: if resource.data.ownerId == request.auth.uid;
    }
  }
}`;

export const AFTER = `rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /projects/{projectId} {
      allow get: if resource.data.ownerId == request.auth.uid;

      allow create: if request.resource.data.ownerId == request.auth.uid
        && request.resource.data.keys().hasOnly(['ownerId', 'name'])
        && request.resource.data.name is string
        && request.resource.data.name.size() <= 80;

      allow update: if resource.data.ownerId == request.auth.uid
        && request.resource.data.diff(resource.data)
          .affectedKeys().hasOnly(['name'])
        && request.resource.data.name is string
        && request.resource.data.name.size() <= 80;
    }
  }
}`;

/**
 * Three edits that repair the vulnerable example, made by hand. The tool reports, it does not edit.
 * Each one replaces the first `from` it finds.
 */
export const REPAIR = [
  {
    say: 'Ask readers of posts to sign in.',
    from: 'allow read: if true;',
    to: 'allow read: if isSignedIn();',
  },
  {
    say: 'Let an update change the display name and nothing else.',
    from: 'allow update: if request.auth.uid == userId;',
    to: `allow update: if request.auth.uid == userId
        && request.resource.data.diff(resource.data)
          .affectedKeys().hasOnly(['displayName'])
        && request.resource.data.displayName is string
        && request.resource.data.displayName.size() <= 80;`,
  },
  {
    say: 'Tie each new post to the person who writes it, and limit its title.',
    from: '&& request.resource.data.title is string;',
    to: `&& request.resource.data.authorId == request.auth.uid
        && request.resource.data.title is string
        && request.resource.data.title.size() <= 120;`,
  },
];

const rulesFile = (allow, match = '/profiles/{userId}') => gateFile(match, allow);
const indexFile = (indexes, fieldOverrides = []) => JSON.stringify({ indexes, fieldOverrides }, null, 2);
const index = (collectionGroup, ...fields) => ({
  collectionGroup,
  queryScope: 'COLLECTION',
  fields: fields.map((field) => (typeof field === 'string' ? { fieldPath: field, order: 'ASCENDING' } : field)),
});
const lookup = (name) => `exists(/databases/$(database)/documents/${name}/$(request.auth.uid))`;

/** One small file for each rule. Three patterns (002, 006, 008) always trigger a related rule too. */
export const BREAKS = {
  'FS-RULE-001': rulesFile('allow read: if true;', '/pages/{pageId}'),
  'FS-RULE-002': rulesFile('allow read: if request.auth != null;', '/{document=**}'),
  'FS-RULE-003': rulesFile('allow get: if request.auth.uid == userId;').replace("'2'", "'1'"),
  'FS-RULE-004': rulesFile('allow delete: if request.auth != null;', '/notes/{noteId}'),
  'FS-RULE-005': rulesFile("allow get: if request.auth.token.email == 'boss@example.com';"),
  'FS-RULE-006': rulesFile(`allow create: if request.auth.uid == userId
        && request.resource.data.name is string;
      allow update: if request.auth.uid == userId;`),
  'FS-RULE-007': rulesFile(`allow update: if request.auth.uid == userId
        && request.resource.data.name is string
        && request.resource.data.role == 'member';`),
  'FS-RULE-008': rulesFile(`allow update: if request.auth != null
        && request.resource.data.keys().hasOnly(['likes']);`, '/pages/{pageId}'),
  'FS-RULE-009': rulesFile('allow list: if request.auth != null;', '/payments/{paymentId}'),
  'FS-RULE-010': rulesFile('allow create: if request.auth.uid == userId;'),
  'FS-RULE-011': rulesFile('allow get: if request.time < timestamp.date(2027, 1, 1);', '/drafts/{draftId}'),
  'FS-RULE-012': rulesFile(`allow get: if ${lookup('admins')}
        || ${lookup('editors')}
        || ${lookup('members')};`, '/files/{fileId}'),
  'FS-RULE-013': rulesFile(`allow write: if request.auth.uid == userId
        && request.resource.data.name is string;`),
  'FS-RULE-014': "rules_version = '2';",
  'FS-RULE-015': rulesFile(`allow create: if ${lookup('members')}
        && request.resource.data.total is int;`, '/orders/{orderId}'),
  'FS-RULE-016': rulesFile('allow get if request.auth.uid == userId;'),
  'FS-IDX-001': '{ "indexes": [ { "collectionGroup": "orders" ',
  'FS-IDX-002': indexFile([{ ...index('orders', 'userId', 'total'), queryScope: 'EVERYTHING' }]),
  'FS-IDX-003': indexFile([index('orders', 'userId', 'status'), index('orders', 'userId', 'status')]),
  'FS-IDX-004': indexFile([index('orders', 'userId', 'status'), index('orders', 'userId', 'status', 'total')]),
  'FS-IDX-005': indexFile([index('posts', 'authorId')]),
  'FS-IDX-006': indexFile([
    index('articles', { fieldPath: 'tags', arrayConfig: 'CONTAINS' }, { fieldPath: 'topics', arrayConfig: 'CONTAINS' }),
  ]),
  'FS-IDX-007': indexFile([index('orders', 'userId', 'status', 'total', 'city', 'country')]),
  'FS-IDX-008': indexFile([], [
    { collectionGroup: 'comments', fieldPath: 'createdAt', indexes: [{ order: 'DESCENDING', queryScope: 'COLLECTION_GROUP' }] },
  ]),
  'FS-IDX-009': indexFile([], [{ collectionGroup: 'comments', fieldPath: 'body', indexes: 'none' }]),
};
