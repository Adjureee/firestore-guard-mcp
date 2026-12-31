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
      allow read: if isSignedIn();
      allow create: if request.auth.uid == userId
        && request.resource.data.role == 'member'
        && request.resource.data.displayName is string;
      allow update: if request.auth.uid == userId;
    }

    match /posts/{postId} {
      allow read: if true;
      allow create: if isSignedIn()
        && request.resource.data.title is string;
      allow delete: if isAdmin() || isSignedIn();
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
