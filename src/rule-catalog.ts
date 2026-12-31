import type { Severity } from './types.js';

export interface RuleInfo {
  severity: Severity;
  title: string;
  description: string;
}

/** Every rule the analyzers can report. Finding titles vary by case, so SARIF needs these fixed ones. */
export const RULE_CATALOG: Record<string, RuleInfo> = {
  'FS-RULE-001': {
    severity: 'critical',
    title: 'Unrestricted public access',
    description: 'An allow statement, or one of its || branches, is always true or has no if condition.',
  },
  'FS-RULE-002': {
    severity: 'critical',
    title: 'Overly permissive recursive wildcard',
    description: 'A recursive wildcard match such as {document=**} grants broad access to every nested document.',
  },
  'FS-RULE-003': {
    severity: 'high',
    title: 'Missing or legacy rules_version',
    description: "The rules do not declare rules_version = '2'.",
  },
  'FS-RULE-004': {
    severity: 'high',
    title: 'Write without an ownership or role check',
    description:
      'Someone other than the owner can write: a way to satisfy the rule needs no sign-in, accepts any signed-in user, or trusts an owner ID in the incoming document.',
  },
  'FS-RULE-005': {
    severity: 'high',
    title: 'Unverified email authorization',
    description: 'The rule trusts request.auth.token.email without checking request.auth.token.email_verified.',
  },
  'FS-RULE-006': {
    severity: 'high',
    title: 'Create vs. update validation bypass',
    description: 'Fields are validated on create but not on update.',
  },
  'FS-RULE-007': {
    severity: 'high',
    title: 'Privilege escalation via user-supplied field',
    description: 'The rule trusts a role or admin field sent by the client, or leaves one unprotected on update.',
  },
  'FS-RULE-008': {
    severity: 'medium',
    title: 'Field restriction without identity check',
    description: 'hasOnly() or diff() limits which fields change, but nothing checks who changes them.',
  },
  'FS-RULE-009': {
    severity: 'medium',
    title: 'Broad read on sensitive collection',
    description: 'Strangers can read a collection that is sensitive by name or guarded in another || branch, or every collection.',
  },
  'FS-RULE-010': {
    severity: 'medium',
    title: 'Missing type or size validation',
    description: 'A write rule does not validate field types or sizes.',
  },
  'FS-RULE-011': {
    severity: 'medium',
    title: 'Test-mode time-bomb rule',
    description: 'Access depends on request.time being before a fixed date.',
  },
  'FS-RULE-012': {
    severity: 'low',
    title: 'Costly document lookups',
    description: 'The rule makes many get() or exists() calls, or makes them on read or list.',
  },
  'FS-RULE-013': {
    severity: 'low',
    title: 'Coarse-grained allow write',
    description: 'allow write combines create, update, and delete in one rule.',
  },
  'FS-RULE-014': {
    severity: 'info',
    title: 'No Firestore rules found',
    description: 'The file is empty or has no service cloud.firestore match blocks.',
  },
  'FS-RULE-015': {
    severity: 'high',
    title: 'Spoofable owner on create',
    description: "A signed-in user can create a document in a user-owned collection in another user's name.",
  },
  'FS-RULE-016': {
    severity: 'high',
    title: 'Rule could not be fully analyzed',
    description: 'A statement is malformed, recursive, or nested too deeply to analyze.',
  },
  'FS-IDX-001': {
    severity: 'critical',
    title: 'Invalid indexes file',
    description: 'firestore.indexes.json is not valid JSON or has the wrong top-level structure.',
  },
  'FS-IDX-002': {
    severity: 'high',
    title: 'Malformed composite index',
    description: 'A composite index has a missing or invalid collection group, scope, or field.',
  },
  'FS-IDX-003': {
    severity: 'high',
    title: 'Duplicate composite index',
    description: 'The same composite index is defined more than once.',
  },
  'FS-IDX-004': {
    severity: 'medium',
    title: 'Redundant prefix composite index',
    description: 'A wider composite index already covers this one.',
  },
  'FS-IDX-005': {
    severity: 'medium',
    title: 'Unnecessary single-field composite index',
    description: 'Firestore already indexes single fields automatically.',
  },
  'FS-IDX-006': {
    severity: 'high',
    title: 'Multiple array-contains fields',
    description: 'A composite index has more than one arrayConfig CONTAINS field.',
  },
  'FS-IDX-007': {
    severity: 'low',
    title: 'Wide composite index',
    description: 'A composite index has more than 4 fields, which adds write cost.',
  },
  'FS-IDX-008': {
    severity: 'low',
    title: 'Broad collection group override',
    description: 'A generic field such as createdAt is indexed across a whole collection group.',
  },
  'FS-IDX-009': {
    severity: 'high',
    title: 'Malformed or duplicate field override',
    description: 'A fieldOverrides entry is incomplete, invalid, or repeated.',
  },
};
