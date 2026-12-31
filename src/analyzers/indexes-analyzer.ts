import { sortFindings, summarizeFindings } from '../scoring.js';
import type { AuditFinding, AuditReport } from '../types.js';

interface IndexField {
  fieldPath?: unknown;
  order?: unknown;
  arrayConfig?: unknown;
  vectorConfig?: unknown;
}

interface CompositeIndex {
  collectionGroup?: unknown;
  queryScope?: unknown;
  fields?: unknown;
}

interface FieldOverrideIndex {
  order?: unknown;
  arrayConfig?: unknown;
  queryScope?: unknown;
}

interface FieldOverride {
  collectionGroup?: unknown;
  fieldPath?: unknown;
  ttl?: unknown;
  indexes?: unknown;
}

const VALID_QUERY_SCOPES = new Set(['COLLECTION', 'COLLECTION_GROUP', 'COLLECTION_RECURSIVE']);
const VALID_ORDERS = new Set(['ASCENDING', 'DESCENDING']);
const GENERIC_FIELD_NAMES = new Set(['id', 'createdAt', 'updatedAt', 'status', 'type', 'name', 'timestamp']);

function serializeField(field: IndexField): string {
  const path = typeof field.fieldPath === 'string' ? field.fieldPath : '';
  if (typeof field.order === 'string') return `${path}:ORDER:${field.order}`;
  if (typeof field.arrayConfig === 'string') return `${path}:ARRAY:${field.arrayConfig}`;
  if (field.vectorConfig && typeof field.vectorConfig === 'object') {
    return `${path}:VECTOR:${JSON.stringify(field.vectorConfig)}`;
  }
  return `${path}:UNKNOWN`;
}

function isStrictPrefix(shorter: string[], longer: string[]): boolean {
  if (shorter.length === 0 || shorter.length >= longer.length) return false;
  for (let i = 0; i < shorter.length; i += 1) {
    if (shorter[i] !== longer[i]) return false;
  }
  return true;
}

export function auditFirestoreIndexes(indexesContent: string, filePath?: string): AuditReport {
  const findings: AuditFinding[] = [];

  let parsed: unknown;
  try {
    parsed = JSON.parse(indexesContent);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    findings.push({
      ruleId: 'FS-IDX-001',
      severity: 'critical',
      category: 'indexes',
      title: 'Invalid JSON in firestore.indexes.json',
      message: `Failed to parse JSON: ${message}`,
      recommendation: 'Fix the JSON syntax errors in firestore.indexes.json.',
    });
    return {
      target: 'indexes',
      filePath,
      summary: summarizeFindings(findings, false),
      findings,
    };
  }

  // Another JSON file, such as firebase.json, has neither list.
  if (!parsed || typeof parsed !== 'object' || !('indexes' in parsed || 'fieldOverrides' in parsed)) {
    findings.push({
      ruleId: 'FS-IDX-001',
      severity: 'critical',
      category: 'indexes',
      title: 'Malformed root object',
      message: 'firestore.indexes.json must be a JSON object containing `indexes` and/or `fieldOverrides` arrays.',
      recommendation: 'Use `{ "indexes": [], "fieldOverrides": [] }` as the root structure.',
    });
    return {
      target: 'indexes',
      filePath,
      summary: summarizeFindings(findings, false),
      findings,
    };
  }

  const root = parsed as Record<string, unknown>;

  if (root.indexes !== undefined && !Array.isArray(root.indexes)) {
    findings.push({
      ruleId: 'FS-IDX-001',
      severity: 'critical',
      category: 'indexes',
      title: 'Invalid `indexes` property',
      message: '`indexes` must be an array of composite index definitions.',
      recommendation: 'Set `indexes` to an array (`[]`).',
    });
  }

  if (root.fieldOverrides !== undefined && !Array.isArray(root.fieldOverrides)) {
    findings.push({
      ruleId: 'FS-IDX-001',
      severity: 'critical',
      category: 'indexes',
      title: 'Invalid `fieldOverrides` property',
      message: '`fieldOverrides` must be an array of field override definitions.',
      recommendation: 'Set `fieldOverrides` to an array (`[]`).',
    });
  }

  const indexes = Array.isArray(root.indexes) ? (root.indexes as CompositeIndex[]) : [];
  const fieldOverrides = Array.isArray(root.fieldOverrides)
    ? (root.fieldOverrides as FieldOverride[])
    : [];

  interface NormalizedIndex {
    idx: number;
    collectionGroup: string;
    queryScope: string;
    fieldKeys: string[];
    hasVector: boolean;
  }

  const validNormalized: NormalizedIndex[] = [];

  for (let i = 0; i < indexes.length; i += 1) {
    const entry = indexes[i];
    const label = `indexes[${i}]`;

    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
      findings.push({
        ruleId: 'FS-IDX-002',
        severity: 'high',
        category: 'indexes',
        title: 'Malformed composite index entry',
        message: `${label} is not a valid object.`,
        recommendation: 'Provide `{ collectionGroup, queryScope, fields }` for each composite index.',
      });
      continue;
    }

    const collectionGroup = typeof entry.collectionGroup === 'string' ? entry.collectionGroup.trim() : '';
    const queryScope = typeof entry.queryScope === 'string' ? entry.queryScope.trim() : 'COLLECTION';
    const fields = Array.isArray(entry.fields) ? (entry.fields as IndexField[]) : null;

    if (!collectionGroup) {
      findings.push({
        ruleId: 'FS-IDX-002',
        severity: 'high',
        category: 'indexes',
        title: 'Missing `collectionGroup`',
        message: `${label} is missing a non-empty string \`collectionGroup\`.`,
        recommendation: 'Specify the target Firestore collection or collection group name.',
      });
      continue;
    }

    if (!VALID_QUERY_SCOPES.has(queryScope)) {
      findings.push({
        ruleId: 'FS-IDX-002',
        severity: 'high',
        category: 'indexes',
        title: 'Invalid `queryScope`',
        message: `${label} (${collectionGroup}) has invalid queryScope \`${queryScope}\`.`,
        recommendation: 'Use `COLLECTION` or `COLLECTION_GROUP`.',
        matchPath: collectionGroup,
      });
    }

    if (!fields || fields.length === 0) {
      findings.push({
        ruleId: 'FS-IDX-002',
        severity: 'high',
        category: 'indexes',
        title: 'Empty or missing `fields` array',
        message: `${label} (${collectionGroup}) must specify at least one field.`,
        recommendation: 'Add the required composite index fields or remove the empty entry.',
        matchPath: collectionGroup,
      });
      continue;
    }

    let arrayContainsCount = 0;
    let hasVector = false;
    let fieldsValid = true;
    const seenFieldPaths = new Set<string>();

    for (let fIdx = 0; fIdx < fields.length; fIdx += 1) {
      const field = fields[fIdx];
      if (!field || typeof field !== 'object') {
        fieldsValid = false;
        findings.push({
          ruleId: 'FS-IDX-002',
          severity: 'high',
          category: 'indexes',
          title: 'Malformed index field',
          message: `${label}.fields[${fIdx}] (${collectionGroup}) is not an object.`,
          recommendation: 'Define each field with `fieldPath` and `order`, `arrayConfig`, or `vectorConfig`.',
          matchPath: collectionGroup,
        });
        continue;
      }

      const fieldPath = typeof field.fieldPath === 'string' ? field.fieldPath.trim() : '';
      if (!fieldPath) {
        fieldsValid = false;
        findings.push({
          ruleId: 'FS-IDX-002',
          severity: 'high',
          category: 'indexes',
          title: 'Missing `fieldPath`',
          message: `${label}.fields[${fIdx}] (${collectionGroup}) is missing \`fieldPath\`.`,
          recommendation: 'Set `fieldPath` to the document field name.',
          matchPath: collectionGroup,
        });
        continue;
      }

      if (seenFieldPaths.has(fieldPath)) {
        findings.push({
          ruleId: 'FS-IDX-002',
          severity: 'high',
          category: 'indexes',
          title: 'Duplicate `fieldPath` within composite index',
          message: `${label} (${collectionGroup}) references \`${fieldPath}\` more than once.`,
          recommendation: 'Remove the duplicate field entry from this composite index.',
          matchPath: collectionGroup,
        });
      }
      seenFieldPaths.add(fieldPath);

      const hasOrder = field.order !== undefined;
      const hasArray = field.arrayConfig !== undefined;
      const hasVec = field.vectorConfig !== undefined;
      const modeCount = Number(hasOrder) + Number(hasArray) + Number(hasVec);

      if (modeCount !== 1) {
        fieldsValid = false;
        findings.push({
          ruleId: 'FS-IDX-002',
          severity: 'high',
          category: 'indexes',
          title: 'Invalid field index mode',
          message: `${label}.fields[${fIdx}] (${collectionGroup}.${fieldPath}) must set exactly one of \`order\`, \`arrayConfig\`, or \`vectorConfig\`.`,
          recommendation: 'Specify a single mode (`order: "ASCENDING"|"DESCENDING"`, `arrayConfig: "CONTAINS"`, or `vectorConfig`).',
          matchPath: collectionGroup,
        });
      } else if (hasOrder && (typeof field.order !== 'string' || !VALID_ORDERS.has(field.order))) {
        fieldsValid = false;
        findings.push({
          ruleId: 'FS-IDX-002',
          severity: 'high',
          category: 'indexes',
          title: 'Invalid field `order`',
          message: `${label}.fields[${fIdx}] (${collectionGroup}.${fieldPath}) has invalid order \`${String(field.order)}\`.`,
          recommendation: 'Set `order` to `"ASCENDING"` or `"DESCENDING"`.',
          matchPath: collectionGroup,
        });
      } else if (hasArray) {
        arrayContainsCount += 1;
        if (field.arrayConfig !== 'CONTAINS') {
          fieldsValid = false;
          findings.push({
            ruleId: 'FS-IDX-002',
            severity: 'high',
            category: 'indexes',
            title: 'Invalid `arrayConfig`',
            message: `${label}.fields[${fIdx}] (${collectionGroup}.${fieldPath}) has invalid arrayConfig \`${String(field.arrayConfig)}\`.`,
            recommendation: 'Set `arrayConfig` to `"CONTAINS"`.',
            matchPath: collectionGroup,
          });
        }
      } else if (hasVec) {
        hasVector = true;
      }
    }

    // FS-IDX-006: Multiple arrayConfig CONTAINS in same composite index
    if (arrayContainsCount > 1) {
      findings.push({
        ruleId: 'FS-IDX-006',
        severity: 'high',
        category: 'indexes',
        title: 'Multiple `arrayConfig: "CONTAINS"` fields in composite index',
        message: `${label} (${collectionGroup}) contains ${arrayContainsCount} array-contains fields; Firestore allows at most 1 per composite index.`,
        recommendation: 'Reduce to at most one `arrayConfig: "CONTAINS"` field per composite index.',
        matchPath: collectionGroup,
      });
    }

    // FS-IDX-005: Single-field composite index (redundant with automatic single-field indexing)
    if (fields.length === 1 && !hasVector) {
      findings.push({
        ruleId: 'FS-IDX-005',
        severity: 'medium',
        category: 'indexes',
        title: 'Unnecessary single-field composite index',
        message: `${label} (${collectionGroup}) only indexes 1 field (\`${String(fields[0]?.fieldPath ?? '')}\`). Firestore automatically maintains single-field indexes.`,
        recommendation:
          'Remove this composite index unless you specifically need a `COLLECTION_GROUP` single-field override (which belongs in `fieldOverrides`).',
        matchPath: collectionGroup,
      });
    }

    // FS-IDX-007: Wide composite index (>4 fields)
    if (fields.length > 4) {
      findings.push({
        ruleId: 'FS-IDX-007',
        severity: 'low',
        category: 'indexes',
        title: 'Wide composite index (>4 fields)',
        message: `${label} (${collectionGroup}) indexes ${fields.length} fields, which increases write latency, storage cost, and index entry fan-out.`,
        recommendation:
          'Verify all fields are required by active queries and consider pruning unused trailing fields.',
        matchPath: collectionGroup,
      });
    }

    if (fieldsValid) {
      validNormalized.push({
        idx: i,
        collectionGroup,
        queryScope,
        fieldKeys: fields.map(serializeField),
        hasVector,
      });
    }
  }

  // FS-IDX-003 (Duplicates) & FS-IDX-004 (Redundant prefix indexes)
  const seenExact = new Map<string, number>();
  for (const item of validNormalized) {
    const exactKey = `${item.collectionGroup}|${item.queryScope}|${item.fieldKeys.join(',')}`;
    const firstIdx = seenExact.get(exactKey);
    if (firstIdx !== undefined) {
      findings.push({
        ruleId: 'FS-IDX-003',
        severity: 'high',
        category: 'indexes',
        title: 'Duplicate composite index',
        message: `indexes[${item.idx}] (${item.collectionGroup}) is an exact duplicate of indexes[${firstIdx}].`,
        recommendation: 'Remove the duplicate composite index definition.',
        matchPath: item.collectionGroup,
      });
    } else {
      seenExact.set(exactKey, item.idx);
    }
  }

  for (const item of validNormalized) {
    if (item.hasVector) continue;
    const superset = validNormalized.find(
      (other) =>
        other.idx !== item.idx &&
        !other.hasVector &&
        other.collectionGroup === item.collectionGroup &&
        other.queryScope === item.queryScope &&
        isStrictPrefix(item.fieldKeys, other.fieldKeys),
    );
    if (superset) {
      findings.push({
        ruleId: 'FS-IDX-004',
        severity: 'medium',
        category: 'indexes',
        title: 'Redundant prefix composite index',
        message: `indexes[${item.idx}] (${item.collectionGroup}) is a strict prefix of indexes[${superset.idx}] with identical sort/array modes.`,
        recommendation: `Remove indexes[${item.idx}] because queries it serves are already covered by indexes[${superset.idx}].`,
        matchPath: item.collectionGroup,
      });
    }
  }

  // Audit fieldOverrides
  const seenOverrides = new Set<string>();
  for (let i = 0; i < fieldOverrides.length; i += 1) {
    const override = fieldOverrides[i];
    const label = `fieldOverrides[${i}]`;

    if (!override || typeof override !== 'object' || Array.isArray(override)) {
      findings.push({
        ruleId: 'FS-IDX-009',
        severity: 'high',
        category: 'indexes',
        title: 'Malformed `fieldOverrides` entry',
        message: `${label} is not a valid object.`,
        recommendation: 'Provide `{ collectionGroup, fieldPath, indexes }` for each field override.',
      });
      continue;
    }

    const collectionGroup =
      typeof override.collectionGroup === 'string' ? override.collectionGroup.trim() : '';
    const fieldPath = typeof override.fieldPath === 'string' ? override.fieldPath.trim() : '';

    if (!collectionGroup || !fieldPath) {
      findings.push({
        ruleId: 'FS-IDX-009',
        severity: 'high',
        category: 'indexes',
        title: 'Incomplete `fieldOverrides` entry',
        message: `${label} must specify both \`collectionGroup\` and \`fieldPath\`.`,
        recommendation: 'Set non-empty `collectionGroup` and `fieldPath` strings.',
      });
      continue;
    }

    const overrideKey = `${collectionGroup}|${fieldPath}`;
    if (seenOverrides.has(overrideKey)) {
      findings.push({
        ruleId: 'FS-IDX-009',
        severity: 'high',
        category: 'indexes',
        title: 'Duplicate `fieldOverrides` entry',
        message: `${label} duplicates an earlier override for \`${collectionGroup}.${fieldPath}\`.`,
        recommendation: 'Merge or remove the duplicate field override.',
        matchPath: `${collectionGroup}.${fieldPath}`,
      });
    }
    seenOverrides.add(overrideKey);

    if (!Array.isArray(override.indexes)) {
      findings.push({
        ruleId: 'FS-IDX-009',
        severity: 'high',
        category: 'indexes',
        title: 'Missing `indexes` array in `fieldOverrides`',
        message: `${label} (${collectionGroup}.${fieldPath}) must include an \`indexes\` array (use \`[]\` to exempt the field from indexing).`,
        recommendation: 'Set `indexes` to an array of single-field index configurations or `[]`.',
        matchPath: `${collectionGroup}.${fieldPath}`,
      });
      continue;
    }

    const overrideIndexes = override.indexes as FieldOverrideIndex[];
    const hasCollectionGroupScope = overrideIndexes.some(
      (idx) => idx && typeof idx === 'object' && idx.queryScope === 'COLLECTION_GROUP',
    );
    if (hasCollectionGroupScope && GENERIC_FIELD_NAMES.has(fieldPath)) {
      findings.push({
        ruleId: 'FS-IDX-008',
        severity: 'low',
        category: 'indexes',
        title: 'Broad `COLLECTION_GROUP` override on generic field',
        message: `${label} enables \`COLLECTION_GROUP\` indexing on common field \`${collectionGroup}.${fieldPath}\`, which can increase write amplification across subcollections.`,
        recommendation:
          'Confirm a collection group query actually filters/sorts on this field; otherwise restrict to `COLLECTION` scope.',
        matchPath: `${collectionGroup}.${fieldPath}`,
      });
    }
  }

  const sorted = sortFindings(findings);
  return {
    target: 'indexes',
    filePath,
    summary: summarizeFindings(sorted, !sorted.some((finding) => finding.ruleId === 'FS-IDX-001')),
    findings: sorted,
  };
}
