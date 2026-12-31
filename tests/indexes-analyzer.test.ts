import { describe, expect, it } from 'vitest';
import { auditFirestoreIndexes } from '../src/analyzers/indexes-analyzer.js';

describe('auditFirestoreIndexes', () => {
  it('passes valid non-redundant indexes cleanly', () => {
    const valid = JSON.stringify({
      indexes: [
        {
          collectionGroup: 'orders',
          queryScope: 'COLLECTION',
          fields: [
            { fieldPath: 'userId', order: 'ASCENDING' },
            { fieldPath: 'createdAt', order: 'DESCENDING' },
          ],
        },
      ],
      fieldOverrides: [
        {
          collectionGroup: 'logs',
          fieldPath: 'payload',
          indexes: [],
        },
      ],
    });

    const report = auditFirestoreIndexes(valid, 'firestore.indexes.json');
    expect(report.summary.score).toBe(100);
    expect(report.summary.grade).toBe('A');
    expect(report.findings).toHaveLength(0);
  });

  it('flags invalid JSON as critical', () => {
    const report = auditFirestoreIndexes('{ bad json');
    expect(report.findings).toHaveLength(1);
    expect(report.findings[0]?.ruleId).toBe('FS-IDX-001');
    expect(report.findings[0]?.severity).toBe('critical');
  });

  it.each(['', 'hello', '[]', 'null', '{"indexes": [', '{}', '{"name":"a"}', '{"firestore":{"indexes":"x.json"}}', '{"indexes":{}}', '{"indexes":null}', '{"indexes":[],"fieldOverrides":1}'])(
    'gives no grade to %j, which is not an indexes file',
    (json) => {
      const report = auditFirestoreIndexes(json);
      expect(report.summary).toMatchObject({ score: null, grade: null });
      expect(report.findings.map((f) => f.ruleId)).toEqual(['FS-IDX-001']);
    },
  );

  it.each(['{"indexes":[]}', '{"fieldOverrides":[]}'])('accepts %s', (json) => {
    expect(auditFirestoreIndexes(json)).toMatchObject({ summary: { score: 100, grade: 'A' }, findings: [] });
  });

  it('detects duplicate indexes, redundant prefix indexes, and single-field composite indexes', () => {
    const json = JSON.stringify({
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
      fieldOverrides: [],
    });

    const report = auditFirestoreIndexes(json);
    const ids = report.findings.map((f) => f.ruleId);
    expect(ids).toContain('FS-IDX-003');
    expect(ids).toContain('FS-IDX-004');
    expect(ids).toContain('FS-IDX-005');
  });

  it('detects multiple arrayConfig CONTAINS, wide indexes, and malformed/broad fieldOverrides', () => {
    const json = JSON.stringify({
      indexes: [
        {
          collectionGroup: 'articles',
          queryScope: 'COLLECTION',
          fields: [
            { fieldPath: 'tags', arrayConfig: 'CONTAINS' },
            { fieldPath: 'categories', arrayConfig: 'CONTAINS' },
            { fieldPath: 'a', order: 'ASCENDING' },
            { fieldPath: 'b', order: 'ASCENDING' },
            { fieldPath: 'c', order: 'DESCENDING' },
          ],
        },
      ],
      fieldOverrides: [
        {
          collectionGroup: 'comments',
          fieldPath: 'createdAt',
          indexes: [{ order: 'DESCENDING', queryScope: 'COLLECTION_GROUP' }],
        },
        {
          collectionGroup: 'comments',
          fieldPath: 'createdAt',
          indexes: [],
        },
      ],
    });

    const report = auditFirestoreIndexes(json);
    const ids = report.findings.map((f) => f.ruleId);
    expect(ids).toContain('FS-IDX-006');
    expect(ids).toContain('FS-IDX-007');
    expect(ids).toContain('FS-IDX-008');
    expect(ids).toContain('FS-IDX-009');
  });
});
