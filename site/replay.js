/**
 * A replay of the MCP server for the "Send a call" console: the same checks, in the same order, with the same words.
 * tests/site.test.ts compares every answer with the real server.
 */
import { auditFirestoreIndexes, auditFirestoreRules, sortFindings, summarizeFindings } from './guard-browser.js';
import { BREAKS, GATES } from './samples.js';

export const MAX_CALLS = 60;
export const MAX_BYTES = 1_048_576;

/** The files of the project that audit_firestore_project opens. */
export const DISK = {
  '/app/firestore.rules': GATES.signedIn,
  '/app/firestore.indexes.json': BREAKS['FS-IDX-004'],
};

/** What each tool gets when a visitor sends a call. */
export const CALLS = {
  audit_firestore_rules: { rulesContent: GATES.signedIn },
  audit_firestore_indexes: { indexesContent: BREAKS['FS-IDX-004'] },
  audit_firestore_project: { projectDir: '/app' },
};

const isTooLarge = (content) => new Blob([content]).size > MAX_BYTES;

function auditProject(projectDir, disk) {
  const rulesFile = `${projectDir}/firestore.rules`;
  const indexesFile = `${projectDir}/firestore.indexes.json`;
  const rulesReport = auditFirestoreRules(disk[rulesFile], rulesFile);
  const indexesReport = auditFirestoreIndexes(disk[indexesFile], indexesFile);
  const findings = sortFindings([...rulesReport.findings, ...indexesReport.findings]);
  const complete = rulesReport.summary.score !== null && indexesReport.summary.score !== null;
  return {
    target: 'project',
    projectDir,
    rulesFile,
    indexesFile,
    rulesReport,
    indexesReport,
    summary: summarizeFindings(findings, complete),
    findings,
  };
}

/**
 * Answers one call. `earlier` is how many calls the session made in the last minute.
 * `stop` names the check that refused the call.
 */
export function answer(tool, args, { earlier = 0, disk = DISK } = {}) {
  if (earlier >= MAX_CALLS) {
    return { stop: 'limiter', isError: true, text: `Rate limit exceeded: max ${MAX_CALLS} tool calls per 60s.` };
  }
  const limit = `exceeds maximum allowed size (${MAX_BYTES} bytes).`;
  if (tool === 'audit_firestore_project') {
    const large = Object.keys(disk).find((path) => isTooLarge(disk[path]));
    if (large) return { stop: 'guard', isError: true, text: `Failed to audit Firestore project: ${large} ${limit}` };
    return { isError: false, text: JSON.stringify(auditProject(args.projectDir, disk), null, 2) };
  }
  const content = args.rulesContent ?? args.indexesContent;
  if (isTooLarge(content)) return { stop: 'guard', isError: true, text: `Input ${limit}` };
  const report = tool === 'audit_firestore_rules' ? auditFirestoreRules(content) : auditFirestoreIndexes(content);
  return { isError: false, text: JSON.stringify(report, null, 2) };
}
