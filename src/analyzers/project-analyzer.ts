import { existsSync, readFileSync, statSync } from 'node:fs';
import { resolve } from 'node:path';
import { sortFindings, summarizeFindings } from '../scoring.js';
import type { AuditFinding, AuditReport, ProjectAuditReport } from '../types.js';
import { auditFirestoreIndexes } from './indexes-analyzer.js';
import { auditFirestoreRules } from './rules-analyzer.js';

export interface ProjectAuditOptions {
  projectDir?: string;
  rulesPath?: string;
  indexesPath?: string;
  /** Refuse a rules or indexes file larger than this. No limit by default. */
  maxContentBytes?: number;
}

interface FirebaseJsonFirestoreConfig {
  rules?: string;
  indexes?: string;
}

function discoverFromFirebaseJson(projectDir: string, notes: string[]): FirebaseJsonFirestoreConfig {
  const firebaseJsonPath = resolve(projectDir, 'firebase.json');
  if (!existsSync(firebaseJsonPath)) return {};

  try {
    const raw = JSON.parse(readFileSync(firebaseJsonPath, 'utf8')) as {
      firestore?: FirebaseJsonFirestoreConfig | FirebaseJsonFirestoreConfig[];
    };
    if (!raw.firestore) return {};
    if (Array.isArray(raw.firestore)) {
      if (raw.firestore.length > 1) {
        notes.push(`firebase.json lists ${raw.firestore.length} databases. Only the first one was audited.`);
      }
      return raw.firestore[0] ?? {};
    }
    return raw.firestore;
  } catch {
    notes.push('firebase.json could not be read, so the default file names were used.');
    return {};
  }
}

/** Finds a file by its given path, or by its default name when none was given. */
function locate(label: string, projectDir: string, given: string | undefined, fallback: string): string | undefined {
  const path = resolve(projectDir, given ?? fallback);
  if (existsSync(path)) return path;
  // Skipping a file that was named would let a typo pass as a clean audit.
  if (given !== undefined) throw new Error(`${label} file not found: ${path}`);
  return undefined;
}

function readContent(path: string, maxBytes = Infinity): string {
  if (statSync(path).size > maxBytes) {
    throw new Error(`${path} exceeds maximum allowed size (${maxBytes} bytes).`);
  }
  return readFileSync(path, 'utf8');
}

export function auditFirestoreProject(options: ProjectAuditOptions = {}): ProjectAuditReport {
  const projectDir = resolve(options.projectDir ?? process.cwd());
  const notes: string[] = [];
  const discovered = discoverFromFirebaseJson(projectDir, notes);
  const rulesFile = locate('Rules', projectDir, options.rulesPath || discovered.rules, 'firestore.rules');
  const indexesFile = locate('Indexes', projectDir, options.indexesPath || discovered.indexes, 'firestore.indexes.json');

  const findings: AuditFinding[] = [];
  let rulesReport: AuditReport | undefined;
  let indexesReport: AuditReport | undefined;

  if (rulesFile) {
    rulesReport = auditFirestoreRules(readContent(rulesFile, options.maxContentBytes), rulesFile);
    findings.push(...rulesReport.findings);
  }

  if (indexesFile) {
    indexesReport = auditFirestoreIndexes(readContent(indexesFile, options.maxContentBytes), indexesFile);
    findings.push(...indexesReport.findings);
  }

  if (indexesFile && !rulesFile) notes.push('No firestore.rules found, so only indexes were audited.');
  if (rulesFile && !indexesFile) notes.push('No firestore.indexes.json found, so only rules were audited.');

  const sorted = sortFindings(findings);
  const reports = [rulesReport, indexesReport].filter((report) => report !== undefined);
  return {
    target: 'project',
    projectDir,
    rulesFile,
    indexesFile,
    rulesReport,
    indexesReport,
    ...(notes.length > 0 && { notes }),
    summary: summarizeFindings(sorted, reports.length > 0 && reports.every((report) => report.summary.score !== null)),
    findings: sorted,
  };
}
