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

function discoverFromFirebaseJson(projectDir: string): FirebaseJsonFirestoreConfig {
  const firebaseJsonPath = resolve(projectDir, 'firebase.json');
  if (!existsSync(firebaseJsonPath)) return {};

  try {
    const raw = JSON.parse(readFileSync(firebaseJsonPath, 'utf8')) as {
      firestore?: FirebaseJsonFirestoreConfig | FirebaseJsonFirestoreConfig[];
    };
    if (!raw.firestore) return {};
    if (Array.isArray(raw.firestore)) {
      return raw.firestore[0] ?? {};
    }
    return raw.firestore;
  } catch {
    return {};
  }
}

function readContent(path: string, maxBytes = Infinity): string {
  if (statSync(path).size > maxBytes) {
    throw new Error(`${path} exceeds maximum allowed size (${maxBytes} bytes).`);
  }
  return readFileSync(path, 'utf8');
}

export function auditFirestoreProject(options: ProjectAuditOptions = {}): ProjectAuditReport {
  const projectDir = resolve(options.projectDir ?? process.cwd());
  const discovered = discoverFromFirebaseJson(projectDir);

  const candidateRules = options.rulesPath
    ? resolve(projectDir, options.rulesPath)
    : resolve(projectDir, discovered.rules ?? 'firestore.rules');

  const candidateIndexes = options.indexesPath
    ? resolve(projectDir, options.indexesPath)
    : resolve(projectDir, discovered.indexes ?? 'firestore.indexes.json');

  const findings: AuditFinding[] = [];
  let rulesReport: AuditReport | undefined;
  let indexesReport: AuditReport | undefined;
  let rulesFile: string | undefined;
  let indexesFile: string | undefined;

  if (existsSync(candidateRules)) {
    rulesFile = candidateRules;
    const content = readContent(candidateRules, options.maxContentBytes);
    rulesReport = auditFirestoreRules(content, candidateRules);
    findings.push(...rulesReport.findings);
  }

  if (existsSync(candidateIndexes)) {
    indexesFile = candidateIndexes;
    const content = readContent(candidateIndexes, options.maxContentBytes);
    indexesReport = auditFirestoreIndexes(content, candidateIndexes);
    findings.push(...indexesReport.findings);
  }

  const sorted = sortFindings(findings);
  return {
    target: 'project',
    projectDir,
    rulesFile,
    indexesFile,
    rulesReport,
    indexesReport,
    summary: summarizeFindings(sorted),
    findings: sorted,
  };
}
