import { isAbsolute, relative, resolve, sep } from 'node:path';
import { pathToFileURL } from 'node:url';
import { RULE_CATALOG } from './rule-catalog.js';
import type { AuditCategory, AuditReport, ProjectAuditReport, Severity } from './types.js';
import { SERVER_NAME, SERVER_VERSION } from './version.js';

const SEVERITY_TAG: Record<Severity, string> = {
  critical: '[CRITICAL]',
  high: '[HIGH]',
  medium: '[MEDIUM]',
  low: '[LOW]',
  info: '[INFO]',
};

export function formatReport(report: AuditReport | ProjectAuditReport): string {
  const lines: string[] = [];
  const targetLabel =
    report.target === 'project'
      ? `Project (${(report as ProjectAuditReport).projectDir})`
      : report.filePath
        ? `${report.target} (${report.filePath})`
        : report.target;

  lines.push(`firestore-guard-mcp Audit — ${targetLabel}`);
  const { score, grade } = report.summary;
  lines.push(
    `Score: ${score === null ? 'not graded (incomplete or wrong file)' : `${score}/100 (Grade ${grade})`} | ` +
      `Total: ${report.summary.total} ` +
      `(critical: ${report.summary.counts.critical}, high: ${report.summary.counts.high}, ` +
      `medium: ${report.summary.counts.medium}, low: ${report.summary.counts.low}, info: ${report.summary.counts.info})`,
  );

  for (const note of 'notes' in report ? (report.notes ?? []) : []) lines.push(`Note: ${note}`);

  if (report.findings.length === 0) {
    if (score !== null) lines.push('No issues found.');
    return lines.join('\n');
  }

  lines.push('');
  for (const finding of report.findings) {
    const locParts: string[] = [];
    if (finding.line !== undefined) locParts.push(`line ${finding.line}`);
    if (finding.matchPath) locParts.push(`match ${finding.matchPath}`);
    const loc = locParts.length > 0 ? ` (${locParts.join(', ')})` : '';

    lines.push(`${SEVERITY_TAG[finding.severity]} ${finding.ruleId}: ${finding.title}${loc}`);
    lines.push(`  Issue: ${finding.message}`);
    if (finding.snippet) {
      lines.push(`  Code:  ${finding.snippet}`);
    }
    lines.push(`  Fix:   ${finding.recommendation}`);
  }

  return lines.join('\n');
}

const REPOSITORY_URL = 'https://github.com/Adjureee/firestore-guard-mcp';

const SARIF_LEVEL: Record<Severity, 'error' | 'warning' | 'note'> = {
  critical: 'error',
  high: 'error',
  medium: 'warning',
  low: 'note',
  info: 'note',
};

/** GitHub turns these scores back into critical, high, medium, and low. It has no level for info. */
const SECURITY_SEVERITY: Record<Severity, string | undefined> = {
  critical: '9.5',
  high: '8.0',
  medium: '5.0',
  low: '2.0',
  info: undefined,
};

const DEFAULT_FILE: Record<AuditCategory, string> = {
  rules: 'firestore.rules',
  indexes: 'firestore.indexes.json',
};

/** GitHub resolves relative URIs against the repository root, so files under `baseDir` become relative. */
function toArtifactUri(filePath: string, baseDir: string): string {
  const absolutePath = resolve(baseDir, filePath);
  const relativePath = relative(baseDir, absolutePath);
  const isOutside = relativePath === '..' || relativePath.startsWith(`..${sep}`) || isAbsolute(relativePath);
  if (isOutside) return pathToFileURL(absolutePath).href;
  return relativePath.split(sep).map(encodeURIComponent).join('/');
}

/**
 * Formats a report as SARIF v2.1.0 for GitHub code scanning and other CI tools.
 * File paths are written relative to `baseDir`, which should be the repository root.
 */
export function formatSarif(report: AuditReport | ProjectAuditReport, baseDir: string = process.cwd()): string {
  const files: Partial<Record<AuditCategory, string>> =
    report.target === 'project'
      ? { rules: (report as ProjectAuditReport).rulesFile, indexes: (report as ProjectAuditReport).indexesFile }
      : { [report.target]: report.filePath };
  const ruleIds = Object.keys(RULE_CATALOG);

  const rules = Object.entries(RULE_CATALOG).map(([id, rule]) => ({
    id,
    shortDescription: { text: rule.title },
    fullDescription: { text: rule.description },
    help: { text: `${rule.description} Each result says how to fix it.` },
    helpUri: `${REPOSITORY_URL}#audit-rules-reference`,
    defaultConfiguration: { level: SARIF_LEVEL[rule.severity] },
    properties: id.startsWith('FS-RULE-')
      ? { tags: ['security'], 'security-severity': SECURITY_SEVERITY[rule.severity] }
      : { tags: ['performance'] },
  }));

  const results = report.findings.map((finding) => ({
    ruleId: finding.ruleId,
    ruleIndex: ruleIds.indexOf(finding.ruleId),
    level: SARIF_LEVEL[finding.severity],
    message: { text: `${finding.message}\n\nFix: ${finding.recommendation}` },
    locations: [
      {
        physicalLocation: {
          artifactLocation: {
            uri: toArtifactUri(files[finding.category] ?? DEFAULT_FILE[finding.category], baseDir),
          },
          // GitHub needs a line. Index findings have none, so they point at the top of the file.
          region: { startLine: finding.line ?? 1, startColumn: 1 },
        },
      },
    ],
    properties: {
      severity: finding.severity,
      recommendation: finding.recommendation,
      matchPath: finding.matchPath,
    },
  }));

  const log = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: { name: SERVER_NAME, semanticVersion: SERVER_VERSION, informationUri: REPOSITORY_URL, rules },
        },
        results,
      },
    ],
  };
  return JSON.stringify(log, null, 2);
}
