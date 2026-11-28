import type { AuditReport, ProjectAuditReport, Severity } from './types.js';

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
  lines.push(
    `Score: ${report.summary.score}/100 (Grade ${report.summary.grade}) | ` +
      `Total: ${report.summary.total} ` +
      `(critical: ${report.summary.counts.critical}, high: ${report.summary.counts.high}, ` +
      `medium: ${report.summary.counts.medium}, low: ${report.summary.counts.low}, info: ${report.summary.counts.info})`,
  );

  if (report.findings.length === 0) {
    lines.push('No issues found.');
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
