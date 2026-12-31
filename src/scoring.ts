import type { AuditFinding, AuditSummary, Severity, SeverityCounts } from './types.js';

export const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
};

const SEVERITY_DEDUCTION: Record<Severity, number> = {
  critical: 30,
  high: 15,
  medium: 8,
  low: 3,
  info: 0,
};

/** Pass `complete: false` when part of the input was not read, so that nobody takes the rest for the whole. */
export function summarizeFindings(findings: AuditFinding[], complete = true): AuditSummary {
  const counts: SeverityCounts = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };

  let penalty = 0;
  for (const finding of findings) {
    counts[finding.severity] += 1;
    penalty += SEVERITY_DEDUCTION[finding.severity];
  }

  if (!complete) return { score: null, grade: null, total: findings.length, counts };

  const score = Math.max(0, 100 - penalty);
  const grade =
    score >= 90
      ? 'A'
      : score >= 80
        ? 'B'
        : score >= 70
          ? 'C'
          : score >= 50
            ? 'D'
            : 'F';

  return {
    score,
    grade,
    total: findings.length,
    counts,
  };
}

export function sortFindings(findings: AuditFinding[]): AuditFinding[] {
  return [...findings].sort((a, b) => {
    const sevDiff = SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity];
    if (sevDiff !== 0) return sevDiff;
    const lineDiff = (a.line ?? Number.MAX_SAFE_INTEGER) - (b.line ?? Number.MAX_SAFE_INTEGER);
    if (lineDiff !== 0) return lineDiff;
    return a.ruleId.localeCompare(b.ruleId);
  });
}

export function exceedsThreshold(findings: AuditFinding[], failOn: Severity): boolean {
  const threshold = SEVERITY_ORDER[failOn];
  return findings.some((f) => SEVERITY_ORDER[f.severity] >= threshold);
}
