export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type AuditCategory = 'rules' | 'indexes';

export interface AuditFinding {
  ruleId: string;
  severity: Severity;
  category: AuditCategory;
  title: string;
  message: string;
  recommendation: string;
  line?: number;
  matchPath?: string;
  snippet?: string;
}

export interface SeverityCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
}

export interface AuditSummary {
  /** 0 to 100, or null when a file is incomplete or not a Firestore file. What was not read cannot be scored. */
  score: number | null;
  /** Null exactly when the score is null. */
  grade: 'A' | 'B' | 'C' | 'D' | 'F' | null;
  total: number;
  counts: SeverityCounts;
}

export interface AuditReport {
  target: 'rules' | 'indexes' | 'project';
  filePath?: string;
  summary: AuditSummary;
  findings: AuditFinding[];
}

export interface ProjectAuditReport extends AuditReport {
  target: 'project';
  projectDir: string;
  rulesFile?: string;
  indexesFile?: string;
  rulesReport?: AuditReport;
  indexesReport?: AuditReport;
  /** What this audit left out, such as a second database. */
  notes?: string[];
}
