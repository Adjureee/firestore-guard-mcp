import { readdirSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { describe, expect, it } from 'vitest';
import { auditFirestoreIndexes } from '../src/analyzers/indexes-analyzer.js';
import { auditFirestoreRules } from '../src/analyzers/rules-analyzer.js';
import { formatSarif } from '../src/formatters.js';
import { RULE_CATALOG } from '../src/rule-catalog.js';
import type { ProjectAuditReport } from '../src/types.js';

interface SarifResult {
  ruleId: string;
  ruleIndex: number;
  level: string;
  message: { text: string };
  locations: Array<{
    physicalLocation: { artifactLocation: { uri: string }; region: { startLine: number; startColumn: number } };
  }>;
  properties: { severity: string; recommendation: string; matchPath?: string };
}

interface SarifRule {
  id: string;
  shortDescription: { text: string };
  fullDescription: { text: string };
  help: { text: string };
  defaultConfiguration: { level: string };
  properties: { tags: string[]; 'security-severity'?: string };
}

const BASE = resolve('/repo');

const rulesReport = auditFirestoreRules(
  `rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /users/{userId} {
      allow read: if true;
      allow write: if request.auth != null;
    }
  }
}`,
  join(BASE, 'config', 'my rules', 'firestore.rules'),
);
const indexesReport = auditFirestoreIndexes(
  JSON.stringify({ indexes: [{ collectionGroup: 'a', fields: [{ fieldPath: 'b', order: 'ASCENDING' }] }] }),
  join(BASE, 'firestore.indexes.json'),
);
const projectReport: ProjectAuditReport = {
  ...rulesReport,
  target: 'project',
  projectDir: BASE,
  rulesFile: rulesReport.filePath,
  indexesFile: indexesReport.filePath,
  findings: [...rulesReport.findings, ...indexesReport.findings],
};

function parse(sarif: string): { rules: SarifRule[]; results: SarifResult[]; log: Record<string, unknown> } {
  const log = JSON.parse(sarif);
  return { log, rules: log.runs[0].tool.driver.rules, results: log.runs[0].results };
}

describe('formatSarif', () => {
  it('has the SARIF 2.1.0 envelope and names the tool', () => {
    const { log } = parse(formatSarif(projectReport, BASE));
    expect(log).toMatchObject({
      $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
      version: '2.1.0',
      runs: [{ tool: { driver: { name: 'firestore-guard-mcp', semanticVersion: '1.0.0' } } }],
    });
  });

  it('maps every finding to one result with its rule, line, message, and fix', () => {
    const { results, rules } = parse(formatSarif(projectReport, BASE));
    expect(results).toHaveLength(projectReport.findings.length);
    projectReport.findings.forEach((finding, index) => {
      const result = results[index]!;
      expect(result.ruleId).toBe(finding.ruleId);
      expect(rules[result.ruleIndex]?.id).toBe(finding.ruleId);
      expect(result.message.text).toContain(finding.message);
      expect(result.message.text).toContain(finding.recommendation);
      expect(result.properties).toEqual({
        severity: finding.severity,
        recommendation: finding.recommendation,
        matchPath: finding.matchPath,
      });
      expect(result.locations).toHaveLength(1);
      expect(result.locations[0]!.physicalLocation.region).toEqual({ startLine: finding.line ?? 1, startColumn: 1 });
    });
  });

  it('maps severities to levels', () => {
    const levels = new Map(parse(formatSarif(projectReport, BASE)).results.map((r) => [r.properties.severity, r.level]));
    expect(Object.fromEntries(levels)).toEqual({ critical: 'error', high: 'error', medium: 'warning', low: 'note' });
  });

  it('gives each rule the level of its severity', () => {
    const level = { critical: 'error', high: 'error', medium: 'warning', low: 'note', info: 'note' };
    for (const rule of parse(formatSarif(rulesReport, BASE)).rules) {
      expect(rule.defaultConfiguration.level).toBe(level[RULE_CATALOG[rule.id]!.severity]);
    }
  });

  it('writes paths relative to the base folder, as percent-encoded URIs with forward slashes', () => {
    const uris = parse(formatSarif(projectReport, BASE)).results.map(
      (r) => `${r.ruleId.slice(0, 6)} ${r.locations[0]!.physicalLocation.artifactLocation.uri}`,
    );
    expect(new Set(uris)).toEqual(new Set(['FS-RUL config/my%20rules/firestore.rules', 'FS-IDX firestore.indexes.json']));
  });

  it('uses a file URI for a path outside the base folder, and a default name for raw content', () => {
    const uriOf = (filePath?: string) =>
      parse(formatSarif({ ...rulesReport, filePath }, BASE)).results[0]!.locations[0]!.physicalLocation.artifactLocation
        .uri;
    const outside = resolve('/elsewhere/firestore.rules');
    expect(uriOf(outside)).toBe(pathToFileURL(outside).href);
    expect(uriOf(join(BASE, '..config', 'firestore.rules'))).toBe('..config/firestore.rules');
    expect(uriOf(undefined)).toBe('firestore.rules');
  });

  it('lists all rules and an empty result array when nothing was found', () => {
    const { results, rules } = parse(formatSarif({ ...rulesReport, findings: [] }, BASE));
    expect(results).toEqual([]);
    expect(rules.map((r) => r.id)).toEqual(Object.keys(RULE_CATALOG));
  });

  it('gives every rule the texts GitHub requires, and a security score to rules findings only', () => {
    for (const rule of parse(formatSarif(rulesReport, BASE)).rules) {
      expect(rule.shortDescription.text).toBeTruthy();
      expect(rule.fullDescription.text).toBeTruthy();
      expect(rule.help.text).toBeTruthy();
      const score = rule.properties['security-severity'];
      if (rule.id.startsWith('FS-IDX-') || RULE_CATALOG[rule.id]!.severity === 'info') expect(score).toBeUndefined();
      else expect(Number(score)).toBeGreaterThan(0);
    }
  });
});

describe('rule catalog', () => {
  const folder = resolve('src/analyzers');
  const source = readdirSync(folder)
    .map((file) => readFileSync(join(folder, file), 'utf8'))
    .join('\n');

  it('has exactly the rules the analyzers report, with the same severities', () => {
    const reported = [...source.matchAll(/ruleId: '(FS-[A-Z]+-\d{3})',\s*severity: '(\w+)'/g)];
    expect(reported).toHaveLength(source.match(/ruleId: '/g)!.length);
    const severities = Object.fromEntries(reported.map(([, id, severity]) => [id, severity]));
    const catalog = Object.fromEntries(Object.entries(RULE_CATALOG).map(([id, rule]) => [id, rule.severity]));
    expect(severities).toEqual(catalog);
  });

  it('is documented in the README and on the site', () => {
    const readme = readFileSync('README.md', 'utf8');
    const site = readFileSync('site/index.html', 'utf8');
    for (const [id, rule] of Object.entries(RULE_CATALOG)) {
      const label = rule.severity[0]!.toUpperCase() + rule.severity.slice(1);
      expect(readme).toContain(`| \`${id}\` | **${label}** |`);
      expect(site).toContain(`<tr data-sev="${rule.severity}"><td><code>${id}</code></td>`);
    }
    expect(site).toContain(`<strong>${Object.keys(RULE_CATALOG).length}</strong> security &amp; index rules`);
  });
});
