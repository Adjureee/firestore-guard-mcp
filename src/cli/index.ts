import { existsSync, readFileSync, realpathSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { auditFirestoreIndexes } from '../analyzers/indexes-analyzer.js';
import { auditFirestoreProject } from '../analyzers/project-analyzer.js';
import { auditFirestoreRules } from '../analyzers/rules-analyzer.js';
import { formatReport, formatSarif } from '../formatters.js';
import { SERVER_VERSION, startStdioMcpServer } from '../mcp/server.js';
import { exceedsThreshold } from '../scoring.js';
import type { AuditReport, ProjectAuditReport, Severity } from '../types.js';

const VALID_SEVERITIES = new Set<Severity>(['critical', 'high', 'medium', 'low', 'info']);

const FORMATTERS: Record<string, (report: AuditReport | ProjectAuditReport) => string> = {
  text: formatReport,
  json: (report) => JSON.stringify(report, null, 2),
  sarif: (report) => formatSarif(report),
};

export interface CliResult {
  exitCode: number;
  stdout: string;
  stderr: string;
}

const HELP_TEXT = `firestore-guard-mcp v${SERVER_VERSION}
Static analyzer and MCP server for firestore.rules and firestore.indexes.json.

Usage:
  firestore-guard-mcp                       Start MCP server on stdio
  firestore-guard-mcp serve                 Start MCP server on stdio
  firestore-guard-mcp rules <file>          Audit a firestore.rules file
  firestore-guard-mcp indexes <file>        Audit a firestore.indexes.json file
  firestore-guard-mcp audit [dir]           Auto-discover and audit a Firebase project

Options:
  --format <text|json|sarif>                Output format (default: text)
  --json                                    Same as --format json
  --fail-on <critical|high|medium|low|info> Exit with code 1 if findings meet/exceed severity,
                                            or if a file is incomplete and gets no grade
  --rules <file>                            Explicit rules file path (for audit)
  --indexes <file>                          Explicit indexes file path (for audit)
  --mcp                                     Start MCP server on stdio
  -v, --version                             Print version
  -h, --help                                Show this help message`;

export async function runCli(argv: string[]): Promise<CliResult> {
  let parsed: ReturnType<typeof parseArgs>;
  try {
    parsed = parseArgs({
      args: argv,
      allowPositionals: true,
      options: {
        format: { type: 'string' },
        json: { type: 'boolean', default: false },
        'fail-on': { type: 'string' },
        rules: { type: 'string' },
        indexes: { type: 'string' },
        mcp: { type: 'boolean', default: false },
        help: { type: 'boolean', short: 'h', default: false },
        version: { type: 'boolean', short: 'v', default: false },
      },
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return { exitCode: 2, stdout: '', stderr: `Error: ${msg}\n\n${HELP_TEXT}` };
  }

  const values = parsed.values;
  const positionals = parsed.positionals;

  if (values.help) {
    return { exitCode: 0, stdout: HELP_TEXT, stderr: '' };
  }

  if (values.version) {
    return { exitCode: 0, stdout: SERVER_VERSION, stderr: '' };
  }

  const command = positionals[0];

  if (values.mcp || command === 'serve' || (command === undefined && !values.rules && !values.indexes)) {
    await startStdioMcpServer();
    return { exitCode: 0, stdout: '', stderr: '' };
  }

  const failOnRaw = typeof values['fail-on'] === 'string' ? values['fail-on'].toLowerCase() : undefined;
  let failOn: Severity | undefined;
  if (failOnRaw !== undefined) {
    if (!VALID_SEVERITIES.has(failOnRaw as Severity)) {
      return {
        exitCode: 2,
        stdout: '',
        stderr: `Error: Invalid --fail-on value "${failOnRaw}". Expected critical, high, medium, low, or info.`,
      };
    }
    failOn = failOnRaw as Severity;
  }

  const formatRaw = typeof values.format === 'string' ? values.format.toLowerCase() : undefined;
  if (formatRaw !== undefined && !Object.hasOwn(FORMATTERS, formatRaw)) {
    return {
      exitCode: 2,
      stdout: '',
      stderr: `Error: Invalid --format value "${formatRaw}". Expected text, json, or sarif.`,
    };
  }
  if (values.json && formatRaw !== undefined && formatRaw !== 'json') {
    return {
      exitCode: 2,
      stdout: '',
      stderr: `Error: --json conflicts with --format ${formatRaw}. Use only one of them.`,
    };
  }
  const format = FORMATTERS[formatRaw ?? (values.json ? 'json' : 'text')]!;

  try {
    let report: AuditReport | ProjectAuditReport;

    if (command === 'rules') {
      const targetPath = positionals[1] ?? (typeof values.rules === 'string' ? values.rules : 'firestore.rules');
      const absPath = resolve(targetPath);
      const content = readFileSync(absPath, 'utf8');
      report = auditFirestoreRules(content, absPath);
    } else if (command === 'indexes') {
      const targetPath =
        positionals[1] ?? (typeof values.indexes === 'string' ? values.indexes : 'firestore.indexes.json');
      const absPath = resolve(targetPath);
      const content = readFileSync(absPath, 'utf8');
      report = auditFirestoreIndexes(content, absPath);
    } else if (command === 'audit') {
      const projectDir = positionals[1];
      const projectReport = auditFirestoreProject({
        projectDir,
        rulesPath: typeof values.rules === 'string' ? values.rules : undefined,
        indexesPath: typeof values.indexes === 'string' ? values.indexes : undefined,
      });
      if (!projectReport.rulesFile && !projectReport.indexesFile) {
        return {
          exitCode: 2,
          stdout: '',
          stderr: `Error: No firestore.rules or firestore.indexes.json found in ${projectReport.projectDir}.`,
        };
      }
      report = projectReport;
    } else {
      return {
        exitCode: 2,
        stdout: '',
        stderr: `Error: Unknown command "${command}".\n\n${HELP_TEXT}`,
      };
    }

    const stdout = format(report);
    // A file that could not be read in full has not passed, whatever its findings say.
    const exitCode = failOn && (report.summary.score === null || exceedsThreshold(report.findings, failOn)) ? 1 : 0;
    // SARIF has no place that people read for notes, so they go to the CI log.
    const notes = formatRaw === 'sarif' && 'notes' in report ? [...(report.notes ?? [])] : [];
    if (formatRaw === 'sarif' && report.summary.score === null) notes.push('Not graded, because a file is incomplete or the wrong file.');
    return { exitCode, stdout, stderr: notes.map((note) => `Note: ${note}`).join('\n') };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return { exitCode: 2, stdout: '', stderr: `Error: ${msg}` };
  }
}

// npm links the bin on Linux and macOS, so compare real paths or the CLI would do nothing there.
const entryPoint = process.argv[1];
if (entryPoint && existsSync(entryPoint) && realpathSync(entryPoint) === fileURLToPath(import.meta.url)) {
  runCli(process.argv.slice(2)).then(
    (res) => {
      if (res.stdout) process.stdout.write(`${res.stdout}\n`);
      if (res.stderr) process.stderr.write(`${res.stderr}\n`);
      if (res.exitCode !== 0) process.exit(res.exitCode);
    },
    (err) => {
      process.stderr.write(`Fatal error: ${err instanceof Error ? err.message : String(err)}\n`);
      process.exit(2);
    },
  );
}
