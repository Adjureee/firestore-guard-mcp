import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';
import { auditFirestoreIndexes } from '../analyzers/indexes-analyzer.js';
import { auditFirestoreProject } from '../analyzers/project-analyzer.js';
import { auditFirestoreRules } from '../analyzers/rules-analyzer.js';

export const SERVER_NAME = 'firestore-guard-mcp';
export const SERVER_VERSION = '1.0.0';

const DEFAULT_RATE_LIMIT_WINDOW_MS = 60_000;
const DEFAULT_RATE_LIMIT_MAX_CALLS = 60;
const DEFAULT_MAX_CONTENT_BYTES = 1_048_576; // 1 MiB

const AUDIT_TOOL_ANNOTATIONS = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
} as const;

export interface McpServerOptions {
  maxCallsPerWindow?: number;
  rateLimitWindowMs?: number;
  maxContentBytes?: number;
}

function createRateLimiter(maxCalls: number, windowMs: number): () => boolean {
  const timestamps: number[] = [];
  return () => {
    const now = Date.now();
    while (timestamps.length > 0 && now - timestamps[0]! >= windowMs) {
      timestamps.shift();
    }
    if (timestamps.length >= maxCalls) {
      return false;
    }
    timestamps.push(now);
    return true;
  };
}

function errorResponse(text: string) {
  return {
    content: [{ type: 'text' as const, text }],
    isError: true,
  };
}

export function createMcpServer(options: McpServerOptions = {}): McpServer {
  const maxCalls = options.maxCallsPerWindow ?? DEFAULT_RATE_LIMIT_MAX_CALLS;
  const windowMs = options.rateLimitWindowMs ?? DEFAULT_RATE_LIMIT_WINDOW_MS;
  const maxContentBytes = options.maxContentBytes ?? DEFAULT_MAX_CONTENT_BYTES;
  const allowCall = createRateLimiter(maxCalls, windowMs);

  const server = new McpServer({
    name: SERVER_NAME,
    version: SERVER_VERSION,
  });

  server.registerTool(
    'audit_firestore_rules',
    {
      title: 'Audit Firestore Rules',
      description: 'Audit Firestore security rules for vulnerabilities and anti-patterns.',
      inputSchema: {
        rulesContent: z.string().optional().describe('Raw contents of firestore.rules'),
        filePath: z.string().optional().describe('Path to firestore.rules file'),
      },
      annotations: AUDIT_TOOL_ANNOTATIONS,
    },
    async ({ rulesContent, filePath }) => {
      if (!allowCall()) {
        return errorResponse(
          `Rate limit exceeded: max ${maxCalls} tool calls per ${Math.round(windowMs / 1000)}s.`,
        );
      }

      try {
        let content = rulesContent;
        let resolvedPath: string | undefined;

        if (content === undefined) {
          if (!filePath) {
            return errorResponse('Provide either `rulesContent` or `filePath`.');
          }
          resolvedPath = resolve(filePath);
          content = readFileSync(resolvedPath, 'utf8');
        }

        if (Buffer.byteLength(content, 'utf8') > maxContentBytes) {
          return errorResponse(`Input exceeds maximum allowed size (${maxContentBytes} bytes).`);
        }

        const report = auditFirestoreRules(content, resolvedPath ?? filePath);
        return {
          content: [
            {
              type: 'text',
              text: JSON.stringify(report, null, 2),
            },
          ],
        };
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        return errorResponse(`Failed to audit Firestore rules: ${message}`);
      }
    },
  );

  server.registerTool(
    'audit_firestore_indexes',
    {
      title: 'Audit Firestore Indexes',
      description:
        'Audit firestore.indexes.json for schema errors, duplicate/redundant indexes, and write amplification.',
      inputSchema: {
        indexesContent: z.string().optional().describe('Raw JSON contents of firestore.indexes.json'),
        filePath: z.string().optional().describe('Path to firestore.indexes.json file'),
      },
      annotations: AUDIT_TOOL_ANNOTATIONS,
    },
    async ({ indexesContent, filePath }) => {
      if (!allowCall()) {
        return errorResponse(
          `Rate limit exceeded: max ${maxCalls} tool calls per ${Math.round(windowMs / 1000)}s.`,
        );
      }

      try {
        let content = indexesContent;
        let resolvedPath: string | undefined;

        if (content === undefined) {
          if (!filePath) {
            return errorResponse('Provide either `indexesContent` or `filePath`.');
          }
          resolvedPath = resolve(filePath);
          content = readFileSync(resolvedPath, 'utf8');
        }

        if (Buffer.byteLength(content, 'utf8') > maxContentBytes) {
          return errorResponse(`Input exceeds maximum allowed size (${maxContentBytes} bytes).`);
        }

        const report = auditFirestoreIndexes(content, resolvedPath ?? filePath);
        return {
          content: [
            {
              type: 'text',
              text: JSON.stringify(report, null, 2),
            },
          ],
        };
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        return errorResponse(`Failed to audit Firestore indexes: ${message}`);
      }
    },
  );

  server.registerTool(
    'audit_firestore_project',
    {
      title: 'Audit Firestore Project',
      description:
        'Auto-discover and audit firestore.rules and firestore.indexes.json in a Firebase project directory.',
      inputSchema: {
        projectDir: z
          .string()
          .optional()
          .describe('Project root directory (defaults to current working directory)'),
        rulesPath: z.string().optional().describe('Optional explicit path to firestore.rules'),
        indexesPath: z
          .string()
          .optional()
          .describe('Optional explicit path to firestore.indexes.json'),
      },
      annotations: AUDIT_TOOL_ANNOTATIONS,
    },
    async ({ projectDir, rulesPath, indexesPath }) => {
      if (!allowCall()) {
        return errorResponse(
          `Rate limit exceeded: max ${maxCalls} tool calls per ${Math.round(windowMs / 1000)}s.`,
        );
      }

      try {
        const report = auditFirestoreProject({ projectDir, rulesPath, indexesPath });
        if (!report.rulesFile && !report.indexesFile) {
          return errorResponse(
            `No firestore.rules or firestore.indexes.json found in ${report.projectDir}.`,
          );
        }
        return {
          content: [
            {
              type: 'text',
              text: JSON.stringify(report, null, 2),
            },
          ],
        };
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        return errorResponse(`Failed to audit Firestore project: ${message}`);
      }
    },
  );

  return server;
}

export async function startStdioMcpServer(): Promise<void> {
  const server = createMcpServer();
  const transport = new StdioServerTransport();
  await server.connect(transport);
}
