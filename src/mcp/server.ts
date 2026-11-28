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

export function createMcpServer(): McpServer {
  const server = new McpServer({
    name: SERVER_NAME,
    version: SERVER_VERSION,
  });

  server.tool(
    'audit_firestore_rules',
    'Audit Firestore security rules for vulnerabilities and anti-patterns.',
    {
      rulesContent: z.string().optional().describe('Raw contents of firestore.rules'),
      filePath: z.string().optional().describe('Path to firestore.rules file'),
    },
    async ({ rulesContent, filePath }) => {
      try {
        let content = rulesContent;
        let resolvedPath: string | undefined;

        if (content === undefined) {
          if (!filePath) {
            return {
              content: [
                {
                  type: 'text',
                  text: 'Provide either `rulesContent` or `filePath`.',
                },
              ],
              isError: true,
            };
          }
          resolvedPath = resolve(filePath);
          content = readFileSync(resolvedPath, 'utf8');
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
        return {
          content: [{ type: 'text', text: `Failed to audit Firestore rules: ${message}` }],
          isError: true,
        };
      }
    },
  );

  server.tool(
    'audit_firestore_indexes',
    'Audit firestore.indexes.json for schema errors, duplicate/redundant indexes, and write amplification.',
    {
      indexesContent: z.string().optional().describe('Raw JSON contents of firestore.indexes.json'),
      filePath: z.string().optional().describe('Path to firestore.indexes.json file'),
    },
    async ({ indexesContent, filePath }) => {
      try {
        let content = indexesContent;
        let resolvedPath: string | undefined;

        if (content === undefined) {
          if (!filePath) {
            return {
              content: [
                {
                  type: 'text',
                  text: 'Provide either `indexesContent` or `filePath`.',
                },
              ],
              isError: true,
            };
          }
          resolvedPath = resolve(filePath);
          content = readFileSync(resolvedPath, 'utf8');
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
        return {
          content: [{ type: 'text', text: `Failed to audit Firestore indexes: ${message}` }],
          isError: true,
        };
      }
    },
  );

  server.tool(
    'audit_firestore_project',
    'Auto-discover and audit firestore.rules and firestore.indexes.json in a Firebase project directory.',
    {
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
    async ({ projectDir, rulesPath, indexesPath }) => {
      try {
        const report = auditFirestoreProject({ projectDir, rulesPath, indexesPath });
        if (!report.rulesFile && !report.indexesFile) {
          return {
            content: [
              {
                type: 'text',
                text: `No firestore.rules or firestore.indexes.json found in ${report.projectDir}.`,
              },
            ],
            isError: true,
          };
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
        return {
          content: [{ type: 'text', text: `Failed to audit Firestore project: ${message}` }],
          isError: true,
        };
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
