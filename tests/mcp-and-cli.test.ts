import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { afterEach, describe, expect, it } from 'vitest';
import { runCli } from '../src/cli/index.js';
import { createMcpServer } from '../src/mcp/server.js';

const tempDirs: string[] = [];

function createTempProject(files: Record<string, string>): string {
  const dir = mkdtempSync(join(tmpdir(), 'firestore-guard-test-'));
  tempDirs.push(dir);
  for (const [name, content] of Object.entries(files)) {
    writeFileSync(join(dir, name), content, 'utf8');
  }
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    rmSync(dir, { recursive: true, force: true });
  }
});

describe('MCP server tools', () => {
  it('registers and executes audit_firestore_rules, audit_firestore_indexes, and audit_firestore_project', async () => {
    const server = createMcpServer();
    const client = new Client({ name: 'test-client', version: '1.0.0' });
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();

    await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);

    try {
      const { tools } = await client.listTools();
      const toolNames = tools.map((t) => t.name);
      expect(toolNames).toContain('audit_firestore_rules');
      expect(toolNames).toContain('audit_firestore_indexes');
      expect(toolNames).toContain('audit_firestore_project');
      for (const tool of tools) {
        expect(tool.annotations).toEqual({
          readOnlyHint: true,
          destructiveHint: false,
          idempotentHint: true,
          openWorldHint: false,
        });
      }

      const rulesRes = await client.callTool({
        name: 'audit_firestore_rules',
        arguments: {
          rulesContent: `
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /{document=**} {
      allow read, write: if true;
    }
  }
}
`,
        },
      });
      expect(rulesRes.isError).toBeFalsy();
      const rulesText = (rulesRes.content as Array<{ type: string; text: string }>)[0]!.text;
      const rulesJson = JSON.parse(rulesText);
      expect(rulesJson.findings.some((f: { ruleId: string }) => f.ruleId === 'FS-RULE-001')).toBe(true);

      const missingArgsRes = await client.callTool({
        name: 'audit_firestore_rules',
        arguments: {},
      });
      expect(missingArgsRes.isError).toBe(true);

      const idxRes = await client.callTool({
        name: 'audit_firestore_indexes',
        arguments: {
          indexesContent: JSON.stringify({
            indexes: [
              {
                collectionGroup: 'items',
                queryScope: 'COLLECTION',
                fields: [{ fieldPath: 'name', order: 'ASCENDING' }],
              },
            ],
            fieldOverrides: [],
          }),
        },
      });
      expect(idxRes.isError).toBeFalsy();
      const idxJson = JSON.parse(
        (idxRes.content as Array<{ type: string; text: string }>)[0]!.text,
      );
      expect(idxJson.findings.some((f: { ruleId: string }) => f.ruleId === 'FS-IDX-005')).toBe(true);

      const dir = createTempProject({
        'firestore.rules': `rules_version = '2';\nservice cloud.firestore {\n  match /databases/{database}/documents {\n    match /{document=**} { allow read, write: if false; }\n  }\n}\n`,
        'firestore.indexes.json': JSON.stringify({ indexes: [], fieldOverrides: [] }),
      });

      const projRes = await client.callTool({
        name: 'audit_firestore_project',
        arguments: { projectDir: dir },
      });
      expect(projRes.isError).toBeFalsy();
      const projJson = JSON.parse(
        (projRes.content as Array<{ type: string; text: string }>)[0]!.text,
      );
      expect(projJson.summary.score).toBe(100);
    } finally {
      await Promise.all([client.close(), server.close()]);
    }
  });

  it('enforces per-session rate limiting and maxContentBytes guard', async () => {
    const server = createMcpServer({ maxCallsPerWindow: 2, maxContentBytes: 128 });
    const client = new Client({ name: 'rate-limit-client', version: '1.0.0' });
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();

    await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);

    try {
      const first = await client.callTool({
        name: 'audit_firestore_rules',
        arguments: { rulesContent: "rules_version = '2';" },
      });
      expect(first.isError).toBeFalsy();

      const oversized = await client.callTool({
        name: 'audit_firestore_rules',
        arguments: { rulesContent: 'a'.repeat(256) },
      });
      expect(oversized.isError).toBe(true);
      expect((oversized.content as Array<{ text: string }>)[0]!.text).toContain(
        'exceeds maximum allowed size',
      );

      const third = await client.callTool({
        name: 'audit_firestore_rules',
        arguments: { rulesContent: "rules_version = '2';" },
      });
      expect(third.isError).toBe(true);
      expect((third.content as Array<{ text: string }>)[0]!.text).toContain('Rate limit exceeded');
    } finally {
      await Promise.all([client.close(), server.close()]);
    }
  });
});

describe('CLI', () => {
  it('supports --help and --version', async () => {
    const help = await runCli(['--help']);
    expect(help.exitCode).toBe(0);
    expect(help.stdout).toContain('firestore-guard-mcp');

    const version = await runCli(['--version']);
    expect(version.exitCode).toBe(0);
    expect(version.stdout).toBe('1.0.0');
  });

  it('audits rules, indexes, and projects with --json and --fail-on', async () => {
    const dir = createTempProject({
      'firebase.json': JSON.stringify({
        firestore: { rules: 'custom.rules', indexes: 'custom.indexes.json' },
      }),
      'custom.rules': `
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /public/{id} {
      allow read, write: if true;
    }
  }
}
`,
      'custom.indexes.json': JSON.stringify({ indexes: [], fieldOverrides: [] }),
    });

    const rulesFail = await runCli(['rules', join(dir, 'custom.rules'), '--fail-on', 'critical', '--json']);
    expect(rulesFail.exitCode).toBe(1);
    const parsedRules = JSON.parse(rulesFail.stdout);
    expect(parsedRules.summary.counts.critical).toBeGreaterThan(0);

    const idxPass = await runCli(['indexes', join(dir, 'custom.indexes.json'), '--fail-on', 'low']);
    expect(idxPass.exitCode).toBe(0);
    expect(idxPass.stdout).toContain('Score: 100/100');

    const projAudit = await runCli(['audit', dir, '--fail-on', 'high']);
    expect(projAudit.exitCode).toBe(1);
    expect(projAudit.stdout).toContain('FS-RULE-001');
  });
});
