import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { describe, expect, it } from 'vitest';
import { AFTER, BEFORE, PRESETS } from '../site/samples.js';
import { runCli } from '../src/cli/index.js';
import {
  auditFirestoreIndexes,
  auditFirestoreProject,
  auditFirestoreRules,
  createMcpServer,
  formatReport,
  formatSarif,
  summarizeFindings,
} from '../src/index.js';
import { RULE_CATALOG } from '../src/rule-catalog.js';

const read = (path: string) =>
  readFileSync(new URL(`../${path}`, import.meta.url), 'utf8').replace(/\r\n/g, '\n');

const page = read('site/index.html');
const readme = read('README.md');
const fixtureDir = fileURLToPath(new URL('./fixtures/saas-app', import.meta.url));

/** The words a visitor sees: no tags, no entities. */
const text = (html: string) =>
  html
    .replace(/<[^>]+>/g, '')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&amp;/g, '&')
    .replace(/−/g, '-');

const section = (html: string, start: string, end: string) => {
  const from = html.indexOf(start);
  if (from < 0) throw new Error(`The page has no ${start}`);
  return html.slice(from, html.indexOf(end, from));
};
const pre = (id: string) => {
  const block = section(page, `<pre id="${id}"`, '</pre>');
  return text(block.slice(block.indexOf('>') + 1));
};
const readmeBlock = (lang: string, containing: string) =>
  [...readme.matchAll(/```(\w*)\n([\s\S]*?)```/g)].find((m) => m[1] === lang && m[2]!.includes(containing))![2]!.trimEnd();

/** Findings as `rule@line`, worst first, the way the playground lists them. */
const audit = ({ mode, content }: { mode: string; content: string }) =>
  mode === 'rules' ? auditFirestoreRules(content) : auditFirestoreIndexes(content);
const listed = (sample: { mode: string; content: string }) =>
  audit(sample).findings.map(({ ruleId, line }) => (line === undefined ? ruleId : `${ruleId}@${line}`));

describe('site/index.html', () => {
  it('lists every rule with the severity, points, target and README text of the code', () => {
    const rows = [...section(page, '<tbody', '</tbody>').matchAll(/<tr data-sev="(\w+)">(.*?)<\/tr>/g)].map((row) => ({
      severity: row[1],
      cells: [...row[2]!.matchAll(/<td[^>]*>(.*?)<\/td>/g)].map((cell) => text(cell[1]!)),
    }));
    const expected = Object.entries(RULE_CATALOG).map(([id, { severity }]) => {
      const { score } = summarizeFindings([
        { ruleId: id, severity, title: '', message: '', recommendation: '', category: 'rules' },
      ]);
      const described = readme.split('\n').find((line) => line.startsWith(`| \`${id}\` |`))!;
      return {
        severity,
        cells: [
          id,
          id.startsWith('FS-RULE') ? 'Rules' : 'Indexes',
          severity[0]!.toUpperCase() + severity.slice(1),
          String(score - 100),
          described.split(' | ').slice(2).join(' | ').replace(/ \|$/, '').replace(/`|\\(?=\|)/g, ''),
        ],
      };
    });
    expect(rows).toEqual(expected);
    expect(rows).toHaveLength(25);
  });

  it('counts the rules of each target in the filters', () => {
    const ids = Object.keys(RULE_CATALOG);
    expect(page).toContain(`Rules (${ids.filter((id) => id.startsWith('FS-RULE')).length})`);
    expect(page).toContain(`Indexes (${ids.filter((id) => id.startsWith('FS-IDX')).length})`);
    expect(page).toContain(`Showing ${ids.length} of ${ids.length} rules`);
  });

  it('shows the real output of the sample project in the hero', () => {
    const report = auditFirestoreProject({ projectDir: fixtureDir });
    expect(pre('hero-text-output')).toBe(formatReport({ ...report, projectDir: '/app/saas-app' }));

    const log = JSON.parse(formatSarif(report, fixtureDir)) as { runs: [{ tool: { driver: { rules: unknown } } }] };
    log.runs[0].tool.driver.rules = 'elided';
    expect(pre('hero-sarif-output')).toBe(
      JSON.stringify(log, null, 2).replace('"elided"', `[ … ${Object.keys(RULE_CATALOG).length} rules … ]`),
    );

    const card = text(section(page, 'id="hero-card"', 'id="hero-text"')).replace(/\s+/g, ' ');
    expect(card).toContain(`${report.summary.score} `);
    expect(card).toContain(`Grade ${report.summary.grade}`);
    for (const [severity, count] of Object.entries(report.summary.counts)) {
      expect(card).toContain(`${count} ${severity}`);
    }
  });

  it('describes the tools and the prompt exactly as the server does', async () => {
    const [clientSide, serverSide] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: 'site-test', version: '1.0.0' });
    await Promise.all([createMcpServer().connect(serverSide), client.connect(clientSide)]);
    const { tools } = await client.listTools();
    const { prompts } = await client.listPrompts();
    const prompt = await client.getPrompt({ name: prompts[0]!.name, arguments: {} });
    await client.close();

    const args = (html: string) =>
      [...html.matchAll(/<dt><code>([^<]+)<\/code><\/dt><dd>(.*?)<\/dd>/g)].map((m) => [m[1], text(m[2]!)]);
    const cards = section(page, '<div class="tools">', 'class="glass prompt-card"')
      .split('<h3>')
      .slice(1)
      .map((card) => ({
        name: text(card.slice(0, card.indexOf('</h3>'))),
        description: text(/<p>(.*?)<\/p>/.exec(card)![1]!),
        args: args(card),
        annotations: [...card.matchAll(/<li><code>(\w+): <b>(\w+)<\/b>/g)].map((m) => [m[1], m[2] === 'true']),
      }));
    expect(cards).toEqual(
      tools.map((tool) => ({
        name: tool.name,
        description: tool.description!.replace(/`/g, ''),
        args: Object.entries(tool.inputSchema.properties as Record<string, { description: string }>).map(
          ([name, { description }]) => [tool.inputSchema.required?.includes(name) ? name : `${name}?`, description],
        ),
        annotations: ['readOnlyHint', 'destructiveHint', 'idempotentHint', 'openWorldHint'].map((hint) => [
          hint,
          tool.annotations![hint as 'readOnlyHint'],
        ]),
      })),
    );

    expect(prompts).toHaveLength(1);
    const card = section(page, 'class="glass prompt-card"', '<pre id="prompt-text"');
    expect(text(card)).toContain(prompts[0]!.name);
    expect(text(card)).toContain(prompts[0]!.description);
    expect(args(card)).toEqual(prompts[0]!.arguments!.map((arg) => [`${arg.name}?`, arg.description]));
    expect(pre('prompt-text')).toBe((prompt.messages[0]!.content as { text: string }).text);
  });

  it('names only commands and flags that the CLI has', async () => {
    const help = (await runCli(['--help'])).stdout;
    const terms = [...section(page, 'class="cli-list"', '</dl>').matchAll(/<dt>(.*?)<\/dt>/g)].map((m) => text(m[1]!));
    expect(terms).toEqual([
      'audit [dir]',
      'rules <file>',
      'indexes <file>',
      '--format <text|json|sarif>',
      '--fail-on <level>',
      '--rules <file> --indexes <file>',
    ]);
    for (const term of terms.flatMap((value) => value.split(/ (?=--)/))) {
      expect(help).toContain(term.replace('<level>', '<critical|high|medium|low|info>'));
    }
    for (const [flag] of text(page).matchAll(/(?<![\w-])--[a-z][a-z-]+/g)) expect(help).toContain(flag);
  });

  it('offers setup blocks that match the README and the package', () => {
    expect(pre('code-actions')).toBe(readmeBlock('yaml', 'upload-sarif'));
    expect(pre('code-api')).toBe(readmeBlock('ts', 'auditFirestoreProject'));
    expect(pre('code-json')).toBe(readmeBlock('json', 'mcpServers'));
    expect(pre('code-source')).toBe(readmeBlock('bash', 'git clone'));
    expect(readmeBlock('bash', 'claude mcp add')).toBe(pre('code-claude-code'));
    expect(JSON.parse(pre('code-json'))).toEqual({
      mcpServers: { 'firestore-guard': { command: 'npx', args: ['-y', 'firestore-guard-mcp', 'serve'] } },
    });
    expect(pre('code-claude-code')).toBe('claude mcp add firestore-guard -- npx -y firestore-guard-mcp serve');
    const { dependencies } = JSON.parse(read('package.json')) as { dependencies: Record<string, string> };
    expect(text(section(page, 'class="facts"', '</ul>'))).toContain(
      `${Object.keys(dependencies).length} runtime dependencies: ${Object.keys(dependencies).join(' and ')}`,
    );
  });

  it('walks a real line through the rules engine diagram', () => {
    const line = '      allow delete: if isAdmin() || isSignedIn();';
    const source = read('tests/fixtures/saas-app/firestore.rules');
    expect(source).toContain(line);
    const { findings, summary } = auditFirestoreRules(source.replace(/ +allow read: if true;\n/, ''));
    expect(findings.map(({ ruleId }) => ruleId)).toEqual(['FS-RULE-004']);
    expect(findings[0]!.severity).toBe('high');
    expect(summary).toMatchObject({ score: 85, grade: 'B' });
    const drawings = [...page.matchAll(/<svg class="diagram.*?<\/svg>/gs)].join('');
    for (const said of ['FS-RULE-004  high', '100 - 15 = 85', 'Grade B']) {
      expect(text(drawings).split(said)).toHaveLength(3); // Once in the wide drawing, once in the tall one.
    }
  });

  it('makes no claim that the repository cannot back', () => {
    for (const claim of [/mcp-?bench/i, /\bstars?\b/i, /testimonial/i, /trusted by/i, /\bfaster than\b/i]) {
      expect(text(page)).not.toMatch(claim);
    }
  });
});

describe('site/samples.js', () => {
  it('gives each preset the result its button promises', () => {
    expect(listed(PRESETS.vulnerable)).toEqual([
      'FS-RULE-001@20',
      'FS-RULE-006@16',
      'FS-RULE-007@16',
      'FS-RULE-004@21',
      'FS-RULE-015@21',
      'FS-RULE-010@16',
    ]);
    expect(audit(PRESETS.vulnerable).summary).toMatchObject({ score: 2, grade: 'F' });
    expect(audit(PRESETS.hardened)).toMatchObject({ findings: [], summary: { score: 100, grade: 'A' } });
    expect(listed(PRESETS.redundant)).toEqual(['FS-IDX-004', 'FS-IDX-005', 'FS-IDX-008']);
    expect(audit(PRESETS.redundant).summary).toMatchObject({ score: 81, grade: 'B' });
  });

  it('moves the score with the first fix that the page suggests', () => {
    expect(text(page)).toContain('In the first example, go to line 20 and change true to isSignedIn().');
    const lines = PRESETS.vulnerable.content.split('\n');
    expect(lines[19]).toContain('if true');
    lines[19] = lines[19]!.replace('true', 'isSignedIn()');
    expect(auditFirestoreRules(lines.join('\n')).summary.score).toBe(32);
  });

  it('silences exactly one finding in the suppressed preset', () => {
    const { mode, content } = PRESETS.suppressed;
    expect(audit({ mode, content })).toMatchObject({ findings: [], summary: { score: 100, grade: 'A' } });
    const loud = content.replace(/^ *\/\/ firestore-guard-disable-next-line FS-RULE-\d+.*\n/m, '');
    expect(loud).not.toBe(content);
    expect(listed({ mode, content: loud })).toEqual(['FS-RULE-001@7']);
  });

  it('takes the before and after pair from 47 to 100', () => {
    expect(listed({ mode: 'rules', content: BEFORE })).toEqual([
      'FS-RULE-004@7',
      'FS-RULE-015@7',
      'FS-RULE-006@12',
      'FS-RULE-010@12',
    ]);
    expect(auditFirestoreRules(BEFORE).summary).toMatchObject({ score: 47, grade: 'F' });
    expect(auditFirestoreRules(AFTER)).toMatchObject({ findings: [], summary: { score: 100, grade: 'A' } });
  });
});

describe('every page', () => {
  const pages = { '/': page, '/privacy': read('site/privacy/index.html'), '/404': read('site/404.html') };

  it('names its own address on the live site', () => {
    for (const [path, html] of Object.entries(pages)) {
      expect(html).toContain(`<link rel="canonical" href="https://firestore-guard-mcp.vercel.app${path}">`);
      expect(html).not.toContain('pages.dev');
    }
    const sitemap = [...read('site/sitemap.xml').matchAll(/<loc>(.*?)<\/loc>/g)].map((m) => m[1]);
    expect(sitemap).toEqual(['https://firestore-guard-mcp.vercel.app/', 'https://firestore-guard-mcp.vercel.app/privacy']);
  });

  it('shares one header and one footer', () => {
    const shared = Object.values(pages).map((html) => [
      section(html, '<header', '</header>').replace(/href="\/#/g, 'href="#').replace(/ aria-current="page"/, ''),
      section(html, '<footer', '</footer>').replace(/href="\/#/g, 'href="#'),
    ]);
    expect(shared[1]).toEqual(shared[0]);
    expect(shared[2]).toEqual(shared[0]);
  });

  it('links only to places that exist and loads only its own scripts', () => {
    const ids = new Set([...page.matchAll(/ id="([^"]+)"/g)].map((m) => m[1]));
    expect(ids.size).toBe([...page.matchAll(/ id="([^"]+)"/g)].length);
    for (const html of Object.values(pages)) {
      for (const [, target] of html.matchAll(/href="\/?#([^"]+)"/g)) {
        if (target !== 'main') expect(ids).toContain(target);
      }
      expect(html).toContain('id="main"');
      for (const [, src] of html.matchAll(/<script[^>]* src="([^"]+)"/g)) expect(src).toMatch(/^\.?\/[\w-]+\.js$/);
    }
    for (const [, id] of page.matchAll(/(?:aria-controls|aria-labelledby|data-copy|popovertarget)="([^"]+)"/g)) {
      for (const one of id!.split(' ')) expect(ids).toContain(one);
    }
  });
});
