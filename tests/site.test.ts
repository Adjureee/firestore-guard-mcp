import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { describe, expect, it } from 'vitest';
import { answer, CALLS, DISK, MAX_BYTES, MAX_CALLS } from '../site/replay.js';
import { AFTER, BEFORE, BREAKS, GATES, PRESETS, REPAIR } from '../site/samples.js';
import { whoGetsIn } from '../site/scene.js';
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
    const cards = section(page, '<div class="tools"', 'class="glass prompt-card"')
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

  it('walks a real line through the rules engine story', () => {
    const line = '      allow delete: if isAdmin() || isSignedIn();';
    const source = read('tests/fixtures/saas-app/firestore.rules');
    expect(source).toContain(line);
    const { findings, summary } = auditFirestoreRules(source.replace(/ +allow read: if true;\n/, ''));
    expect(findings.map(({ ruleId }) => ruleId)).toEqual(['FS-RULE-004']);
    expect(findings[0]!.severity).toBe('high');
    expect(summary).toMatchObject({ score: 85, grade: 'B' });
    const stage = text(section(page, 'id="stage"', '<ol class="story-steps">')).replace(/\s+/g, ' ');
    for (const said of [line.trim(), findings[0]!.matchPath!, 'FS-RULE-004 High', '100 - 15 = 85', 'Grade B']) {
      expect(stage).toContain(said);
    }
    for (const [helper, body] of [['isAdmin', 'request.auth.token.admin == true'], ['isSignedIn', 'request.auth != null']]) {
      expect(source.replace(/\s+/g, ' ')).toContain(`function ${helper}() { return ${body}; }`);
      expect(stage).toContain(`${helper}()${body}`);
    }
    const steps = section(page, '<ol class="story-steps">', '</ol>');
    expect([...steps.matchAll(/<li data-step="(\d)">/g)].map((m) => m[1])).toEqual(['1', '2', '3', '4', '5', '6']);
    const checks = Object.keys(RULE_CATALOG).filter((id) => id.startsWith('FS-RULE')).length;
    expect(text(steps)).toContain(`It runs ${checks} checks`);
  });

  it('makes no claim that the repository cannot back', () => {
    for (const claim of [/mcp-?bench/i, /\bstars?\b/i, /testimonial/i, /trusted by/i, /\bfaster than\b/i]) {
      expect(text(page)).not.toMatch(claim);
    }
  });
});

describe('the gate', () => {
  /** Whether a request passes the condition. As in Firestore, an error means no. */
  const passes = (rules: string, auth: { uid: string } | null) => {
    const condition = /if (.*);/.exec(rules)![1]!;
    try {
      return new Function('request', 'userId', `return ${condition}`)({ auth }, 'owner') as boolean;
    } catch {
      return false;
    }
  };

  it('lets in exactly who the rule lets in', () => {
    const expected = { test: [40, 'F'], signedIn: [51, 'D'], owner: [100, 'A'] };
    for (const [name, rules] of Object.entries(GATES)) {
      const { summary, findings } = auditFirestoreRules(rules);
      expect([summary.score, summary.grade]).toEqual(expected[name as keyof typeof expected]);
      expect(whoGetsIn(findings)).toEqual({
        stranger: passes(rules, null),
        user: passes(rules, { uid: 'someone else' }),
        owner: passes(rules, { uid: 'owner' }),
      });
    }
  });

  it('shows the first file and its result before any script runs', () => {
    expect(pre('gate-code').split('\n').map((line) => `    ${line}`)).toEqual(GATES.test.split('\n').slice(3, 6));
    const bar = text(section(page, 'id="gate-bar"', 'class="gate-note"')).replace(/\s+/g, ' ');
    expect(bar).toContain('40 Grade F Everyone gets in.');
  });
});

describe('the console', () => {
  /** What the real server answers, with the folder of the project named as on the page. */
  const ask = async (tool: string, args: Record<string, string>, earlier: number, disk: Record<string, string>) => {
    const dir = mkdtempSync(join(tmpdir(), 'fg-replay-'));
    for (const [path, content] of Object.entries(disk)) writeFileSync(join(dir, path.replace('/app/', '')), content);
    const [clientSide, serverSide] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: 'site-test', version: '1.0.0' });
    await Promise.all([createMcpServer().connect(serverSide), client.connect(clientSide)]);
    for (let call = 0; call < earlier; call += 1) await client.callTool({ name: 'audit_firestore_rules', arguments: {} });
    const { content, isError } = await client.callTool({
      name: tool,
      arguments: args.projectDir ? { ...args, projectDir: dir } : args,
    });
    await client.close();
    rmSync(dir, { recursive: true });
    const said = (content as [{ text: string }])[0].text;
    const here = (words: string) => words.replaceAll(JSON.stringify(dir).slice(1, -1), '/app').replaceAll(dir, '/app').replace(/(?<=\/app)\\+/g, '/');
    return { isError: isError ?? false, text: here(said) };
  };

  for (const tool of Object.keys(CALLS) as (keyof typeof CALLS)[]) {
    it(`answers ${tool} with the words of the real server`, async () => {
      const args = CALLS[tool] as Record<string, string>;
      const large = (value: string) => `${value}\n${' '.repeat(MAX_BYTES)}`;
      const largeArgs = args.projectDir ? args : Object.fromEntries(Object.entries(args).map(([key, value]) => [key, large(value)]));
      const largeDisk = { ...DISK, '/app/firestore.rules': large(DISK['/app/firestore.rules']) };
      for (const [given, earlier, disk, stop] of [
        [args, 0, DISK, undefined],
        [args, MAX_CALLS - 1, DISK, undefined],
        [args, MAX_CALLS, DISK, 'limiter'],
        [largeArgs, 0, largeDisk, 'guard'],
      ] as const) {
        const { stop: stoppedAt, ...said } = answer(tool, given, { earlier, disk });
        expect(said).toEqual(await ask(tool, given, earlier, disk));
        expect(stoppedAt).toBe(stop);
      }
    });
  }

  it('offers one button for each tool', () => {
    expect([...page.matchAll(/data-call="(\w+)"/g)].map((m) => m[1])).toEqual(Object.keys(CALLS));
  });
});

describe('site/samples.js', () => {
  it('repairs the vulnerable example in three edits, as the page says', () => {
    let rules = PRESETS.vulnerable.content;
    const scores = [auditFirestoreRules(rules).summary];
    for (const { from, to } of REPAIR) {
      expect(rules.split(from)).toHaveLength(2);
      rules = rules.replace(from, () => to);
      scores.push(auditFirestoreRules(rules).summary);
    }
    expect(scores.map(({ score, grade }) => `${score} ${grade}`)).toEqual(['2 F', '32 F', '70 C', '100 A']);
    expect(text(page)).toContain('Three edits, written by hand, take the first example from F to A.');
  });

  it('has a file for every rule that triggers it', () => {
    expect(Object.keys(BREAKS)).toEqual(Object.keys(RULE_CATALOG));
    const others: Record<string, string[]> = {};
    for (const [id, content] of Object.entries(BREAKS)) {
      const found = audit({ mode: id.startsWith('FS-RULE') ? 'rules' : 'indexes', content }).findings.map((f) => f.ruleId);
      expect(found).toContain(id);
      const rest = found.filter((other) => other !== id);
      if (rest.length > 0) others[id] = rest;
    }
    expect(others).toEqual({ 'FS-RULE-002': ['FS-RULE-009'], 'FS-RULE-006': ['FS-RULE-010'], 'FS-RULE-008': ['FS-RULE-004'] });
  });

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
