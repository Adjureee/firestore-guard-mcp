// Runs the built site in a real browser and compares what it shows with the analyzer.
// Usage: node verify/site.mjs [part of the name of a check]...
//        node verify/site.mjs --serve   opens nothing, only serves the site the way Vercel does
import { inflateSync } from 'node:zlib';
import { answer, CALLS, DISK, MAX_BYTES, MAX_CALLS } from '../site/replay.js';
import { AFTER, BEFORE, BREAKS, GATES, PRESETS, REPAIR } from '../site/samples.js';
import { whoGetsIn } from '../site/scene.js';
import { auditFirestoreIndexes, auditFirestoreRules } from '../site/guard-browser.js';
import { launch, serve, until, wait } from './browser.mjs';

const DESKTOP = { width: 1440, height: 900 };
const PHONE = { width: 390, height: 844, mobile: true };
const STILL = { reducedMotion: true }; // For checks that are not about motion. It halves the work.
const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
const FILES = { rules: 'firestore.rules', indexes: 'firestore.indexes.json' };
const engine = (mode, source) =>
  mode === 'rules' ? auditFirestoreRules(source, FILES.rules) : auditFirestoreIndexes(source, FILES.indexes);

const same = (what, shown, expected) => {
  const [a, b] = [JSON.stringify(shown), JSON.stringify(expected)];
  if (a !== b) throw new Error(`${what}\n    shown    ${a?.slice(0, 700)}\n    expected ${b?.slice(0, 700)}`);
};

/** Texts that run off the side of the screen. The page clips them, so its width says nothing. */
const cutTexts = () => {
  const cut = [];
  const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  while (walker.nextNode()) {
    const node = walker.currentNode;
    const parent = node.parentElement;
    if (!node.data.trim() || !parent.checkVisibility({ opacityProperty: true }) || parent.closest('.sr-only, .skip, .editor')) continue;
    let scrolls = false;
    for (let up = parent; up !== document.body; up = up.parentElement) scrolls ||= /auto|scroll/.test(getComputedStyle(up).overflowX);
    if (scrolls) continue;
    const range = document.createRange();
    range.selectNodeContents(node);
    const outside = [...range.getClientRects()].some((box) => box.width && (box.left < -1 || box.right > document.documentElement.clientWidth + 1));
    if (outside) cut.push(node.data.trim().slice(0, 40));
  }
  return cut;
};

/** What the playground shows right now, read from the page. */
const readPanel = () => {
  const panel = document.querySelector('#pg-results');
  const said = (node) => node?.textContent ?? null;
  return {
    state: panel.dataset.state,
    level: panel.dataset.level ?? null,
    grade: said(panel.querySelector('[data-grade]')),
    counts: Object.fromEntries([...panel.querySelectorAll('[data-count]')].map((n) => [n.dataset.count, n.textContent])),
    arc: Math.round(100 - (100 * parseFloat(panel.querySelector('[data-ring-arc]').style.strokeDashoffset)) / (2 * Math.PI * 52)),
    lines: said(document.querySelector('#pg-lines')),
    cards: [...panel.querySelectorAll('.finding')].map((card) => ({
      ruleId: said(card.querySelector('.finding-id')),
      severity: said(card.querySelector('.sev')),
      title: said(card.querySelector('h4')),
      line: said(card.querySelector('.finding-line')),
      path: said(card.querySelector('.finding-path')),
      code: said(card.querySelector('.finding-code')),
      message: said(card.querySelector('p:not(.finding-path, .finding-fix)')),
      fix: said(card.querySelector('.finding-fix')),
    })),
    marks: Object.fromEntries([...document.querySelectorAll('#pg-marks [data-line]')].map((n) => [n.dataset.line, n.className.replace(/ .*/, '')])),
  };
};

const plain = (text) => text.replace(/`([^`]+)`/g, '$1');
const NO_COUNTS = Object.fromEntries(SEVERITIES.map((severity) => [severity, '–']));
/** What the playground has to show for this input, from the analyzer. */
function expectedPanel(mode, source) {
  const { summary, findings: found } = engine(mode, source);
  const findings = source.trim() ? found : [];
  const scored = summary.score !== null;
  const marks = {};
  for (const { line, severity } of findings) if (line !== undefined) marks[line] ??= `sev-${severity}`;
  const lines = source.split('\n').length;
  return {
    state: scored ? 'ready' : 'refused',
    level: scored ? summary.grade : null,
    grade: scored ? `Grade ${summary.grade}` : 'Not audited',
    counts: scored ? Object.fromEntries(SEVERITIES.map((severity) => [severity, String(summary.counts[severity])])) : NO_COUNTS,
    arc: scored ? summary.score : 0,
    lines: `${lines} line${lines === 1 ? '' : 's'}`,
    cards: findings.map((finding) => ({
      ruleId: finding.ruleId,
      severity: finding.severity,
      title: plain(finding.title),
      line: finding.line === undefined ? null : `Line ${finding.line}`,
      path: finding.matchPath || null,
      code: finding.snippet || null,
      message: plain(finding.message),
      fix: `Fix ${plain(finding.recommendation)}`,
    })),
    marks,
  };
}
const score = `document.querySelector('#pg-results [data-ring-score]').textContent`;
const put = (page, text) =>
  page.eval(`(() => { const e = document.querySelector('#pg-editor'); e.value = ${JSON.stringify(text)}; e.dispatchEvent(new Event('input', { bubbles: true })); })()`);
const press = (page, selector) => page.eval(`document.querySelector(${JSON.stringify(selector)}).click()`);
const clean = (page) => same('console and page errors', page.problems, []);

/** Reads the pixels of an 8-bit RGB or RGBA PNG. */
function pixels(png) {
  const width = png.readUInt32BE(16);
  const size = png[25] === 6 ? 4 : 3;
  const parts = [];
  for (let at = 8; at < png.length; at += png.readUInt32BE(at) + 12) {
    if (png.toString('latin1', at + 4, at + 8) === 'IDAT') parts.push(png.subarray(at + 8, at + 8 + png.readUInt32BE(at)));
  }
  const raw = inflateSync(Buffer.concat(parts));
  const stride = width * size;
  const out = Buffer.alloc((raw.length / (stride + 1)) * stride);
  for (let y = 0, from = 0; from < raw.length; y += 1, from += stride + 1) {
    const filter = raw[from];
    const row = y * stride;
    for (let x = 0; x < stride; x += 1) {
      const left = x >= size ? out[row + x - size] : 0;
      const up = y > 0 ? out[row - stride + x] : 0;
      let add = 0;
      if (filter === 1) add = left;
      else if (filter === 2) add = up;
      else if (filter === 3) add = (left + up) >> 1;
      else if (filter === 4) {
        const corner = x >= size && y > 0 ? out[row - stride + x - size] : 0;
        const a = Math.abs(up - corner);
        const b = Math.abs(left - corner);
        const c = Math.abs(left + up - 2 * corner);
        add = a <= b && a <= c ? left : b <= c ? up : corner;
      }
      out[row + x] = raw[from + 1 + x] + add;
    }
  }
  return (x, y) => out.subarray((y * width + x) * size, (y * width + x) * size + 3);
}
const luminance = (rgb) => {
  const [r, g, b] = [...rgb].map((v) => (v / 255 <= 0.04045 ? v / 255 / 12.92 : ((v / 255 + 0.055) / 1.055) ** 2.4));
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
};
const ratio = (a, b) => (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);

const CHECKS = {
  async 'every page fits every width without errors'(open) {
    for (const path of ['/', '/privacy', '/no/such/page']) {
      await Promise.all(
        [[1440, 900], [1161, 800], [1101, 800], [1024, 768], [961, 800], [861, 800], [768, 1024], [701, 900], [390, 844], [360, 740], [320, 640]].map(async ([width, height]) => {
          const page = await open({ width, height, mobile: width < 700, ...STILL }, path);
          same(`${path} overflow at ${width}`, await page.overflow(), 0);
          // The browser itself reports the 404 status of the missing page.
          same(`${path} errors at ${width}`, page.problems.filter((p) => !(path === '/no/such/page' && p.includes('status of 404'))), []);
          const cut = await page.eval(`[...document.querySelectorAll('.switch button, .presets button, .filter button, .copy, .button, .tile, .gate-count, .gate-result')].filter((n) => { const b = n.getBoundingClientRect(); const p = n.parentElement.getBoundingClientRect(); return n.checkVisibility() && (b.right > p.right + 1 || b.left < p.left - 1 || n.scrollWidth > n.clientWidth + 1); }).map((n) => n.textContent.trim())`);
          same(`${path} cut controls at ${width}`, cut, []);
          same(`${path} cut texts at ${width}`, await page.eval(cutTexts), []);
          await page.close();
        }),
      );
    }
  },

  async 'each preset shows exactly what the analyzer finds'(open) {
    for (const view of [DESKTOP, PHONE]) {
      const page = await open(view);
      for (const [name, { mode, content }] of Object.entries(PRESETS)) {
        await page.click(`[data-preset="${name}"]`);
        same(`${name} text`, await page.eval(`document.querySelector('#pg-editor').value`), content);
        same(name, await page.eval(readPanel), expectedPanel(mode, content));
        same(`${name} pressed`, await page.eval(`[...document.querySelectorAll('[data-preset][aria-pressed=true], [data-mode][aria-pressed=true]')].map((b) => b.dataset.preset ?? b.dataset.mode)`), [mode, name]);
        const { summary } = engine(mode, content);
        same(`${name} number`, await until(page, score, String(summary.score)), String(summary.score));
        const words = `Score ${summary.score} of 100, grade ${summary.grade}. ${summary.total} finding${summary.total === 1 ? '' : 's'}.`;
        same(`${name} spoken`, await until(page, `document.querySelector('#pg-status').textContent`, words), words);
      }
      clean(page);
    }
  },

  async 'any edited text shows exactly what the analyzer finds'(open) {
    const page = await open({ ...DESKTOP, ...STILL });
    let seed = 7;
    const random = (n) => ((seed = (seed * 1103515245 + 12345) % 2147483648) >> 8) % n;
    const names = Object.keys(PRESETS);
    let scored = 0;
    for (let round = 0; round < 60; round += 1) {
      const { mode, content } = PRESETS[names[round % names.length]];
      const lines = content.split('\n');
      for (let edit = 0; edit <= round % 5; edit += 1) {
        const at = random(lines.length);
        if (edit % 2) lines.splice(at, 1);
        else lines.splice(at, 0, lines[random(lines.length)]);
      }
      const text = round === 0 ? '' : lines.join('\n');
      if ((await page.eval(`document.querySelector('[data-mode][aria-pressed=true]').dataset.mode`)) !== mode) await press(page, `[data-mode="${mode}"]`);
      await put(page, text);
      const expected = expectedPanel(mode, text);
      same(`round ${round}`, await page.eval(readPanel), expected);
      if (expected.state === 'ready') scored += 1;
    }
    if (scored < 30) throw new Error(`Only ${scored} of 60 edited texts got a score`);
    same('no preset stays pressed', await page.eval(`document.querySelectorAll('[data-preset][aria-pressed=true]').length`), 0);
    clean(page);
  },

  async 'deleting the suppression comment by hand brings the finding back'(open) {
    const page = await open(DESKTOP);
    await page.click('[data-preset="suppressed"]');
    same('quiet', (await page.eval(readPanel)).cards.length, 0);
    const at = PRESETS.suppressed.content.indexOf('// firestore-guard-disable-next-line');
    const end = PRESETS.suppressed.content.indexOf('\n', at);
    await page.eval(`(() => { const e = document.querySelector('#pg-editor'); e.focus(); e.setSelectionRange(${at}, ${end}); })()`);
    await page.type(' ');
    const { cards, grade } = await page.eval(readPanel);
    same('loud', [cards.map((card) => card.ruleId), grade], [['FS-RULE-001'], 'Grade C']);
    await page.click('.finding-line');
    const selected = `(() => { const e = document.querySelector('#pg-editor'); return e.value.slice(e.selectionStart, e.selectionEnd).trim(); })()`;
    same('selected line', await until(page, selected, cards[0].code), cards[0].code);
    clean(page);
  },

  async 'text the analyzer cannot read gets no grade'(open) {
    const page = await open({ ...DESKTOP, ...STILL });
    const cut = PRESETS.vulnerable.content.trimEnd().slice(0, -5);
    const samples = {
      rules: ['', ' \n\t', 'hello this is not a rules file', 'allow read, write: if true;', cut, '{"rules":{".read":true,".write":true}}', `rules_version = '2';\nservice firebase.storage { match /b/{b}/o { allow read: if true; } }`, `${PRESETS.hardened.content}\nmatch /a/{b} { allow read, write: if true;`],
      indexes: ['', 'hello', '[]', '{"indexes": [', '{}', '{"name":"a","version":"1.0.0"}', '{"firestore":{"rules":"firestore.rules","indexes":"firestore.indexes.json"}}'],
    };
    for (const [mode, texts] of Object.entries(samples)) {
      if (mode === 'indexes') await press(page, '[data-mode="indexes"]');
      for (const text of texts) {
        await press(page, `[data-preset="${mode === 'rules' ? 'hardened' : 'redundant'}"]`);
        await put(page, text);
        const panel = await page.eval(readPanel);
        same(JSON.stringify(text.slice(0, 50)), [panel.state, panel.grade, panel.level, panel.arc, await page.eval(score)], ['refused', 'Not audited', null, 0, '–']);
        same('cards', panel, expectedPanel(mode, text));
        const said = `Not audited: ${text.trim() ? `this is not a complete ${FILES[mode]} file` : 'nothing here yet'}.`;
        same('told', await page.eval(`document.querySelector('#pg-findings strong').textContent`), said);
      }
    }
    clean(page);
  },

  async 'an example never destroys what the visitor typed'(open) {
    const page = await open({ ...DESKTOP, ...STILL });
    const value = `document.querySelector('#pg-editor').value`;
    const offered = `!document.querySelector('#pg-own').hidden`;
    same('nothing typed yet', await page.eval(offered), false);
    await put(page, BEFORE);
    for (const selector of ['[data-preset="hardened"]', '[data-open-sample="after"]', '#pg-clear']) {
      await page.click(selector);
      same(`${selector} replaces it`, [(await page.eval(value)) === BEFORE, await page.eval(offered)], [false, true]);
      await page.click('#pg-own');
      same(`${selector} restored`, [await page.eval(value), await page.eval(offered)], [BEFORE, false]);
      same('audited again', await page.eval(readPanel), expectedPanel('rules', BEFORE));
    }
    const caret = (at) => page.eval(`(() => { const e = document.querySelector('#pg-editor'); e.focus(); ${at}; })()`);
    await page.click('[data-preset="hardened"]');
    await caret('e.setSelectionRange(3, 3)');
    await page.type('x');
    same('an edited example does not replace it', [(await page.eval(value)).slice(0, 5), await page.eval(offered)], ['rulxe', true]);
    await press(page, '[data-mode="indexes"]');
    same('not offered for the other file', await page.eval(offered), false);
    await press(page, '[data-mode="rules"]');
    await page.type('y');
    await page.click('[data-preset="vulnerable"]');
    await page.click('#pg-own');
    same('restored after an edited example', await page.eval(value), BEFORE);
    await page.click('[data-preset="hardened"]');
    await caret('e.select()');
    await page.type('my second text');
    await page.click('[data-preset="vulnerable"]');
    await page.click('#pg-own');
    same('replacing a whole example counts as own text', await page.eval(value), 'my second text');
    clean(page);
  },

  async 'on a phone the score stays in view and the comparison wraps'(open) {
    const page = await open({ ...PHONE, ...STILL });
    const seen = `(() => { const b = document.querySelector('#pg-results .readout').getBoundingClientRect(); const h = document.querySelector('.site-header').getBoundingClientRect(); return b.top >= h.bottom - 1 && b.bottom < 260; })()`;
    for (const target of ['.editor', '.finding:nth-child(2)']) {
      await page.eval(`scrollTo({ top: document.querySelector('${target}').getBoundingClientRect().top + scrollY - 220, behavior: 'instant' })`);
      same(`score beside ${target}`, await until(page, seen, true), true);
    }
    for (const rule of ['FS-RULE-010', 'FS-RULE-004']) {
      await press(page, `.fix-chip[data-rule="${rule}"]`);
      const lit = `(() => { const b = document.querySelector('#hardening .is-lit').getBoundingClientRect(); return b.top > 60 && b.bottom < innerHeight; })()`;
      same(`${rule} shows its line`, await until(page, lit, true), true);
    }
    const flat = await open({ width: 844, height: 390, mobile: true, ...STILL });
    same('on its side', await flat.eval(`getComputedStyle(document.querySelector('#pg-results .readout')).position`), 'static');
    clean(flat);
    same('comparison', await page.eval(`[...document.querySelectorAll('.diff-code')].map((n) => n.scrollWidth - n.clientWidth)`), [0, 0]);
    clean(page);
  },

  async 'cut text fades only while there is more below'(open) {
    const page = await open({ ...PHONE, ...STILL });
    const fades = await page.eval(`(async () => {
      const out = [];
      for (const box of document.querySelectorAll('.terminal, .code-block pre, .findings')) {
        if (!box.checkVisibility()) continue;
        const shade = async (top) => { box.scrollTop = top; await new Promise((done) => setTimeout(done, 150)); return getComputedStyle(box, '::after').opacity; };
        out.push([box.id, box.scrollHeight > box.clientHeight + 1, await shade(0), await shade(1e6)]);
      }
      return out;
    })()`);
    same('boxes that scroll', fades.filter(([, scrolls]) => scrolls).length > 2, true);
    for (const [id, scrolls, top, end] of fades) same(id, [top, end], [scrolls ? '1' : '0', '0']);
    clean(page);
  },

  async 'without its script the page claims no result'(open) {
    const state = `[document.querySelector('#pg-results [data-ring-score]').textContent, document.querySelector('#pg-results [data-grade]').textContent, document.querySelector('#pg-findings strong').textContent, [...document.querySelectorAll('#pg-results [data-count]')].every((n) => n.textContent === '–')]`;
    const none = ['–', 'Not audited', 'The playground needs JavaScript.', true];
    const page = await open({ ...DESKTOP, noScript: true });
    same('scripts off', await page.eval(state), none);
    same('controls that do nothing', await page.eval(`[...document.querySelectorAll('button:not([popovertarget]), input, [role=tablist]')].filter((n) => n.checkVisibility()).map((n) => n.textContent.trim() || n.id)`), []);
    same('panels out of reach', await page.eval(`[...document.querySelectorAll('[role=tabpanel]')].filter((n) => !n.checkVisibility()).map((n) => n.id)`), []);
    await page.send('Emulation.setScriptExecutionDisabled', { value: false });
    await page.send('Network.setBlockedURLs', { urls: ['*guard-browser.js'] });
    await page.send('Page.reload', { ignoreCache: true });
    await wait(1500);
    same('analyzer did not load', await page.eval(state), none);
  },

  async 'each file keeps its own draft'(open) {
    const page = await open({ ...DESKTOP, ...STILL });
    const big = `${BEFORE}\n${'// padding\n'.repeat(2500)}`;
    await put(page, big); // Over 20,000 characters, so the audit waits for a pause.
    await press(page, '[data-mode="indexes"]');
    await put(page, '{"indexes": []}');
    await press(page, '[data-mode="rules"]');
    same('rules draft', await page.eval(`document.querySelector('#pg-editor').value`), big);
    same('rules result', await page.eval(readPanel), expectedPanel('rules', big));
    await press(page, '[data-mode="indexes"]');
    same('indexes draft', await page.eval(`document.querySelector('#pg-editor').value`), '{"indexes": []}');
    clean(page);
  },

  async 'the band sits on the flagged line at every size and scroll position'(open) {
    for (const view of [DESKTOP, PHONE]) {
      const page = await open({ ...view, ...STILL });
      const off = `(() => {
        const numbers = document.querySelector('#pg-gutter').firstChild; const editor = document.querySelector('#pg-editor'); const colors = document.querySelector('#pg-colors');
        const rows = [...document.querySelectorAll('#pg-marks [data-line]')].map((mark) => {
          const at = numbers.data.split('\\n').slice(0, mark.dataset.line - 1).join('\\n').length + (mark.dataset.line > 1 ? 1 : 0);
          const range = document.createRange(); range.setStart(numbers, at); range.setEnd(numbers, at + mark.dataset.line.length);
          const [a, b] = [range.getBoundingClientRect(), mark.getBoundingClientRect()];
          const line = document.querySelectorAll('.underline')[0] && [...document.querySelectorAll('.underline')].find((n) => n.style.getPropertyValue('--line') === mark.dataset.line)?.getBoundingClientRect();
          return [Boolean(line) && line.bottom <= b.bottom + 1 && line.top > b.top + b.height / 2 && line.width > 40, range.toString() === mark.dataset.line, Math.abs((a.top + a.bottom) / 2 - (b.top + b.bottom) / 2) < 3];
        });
        const type = (node) => { const s = getComputedStyle(node); return [s.fontFamily, s.fontSize, s.lineHeight, s.paddingTop, s.paddingLeft, s.letterSpacing, s.tabSize].join(); };
        return [rows.length === 3, rows.flat().every(Boolean), type(editor) === type(colors)];
      })()`;
      await put(page, `${PRESETS.vulnerable.content}\n${'// padding\n'.repeat(60)}`); // Long enough to scroll.
      same('at the top', await page.eval(off), [true, true, true]);
      await page.eval(`(() => { const e = document.querySelector('#pg-editor'); e.scrollTo(30, 120); })()`);
      const moved = `(() => { const e = document.querySelector('#pg-editor'); const c = new DOMMatrix(getComputedStyle(document.querySelector('#pg-colors')).transform); return [e.scrollTop, e.scrollLeft].join() === [-c.f, -c.e].join() && e.scrollTop > 0; })()`;
      same('text follows the scroll', await until(page, moved, true), true);
      same('scrolled', await page.eval(off), [true, true, true]);
      clean(page);
    }
  },

  async 'a file with very many findings lists the first 200 and says so'(open) {
    const page = await open({ ...DESKTOP, ...STILL });
    const rules = Array.from({ length: 210 }, (_, i) => `match /c${i}/{id} { allow read: if true; }`).join('\n');
    const text = `rules_version = '2';\nservice cloud.firestore {\nmatch /databases/{database}/documents {\n${rules}\n}\n}`;
    const { findings, summary } = engine('rules', text);
    same('sample', findings.length, 210);
    await put(page, text);
    const panel = await page.eval(readPanel);
    same('cards', panel.cards.map((card) => card.line), findings.slice(0, 200).map((finding) => `Line ${finding.line}`));
    same('counts', panel.counts.critical, String(summary.counts.critical));
    same('note', await page.eval(`document.querySelector('#pg-findings > :last-child').textContent.startsWith('These are the first 200 of 210 findings.')`), true);
    clean(page);
  },

  async 'text that is not audited shows no score'(open) {
    const page = await open(DESKTOP);
    const refused = async (what) => {
      const panel = await page.eval(readPanel);
      same(what, { ...panel, lines: null }, {
        state: 'refused', level: null, grade: 'Not audited', counts: NO_COUNTS, arc: 0, lines: null, cards: [], marks: {},
      });
      same(`${what} number`, await page.eval(score), '–');
    };
    await press(page, '[data-preset="hardened"]');
    await until(page, score, '100');
    await put(page, 'x'.repeat(1_048_577));
    await until(page, `document.querySelector('#pg-results').dataset.state`, 'refused');
    await refused('over 1 MiB');
    await press(page, '[data-preset="hardened"]');
    same('recovers', await page.eval(readPanel), expectedPanel('rules', PRESETS.hardened.content));
    // The analyzer is not expected to throw. If it ever does, the old score must not stay on screen.
    await page.eval(`Array.prototype.sort = () => { throw new Error('planted'); }`); // Only the analyzer sorts.
    await put(page, 'service');
    await refused('analyzer error');
  },

  async 'pasted markup stays text and nothing leaves the page'(open) {
    const page = await open(DESKTOP);
    // The browser fetches the tab icon just after the page has loaded. Counting starts once the page is quiet.
    let before;
    do {
      before = page.requests.length;
      await wait(1000);
    } while (page.requests.length > before);
    const hostile = PRESETS.vulnerable.content.replace('/posts/{postId}', '/<img src=x onerror=globalThis.hit=1>/{postId}').replace("'member'", "'<script>globalThis.hit=1</script>'");
    await put(page, hostile);
    await page.eval(`document.querySelector('#pg-editor').focus()`);
    await page.type('// typed <b>bold</b>');
    await wait(700);
    same('elements made from text', await page.eval(`[document.querySelectorAll('.cockpit img, .cockpit script, .cockpit b:not(.counts b)').length, globalThis.hit ?? null]`), [0, null]);
    same('requests while auditing', page.requests.slice(before), []);
    same('hosts', [...new Set(page.requests.filter((url) => url.startsWith('http')).map((url) => new URL(url).hostname))].sort(), ['127.0.0.1', 'fonts.googleapis.com', 'fonts.gstatic.com']);
    same('stored', await page.eval(`[localStorage.length, sessionStorage.length, document.cookie]`), [0, 0, '']);
    clean(page);
  },

  async 'the output toggle and the setup tabs work by mouse and by keyboard'(open) {
    const page = await open({ ...DESKTOP, ...STILL });
    const shown = (list) => page.eval(`[...document.querySelectorAll(${JSON.stringify(list)} + ' [role=tab]')].map((tab) => [tab.getAttribute('aria-selected'), tab.tabIndex, !document.getElementById(tab.getAttribute('aria-controls')).hidden])`);
    const only = (count, at) => Array.from({ length: count }, (_, i) => (i === at ? ['true', 0, true] : ['false', -1, false]));
    for (const [list, count] of [['#hero-card', 2], ['.setup', 4]]) {
      same(`${list} at first`, await shown(list), only(count, 0));
      for (let i = count - 1; i >= 0; i -= 1) {
        await page.click(`${list} [role=tab]:nth-of-type(${i + 1})`);
        same(`${list} click ${i}`, await shown(list), only(count, i));
      }
      for (const [key, at] of [['ArrowRight', 1], ['End', count - 1], ['ArrowRight', 0], ['ArrowLeft', count - 1], ['Home', 0]]) {
        await page.key(key);
        same(`${list} ${key}`, await shown(list), only(count, at));
        same(`${list} ${key} focus`, await page.eval(`document.activeElement.getAttribute('aria-selected')`), 'true');
      }
    }
    same('SARIF is JSON', await page.eval(`JSON.parse(document.querySelector('#hero-sarif-output').textContent.replace(/\\[ … .*? … \\]/, '[]')).version`), '2.1.0');
    clean(page);
  },

  async 'each copy button copies the block beside it'(open) {
    const page = await open({ ...DESKTOP, ...STILL });
    // Captures the text in the page, so the check leaves the real clipboard alone.
    await page.eval(`Object.defineProperty(navigator, 'clipboard', { value: { writeText: async (text) => { globalThis.copied = text; } } })`);
    const ids = await page.eval(`[...document.querySelectorAll('[data-copy]')].map((button) => button.dataset.copy)`);
    same('buttons', ids.length, 8);
    for (const id of ids) {
      const [copied, block, said] = await page.eval(`(async () => { const b = document.querySelector('[data-copy="${id}"]'); b.click(); await new Promise((d) => setTimeout(d)); return [copied, document.getElementById('${id}').textContent.trim(), document.querySelector('#copy-status').textContent]; })()`);
      same(id, copied, block);
      same(`${id} spoken`, said, 'Copied');
    }
    for (const id of ['serve-command', 'closing-command']) {
      same(id, await page.eval(`document.getElementById('${id}').textContent.trim()`), 'npx -y firestore-guard-mcp serve');
    }
    clean(page);
  },

  async 'the rule filters agree with the table for every combination'(open) {
    const page = await open({ ...PHONE, ...STILL });
    same('the table starts closed', await page.eval(`document.querySelector('#rule-list').open`), false);
    await page.click('#rule-list summary');
    const all = await page.eval(`[...document.querySelectorAll('#coverage tbody tr')].map((row) => ({ id: row.cells[0].textContent, sev: row.dataset.sev, text: row.textContent.toLowerCase() }))`);
    same('rows', all.length, 25);
    const buttons = await page.eval(`[...document.querySelectorAll('#coverage .filter')].map((group) => [...group.querySelectorAll('button')].map((b) => b.textContent.trim()))`);
    same('buttons', buttons, [['All', 'Rules (16)', 'Indexes (9)'], ['All', 'Critical', 'High', 'Medium', 'Low', 'Info']]);
    for (const [i, target] of ['', 'FS-RULE', 'FS-IDX'].entries()) {
      for (const [j, severity] of ['', ...SEVERITIES].entries()) {
        for (const query of ['', 'email', 'PREFIX', 'fs-idx-00', 'no such rule']) {
          const shown = await page.eval(`(() => {
            const groups = document.querySelectorAll('#coverage .filter');
            groups[0].children[${i}].click(); groups[1].children[${j}].click();
            const search = document.querySelector('#rule-search'); search.value = ${JSON.stringify(query)}; search.dispatchEvent(new Event('input', { bubbles: true }));
            const rows = [...document.querySelectorAll('#coverage tbody tr')];
            return { ids: rows.filter((row) => row.getClientRects().length).map((row) => row.cells[0].textContent), lit: [...document.querySelectorAll('.tile:not(:disabled)')].map((tile) => tile.dataset.rule), detail: document.querySelector('#wall').checkVisibility() ? document.querySelector('#detail-id').textContent : null, said: document.querySelector('#rule-count').textContent, pressed: [...document.querySelectorAll('#coverage .filter [aria-pressed=true]')].length };
          })()`);
          const ids = all.filter((row) => row.id.startsWith(target) && (!severity || row.sev === severity) && row.text.includes(query.toLowerCase())).map((row) => row.id);
          const what = `${target || 'all'} / ${severity || 'all'} / ${query || 'no search'}`;
          same(what, [shown.ids, shown.lit, shown.pressed], [ids, ids, 2]);
          if (ids.length ? !ids.includes(shown.detail) : shown.detail !== null) throw new Error(`${what} shows ${shown.detail} beside the wall`);
          if (!shown.said.includes(`${ids.length} of 25`) && !(ids.length === 0 && /no rule/i.test(shown.said))) throw new Error(`${what} says "${shown.said}"`);
        }
      }
    }
    clean(page);
  },

  async 'the before and after pair is scored live and every finding points at its lines'(open) {
    const page = await open(DESKTOP);
    const { findings, summary } = engine('rules', BEFORE);
    const scores = [[String(summary.score), `Grade ${summary.grade}`], ['100', 'Grade A']];
    same('scores', await until(page, `[...document.querySelectorAll('#hardening [data-side]')].map((side) => [side.querySelector('[data-ring-score]').textContent, side.querySelector('[data-grade]').textContent])`, scores), scores);
    same('code', await page.eval(`['before', 'after'].map((side) => [...document.querySelectorAll('[data-code=' + side + '] .line')].map((line) => line.textContent).join('\\n'))`), [BEFORE, AFTER]);
    same('chips', await page.eval(`[...document.querySelectorAll('.fix-chip code')].map((n) => n.textContent)`), findings.map((f) => f.ruleId));
    for (const { ruleId, line } of findings) {
      await page.click(`.fix-chip[data-rule="${ruleId}"]`);
      const { before, after, note } = await page.eval(`({ before: [...document.querySelectorAll('[data-code=before] .is-lit')].map((n) => Number(n.dataset.line)), after: document.querySelectorAll('[data-code=after] .is-lit').length, note: document.querySelector('#hardening-note').textContent })`);
      if (!before.includes(line) || after === 0 || !note) throw new Error(`${ruleId} is on line ${line}, but the page lights ${before}`);
    }
    for (const [which, source] of [['before', BEFORE], ['after', AFTER]]) {
      await page.click(`[data-open-sample="${which}"]`);
      same(`${which} opened`, await page.eval(readPanel), expectedPanel('rules', source));
    }
    clean(page);
  },

  async 'a keyboard reaches every control and leaves the editor again'(open) {
    const page = await open({ ...DESKTOP, ...STILL });
    const controls = await page.eval(`[...document.querySelectorAll('a[href], button, input, textarea, summary')].filter((n) => n.tabIndex >= 0 && n.checkVisibility()).map((n, i) => (n.dataset.stop = i))`);
    const reached = new Set();
    await page.eval('window.focus(); document.activeElement.blur()');
    for (let i = 0; i < controls.length + 40; i += 1) {
      await page.key('Tab');
      const at = await page.eval(`(() => { const n = document.activeElement; const s = getComputedStyle(n); const ring = n.matches('#pg-editor') ? getComputedStyle(n.closest('.editor')).boxShadow !== 'none' : s.outlineStyle !== 'none' && parseFloat(s.outlineWidth) >= 2; const b = n.getBoundingClientRect(); return { stop: n.dataset.stop, ring, seen: b.bottom > 0 && b.top < innerHeight, name: (n.getAttribute('aria-label') ?? n.textContent ?? '').trim() || n.id, body: n === document.body }; })()`);
      if (at.body) break;
      if (!at.ring || !at.seen || !at.name) throw new Error(`No visible focus or name: ${JSON.stringify(at)}`);
      if (at.stop !== undefined) reached.add(Number(at.stop));
    }
    same('controls missed', await page.eval(`[...document.querySelectorAll('[data-stop]')].filter((n) => !${JSON.stringify([...reached])}.includes(Number(n.dataset.stop))).map((n) => n.outerHTML.slice(0, 160))`), []);
    clean(page);
  },

  async 'the phone menu opens, closes and works without the script'(open) {
    const open390 = (extra) => open({ ...PHONE, ...extra });
    const isOpen = `document.querySelector('#nav').matches(':popover-open')`;
    const page = await open390({});
    await page.click('.nav-toggle');
    same('opens', await page.eval(isOpen), true);
    await page.key('Escape');
    same('Escape closes', await page.eval(isOpen), false);
    await page.click('.nav-toggle');
    await page.click('#nav a[href="#coverage"]');
    same('a link closes it', [await page.eval(isOpen), await page.eval('location.hash')], [false, '#coverage']);
    const small = await page.eval(`[...document.querySelectorAll('button, .button, .site-footer a, .brand, summary, input')].filter((n) => n.getClientRects().length && (n.getBoundingClientRect().height < 43.5 || n.getBoundingClientRect().width < 43.5)).map((n) => n.outerHTML.slice(0, 80))`);
    same('tap targets under 44 px', small, []);
    clean(page);
    const bare = await open390({ noScript: true });
    await bare.click('.nav-toggle');
    same('opens without the script', await bare.eval(isOpen), true);
    same('content without the script', await bare.eval(`[document.querySelectorAll('.will-reveal').length, [...document.querySelectorAll('#coverage tbody tr')].filter((row) => row.getClientRects().length).length, document.querySelector('#pg-findings strong').checkVisibility()]`), [0, 25, true]);
  },

  async 'scrolling reveals everything, and reduced motion holds still'(open) {
    const page = await open(DESKTOP);
    const waiting = '.will-reveal:not(.is-in)';
    if ((await page.eval(`document.querySelectorAll('${waiting}').length`)) === 0) throw new Error('Nothing waits to be revealed');
    const hidden = `[...document.querySelectorAll('${waiting}')].filter((n) => { const b = n.getBoundingClientRect(); return b.top < innerHeight * 0.9 && b.bottom > 0; }).length`;
    const height = await page.eval('document.documentElement.scrollHeight');
    for (let y = 0; y < height; y += 700) {
      await page.eval(`scrollTo({ top: ${y}, behavior: 'instant' })`);
      same(`hidden at ${y}`, await until(page, hidden, 0), 0);
    }
    same('left over', await page.eval(`document.querySelectorAll('${waiting}').length`), 0);
    await page.eval(`document.querySelector('.tool').scrollIntoView({ block: 'center', behavior: 'instant' })`);
    // The card still slides into place, so its position is only known when that ends.
    await page.eval(`Promise.all(document.querySelector('.tool').getAnimations().map((a) => a.finished)).then(() => 0)`);
    const [x, y] = await page.eval(`(() => { const b = document.querySelector('.tool').getBoundingClientRect(); return [b.x + 40, b.y + 60]; })()`);
    await page.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x, y });
    await wait(100);
    const [glowX, glowY] = await page.eval(`['--x', '--y'].map((name) => parseFloat(document.querySelector('.tool').style.getPropertyValue(name)))`);
    if (!(Math.abs(glowX - 40) <= 1 && Math.abs(glowY - 60) <= 1)) throw new Error(`The spotlight is at ${glowX}, ${glowY}`);
    clean(page);

    const still = await open({ ...DESKTOP, ...STILL });
    same('moving', await still.eval(`document.getAnimations().filter((a) => a.playState === 'running' && a.timeline === document.timeline).length`), 0);
    same('waiting', await still.eval(`[...document.querySelectorAll('[data-reveal], .glass')].filter((n) => getComputedStyle(n).opacity !== '1').length`), 0);
    await press(still, '[data-preset="hardened"]');
    same('number', await still.eval(score), '100');
    clean(still);
  },

  async 'the gate shows what the analyzer says about each rule'(open) {
    const verdicts = { test: 'Everyone gets in.', signedIn: 'Anyone with an account gets in.', owner: 'Only the owner gets in.' };
    const bar = `(() => { const b = document.querySelector('#gate-bar'); return [b.querySelector('[data-ring-score]').textContent, b.querySelector('[data-grade]').textContent, b.dataset.level, document.querySelector('#gate-verdict').textContent, document.querySelector('#gate-code').textContent, [...document.querySelectorAll('[data-gate][aria-pressed=true]')].map((n) => n.dataset.gate).join()]; })()`;
    const count = `document.querySelector('#gate-count').textContent.match(/\\d+/g).map(Number)`;
    const told = `document.querySelector('#gate-status').textContent`;
    // The button shows its answer for 2.5 seconds, so a slow computer can look too late. The page keeps what it said.
    const said = `said.splice(0).filter((label) => label !== 'Try to get in')`;
    await Promise.all([DESKTOP, PHONE, { ...DESKTOP, ...STILL }].map(async (view) => {
      const page = await open(view);
      await page.eval(`{ const button = document.querySelector('#gate-send'); window.said = []; new MutationObserver(() => said.push(button.textContent)).observe(button, { childList: true }); }`);
      await wait(1200); // The first screen slides into place, and the leak is already on.
      const [already] = await page.eval(count);
      if (already < 5) throw new Error(`Only ${already} got in after a second`);
      const height = await page.eval('document.documentElement.scrollHeight');
      for (const name of ['owner', 'signedIn', 'test']) {
        await page.click(`[data-gate="${name}"]`);
        const { summary, findings } = engine('rules', GATES[name]);
        const access = whoGetsIn(findings);
        const block = GATES[name].split('\n').slice(3, 6).map((line) => line.slice(4)).join('\n');
        const expected = [String(summary.score), `Grade ${summary.grade}`, summary.grade, verdicts[name], block, name];
        same(name, await until(page, bar, expected), expected);
        await page.click('#gate-send');
        const words = access.stranger ? 'Your request was allowed. You have no account, and you read a document.' : 'Your request was denied. You have no account.';
        same(`${name}: your own request`, await until(page, told, words, 8000), words);
        same(`${name}: the button says so too`, await page.eval(said), [access.stranger ? 'Allowed' : 'Denied']);
        if (view.reducedMotion) continue;
        await wait(2500);
        const [inside, out] = await page.eval(count);
        same(`${name}: some get in, some are turned away`, [inside > 0, out > 0], [access.stranger || access.user, !access.stranger]);
        same(`${name}: the page does not jump`, await page.eval('document.documentElement.scrollHeight'), height);
      }
      clean(page);
    }));
  },

  async 'a request gets its answer when the scene stops or is out of sight'(open) {
    const sendLabel = `document.querySelector('#gate-send').textContent`;
    const page = await open(PHONE);
    await page.eval(`document.querySelector('#gate-send').click(); document.querySelector('[data-motion]').click()`);
    same('paused on its way', await until(page, sendLabel, 'Allowed', 1000), 'Allowed');
    same('its name comes back', await until(page, sendLabel, 'Try to get in', 4000), 'Try to get in');
    await page.eval(`document.querySelector('[data-motion]').click(); scrollTo({ top: document.querySelector('#gate-send').getBoundingClientRect().top + scrollY - 90, behavior: 'instant' })`);
    await wait(400);
    await press(page, '#gate-send');
    same('out of sight', await until(page, sendLabel, 'Allowed', 1000), 'Allowed');
    const still = await open({ ...DESKTOP, ...STILL });
    const [inside] = await still.eval(`document.querySelector('#gate-count').textContent.match(/\\d+/g).map(Number)`);
    if (!(inside > 0 && inside < 400)) throw new Error(`A still picture says that ${inside} got in`);
    clean(page);
    clean(still);
  },

  async 'the pause button and a scene out of sight stop all motion'(open) {
    const page = await open(DESKTOP);
    const moves = (id) => page.eval(`(async () => { const c = document.querySelector('${id}'); const look = () => c.toDataURL('image/jpeg', 0.5); await new Promise((d) => setTimeout(d, 400)); const a = look(); await new Promise((d) => setTimeout(d, 400)); return a !== look(); })()`);
    const [top, end] = ['#gate-scene', '#closing-scene'];
    same('at the top', [await moves(top), await moves(end)], [true, false]);
    await page.click('#gate-bar [data-motion]');
    same('paused', [await moves(top), await page.eval(`document.getAnimations().filter((a) => a.playState === 'running' && a.timeline === document.timeline).length`)], [false, 0]);
    same('its name', await page.eval(`[...document.querySelectorAll('[data-motion]')].map((n) => n.textContent)`), ['Play motion', 'Play motion']);
    await page.click('#closing [data-motion]');
    same('at the end', [await moves(top), await moves(end)], [false, true]);
    const still = await open({ ...DESKTOP, ...STILL });
    const drawn = (id) => still.eval(`(() => { const c = document.querySelector('${id}'); return c.getContext('2d').getImageData(0, 0, c.width, c.height).data.some(Boolean); })()`);
    same('a still picture, not an empty box', [await drawn(top), await drawn(end)], [true, true]);
    clean(page);
    clean(still);
  },

  async 'the scene stays under 4 ms of work for each frame'(open) {
    const page = await open(DESKTOP);
    await wait(2000);
    await page.send('Performance.enable');
    const busy = async () => (await page.send('Performance.getMetrics')).metrics.find((metric) => metric.name === 'TaskDuration').value;
    const spans = { shown: [], hidden: [] };
    // Takes turns, so that other programs disturb both sides alike. The difference is what the scene costs.
    for (let turn = 0; turn < 14; turn += 1) {
      const side = turn % 2 ? 'hidden' : 'shown';
      await page.eval(`document.querySelector('#gate-scene').style.display = '${side === 'hidden' ? 'none' : ''}'`);
      await wait(150);
      const before = await busy();
      const frames = await page.eval(`new Promise((done) => { let count = 0; const start = performance.now(); const next = () => { count += 1; performance.now() - start < 600 ? requestAnimationFrame(next) : done(count); }; requestAnimationFrame(next); })`);
      spans[side].push((((await busy()) - before) * 1000) / frames);
    }
    const middle = (list) => list.sort((a, b) => a - b)[Math.floor(list.length / 2)];
    const ms = middle(spans.shown) - middle(spans.hidden);
    console.log(`      ${ms.toFixed(1)} ms for each frame at 1440 x 900, on top of ${middle(spans.hidden).toFixed(1)} ms for the page`);
    if (!(ms < 4)) throw new Error(`${ms.toFixed(1)} ms for each frame. Without a graphics card this is expected.`);
  },

  async 'the repair types three edits and leaves the visitor in charge'(open) {
    const value = `document.querySelector('#pg-editor').value`;
    const label = `document.querySelector('#repair-label').textContent`;
    const texts = [PRESETS.vulnerable.content];
    for (const { from, to } of REPAIR) texts.push(texts.at(-1).replace(from, () => to));
    const scores = texts.map((text) => String(engine('rules', text).summary.score));
    await Promise.all([DESKTOP, { ...PHONE, ...STILL }].map(async (view) => {
      const page = await open(view);
      await put(page, BEFORE); // The visitor's own text.
      await page.click('#repair-play');
      same('to the end', await until(page, label, 'Play it again', 30_000), 'Play it again');
      same('scores', await page.eval(`[...document.querySelectorAll('#repair-scores li')].map((n) => n.textContent)`), scores);
      same('text', await page.eval(value), texts.at(-1));
      same('panel', await page.eval(readPanel), expectedPanel('rules', texts.at(-1)));
      await page.click('#pg-own');
      same('own text is still there', await page.eval(value), BEFORE);
      clean(page);
    }));

    // Taking over in the middle of an edit: it stops, and the text is whole.
    const page = await open(DESKTOP);
    await page.click('#repair-play');
    await until(page, `(${value}).length > ${texts[1].length + 20}`, true, 15_000);
    await page.click('#pg-editor');
    same('stopped', await page.eval(label), 'Watch it get fixed');
    same('whole text', await page.eval(value), texts[2]);
    same('its result', await page.eval(readPanel), expectedPanel('rules', texts[2]));
    await page.eval(`(() => { const e = document.querySelector('#pg-editor'); e.focus(); e.setSelectionRange(0, 0); })()`);
    await page.type('// mine\n');
    await wait(3000);
    same('nothing types over it', await page.eval(value), `// mine\n${texts[2]}`);
    // Stopping while the fixed findings fly off the list: the panel belongs to the text.
    await page.click('#repair-play');
    await until(page, `document.querySelectorAll('.finding.is-fixed').length > 0`, true, 15_000);
    await wait(700);
    await press(page, '#repair-play');
    same('stopped in flight', [await page.eval(value), await page.eval(readPanel)], [texts[1], expectedPanel('rules', texts[1])]);
    await page.click('#repair-play');
    await wait(1300);
    await press(page, '[data-motion]');
    const held = await page.eval(value);
    await wait(1500);
    same('Pause motion stops it', [await page.eval(value), texts.includes(held)], [held, true]);
    await press(page, '[data-motion]');
    await page.click('#repair-play');
    await wait(400);
    await page.click('[data-preset="hardened"]');
    await wait(2500);
    same('an example stops it too', await page.eval(readPanel), expectedPanel('rules', PRESETS.hardened.content));
    clean(page);
  },

  async 'each step of the story shows beside its text'(open) {
    const flat = await open({ width: 844, height: 390, mobile: true, ...STILL });
    await flat.eval(`document.querySelector('.story-steps li:nth-child(3)').scrollIntoView({ behavior: 'instant' })`);
    await wait(300);
    same('on its side: the whole picture, above the steps', await flat.eval(`[document.querySelector('#stage').dataset.step, getComputedStyle(document.querySelector('#stage')).position]`), ['6', 'static']);
    await Promise.all([DESKTOP, PHONE, { width: 360, height: 740, mobile: true }, { width: 320, height: 640, mobile: true }].map(async (view) => {
      const page = await open({ ...view, ...STILL });
      for (const step of [1, 2, 3, 4, 5, 6, 3]) {
        const at = await page.eval(`(async () => {
          const item = document.querySelector('.story-steps li[data-step="${step}"]'); const words = item.querySelector('h3');
          const line = innerWidth <= 960 ? 0.765 : 0.525; const stage = document.querySelector('#stage');
          scrollBy({ top: item.getBoundingClientRect().top + item.offsetHeight / 2 - innerHeight * line, behavior: 'instant' });
          for (let i = 0; i < 40 && stage.dataset.step !== '${step}'; i += 1) await new Promise((d) => setTimeout(d, 50));
          const [s, w] = [stage.getBoundingClientRect(), words.getBoundingClientRect()];
          const apart = s.right <= w.left || w.right <= s.left || s.bottom <= w.top + 1 || w.bottom <= s.top;
          const seen = (n) => n.checkVisibility({ opacityProperty: true });
          return [stage.dataset.step, item.classList.contains('is-now'), apart, w.top > 60 && w.bottom < innerHeight, seen(stage.querySelector('.stage-path')), seen(stage.querySelector('.lanes')), seen(stage.querySelector('.stamp')), seen(stage.querySelector('.stage-score'))];
        })()`);
        same(`cut texts at step ${step} at ${view.width}`, await page.eval(cutTexts), []);
        const covered = await page.eval(`(() => { const range = document.createRange(); range.selectNodeContents(document.querySelector('.lane.is-weak > p')); const a = range.getBoundingClientRect(); const b = document.querySelector('.stamp').getBoundingClientRect(); return a.right > b.left && a.left < b.right && a.bottom > b.top + 2 && a.top < b.bottom; })()`);
        same(`the stamp covers the text at ${view.width}`, step >= 5 && covered, false);
        same(`step ${step} at ${view.width}`, at, [String(step), true, true, true, step >= 2, step >= 3, step >= 5, step >= 6]);
      }
      clean(page);
    }));
  },

  async 'the console shows the answer of the server to each call'(open) {
    const large = (text) => `${text}\n${' '.repeat(MAX_BYTES)}`;
    const shown = `[document.querySelector('#call-answer').textContent, document.querySelector('#call-flag').textContent, [...document.querySelectorAll('#track li')].map((n) => n.className)]`;
    await Promise.all([{ ...DESKTOP, ...STILL }, PHONE].map(async (view) => {
      const page = await open(view);
      for (const tool of view === PHONE ? ['audit_firestore_rules'] : Object.keys(CALLS)) {
        await page.click(`[data-call="${tool}"]`);
        for (const kind of ['one', 'flood', 'large']) {
          await page.click(`[data-send="${kind}"]`);
          const disk = { ...DISK, ...(kind === 'large' && { '/app/firestore.rules': large(DISK['/app/firestore.rules']) }) };
          const args = kind === 'large' && !CALLS[tool].projectDir ? Object.fromEntries(Object.entries(CALLS[tool]).map(([k, v]) => [k, large(v)])) : CALLS[tool];
          const { text, isError, stop } = answer(tool, args, { earlier: kind === 'flood' ? MAX_CALLS : 0, disk });
          const last = { limiter: 2, guard: 3 }[stop] ?? 4;
          const track = Array.from({ length: 5 }, (_, i) => (i > last ? '' : stop && i === last ? 'is-refused' : 'is-passed'));
          const expected = [text, isError ? 'isError: true' : '', track];
          same(`${tool} ${kind}`, await until(page, shown, expected, 9000), expected);
          const { method, params, id } = await page.eval(`JSON.parse(document.querySelector('#call-request').textContent)`);
          same('request', [method, params.name, Object.keys(params.arguments), id], ['tools/call', tool, Object.keys(CALLS[tool]), kind === 'flood' ? 61 : 1]);
        }
      }
      // A second call takes the place of one that is still on its way. The first would have ended last.
      await press(page, '[data-send="flood"]');
      await press(page, '[data-send="one"]');
      await wait(view === PHONE ? 9000 : 500);
      same('the last call wins', (await page.eval(shown))[1], '');
      clean(page);
    }));
  },

  async 'every tile opens a file that fails its rule'(open) {
    await Promise.all([PHONE, { width: 320, height: 640, mobile: true }, { width: 768, height: 1024 }].map(async (view) => {
      const page = await open({ ...view, ...STILL });
      for (const id of Object.keys(BREAKS)) {
        await press(page, `.tile[data-rule="${id}"]`);
        const wide = await page.eval(`(() => { const edge = document.querySelector('#rule-detail').getBoundingClientRect().right; return [...document.querySelectorAll('#rule-detail > *')].filter((n) => n.getBoundingClientRect().right > edge).map((n) => n.id || n.className); })()`);
        same(`${id} at ${view.width}`, [await page.eval(cutTexts), wide], [[], []]);
      }
    }));
    const page = await open({ ...DESKTOP, ...STILL });
    same('tiles', await page.eval(`[...document.querySelectorAll('.tile')].map((n) => n.dataset.rule)`), Object.keys(BREAKS));
    for (const [id, content] of Object.entries(BREAKS)) {
      const mode = id.startsWith('FS-RULE') ? 'rules' : 'indexes';
      const { findings } = engine(mode, content);
      const finding = findings.find((f) => f.ruleId === id);
      const others = [...new Set(findings.map((f) => f.ruleId))].filter((other) => other !== id);
      await press(page, `.tile[data-rule="${id}"]`);
      const detail = await page.eval(`({ id: document.querySelector('#detail-id').textContent, sev: document.querySelector('#detail-sev').textContent, code: document.querySelector('#detail-code').textContent, says: document.querySelector('#detail-says').textContent, also: document.querySelector('#detail-also').textContent, pressed: [...document.querySelectorAll('.tile[aria-pressed=true]')].map((n) => n.dataset.rule) })`);
      same(id, detail, { id, sev: finding.severity, code: content, says: `Fix ${plain(finding.recommendation)}`, also: others.length ? `This file triggers ${others.join(' and ')} too.` : '', pressed: [id] });
      await press(page, '#detail-break');
      same(`${id} in the playground`, await page.eval(readPanel), expectedPanel(mode, content));
    }
    clean(page);
  },

  async 'a shared link has a picture of the size it names'(open) {
    const page = await open({ ...DESKTOP, ...STILL });
    const size = await page.eval(`(async () => {
      const meta = (name) => document.querySelector('meta[property="og:image' + name + '"]').content;
      const picture = new Image(); picture.src = new URL(meta('')).pathname; await picture.decode();
      return [picture.naturalWidth, picture.naturalHeight, meta(':width'), meta(':height')];
    })()`);
    same('size', size, [1200, 630, '1200', '630']);
    clean(page);
  },

  async 'text contrast is at least 4.5 to 1'(open) {
    for (const [view, path, rules] of [[DESKTOP, '/'], [PHONE, '/'], [DESKTOP, '/', 'allow read: if true;'], [DESKTOP, '/privacy'], [PHONE, '/404']]) {
      const page = await open({ ...view, ...STILL }, path);
      if (rules) await put(page, rules);
      await page.eval(`document.querySelectorAll('[role=tabpanel][hidden]').forEach((n) => { n.hidden = false; }); document.querySelectorAll('details').forEach((n) => { n.open = true; }); const stage = document.querySelector('.stage'); if (stage) { stage.dataset.step = 6; stage.className = 'stage at-1 at-2 at-3 at-4 at-5 at-6'; }`);
      const texts = await page.eval(`(() => {
        const out = []; const walk = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT); const canvas = document.createElement('canvas').getContext('2d', { willReadFrequently: true });
        const rgba = (color) => { canvas.clearRect(0, 0, 1, 1); canvas.fillStyle = color; canvas.fillRect(0, 0, 1, 1); return [...canvas.getImageData(0, 0, 1, 1).data]; };
        while (walk.nextNode()) {
          const node = walk.currentNode; const parent = node.parentElement;
          if (!node.data.trim() || parent.closest('.sr-only, script, style, noscript, textarea, .skip, title, desc')) continue;
          const range = document.createRange(); range.selectNodeContents(node); const box = range.getClientRects()[0];
          if (!box || box.width < 2 || box.right < 0 || box.left > innerWidth) continue;
          // Skips what a scrolling box clips away.
          let clipped = false;
          for (let up = parent; up; up = up.parentElement) { if (getComputedStyle(up).clipPath !== 'none') clipped = true; if (getComputedStyle(up).overflow !== 'visible') { const c = up.getBoundingClientRect(); if (box.top > c.bottom - 2 || box.bottom < c.top + 2 || box.left > c.right - 2) clipped = true; } }
          if (clipped) continue;
          const style = getComputedStyle(parent);
          if (style.visibility === 'hidden') continue;
          let faded = false; for (let up = parent; up; up = up.parentElement) if (getComputedStyle(up).opacity !== '1') faded = true;
          out.push({ faded, text: node.data.trim().slice(0, 40), color: rgba(parent.closest('svg') ? style.fill : style.color), box: [box.left, box.top + scrollY, box.right, box.bottom + scrollY] });
        }
        return out;
      })()`);
      await page.eval(`document.head.append(Object.assign(document.createElement('style'), { textContent: '.underline { visibility: hidden } .squiggle { background: none !important } * { color: transparent !important; text-decoration-color: transparent !important; text-shadow: none !important } svg text { fill: transparent !important } .site-header { position: static !important }' }))`);
      const { cssContentSize } = await page.send('Page.getLayoutMetrics');
      const { data } = await page.send('Page.captureScreenshot', { format: 'png', captureBeyondViewport: true, clip: { ...cssContentSize, scale: 1 } });
      const at = pixels(Buffer.from(data, 'base64'));
      const weak = [];
      for (const { faded, text, color, box } of texts) {
        const behind = [];
        for (let y = Math.max(0, Math.ceil(box[1])); y < Math.min(cssContentSize.height, box[3]); y += 2) {
          for (let x = Math.max(0, Math.ceil(box[0])); x < Math.min(view.width, box[2]); x += 3) behind.push(luminance(at(x, y)));
        }
        behind.sort((a, b) => a - b);
        const ink = luminance(color);
        const worst = Math.min(ratio(ink, behind[Math.floor(behind.length * 0.05)]), ratio(ink, behind[Math.floor(behind.length * 0.95)]));
        if (!(worst >= 4.5) || color[3] !== 255 || faded) weak.push([text, Number(worst.toFixed(2))]);
      }
      if (texts.length < 10) throw new Error(`Only ${texts.length} texts measured`);
      same(`${path} at ${view.width}, ${texts.length} texts`, weak, []);
    }
  },
};

const site = await serve(new URL('../site', import.meta.url), process.argv[2] === '--serve' ? 8080 : 0);
if (process.argv[2] === '--serve') {
  console.log(`The site is at ${site.url}. Press Ctrl+C to stop.`);
  await new Promise(() => {});
}
const wanted = process.argv.slice(2);
const chosen = Object.entries(CHECKS).filter(([name]) => wanted.length === 0 || wanted.some((part) => name.includes(part)));
if (chosen.length === 0) throw new Error(`No check is named "${wanted.join('" or "')}"`);
const failures = [];
const measures = ([name]) => name.includes(' ms ');
const work = async (browser, queue) => {
  for (let next = queue.shift(); next; next = queue.shift()) {
    const [name, check] = next;
    const started = performance.now();
    const pages = [];
    const open = async (view, path = '/') => {
      const page = await browser.page(view);
      pages.push(page);
      await page.goto(site.url + path);
      return page;
    };
    try {
      const late = new Promise((_, fail) => setTimeout(fail, 90_000, new Error('No answer in 90 seconds')).unref());
      await Promise.race([check(open), late]);
      console.log(`ok    ${name} (${((performance.now() - started) / 1000).toFixed(1)} s)`);
    } catch (error) {
      failures.push(`FAIL  ${name}\n  ${error.message}`);
      console.log(failures.at(-1));
    }
    await Promise.all(pages.map((page) => page.close().catch(() => {}))); // Idle pages still animate.
  }
};
// What measures time runs first and alone, with the graphics card that a visitor has.
const timed = chosen.filter(measures);
if (timed.length > 0) {
  const quick = await launch({ gpu: true });
  await work(quick, timed);
  await quick.close();
}
// Four at a time keeps animation timing honest on a small machine.
const queue = chosen.filter((one) => !measures(one));
if (queue.length > 0) {
  const browser = await launch();
  await Promise.all([1, 2, 3, 4].map(() => work(browser, queue)));
  await browser.close();
}
site.close();
if (failures.length) console.log(`\n${failures.join('\n')}`); // Again at the end, where it is easy to find.
console.log(`${chosen.length - failures.length} of ${chosen.length} browser checks passed`);
process.exitCode = failures.length ? 1 : 0;
