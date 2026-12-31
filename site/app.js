import { auditFirestoreIndexes, auditFirestoreRules } from './guard-browser.js';
import { AFTER, BEFORE, PRESETS } from './samples.js';

const MAX_BYTES = 1_048_576; // The MCP server refuses larger input too.
const MAX_HIGHLIGHTED = 60_000; // Past this many characters, coloring on each keystroke gets slow.
const MAX_CARDS = 200;
/** The analyzer's own words for "this is not a rules file" and "this is not an indexes file". */
const UNREADABLE = new Set(['FS-RULE-014', 'FS-IDX-001']);
const RING_LENGTH = 2 * Math.PI * 52;
const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
const FILES = { rules: 'firestore.rules', indexes: 'firestore.indexes.json' };
const reducedMotion = matchMedia('(prefers-reduced-motion: reduce)');

const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];

/** Builds an element. Text always goes in as text, so nothing a visitor pastes can become markup. */
function el(tag, className, ...children) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  node.append(...children.filter((child) => child !== undefined && child !== null));
  return node;
}

/** The analyzer writes code in backticks. Shows it as code. */
function prose(text) {
  return text.split(/`([^`]+)`/).map((part, index) => (index % 2 === 1 ? el('code', '', part) : part));
}

/** Lets a long match path wrap after a slash, not in the middle of a name. */
const breakable = (path) => path.split(/(?<=\/)/).flatMap((part) => [part, el('wbr')]);

const audit = (mode, source) =>
  mode === 'rules' ? auditFirestoreRules(source, FILES.rules) : auditFirestoreIndexes(source, FILES.indexes);

const plural = (count, word) => `${count} ${word}${count === 1 ? '' : 's'}`;

/* Score ring */

const ringTimers = new WeakMap();

/** Shows a score, or an empty ring when there is no score to show. */
function setRing(root, score, grade) {
  const arc = $('[data-ring-arc]', root);
  const number = $('[data-ring-score]', root);
  arc.style.strokeDasharray = RING_LENGTH;
  arc.style.strokeDashoffset = RING_LENGTH * (1 - (score ?? 0) / 100);
  $('[data-grade]', root).textContent = grade ? `Grade ${grade}` : 'Not audited';
  cancelAnimationFrame(ringTimers.get(root));
  if (score === undefined) {
    delete root.dataset.level;
    number.textContent = '–';
    return;
  }

  root.dataset.level = grade;
  const from = Number(number.textContent) || 0;
  if (reducedMotion.matches || document.hidden || from === score) {
    number.textContent = score;
    return;
  }
  let started;
  const step = (now) => {
    started ??= now; // The first frame can carry a time from before this call.
    const progress = Math.min(1, (now - started) / 600);
    number.textContent = Math.round(from + (score - from) * (1 - (1 - progress) ** 3));
    if (progress < 1) ringTimers.set(root, requestAnimationFrame(step));
  };
  ringTimers.set(root, requestAnimationFrame(step));
}

/* Code coloring */

const TOKENS = {
  rules:
    /(?<comment>\/\/[^\n]*|\/\*[\s\S]*?(?:\*\/|$))|(?<string>'(?:[^'\\\n]|\\.)*'?|"(?:[^"\\\n]|\\.)*"?)|(?<keyword>\b(?:service|match|allow|if|function|return|let|is|in|rules_version)\b)|(?<method>\b(?:read|write|get|list|create|update|delete)\b(?=[^\n;{]*:))|(?<value>\b(?:true|false|null|\d+)\b)/g,
  indexes: /(?<keyword>"(?:[^"\\\n]|\\.)*"(?=\s*:))|(?<string>"(?:[^"\\\n]|\\.)*"?)|(?<value>\b(?:true|false|null|\d+)\b)/g,
};

function colorCode(target, source, mode) {
  const fragment = document.createDocumentFragment();
  let end = 0;
  for (const match of source.matchAll(TOKENS[mode])) {
    const kind = Object.keys(match.groups).find((name) => match.groups[name] !== undefined);
    fragment.append(source.slice(end, match.index), el('span', `tok-${kind}`, match[0]));
    end = match.index + match[0].length;
  }
  fragment.append(source.slice(end));
  target.replaceChildren(fragment);
}

/* Playground */

const editor = $('#pg-editor');
const colors = $('#pg-colors');
const gutter = $('#pg-gutter');
const marks = $('#pg-marks');
const panel = $('#pg-results');
const findingList = $('#pg-findings');
const status = $('#pg-status');
const modeButtons = $$('[data-mode]');
const presetButtons = $$('[data-preset]');

const drafts = { rules: undefined, indexes: undefined };
/** The visitor's own text, kept when an example replaces it. */
const typed = { rules: undefined, indexes: undefined };
/** Whether an edit now changes the visitor's own text. An edit to an example must not replace it. */
let editsOwnText = true;
const ownButton = $('#pg-own');
let mode = 'rules';
let auditTimer;
let speakTimer;

/** Tells screen readers the result once typing pauses, not on every key. */
function speak(text) {
  clearTimeout(speakTimer);
  speakTimer = setTimeout(() => {
    status.textContent = text;
  }, 500);
}

function goToLine(line) {
  const lines = editor.value.split('\n');
  const start = lines.slice(0, line - 1).reduce((offset, text) => offset + text.length + 1, 0);
  editor.setSelectionRange(start, start + (lines[line - 1] ?? '').length);
  focusEditor();
  const lineHeight = parseFloat(getComputedStyle(editor).lineHeight);
  editor.scrollTop = Math.max(0, (line - 1) * lineHeight - editor.clientHeight / 3);
  editor.scrollLeft = 0;
  const mark = $(`[data-line="${line}"]`, marks);
  mark?.classList.remove('is-flash');
  requestAnimationFrame(() => mark?.classList.add('is-flash'));
  editor.closest('.editor').scrollIntoView({ block: 'nearest', behavior: reducedMotion.matches ? 'auto' : 'smooth' });
}

function findingCard(finding) {
  const card = el('li', `finding sev-${finding.severity}`);
  const head = el(
    'div',
    'finding-head',
    el('span', `sev sev-${finding.severity}`, finding.severity),
    el('code', 'finding-id', finding.ruleId),
  );
  if (finding.line !== undefined) {
    const jump = el('button', 'finding-line', `Line ${finding.line}`);
    jump.type = 'button';
    jump.setAttribute('aria-label', `Go to line ${finding.line} in the editor, ${finding.ruleId}`);
    jump.addEventListener('click', () => goToLine(finding.line));
    head.append(jump);
  }
  card.append(head, el('h4', '', ...prose(finding.title)));
  if (finding.matchPath) card.append(el('p', 'finding-path', ...breakable(finding.matchPath)));
  if (finding.snippet) card.append(el('pre', 'finding-code', finding.snippet));
  card.append(
    el('p', '', ...prose(finding.message)),
    el('p', 'finding-fix', el('strong', '', 'Fix'), ' ', ...prose(finding.recommendation)),
  );
  return card;
}

/** Colors and underlines each flagged line by its worst finding. Findings arrive sorted by severity. */
function markLines(findings) {
  const lines = editor.value.split('\n');
  gutter.textContent = lines.map((_, index) => index + 1).join('\n');
  const worst = new Map();
  for (const { line, severity } of findings) {
    if (line !== undefined && !worst.has(line)) worst.set(line, severity);
  }
  marks.replaceChildren(
    ...[...worst].map(([line, severity]) => {
      const mark = el('span', `sev-${severity}`);
      mark.dataset.line = line;
      mark.style.setProperty('--line', line - 1);
      return mark;
    }),
  );
  if (editor.classList.contains('is-plain')) return;
  for (const [line, severity] of worst) {
    const text = (lines[line - 1] ?? '').replaceAll('\t', '  ');
    const underline = el('span', `underline sev-${severity}`);
    underline.style.setProperty('--line', line);
    underline.style.setProperty('--from', text.length - text.trimStart().length);
    underline.style.setProperty('--width', text.trim().length);
    colors.append(underline);
  }
}

function syncScroll() {
  const shift = `translate(${-editor.scrollLeft}px, ${-editor.scrollTop}px)`;
  colors.style.transform = shift;
  marks.style.transform = `translateY(${-editor.scrollTop}px)`;
  gutter.style.transform = `translateY(${-editor.scrollTop}px)`;
}

function showCounts(counts) {
  for (const severity of SEVERITIES) {
    const count = $(`[data-count="${severity}"]`, panel);
    count.textContent = counts?.[severity] ?? '–';
    count.parentElement.classList.toggle('is-lit', counts?.[severity] > 0);
  }
}

/** The analyzer accepts any JSON object. One without these lists is some other file. */
function isOtherJson(source) {
  try {
    const { indexes, fieldOverrides } = JSON.parse(source);
    return indexes === undefined && fieldOverrides === undefined;
  } catch {
    return false; // The analyzer reports broken JSON itself.
  }
}

/** Shows why there is no score. An old or a hollow score would read as "safe". */
function showRefusal(title, detail, findings = []) {
  panel.dataset.state = 'refused';
  setRing(panel);
  showCounts();
  $('#pg-time').textContent = '–';
  markLines(findings);
  findingList.replaceChildren(
    el('li', 'empty', el('strong', '', `Not audited: ${title}.`), el('p', '', detail)),
    ...findings.map(findingCard),
  );
  findingList.scrollTop = 0;
  syncScroll();
  speak(`Not audited: ${title}.`);
}

function render() {
  const source = editor.value;
  const lineCount = source.split('\n').length;
  $('#pg-lines').textContent = plural(lineCount, 'line');

  const highlighted = source.length <= MAX_HIGHLIGHTED;
  editor.classList.toggle('is-plain', !highlighted);
  if (highlighted) colorCode(colors, source, mode);
  else colors.replaceChildren();

  if (!source.trim()) {
    showRefusal('nothing here yet', `Paste your ${FILES[mode]} into the editor.`);
    return;
  }
  if (new Blob([source]).size > MAX_BYTES) {
    showRefusal('larger than 1 MiB', 'The MCP server has the same limit. The command line tool has none.');
    return;
  }

  const started = performance.now();
  let report;
  try {
    report = audit(mode, source);
  } catch (error) {
    showRefusal('the analyzer stopped', `It reported: ${error.message}`);
    return;
  }
  const { summary, findings } = report;
  if (findings.some(({ ruleId }) => UNREADABLE.has(ruleId)) || (mode === 'indexes' && isOtherJson(source))) {
    showRefusal(
      `this is not a complete ${FILES[mode]} file`,
      mode === 'rules'
        ? 'Paste the whole file, with its service cloud.firestore block and every closing brace.'
        : 'Paste the whole file, with its indexes or fieldOverrides list.',
      findings,
    );
    return;
  }
  const elapsed = performance.now() - started;

  panel.dataset.state = 'ready';
  setRing(panel, summary.score, summary.grade);
  showCounts(summary.counts);
  $('#pg-time').textContent = `${elapsed < 0.1 ? '<0.1' : elapsed.toFixed(1)} ms`;
  const listed = findings.slice(0, MAX_CARDS);
  markLines(listed);

  findingList.replaceChildren(
    ...(findings.length > 0
      ? listed.map(findingCard)
      : [
          el(
            'li',
            'empty is-clear',
            el('strong', '', 'No findings.'),
            el('p', '', 'No known pattern matched. Test your rules in the Firebase Emulator too before you deploy.'),
          ),
        ]),
  );
  if (findings.length > MAX_CARDS) {
    findingList.append(
      el('li', 'empty', `These are the first ${MAX_CARDS} of ${findings.length} findings. The command line tool lists all of them.`),
    );
  }
  findingList.scrollTop = 0;
  syncScroll();
  speak(`Score ${summary.score} of 100, grade ${summary.grade}. ${plural(summary.total, 'finding')}.`);
}

function offerOwnText() {
  ownButton.hidden = typed[mode] === undefined || typed[mode] === editor.value;
}

function show(nextMode, text, presetName) {
  clearTimeout(auditTimer);
  mode = nextMode;
  $('#pg-file').textContent = FILES[mode];
  editor.setAttribute('aria-label', `${FILES[mode]} editor`);
  for (const button of modeButtons) button.setAttribute('aria-pressed', String(button.dataset.mode === mode));
  for (const button of presetButtons) {
    button.setAttribute('aria-pressed', String(button.dataset.preset === presetName));
  }
  editor.value = text;
  drafts[mode] = text;
  editsOwnText = !text || typed[mode] === undefined || typed[mode] === text;
  offerOwnText();
  editor.scrollTo(0, 0);
  render();
}

function loadPreset(name) {
  show(PRESETS[name].mode, PRESETS[name].content, name);
}

for (const button of presetButtons) button.addEventListener('click', () => loadPreset(button.dataset.preset));

/** Puts the cursor in the editor. On a touch screen that would cover half the page with the keyboard. */
function focusEditor() {
  if (!matchMedia('(pointer: coarse)').matches) editor.focus({ preventScroll: true });
}

ownButton.addEventListener('click', () => {
  show(mode, typed[mode]);
  focusEditor();
});
$('#pg-clear').addEventListener('click', () => {
  show(mode, '');
  editor.focus({ preventScroll: true });
});

for (const button of modeButtons) {
  button.addEventListener('click', () => {
    const next = button.dataset.mode;
    if (next === mode) return;
    if (drafts[next] === undefined) {
      loadPreset(next === 'rules' ? 'vulnerable' : 'redundant');
      return;
    }
    const text = drafts[next];
    show(next, text, Object.keys(PRESETS).find((name) => PRESETS[name].mode === next && PRESETS[name].content === text));
  });
}

editor.addEventListener('beforeinput', () => {
  // Replacing the whole text starts a text of the visitor's own.
  if (editor.selectionStart === 0 && editor.selectionEnd === editor.value.length) editsOwnText = true;
});
editor.addEventListener('input', () => {
  for (const button of presetButtons) button.setAttribute('aria-pressed', 'false');
  drafts[mode] = editor.value;
  if (editsOwnText && editor.value.trim()) typed[mode] = editor.value;
  offerOwnText();
  // Small files re-audit at once. Large ones wait for a pause in typing.
  clearTimeout(auditTimer);
  if (editor.value.length < 20_000) render();
  else auditTimer = setTimeout(render, 250);
});
editor.addEventListener('scroll', syncScroll, { passive: true });

/* Before and after */

/** Rule ID -> lines on each side that belong to it. The IDs, scores and findings come from the engine. */
const HARDENING = {
  'FS-RULE-004': { before: [7, 8, 9, 10], after: [7], fix: 'create now asks who is calling, not only whether someone is.' },
  'FS-RULE-015': { before: [7, 8], after: [7], fix: 'The new document must carry the caller’s own ID in ownerId.' },
  'FS-RULE-006': { before: [12], after: [12, 13, 14, 15, 16], fix: 'update now repeats the checks that create makes, and only name can change.' },
  'FS-RULE-010': { before: [12], after: [15, 16], fix: 'update now checks the type and the length of name.' },
};

function codePane(target, source, side) {
  const colored = el('pre');
  colorCode(colored, source, 'rules');
  // Split the colored code into lines, so that each line can light up on its own.
  const lines = [el('span', 'line')];
  for (const node of [...colored.childNodes]) {
    node.textContent.split('\n').forEach((part, index) => {
      if (index > 0) lines.push(el('span', 'line'));
      if (part) lines.at(-1).append(node.nodeType === Node.TEXT_NODE ? part : el('span', node.className, part));
    });
  }
  const other = new Set((side === 'before' ? AFTER : BEFORE).split('\n'));
  source.split('\n').forEach((text, index) => {
    lines[index].dataset.line = index + 1;
    if (text.trim() && !other.has(text)) lines[index].classList.add('is-changed');
    // The indent is an element of its own, so that a phone can narrow it.
    const indent = text.length - text.trimStart().length;
    if (indent > 0) {
      lines[index].style.setProperty('--indent', indent);
      lines[index].firstChild.data = lines[index].firstChild.data.slice(indent);
      lines[index].prepend(el('span', 'indent', ' '.repeat(indent)));
    }
  });
  target.replaceChildren(...lines);
}

function initHardening() {
  const root = $('#hardening');
  const before = audit('rules', BEFORE);
  const after = audit('rules', AFTER);
  codePane($('[data-code="before"]', root), BEFORE, 'before');
  codePane($('[data-code="after"]', root), AFTER, 'after');
  setRing($('[data-side="before"]', root), before.summary.score, before.summary.grade);
  setRing($('[data-side="after"]', root), after.summary.score, after.summary.grade);

  const buttons = before.findings.map((finding) => {
    const button = el('button', `fix-chip sev-${finding.severity}`, el('code', '', finding.ruleId), el('span', '', finding.title));
    button.type = 'button';
    button.addEventListener('click', () => {
      select(finding.ruleId);
      // On a phone the lines can be below the screen.
      if (matchMedia('(max-width: 700px)').matches) $('.is-lit', root).scrollIntoView({ block: 'nearest' });
    });
    button.dataset.rule = finding.ruleId;
    return button;
  });
  $('#hardening-findings').replaceChildren(...buttons.map((button) => el('li', '', button)));

  function select(ruleId) {
    const step = HARDENING[ruleId];
    for (const button of buttons) button.setAttribute('aria-pressed', String(button.dataset.rule === ruleId));
    for (const side of ['before', 'after']) {
      for (const line of $$(`[data-code="${side}"] .line`, root)) {
        line.classList.toggle('is-lit', step[side].includes(Number(line.dataset.line)));
      }
    }
    $('#hardening-note').textContent = step.fix;
  }
  select(before.findings[0].ruleId);
}

for (const button of $$('[data-open-sample]')) {
  button.addEventListener('click', () => {
    show('rules', button.dataset.openSample === 'before' ? BEFORE : AFTER);
    $('#playground').scrollIntoView({ behavior: reducedMotion.matches ? 'auto' : 'smooth' });
    editor.focus({ preventScroll: true });
  });
}

/* Tabs: hero output and setup */

for (const list of $$('[role="tablist"]')) {
  const tabs = $$('[role="tab"]', list);
  const select = (tab, focus) => {
    for (const other of tabs) {
      const active = other === tab;
      other.setAttribute('aria-selected', String(active));
      other.tabIndex = active ? 0 : -1;
      document.getElementById(other.getAttribute('aria-controls')).hidden = !active;
    }
    if (focus) tab.focus();
  };
  tabs.forEach((tab, index) => {
    tab.addEventListener('click', () => select(tab));
    tab.addEventListener('keydown', (event) => {
      const target = {
        ArrowRight: (index + 1) % tabs.length,
        ArrowLeft: (index - 1 + tabs.length) % tabs.length,
        Home: 0,
        End: tabs.length - 1,
      }[event.key];
      if (target === undefined) return;
      event.preventDefault();
      select(tabs[target], true);
    });
  });
}

/* Copy buttons copy the text of the block they name, so they cannot drift from what is shown. */

for (const button of $$('[data-copy]')) {
  const label = $('[data-copy-label]', button) ?? button;
  const idle = label.textContent;
  let timer;
  button.addEventListener('click', async () => {
    let done = 'Copied';
    try {
      await navigator.clipboard.writeText(document.getElementById(button.dataset.copy).textContent.trim());
    } catch {
      done = 'Press Ctrl+C';
      getSelection().selectAllChildren(document.getElementById(button.dataset.copy));
    }
    label.textContent = done;
    $('#copy-status').textContent = done;
    button.classList.add('is-done');
    clearTimeout(timer);
    timer = setTimeout(() => {
      label.textContent = idle;
      $('#copy-status').textContent = '';
      button.classList.remove('is-done');
    }, 1800);
  });
}

/* Rule explorer */

const rows = $$('#coverage-table tbody tr');
const search = $('#rule-search');
/** One cell for each rule. Cells go dark when the filters hide their rule. */
const cells = rows.map((row) => el('i', `sev-${row.dataset.sev}`));
$('#rule-strip').append(...cells);
const filters = { target: 'all', severity: 'all' };

function filterRules() {
  const words = search.value.toLowerCase().split(/\s+/).filter(Boolean);
  let shown = 0;
  for (const [index, row] of rows.entries()) {
    const text = row.textContent.toLowerCase();
    const visible =
      (filters.target === 'all' || row.cells[0].textContent.startsWith(filters.target)) &&
      (filters.severity === 'all' || row.dataset.sev === filters.severity) &&
      words.every((word) => text.includes(word));
    row.hidden = !visible;
    cells[index].classList.toggle('is-off', !visible);
    if (visible) shown += 1;
  }
  $('#rule-count').textContent = `Showing ${shown} of ${rows.length} rules`;
  $('#rule-empty').hidden = shown > 0;
}

for (const button of $$('[data-filter]')) {
  button.addEventListener('click', () => {
    const { filter, value } = button.dataset;
    filters[filter] = value;
    for (const other of $$(`[data-filter="${filter}"]`)) other.setAttribute('aria-pressed', String(other === button));
    filterRules();
  });
}
search.addEventListener('input', filterRules);
$('#rule-reset').addEventListener('click', () => {
  search.value = '';
  for (const button of $$('[data-filter][data-value="all"]')) button.click();
  search.focus();
});

/* Reveal on scroll, and a light that follows the pointer */

if (!reducedMotion.matches && 'IntersectionObserver' in window) {
  const observer = new IntersectionObserver(
    (entries) => {
      for (const entry of entries) {
        if (!entry.isIntersecting) continue;
        entry.target.classList.add('is-in');
        observer.unobserve(entry.target);
      }
    },
    { rootMargin: '0px 0px -8% 0px' },
  );
  for (const node of $$('[data-reveal]')) {
    // Only what is still below the fold starts hidden, so nothing on screen blinks.
    if (node.getBoundingClientRect().top < innerHeight) continue;
    node.classList.add('will-reveal');
    observer.observe(node);
  }
}

if (matchMedia('(hover: hover)').matches) {
  document.addEventListener(
    'pointermove',
    (event) => {
      const card = event.target instanceof Element && event.target.closest('.glass');
      if (!card) return;
      const box = card.getBoundingClientRect();
      card.style.setProperty('--x', `${event.clientX - box.left}px`);
      card.style.setProperty('--y', `${event.clientY - box.top}px`);
    },
    { passive: true },
  );
}

// The menu is a popover, so it opens and closes without this script. A link on this page has to close it.
const nav = $('#nav');
nav.addEventListener('click', (event) => {
  if (event.target.closest('a') && nav.matches(':popover-open')) nav.hidePopover();
});

loadPreset('vulnerable');
initHardening();
filterRules();
