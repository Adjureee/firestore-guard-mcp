import { auditFirestoreIndexes, auditFirestoreRules } from './guard-browser.js';
import { AFTER, BEFORE, BREAKS, GATES, PRESETS, REPAIR } from './samples.js';
import { answer, CALLS, DISK, MAX_BYTES, MAX_CALLS } from './replay.js';
import { createScene, whoGetsIn } from './scene.js';

const MAX_HIGHLIGHTED = 60_000; // Past this many characters, coloring on each keystroke gets slow.
const MAX_CARDS = 200;
const RING_LENGTH = 2 * Math.PI * 52;
const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
const FILES = { rules: 'firestore.rules', indexes: 'firestore.indexes.json' };
const reducedMotion = matchMedia('(prefers-reduced-motion: reduce)');

/** Whether things may move: not if the system or the Pause button says no. */
const canMove = () => !reducedMotion.matches && !document.documentElement.classList.contains('is-still');
const smoothly = () => (canMove() ? 'smooth' : 'auto');
const pause = (ms) => new Promise((done) => setTimeout(done, ms));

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
  const pill = $('[data-grade]', root);
  const words = grade ? `Grade ${grade}` : 'Not audited';
  if (pill.textContent !== words) {
    pill.textContent = words;
    if (canMove()) pill.animate({ transform: ['perspective(20rem) rotateX(-90deg)', 'none'] }, { duration: 450, easing: 'ease-out' });
  }
  cancelAnimationFrame(ringTimers.get(root));
  if (score === undefined) {
    delete root.dataset.level;
    number.textContent = '–';
    return;
  }

  root.dataset.level = grade;
  const from = Number(number.textContent) || 0;
  if (!canMove() || document.hidden || from === score) {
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

/* The gate */

const gateBar = $('#gate-bar');
const gateCount = $('#gate-count');
const gateStatus = $('#gate-status');
const sendButton = $('#gate-send');
let sendTimer;
const gateScene = createScene($('#gate-scene'), {
  gate: 0.62,
  onCount: (count) => {
    gateCount.textContent = `Intruders: ${count.in} in, ${count.out} out`;
  },
  onAnswer: (allowed) => {
    gateStatus.textContent = allowed
      ? 'Your request was allowed. You have no account, and you read a document.'
      : 'Your request was denied. You have no account.';
    // The button says it too: the scene can stand still, or be out of sight on a phone.
    sendButton.textContent = allowed ? 'Allowed' : 'Denied';
    sendButton.dataset.level = allowed ? 'F' : 'A';
    clearTimeout(sendTimer);
    sendTimer = setTimeout(() => {
      sendButton.textContent = 'Try to get in';
      delete sendButton.dataset.level;
    }, 2500);
  },
});

function setGate(name) {
  const { summary, findings } = audit('rules', GATES[name]);
  const access = whoGetsIn(findings);
  for (const button of $$('[data-gate]')) button.setAttribute('aria-pressed', String(button.dataset.gate === name));
  // The match block. The lines around it are the same in all three files.
  const block = GATES[name].split('\n').slice(3, 6).map((line) => line.slice(4)).join('\n');
  colorCode($('#gate-code'), block, 'rules');
  setRing(gateBar, summary.score, summary.grade);
  $('#gate-verdict').textContent = access.stranger
    ? 'Everyone gets in.'
    : access.user
      ? 'Anyone with an account gets in.'
      : 'Only the owner gets in.';
  gateScene.setAccess(access);
}

for (const button of $$('[data-gate]')) {
  button.addEventListener('click', () => {
    setGate(button.dataset.gate);
    gateStatus.textContent = `${$('#gate-verdict').textContent} ${$('[data-grade]', gateBar).textContent}.`;
  });
}
sendButton.addEventListener('click', () => gateScene.send());
$('.hero').addEventListener('click', (event) => {
  // A click on open space sends a request from there.
  if (event.target.closest('a, button, .gate-bar, .command, h1, p')) return;
  const box = $('#gate-scene').getBoundingClientRect();
  gateScene.send({ x: event.clientX - box.left, y: event.clientY - box.top });
});

/** The page ends at the same gate, shut. */
const closingScene = createScene($('#closing-scene'), { gate: 0.62 });
closingScene.setAccess(whoGetsIn(audit('rules', GATES.owner).findings));

const motionButtons = $$('[data-motion]');
function setStill(value) {
  for (const button of motionButtons) button.textContent = value ? 'Play motion' : 'Pause motion';
  document.documentElement.classList.toggle('is-still', value);
  gateScene.setStill(value);
  closingScene.setStill(value);
  if (value) stopRepair();
}
for (const button of motionButtons) button.addEventListener('click', () => setStill(button.textContent.startsWith('Pause')));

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

function scrollEditorTo(line) {
  const lineHeight = parseFloat(getComputedStyle(editor).lineHeight);
  editor.scrollTop = Math.max(0, (line - 1) * lineHeight - editor.clientHeight / 3);
  editor.scrollLeft = 0;
}

function goToLine(line) {
  const lines = editor.value.split('\n');
  const start = lines.slice(0, line - 1).reduce((offset, text) => offset + text.length + 1, 0);
  editor.setSelectionRange(start, start + (lines[line - 1] ?? '').length);
  focusEditor();
  scrollEditorTo(line);
  const mark = $(`[data-line="${line}"]`, marks);
  mark?.classList.remove('is-flash');
  requestAnimationFrame(() => mark?.classList.add('is-flash'));
  editor.closest('.editor').scrollIntoView({ block: 'nearest', behavior: smoothly() });
}

function findingCard(finding) {
  const card = el('li', `finding sev-${finding.severity}`);
  card.dataset.key = finding.ruleId + finding.matchPath;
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

/** Shows the text in the editor, without a new audit. */
function paint() {
  const source = editor.value;
  $('#pg-lines').textContent = plural(source.split('\n').length, 'line');
  const highlighted = source.length <= MAX_HIGHLIGHTED;
  editor.classList.toggle('is-plain', !highlighted);
  if (highlighted) colorCode(colors, source, mode);
  else colors.replaceChildren();
  gutter.textContent = source.split('\n').map((_, index) => index + 1).join('\n');
}

function render() {
  const source = editor.value;
  paint();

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
  if (summary.score === null) {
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
  stopRepair();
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

/* The repair: three edits, typed into the vulnerable example. The analyzer runs after each one. */

const repairLabel = $('#repair-label');
const repairNote = $('#repair-note');
const repairScores = $('#repair-scores');
/** The edit that is being typed now: how the text ends up. Undefined when nothing plays. */
let repair;

function setRepair(run, words) {
  repair = run;
  repairLabel.textContent = words;
  $('#repair-play').classList.toggle('is-on', !!run);
}

/** Stops the show. A half typed edit is finished first, so the text in the editor is always whole. */
function stopRepair() {
  if (!repair) return;
  const { text } = repair;
  setRepair(undefined, 'Watch it get fixed');
  repairNote.textContent = 'Stopped. The editor is yours.';
  const caret = editor.selectionStart;
  editor.value = text;
  editor.setSelectionRange(caret, caret);
  drafts[mode] = text;
  render();
}

function addScore() {
  const { score, grade } = audit(mode, editor.value).summary;
  const item = el('li', '', String(score));
  item.dataset.level = grade;
  repairScores.append(item);
  return score;
}

/** Lets the findings that the edit has fixed fly off the list. */
async function dismissFixed(text) {
  if (!canMove()) return;
  const left = audit(mode, text).findings.map((finding) => finding.ruleId + finding.matchPath);
  const fixed = $$('.finding', findingList).filter((card) => {
    const index = left.indexOf(card.dataset.key);
    if (index >= 0) left.splice(index, 1);
    return index < 0;
  });
  for (const card of fixed) card.classList.add('is-fixed');
  await pause(520);
  for (const card of fixed) {
    card.animate(
      [
        { height: `${card.offsetHeight}px`, transform: 'none', opacity: 1 },
        { height: `${card.offsetHeight}px`, transform: 'translateX(60%) rotate(4deg)', opacity: 0, offset: 0.6 },
        { height: 0, paddingBlock: 0, transform: 'translateX(60%) rotate(4deg)', opacity: 0 },
      ],
      { duration: 460, easing: 'ease-in', fill: 'forwards' },
    );
  }
  await pause(460);
}

/** Types the part of the edit that is new. */
async function typeEdit(run, from, to) {
  const before = editor.value;
  let start = 0;
  while (from[start] === to[start]) start += 1;
  let end = 0;
  while (from.at(-1 - end) === to.at(-1 - end) && start + end < from.length) end += 1;
  const at = before.indexOf(from);
  const head = before.slice(0, at + start);
  const tail = before.slice(at + from.length - end);
  const added = to.slice(start, to.length - end);
  const stride = Math.max(1, Math.ceil(added.length / 85));
  marks.replaceChildren(); // The lines move while text comes in. The next audit marks them again.
  for (let length = 0; length < added.length; length += stride) {
    editor.value = head + added.slice(0, length) + tail;
    paint();
    syncScroll();
    await pause(16);
    if (repair !== run) return;
  }
}

async function playRepair() {
  loadPreset('vulnerable');
  const run = { text: editor.value };
  setRepair(run, 'Stop');
  repairScores.replaceChildren();
  addScore();
  $('.cockpit').scrollIntoView({ block: 'nearest', behavior: smoothly() });

  for (const [index, { say, from, to }] of REPAIR.entries()) {
    repairNote.textContent = `Edit ${index + 1} of ${REPAIR.length}. ${say}`;
    const text = editor.value;
    scrollEditorTo(text.slice(0, text.indexOf(from)).split('\n').length);
    syncScroll();
    await pause(1100);
    if (repair !== run) return;
    run.text = text.replace(from, () => to);
    if (canMove()) await typeEdit(run, from, to);
    if (repair !== run) return;
    editor.value = run.text;
    drafts.rules = run.text;
    for (const button of presetButtons) button.setAttribute('aria-pressed', 'false');
    paint();
    await dismissFixed(run.text);
    if (repair !== run) return;
    const { scrollTop } = editor;
    render();
    editor.scrollTop = scrollTop;
    syncScroll();
    addScore();
    await pause(1300);
    if (repair !== run) return;
  }
  panel.classList.remove('is-perfect');
  void panel.offsetWidth; // Lets the burst play again.
  panel.classList.add('is-perfect');
  repairNote.textContent = 'Done. No known pattern matches this file any more. Now try your own.';
  setRepair(undefined, 'Play it again');
}

$('#repair-play').addEventListener('click', () => (repair ? stopRepair() : playRepair()));
for (const type of ['pointerdown', 'keydown', 'beforeinput']) editor.addEventListener(type, stopRepair);

/* The story: a line of code that changes as its steps scroll by */

const stage = $('#stage');
/** A phone on its side has no room for a line that stays in view. It gets the last picture, above the steps. */
const flat = matchMedia('(max-height: 500px)');
function setStep(step) {
  stage.dataset.step = step;
  for (let index = 1; index <= 6; index += 1) stage.classList.toggle(`at-${index}`, index <= step);
  for (const item of $$('.story-steps li')) item.classList.toggle('is-now', Number(item.dataset.step) === step);
}
/** On a phone the line covers the upper half of the screen, so the steps change further down. */
const narrow = matchMedia('(max-width: 960px)');
let storyObserver;
function watchStory() {
  storyObserver?.disconnect();
  storyObserver = new IntersectionObserver(
    (entries) => {
      for (const entry of entries) if (entry.isIntersecting && !flat.matches) setStep(Number(entry.target.dataset.step));
    },
    { rootMargin: narrow.matches ? '-76% 0px -23% 0px' : '-52% 0px -47% 0px' },
  );
  for (const item of $$('.story-steps li')) storyObserver.observe(item);
}
watchStory();
narrow.addEventListener('change', watchStory);
flat.addEventListener('change', () => flat.matches && setStep(6));
setStep(flat.matches ? 6 : 1);

/* The console: a call that travels through the checks of the MCP server */

const track = $('#track');
const packet = $('#packet');
const stops = $$('li', track);
const stopNames = stops.map((stop) => stop.dataset.station);
let tool = 'audit_firestore_rules';
/** The call that is on its way. A new one takes its place. */
let call;

function movePacket(index) {
  const dot = $('i', stops[index]).getBoundingClientRect();
  const box = track.getBoundingClientRect();
  packet.style.transform = `translate(${dot.left + dot.width / 2 - box.left}px, ${dot.top + dot.height / 2 - box.top}px)`;
}

/** The arguments of a call that is too large, and the project files that go with it. */
function oversized(name) {
  const large = (text) => text + '\n' + ' '.repeat(MAX_BYTES);
  if (name === 'audit_firestore_project') {
    return { args: CALLS[name], disk: { ...DISK, '/app/firestore.rules': large(DISK['/app/firestore.rules']) } };
  }
  const [[key, text]] = Object.entries(CALLS[name]);
  return { args: { [key]: large(text) } };
}

const shorten = (_, value) =>
  typeof value === 'string' && value.length > 5000
    ? `${value.trimEnd()} … ${new Blob([value]).size.toLocaleString('en-US')} bytes`
    : value;

async function sendCall(kind, { quick } = {}) {
  const run = {};
  call = run;
  const late = async (ms) => {
    if (!quick && canMove()) await pause(ms);
    return call !== run;
  };
  const { args, disk } = kind === 'large' ? oversized(tool) : { args: CALLS[tool] };
  const earlier = kind === 'flood' ? MAX_CALLS : 0;
  const { stop, isError, text } = answer(tool, args, { earlier, disk });
  const request = { jsonrpc: '2.0', id: earlier + 1, method: 'tools/call', params: { name: tool, arguments: args } };
  const last = stop ? stopNames.indexOf(stop) : stops.length - 1;

  colorCode($('#call-request'), JSON.stringify(request, shorten, 2), 'indexes');
  $('#call-answer').textContent = '';
  $('#call-flag').textContent = '';
  $('#call-status').textContent = '';
  $('#call-result').className = 'wire-pane';
  for (const item of stops) item.className = '';
  packet.className = kind === 'large' ? 'packet is-large' : 'packet';
  $('#meter').style.setProperty('--used', 0);
  movePacket(0);

  for (let index = 0; index <= last; index += 1) {
    movePacket(index);
    if (await late(index === 0 ? 250 : 430)) return;
    if (stopNames[index] === 'limiter') {
      // Counts the calls of the last minute, one after the other.
      for (let used = 1; used <= Math.min(earlier + 1, MAX_CALLS); used += 1) {
        $('#meter').style.setProperty('--used', used / MAX_CALLS);
        if (earlier > 0 && (await late(24))) return;
      }
    }
    stops[index].className = stop && index === last ? 'is-refused' : 'is-passed';
  }
  if (await late(stop ? 350 : 500)) return;
  packet.classList.add(isError ? 'is-refused' : 'is-answered');
  movePacket(0);
  if (await late(500)) return;

  $('#call-result').classList.add(isError ? 'is-refused' : 'is-answered');
  $('#call-flag').textContent = isError ? 'isError: true' : '';
  if (isError) $('#call-answer').textContent = text;
  else colorCode($('#call-answer'), text, 'indexes');
  $('#call-answer').scrollTop = 0;
  const { summary } = isError ? {} : JSON.parse(text);
  $('#call-status').textContent = isError ? `Refused. ${text}` : `Answered. Score ${summary.score} of 100, grade ${summary.grade}.`;
}

for (const button of $$('[data-call]')) {
  button.addEventListener('click', () => {
    tool = button.dataset.call;
    for (const other of $$('[data-call]')) other.setAttribute('aria-pressed', String(other === button));
    sendCall('one');
  });
}
for (const button of $$('[data-send]')) button.addEventListener('click', () => sendCall(button.dataset.send));
new ResizeObserver(() => movePacket(0)).observe(track);

/** Runs a function the first time that an element is well in view. */
function onFirstSight(node, run) {
  const observer = new IntersectionObserver(
    ([entry]) => {
      if (!entry.isIntersecting) return;
      observer.disconnect();
      run();
    },
    { threshold: 0.35 },
  );
  observer.observe(node);
}
sendCall('one', { quick: true }).then(() => {
  $('#call-status').textContent = '';
  // Plays it once, unless the visitor has sent a call.
  const first = call;
  onFirstSight($('#console'), () => canMove() && call === first && sendCall('one'));
});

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

  // Goes through the four fixes once, until the visitor takes over.
  let theirs = false;
  for (const type of ['pointerdown', 'keydown']) root.addEventListener(type, () => (theirs = true), { once: true });
  onFirstSight($('.diff', root), async () => {
    const note = $('#hardening-note');
    note.setAttribute('aria-live', 'off');
    for (const { ruleId } of [...before.findings.slice(1), before.findings[0]]) {
      await pause(1700);
      if (theirs || !canMove()) break;
      select(ruleId);
    }
    note.removeAttribute('aria-live');
  });
}

/** Opens a file in the playground and goes there. */
function openInPlayground(nextMode, text) {
  show(nextMode, text);
  $('#playground').scrollIntoView({ behavior: smoothly() });
  editor.focus({ preventScroll: true });
}

for (const button of $$('[data-open-sample]')) {
  button.addEventListener('click', () => {
    openInPlayground('rules', button.dataset.openSample === 'before' ? BEFORE : AFTER);
  });
}

/* Tabs: command line output and setup */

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
const ruleOf = (row) => row.cells[0].textContent;
/** One tile for each rule. Tiles go dark when the filters hide their rule. */
const tiles = rows.map((row) => {
  const id = ruleOf(row);
  const tile = el('button', `tile sev-${row.dataset.sev}`, el('b', '', id.slice(-3)), el('span', '', row.dataset.sev));
  tile.type = 'button';
  tile.setAttribute('aria-label', `${id}, ${row.dataset.sev}`);
  tile.dataset.rule = id;
  tile.addEventListener('click', () => pickRule(id));
  return tile;
});
const wall = $('#rule-wall');
wall.append(...['FS-RULE', 'FS-IDX'].flatMap((kind) => [
  el('p', 'wall-label', kind === 'FS-RULE' ? 'firestore.rules' : 'firestore.indexes.json'),
  el('div', 'wall-group', ...tiles.filter((tile) => tile.dataset.rule.startsWith(kind))),
]));
$('#rule-list').open = false; // Without this script the table is all there is, so it starts open.
let picked;

/** Shows a file that fails the rule, and what the analyzer says about it. */
function pickRule(id) {
  picked = id;
  const row = rows.find((candidate) => ruleOf(candidate) === id);
  const kind = id.startsWith('FS-RULE') ? 'rules' : 'indexes';
  const { findings } = audit(kind, BREAKS[id]);
  const finding = findings.find((candidate) => candidate.ruleId === id);
  for (const tile of tiles) tile.setAttribute('aria-pressed', String(tile.dataset.rule === id));
  $('#rule-detail').className = `wall-detail sev-${row.dataset.sev}`;
  $('#detail-id').textContent = id;
  $('#detail-sev').replaceChildren(el('span', `sev sev-${row.dataset.sev}`, row.dataset.sev));
  $('#detail-points').textContent = `${row.cells[3].textContent} points`;
  $('#detail-title').replaceChildren(...[...row.cells[4].childNodes].map((node) => node.cloneNode(true)));
  colorCode($('#detail-code'), BREAKS[id], kind);
  $('#detail-code').scrollTop = 0;
  $('#detail-says').replaceChildren(el('strong', '', 'Fix'), ' ', ...prose(finding.recommendation));
  const others = [...new Set(findings.map((other) => other.ruleId))].filter((other) => other !== id);
  $('#detail-also').textContent = others.length > 0 ? `This file triggers ${others.join(' and ')} too.` : '';
}
$('#detail-break').addEventListener('click', () => {
  openInPlayground(picked.startsWith('FS-RULE') ? 'rules' : 'indexes', BREAKS[picked]);
});

const filters = { target: 'all', severity: 'all' };

function filterRules() {
  const words = search.value.toLowerCase().split(/\s+/).filter(Boolean);
  let shown = 0;
  for (const [index, row] of rows.entries()) {
    const text = row.textContent.toLowerCase();
    const visible =
      (filters.target === 'all' || ruleOf(row).startsWith(filters.target)) &&
      (filters.severity === 'all' || row.dataset.sev === filters.severity) &&
      words.every((word) => text.includes(word));
    row.hidden = !visible;
    tiles[index].disabled = !visible;
    if (visible) shown += 1;
  }
  $('#rule-count').textContent = `Showing ${shown} of ${rows.length} rules`;
  $('#rule-empty').hidden = shown > 0;
  $('#wall').hidden = shown === 0;
  const current = tiles.find((tile) => tile.dataset.rule === picked && !tile.disabled) ?? tiles.find((tile) => !tile.disabled);
  if (current && current.dataset.rule !== picked) pickRule(current.dataset.rule);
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

if (reducedMotion.matches) setStill(true);
setGate('test');
loadPreset('vulnerable');
initHardening();
filterRules();
