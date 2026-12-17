import { auditFirestoreIndexes, auditFirestoreRules } from './guard-browser.js';

const PRESETS = {
  'vulnerable-rules': {
    mode: 'rules',
    content: `rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    function isSignedIn() {
      return request.auth != null;
    }

    match /users/{userId} {
      allow read: if isSignedIn();
      allow create: if request.auth.uid == userId
        && request.resource.data.role == 'member'
        && request.resource.data.displayName is string
        && request.resource.data.displayName.size() <= 80;
      allow update: if request.auth.uid == userId;
    }

    match /posts/{postId} {
      allow read: if true;
      allow update: if isSignedIn()
        && request.resource.data.diff(resource.data).affectedKeys().hasOnly(['likes']);
    }

    match /admin/{docId} {
      allow read, write: if request.auth.token.email == 'admin@example.com';
    }
  }
}`,
  },
  'hardened-rules': {
    mode: 'rules',
    content: `rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    function isOwner(userId) {
      return request.auth != null && request.auth.uid == userId;
    }

    match /users/{userId} {
      allow get: if isOwner(userId);
      allow create: if isOwner(userId)
        && request.resource.data.keys().hasOnly(['displayName', 'role'])
        && request.resource.data.role == 'member'
        && request.resource.data.displayName is string
        && request.resource.data.displayName.size() <= 80;
      allow update: if isOwner(userId)
        && request.resource.data.diff(resource.data).affectedKeys().hasOnly(['displayName'])
        && request.resource.data.displayName is string
        && request.resource.data.displayName.size() <= 80;
      allow delete: if false;
    }

    match /{document=**} {
      allow read, write: if false;
    }
  }
}`,
  },
  'redundant-indexes': {
    mode: 'indexes',
    content: JSON.stringify(
      {
        indexes: [
          {
            collectionGroup: 'orders',
            queryScope: 'COLLECTION',
            fields: [
              { fieldPath: 'userId', order: 'ASCENDING' },
              { fieldPath: 'status', order: 'ASCENDING' },
            ],
          },
          {
            collectionGroup: 'orders',
            queryScope: 'COLLECTION',
            fields: [
              { fieldPath: 'userId', order: 'ASCENDING' },
              { fieldPath: 'status', order: 'ASCENDING' },
              { fieldPath: 'createdAt', order: 'DESCENDING' },
            ],
          },
          {
            collectionGroup: 'posts',
            queryScope: 'COLLECTION',
            fields: [{ fieldPath: 'authorId', order: 'ASCENDING' }],
          },
        ],
        fieldOverrides: [
          {
            collectionGroup: 'comments',
            fieldPath: 'createdAt',
            indexes: [{ order: 'DESCENDING', queryScope: 'COLLECTION_GROUP' }],
          },
        ],
      },
      null,
      2,
    ),
  },
};

const editor = document.getElementById('pg-editor');
const filenameEl = document.getElementById('editor-filename');
const scoreRingFg = document.getElementById('score-ring-fg');
const scoreValueEl = document.getElementById('score-value');
const gradeBadgeEl = document.getElementById('grade-badge');
const sevSummaryEl = document.getElementById('sev-summary');
const findingsListEl = document.getElementById('findings-list');
const modeButtons = document.querySelectorAll('[data-mode]');
const presetButtons = document.querySelectorAll('[data-preset]');

let currentMode = 'rules';

function escapeHtml(str) {
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

function setMode(mode) {
  currentMode = mode;
  filenameEl.textContent = mode === 'rules' ? 'firestore.rules' : 'firestore.indexes.json';
  modeButtons.forEach((btn) => {
    const active = btn.dataset.mode === mode;
    btn.classList.toggle('active', active);
    btn.setAttribute('aria-selected', String(active));
  });
}

function renderAudit() {
  const source = editor.value;
  const report =
    currentMode === 'rules'
      ? auditFirestoreRules(source, 'firestore.rules')
      : auditFirestoreIndexes(source, 'firestore.indexes.json');

  const { score, grade, counts } = report.summary;
  const circumference = 188.5;
  const offset = circumference - (score / 100) * circumference;

  scoreRingFg.style.strokeDashoffset = String(offset);
  scoreRingFg.style.stroke =
    score >= 90 ? 'var(--green)' : score >= 70 ? 'var(--amber)' : 'var(--red)';

  scoreValueEl.textContent = String(score);
  gradeBadgeEl.textContent = `Grade ${grade}`;
  gradeBadgeEl.className = `grade-badge grade-${grade}`;

  sevSummaryEl.innerHTML = [
    `<span class="sev-chip">Critical: ${counts.critical}</span>`,
    `<span class="sev-chip">High: ${counts.high}</span>`,
    `<span class="sev-chip">Medium: ${counts.medium}</span>`,
    `<span class="sev-chip">Low: ${counts.low}</span>`,
  ].join('');

  if (report.findings.length === 0) {
    findingsListEl.innerHTML = `
      <div class="empty-pass">
        <strong>100/100 — Zero Issues Detected</strong>
        <p>All static security and schema checks passed.</p>
      </div>`;
    return;
  }

  findingsListEl.innerHTML = report.findings
    .map((f) => {
      const loc = [
        f.line !== undefined ? `line ${f.line}` : '',
        f.matchPath ? f.matchPath : '',
      ]
        .filter(Boolean)
        .join(' · ');
      return `
        <article class="finding-item">
          <div class="finding-top">
            <span class="finding-title"><span class="sev sev-${f.severity}">${f.severity}</span> ${escapeHtml(f.ruleId)}: ${escapeHtml(f.title)}</span>
            ${loc ? `<span class="finding-loc">${escapeHtml(loc)}</span>` : ''}
          </div>
          <p class="finding-msg">${escapeHtml(f.message)}</p>
          <p class="finding-fix">Fix: ${escapeHtml(f.recommendation)}</p>
        </article>`;
    })
    .join('');
}

function loadPreset(key) {
  const preset = PRESETS[key];
  if (!preset) return;
  setMode(preset.mode);
  editor.value = preset.content;
  presetButtons.forEach((b) => b.classList.toggle('active', b.dataset.preset === key));
  renderAudit();
}

modeButtons.forEach((btn) => {
  btn.addEventListener('click', () => {
    const mode = btn.dataset.mode;
    if (mode === currentMode) return;
    loadPreset(mode === 'rules' ? 'vulnerable-rules' : 'redundant-indexes');
  });
});

presetButtons.forEach((btn) => {
  btn.addEventListener('click', () => loadPreset(btn.dataset.preset));
});

editor.addEventListener('input', renderAudit);

// Copy buttons
document.querySelectorAll('[data-copy]').forEach((btn) => {
  btn.addEventListener('click', async () => {
    const text = btn.getAttribute('data-copy') || '';
    try {
      await navigator.clipboard.writeText(text);
      const prev = btn.textContent;
      btn.textContent = 'Copied!';
      btn.classList.add('copied');
      setTimeout(() => {
        btn.textContent = prev;
        btn.classList.remove('copied');
      }, 1500);
    } catch {
      btn.textContent = 'Copy failed';
    }
  });
});

// MCP config tabs
const tabBtns = document.querySelectorAll('[data-tab]');
const tabPanes = document.querySelectorAll('[data-pane]');
tabBtns.forEach((btn) => {
  btn.addEventListener('click', () => {
    const target = btn.dataset.tab;
    tabBtns.forEach((b) => b.classList.toggle('active', b.dataset.tab === target));
    tabPanes.forEach((p) => p.classList.toggle('active', p.dataset.pane === target));
  });
});

// Coverage table filters
const sevFilterBtns = document.querySelectorAll('[data-sev].filter-pill');
const searchInput = document.getElementById('rule-search');
const coverageRows = document.querySelectorAll('#coverage-table tbody tr');
let activeSev = 'all';

function filterCoverage() {
  const query = (searchInput.value || '').trim().toLowerCase();
  coverageRows.forEach((row) => {
    const rowSev = row.getAttribute('data-sev');
    const text = (row.textContent || '').toLowerCase();
    const matchesSev = activeSev === 'all' || rowSev === activeSev;
    const matchesQuery = !query || text.includes(query);
    row.style.display = matchesSev && matchesQuery ? '' : 'none';
  });
}

sevFilterBtns.forEach((btn) => {
  btn.addEventListener('click', () => {
    activeSev = btn.dataset.sev || 'all';
    sevFilterBtns.forEach((b) => b.classList.toggle('active', b === btn));
    filterCoverage();
  });
});

searchInput.addEventListener('input', filterCoverage);

// Initialize playground
loadPreset('vulnerable-rules');
