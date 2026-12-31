# firestore-guard-mcp

[![npm](https://img.shields.io/npm/v/firestore-guard-mcp)](https://www.npmjs.com/package/firestore-guard-mcp)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Node.js](https://img.shields.io/badge/Node.js-%3E%3D20-339933?logo=node.js&logoColor=white)](https://nodejs.org/)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.7-3178C6?logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![MCP](https://img.shields.io/badge/MCP-Compatible-8A2BE2)](https://modelcontextprotocol.io/)
[![M8ven Score](https://m8ven.ai/badge/mcp/adjureee/firestore-guard-mcp)](https://m8ven.ai/mcp/adjureee/firestore-guard-mcp?s=readme)
[![Website](https://img.shields.io/badge/Website-firestore--guard--mcp.vercel.app-f97316)](https://firestore-guard-mcp.vercel.app/)

**Website:** https://firestore-guard-mcp.vercel.app/ · **Source:** https://github.com/Adjureee/firestore-guard-mcp

**Zero-bloat static security analyzer and Model Context Protocol (MCP) server for `firestore.rules` and `firestore.indexes.json`.**

Catch privilege escalations, create/update validation bypasses, PII exposure, and redundant composite indexes in milliseconds — offline, with zero Firebase Emulator setup, in your terminal, CI pipeline, or AI coding assistant.

---

## Why `firestore-guard-mcp`?

A single overlooked line in `firestore.rules` can expose an entire database or let any signed-in user promote themselves to admin. A redundant composite index in `firestore.indexes.json` silently inflates write latency and storage bills.

`firestore-guard-mcp` gives you:

- **Instant offline static analysis** — no Java runtime, no Firebase Emulator, no network calls.
- **Helper function expansion** — expands `isSignedIn()` / `isOwner(userId)` helpers with the arguments of each call, including `let` bindings and helpers scoped to a `match` block.
- **Branch-by-branch checks** — `isAdmin() || isSignedIn()` lets every signed-in user in, so the weak branch is reported even when a strong one sits next to it.
- **Native MCP Server (stdio)** — plug directly into **Claude Desktop**, **Claude Code**, **Cursor**, or any MCP host so your AI assistant can audit and harden rules automatically.
- **CI-ready CLI** — deterministic `0–100` security score (`A`–`F`), JSON and SARIF v2.1.0 output, and `--fail-on <severity>` exit codes.
- **Zero bloat** — only 2 runtime dependencies (`@modelcontextprotocol/sdk` and `zod`).

---

## What It Looks Like

For [this small project](./tests/fixtures/saas-app/firestore.rules), `firestore-guard-mcp audit` prints:

```text
firestore-guard-mcp Audit — Project (/app/saas-app)
Score: 47/100 (Grade F) | Total: 3 (critical: 1, high: 1, medium: 1, low: 0, info: 0)

[CRITICAL] FS-RULE-001: Unrestricted public access (line 12, match /databases/{database}/documents/posts/{postId})
  Issue: Rule allows read unconditionally (if true) on /databases/{database}/documents/posts/{postId}.
  Code:  allow read: if true;
  Fix:   Restrict access with explicit authentication, ownership, or role checks instead of allowing unconditional access.
[HIGH] FS-RULE-004: Broad authenticated write without ownership or role check (line 13, match /databases/{database}/documents/posts/{postId})
  Issue: Any signed-in user can perform delete on /databases/{database}/documents/posts/{postId} without an ownership (`request.auth.uid == ...`) or role/claim check. The `||` branch `request.auth != null` is enough on its own.
  Code:  allow delete: if isAdmin() || isSignedIn();
  Fix:   Verify document ownership (e.g. `resource.data.userId == request.auth.uid`) or custom claims (`request.auth.token.admin == true`).
[MEDIUM] FS-IDX-004: Redundant prefix composite index (match orders)
  Issue: indexes[0] (orders) is a strict prefix of indexes[1] with identical sort/array modes.
  Fix:   Remove indexes[0] because queries it serves are already covered by indexes[1].
```

---

## Quick Start Guide

### 1. Check That It Runs

There is nothing to set up. You need Node.js 20 or later, and `npx` downloads the [npm package](https://www.npmjs.com/package/firestore-guard-mcp) the first time. The audit itself makes no network calls.

```bash
npx -y firestore-guard-mcp --version
```

To run it from source instead, see [Development](#development).

### 2. Run Your First Audit (CLI)

**Audit an entire Firebase project** (auto-discovers `firebase.json` or default `firestore.rules` & `firestore.indexes.json`):

```bash
npx -y firestore-guard-mcp audit /path/to/your-firebase-project
```

**Audit a single file:**

```bash
# Audit security rules
npx -y firestore-guard-mcp rules ./firestore.rules

# Audit composite indexes & field overrides
npx -y firestore-guard-mcp indexes ./firestore.indexes.json
```

**Use in CI pipelines** (returns exit code `1` if any finding meets or exceeds `--fail-on`):

```bash
# Fail the build on any high or critical issue, output JSON for tooling
npx -y firestore-guard-mcp audit . --fail-on high --json
```

**Show findings in GitHub code scanning and on pull requests** with SARIF output:

```yaml
name: Firestore rules
on: [push, pull_request]
jobs:
  audit:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v6
      - run: npx -y firestore-guard-mcp@2 audit . --format sarif --fail-on high > firestore-guard.sarif
      - uses: github/codeql-action/upload-sarif@v4
        if: always()
        with:
          sarif_file: firestore-guard.sarif
```

`@2` keeps the job on version 2, so a later major version cannot break it. To pin one exact version, write `@2.0.0`. Run the audit from the repository root, because GitHub matches file paths against that folder. Index findings have no line number, so they appear on line 1.

#### CLI Reference

| Command / Flag | Description |
| :--- | :--- |
| `audit [dir]` | Auto-discover and audit `firestore.rules` + `firestore.indexes.json` in `dir` (default `.`) |
| `rules <file>` | Audit a specific `firestore.rules` file |
| `indexes <file>` | Audit a specific `firestore.indexes.json` file |
| `serve` / `--mcp` | Start the MCP server on stdio (also the default when run with no arguments) |
| `--format <type>` | Output format: `text` (default), `json`, or `sarif` (SARIF v2.1.0) |
| `--json` | Same as `--format json` |
| `--fail-on <level>` | Exit with code `1` if findings reach `critical`, `high`, `medium`, `low`, or `info`, or if a file is [not graded](#scoring) |
| `--rules <file>` | Override rules file path when running `audit`. A file that does not exist is an error |
| `--indexes <file>` | Override indexes file path when running `audit`. A file that does not exist is an error |
| `-v, --version` | Print package version |
| `-h, --help` | Show CLI usage |

---

### 3. Connect as an MCP Server

`firestore-guard-mcp` speaks standard MCP over `stdio` and exposes three tools:

| MCP Tool | Arguments | Purpose |
| :--- | :--- | :--- |
| `audit_firestore_rules` | `rulesContent?`, `filePath?` | Audit raw rules text or a local `firestore.rules` file |
| `audit_firestore_indexes` | `indexesContent?`, `filePath?` | Audit raw JSON or a local `firestore.indexes.json` file |
| `audit_firestore_project` | `projectDir?`, `rulesPath?`, `indexesPath?` | Auto-discover via `firebase.json` and audit the full project |

It also has one MCP prompt:

| MCP Prompt | Arguments | Purpose |
| :--- | :--- | :--- |
| `harden_firestore_rules` | `projectDir?` | Guides the assistant to audit the project, fix findings by severity, and audit again until the score is 100/100, without suppressing findings on its own |

#### Claude Code

```bash
claude mcp add firestore-guard -- npx -y firestore-guard-mcp serve
```

#### Claude Desktop / Cursor / Windsurf / Antigravity

Add to your MCP configuration file (e.g., `claude_desktop_config.json` or `.cursor/mcp.json`):

```json
{
  "mcpServers": {
    "firestore-guard": {
      "command": "npx",
      "args": ["-y", "firestore-guard-mcp", "serve"]
    }
  }
}
```

Once connected, ask your AI assistant:

> *"Run `audit_firestore_project` on this repo, explain every critical/high finding, and patch `firestore.rules` until the score is 100/100."*

---

### 4. Programmatic TypeScript / Node.js API

```bash
npm install firestore-guard-mcp
```

```ts
import {
  auditFirestoreRules,
  auditFirestoreIndexes,
  auditFirestoreProject,
  formatReport,
  formatSarif,
} from 'firestore-guard-mcp';

const rulesReport = auditFirestoreRules(rulesSource, 'firestore.rules');
console.log(formatReport(rulesReport));

const indexesReport = auditFirestoreIndexes(indexesJson, 'firestore.indexes.json');
const projectReport = auditFirestoreProject({ projectDir: './my-firebase-app' });
const sarif = formatSarif(projectReport, './my-firebase-app'); // paths relative to this folder
```

---

## Audit Rules Reference

### Firestore Security Rules (`firestore.rules`)

| Rule ID | Severity | What It Catches |
| :--- | :--- | :--- |
| `FS-RULE-001` | **Critical** | Unrestricted public access (`if true`, an always-true `\|\|` branch, or missing `if` condition) |
| `FS-RULE-002` | **Critical** | Overly permissive recursive wildcard (`match /{document=**}`) |
| `FS-RULE-003` | **High** | Missing or legacy `rules_version` (not `'2'`) |
| `FS-RULE-004` | **High** | Write without an ownership/role check, even behind a stronger `\|\|` branch: nobody has to sign in, any signed-in user gets in, or an `update` trusts the owner ID in `request.resource.data` |
| `FS-RULE-005` | **High** | `request.auth.token.email` checked without `request.auth.token.email_verified` |
| `FS-RULE-006` | **High** | `create` vs. `update` validation bypass (validated on create, unvalidated on update) |
| `FS-RULE-007` | **High** | Privilege escalation via user-supplied `request.resource.data` or unprotected sensitive fields (`role`, `isAdmin`, `permissions`, etc.) |
| `FS-RULE-008` | **Medium** | `hasOnly()` / `diff()` field restrictions without an identity/ownership check |
| `FS-RULE-009` | **Medium** | Broad read/list access on sensitive collections (`users`, `orders`, `payments`, `admin`, `private`, etc.), on a match that covers every collection (`/{document=**}`, `/{collection}/{id}`), or on any collection where a weaker `\|\|` branch bypasses an ownership/role check |
| `FS-RULE-010` | **Medium** | Missing data type (`is string`, `is int`, etc.) or `.size()` bounds on writes |
| `FS-RULE-011` | **Medium** | Temporary or expired test-mode time-bomb rules (`request.time < timestamp.date(...)`) |
| `FS-RULE-012` | **Low** | High `get()`/`exists()` lookup count (>2 per rule) or lookups inside `read`/`list` rules |
| `FS-RULE-013` | **Low** | Coarse-grained `allow write` instead of explicit `create`, `update`, `delete` |
| `FS-RULE-014` | **Info** | Empty rules file or missing `service cloud.firestore` match blocks |
| `FS-RULE-015` | **High** | Spoofable owner on `create`: a signed-in user can create a document in a user-owned collection without `request.resource.data.<ownerField> == request.auth.uid` or a `{userId}` path check |
| `FS-RULE-016` | **High** | Rule could not be fully analyzed (malformed, recursive, or nested too deeply), so it is reported instead of passed |

A collection counts as user-owned when its path has a wildcard such as `{userId}`, when its rules use an owner field such as `ownerId`, or when it has a common name such as `posts` or `orders`.

#### Suppressing a finding

Put a comment on the line right above the statement and name the rule IDs. Text after the IDs is free for a reason:

```
// firestore-guard-disable-next-line FS-RULE-001 public landing page content
allow read: if true;

// firestore-guard-disable-next-line FS-RULE-010, FS-RULE-013
allow write: if isAdmin();
```

Above a `match` line, the comment covers the `allow` statements directly inside that block, but not nested blocks. A comment without a rule ID does nothing.

#### What it does not check

A score of 100 means no known pattern matched, not that the rules are safe. The analyzer reads the rules only, so it does not tell you:

- whether a role, a custom claim, or a member list is itself protected from tampering. For example, if your rules trust `role` in `users/{userId}`, check that users cannot create or update that field themselves
- whether a public read is intended on a collection without a sensitive name, unless the condition is always true
- anything about a second database: with several `firestore` entries in `firebase.json`, only the first one is audited, and the report says so

Writes that are meant to be public, such as a contact form, are reported as `FS-RULE-004`. Suppress that rule on the line if it is intended. Test your rules in the Firebase Emulator too.

### Firestore Indexes (`firestore.indexes.json`)

| Rule ID | Severity | What It Catches |
| :--- | :--- | :--- |
| `FS-IDX-001` | **Critical** | Invalid JSON syntax or malformed top-level structure |
| `FS-IDX-002` | **High** | Malformed composite index (missing `collectionGroup`, invalid `queryScope`, invalid `order`/`arrayConfig`, duplicate field path) |
| `FS-IDX-003` | **High** | Exact duplicate composite index definitions |
| `FS-IDX-004` | **Medium** | Redundant prefix composite index already covered by a wider index |
| `FS-IDX-005` | **Medium** | Unnecessary single-field composite index (Firestore auto-indexes single fields) |
| `FS-IDX-006` | **High** | Multiple `arrayConfig: "CONTAINS"` fields in a single composite index |
| `FS-IDX-007` | **Low** | Wide composite index (>4 fields) causing write amplification |
| `FS-IDX-008` | **Low** | Broad `COLLECTION_GROUP` override on generic fields (`id`, `createdAt`, `status`, etc.) |
| `FS-IDX-009` | **High** | Malformed or duplicate `fieldOverrides` entries |

---

## Scoring

Every audit starts at **100** and deducts per finding:

- **Critical**: `-30`
- **High**: `-15`
- **Medium**: `-8`
- **Low**: `-3`
- **Info**: `0`

Grades: **A** (`90–100`), **B** (`80–89`), **C** (`70–79`), **D** (`50–69`), **F** (`0–49`).

A file that could not be read in full is **not graded**, because a score would only cover the part that was read. In JSON, `score` and `grade` are then `null`. This applies to:

- a rules file that is empty, has no `service cloud.firestore` block, or has a block that is never closed
- an indexes file that is not valid JSON, or has no `indexes` or `fieldOverrides` list
- a project audit in which one of these files was found

---

## Development

Build it from source:

```bash
git clone https://github.com/Adjureee/firestore-guard-mcp.git
cd firestore-guard-mcp
npm install
npm run build
```

Then use `node` with the path to `dist/cli/index.js` in place of `npx -y firestore-guard-mcp`.

```bash
npm run typecheck   # TypeScript strict typecheck (tsc --noEmit)
npm test            # Vitest unit, CLI, and MCP InMemoryTransport tests
npm run build       # Bundle ESM library, .d.ts types, and CLI via tsup
```

The tool itself runs on Node.js 20 and later. The test suite needs Node.js 22.12 or later, because Vitest 5 does.

## Privacy Policy

`firestore-guard-mcp` runs 100% locally and offline—zero telemetry, zero network calls, and zero data collection. See [PRIVACY.md](./PRIVACY.md) (also published at https://firestore-guard-mcp.vercel.app/privacy) for full details.

## License

[MIT](./LICENSE)
