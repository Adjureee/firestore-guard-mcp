# firestore-guard-mcp

Zero-bloat TypeScript CLI static analyzer and Model Context Protocol (MCP) server for auditing `firestore.rules` and `firestore.indexes.json`.

## Features

- **Rules Security Auditor (`firestore.rules`)**: Detects unrestricted `if true` access, recursive wildcard grants, missing `rules_version = '2'`, broad authenticated writes, unverified email checks, create/update validation bypasses, privilege escalation via `request.resource.data`, `hasOnly()`/`diff()` without ownership checks, sensitive collection exposure, missing type/size validation, expired test-mode time-bombs, and costly `get()`/`exists()` usage—with helper function expansion.
- **Indexes Auditor (`firestore.indexes.json`)**: Detects invalid JSON/schemas, duplicate composite indexes, redundant prefix indexes, unnecessary single-field composite indexes, multiple `arrayConfig: "CONTAINS"` fields, wide indexes (>4 fields), and `fieldOverrides` issues.
- **MCP Server (stdio)**: Exposes `audit_firestore_rules`, `audit_firestore_indexes`, and `audit_firestore_project` tools via `@modelcontextprotocol/sdk`.
- **CLI & Programmatic API**: Works in CI (`--fail-on high`, `--json`) or imported directly in Node.js >= 20.

## CLI Usage

```bash
# Audit firestore.rules
npx firestore-guard-mcp rules ./firestore.rules

# Audit firestore.indexes.json as JSON and fail CI on high+ findings
npx firestore-guard-mcp indexes ./firestore.indexes.json --json --fail-on high

# Auto-discover from firebase.json or default filenames
npx firestore-guard-mcp audit .

# Start stdio MCP server
npx firestore-guard-mcp serve
```

## MCP Client Configuration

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

## Programmatic Usage

```ts
import { auditFirestoreRules, auditFirestoreIndexes, auditFirestoreProject } from 'firestore-guard-mcp';

const rulesReport = auditFirestoreRules(rulesSource, 'firestore.rules');
const indexesReport = auditFirestoreIndexes(indexesJson, 'firestore.indexes.json');
const projectReport = auditFirestoreProject({ projectDir: '.' });
```

## License

MIT
