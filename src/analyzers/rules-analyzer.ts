import { sortFindings, summarizeFindings } from '../scoring.js';
import type { AuditFinding, AuditReport } from '../types.js';

interface ParsedAllow {
  operations: string[];
  condition: string;
  hasIf: boolean;
  line: number;
  snippet: string;
}

interface ParsedMatch {
  rawPath: string;
  fullPath: string;
  line: number;
  allows: ParsedAllow[];
}

interface ParsedFunction {
  name: string;
  body: string;
  line: number;
}

interface ParsedRules {
  rulesVersion: string | null;
  hasFirestoreService: boolean;
  matches: ParsedMatch[];
  functions: Map<string, ParsedFunction>;
}

const SENSITIVE_COLLECTIONS = new Set([
  'users',
  'user',
  'profiles',
  'accounts',
  'orders',
  'payments',
  'invoices',
  'billing',
  'messages',
  'chats',
  'private',
  'admin',
  'admins',
  'audit',
  'audit_logs',
  'secrets',
  'tokens',
  'tenants',
  'members',
]);

const SENSITIVE_FIELDS = [
  'role',
  'roles',
  'isAdmin',
  'admin',
  'permissions',
  'ownerId',
  'tier',
  'plan',
  'subscription',
];

function stripCommentsPreserveLines(source: string): string {
  let out = '';
  let i = 0;
  let inSingle = false;
  let inDouble = false;

  while (i < source.length) {
    const ch = source[i]!;
    const next = source[i + 1];

    if (inSingle) {
      out += ch;
      if (ch === '\\' && next !== undefined) {
        out += next;
        i += 2;
        continue;
      }
      if (ch === "'") inSingle = false;
      i += 1;
      continue;
    }

    if (inDouble) {
      out += ch;
      if (ch === '\\' && next !== undefined) {
        out += next;
        i += 2;
        continue;
      }
      if (ch === '"') inDouble = false;
      i += 1;
      continue;
    }

    if (ch === "'") {
      inSingle = true;
      out += ch;
      i += 1;
      continue;
    }

    if (ch === '"') {
      inDouble = true;
      out += ch;
      i += 1;
      continue;
    }

    if (ch === '/' && next === '/') {
      while (i < source.length && source[i] !== '\n') {
        out += ' ';
        i += 1;
      }
      continue;
    }

    if (ch === '/' && next === '*') {
      out += '  ';
      i += 2;
      while (i < source.length) {
        if (source[i] === '*' && source[i + 1] === '/') {
          out += '  ';
          i += 2;
          break;
        }
        out += source[i] === '\n' ? '\n' : ' ';
        i += 1;
      }
      continue;
    }

    out += ch;
    i += 1;
  }

  return out;
}

function offsetToLine(source: string, offset: number): number {
  let line = 1;
  for (let i = 0; i < offset && i < source.length; i += 1) {
    if (source[i] === '\n') line += 1;
  }
  return line;
}

function findMatchingBrace(source: string, openIndex: number): number {
  let depth = 0;
  let inSingle = false;
  let inDouble = false;

  for (let i = openIndex; i < source.length; i += 1) {
    const ch = source[i]!;
    if (inSingle) {
      if (ch === '\\') {
        i += 1;
      } else if (ch === "'") {
        inSingle = false;
      }
      continue;
    }
    if (inDouble) {
      if (ch === '\\') {
        i += 1;
      } else if (ch === '"') {
        inDouble = false;
      }
      continue;
    }
    if (ch === "'") {
      inSingle = true;
    } else if (ch === '"') {
      inDouble = true;
    } else if (ch === '{') {
      depth += 1;
    } else if (ch === '}') {
      depth -= 1;
      if (depth === 0) return i;
    }
  }
  return -1;
}

function joinMatchPath(parent: string, child: string): string {
  const normParent = parent.replace(/\/+$/, '');
  const normChild = child.startsWith('/') ? child : `/${child}`;
  return `${normParent}${normChild}`;
}

function parseBlock(
  cleanSource: string,
  start: number,
  end: number,
  parentPath: string,
  matches: ParsedMatch[],
  functions: Map<string, ParsedFunction>,
  currentAllows?: ParsedAllow[],
): void {
  let i = start;
  while (i < end) {
    while (i < end && /\s/.test(cleanSource[i]!)) i += 1;
    if (i >= end) break;

    const slice = cleanSource.slice(i, end);

    const fnMatch = /^function\s+([A-Za-z_][A-Za-z0-9_]*)\s*\([^)]*\)\s*\{/.exec(slice);
    if (fnMatch) {
      const openBrace = i + fnMatch[0].length - 1;
      const closeBrace = findMatchingBrace(cleanSource, openBrace);
      if (closeBrace === -1 || closeBrace > end) break;
      const name = fnMatch[1]!;
      const body = cleanSource.slice(openBrace + 1, closeBrace).trim();
      functions.set(name, {
        name,
        body,
        line: offsetToLine(cleanSource, i),
      });
      i = closeBrace + 1;
      continue;
    }

    const serviceMatch = /^service\s+([A-Za-z0-9_.]+)\s*\{/.exec(slice);
    if (serviceMatch) {
      const openBrace = i + serviceMatch[0].length - 1;
      const closeBrace = findMatchingBrace(cleanSource, openBrace);
      if (closeBrace === -1 || closeBrace > end) break;
      parseBlock(cleanSource, openBrace + 1, closeBrace, parentPath, matches, functions);
      i = closeBrace + 1;
      continue;
    }

    const matchHeader = /^match\s+((?:\/?(?:[^/\s{}]+|\{[^}]+\}))+)\s*\{/.exec(slice);
    if (matchHeader) {
      const openBrace = i + matchHeader[0].length - 1;
      const closeBrace = findMatchingBrace(cleanSource, openBrace);
      if (closeBrace === -1 || closeBrace > end) break;
      const rawPath = matchHeader[1]!.trim();
      const fullPath = parentPath ? joinMatchPath(parentPath, rawPath) : rawPath;
      const allows: ParsedAllow[] = [];
      matches.push({
        rawPath,
        fullPath,
        line: offsetToLine(cleanSource, i),
        allows,
      });
      parseBlock(cleanSource, openBrace + 1, closeBrace, fullPath, matches, functions, allows);
      i = closeBrace + 1;
      continue;
    }

    const allowMatch = /^allow\s+([A-Za-z,\s]+?)(?::\s*if\s+([^;]+)|)\s*;/.exec(slice);
    if (allowMatch && currentAllows) {
      const ops = allowMatch[1]!
        .split(',')
        .map((op) => op.trim())
        .filter(Boolean);
      const hasIf = allowMatch[2] !== undefined;
      const condition = hasIf ? allowMatch[2]!.trim() : 'true';
      const snippet = allowMatch[0].replace(/\s+/g, ' ').trim();
      currentAllows.push({
        operations: ops,
        condition,
        hasIf,
        line: offsetToLine(cleanSource, i),
        snippet,
      });
      i += allowMatch[0].length;
      continue;
    }

    // Advance past unknown statement or character
    const nextSemi = cleanSource.indexOf(';', i);
    const nextBrace = cleanSource.indexOf('{', i);
    if (nextSemi !== -1 && nextSemi < end && (nextBrace === -1 || nextSemi < nextBrace)) {
      i = nextSemi + 1;
    } else if (nextBrace !== -1 && nextBrace < end) {
      const close = findMatchingBrace(cleanSource, nextBrace);
      i = close !== -1 && close < end ? close + 1 : end;
    } else {
      break;
    }
  }
}

function parseFirestoreRules(source: string): ParsedRules {
  const clean = stripCommentsPreserveLines(source);
  const versionMatch = /rules_version\s*=\s*['"]([0-9]+)['"]\s*;/.exec(clean);
  const hasFirestoreService = /service\s+cloud\.firestore\s*\{/.test(clean);
  const matches: ParsedMatch[] = [];
  const functions = new Map<string, ParsedFunction>();

  parseBlock(clean, 0, clean.length, '', matches, functions);

  return {
    rulesVersion: versionMatch ? versionMatch[1]! : null,
    hasFirestoreService,
    matches,
    functions,
  };
}

function expandCondition(
  expr: string,
  functions: Map<string, ParsedFunction>,
  depth = 0,
): string {
  if (depth >= 4 || functions.size === 0) return expr;

  let expanded = expr;
  for (const [name, fn] of functions.entries()) {
    const callRegex = new RegExp(`\\b${name}\\s*\\([^)]*\\)`, 'g');
    if (callRegex.test(expanded)) {
      const returnMatch = /\breturn\s+([\s\S]+?);/.exec(fn.body);
      const replacement = returnMatch ? `(${returnMatch[1]!.trim()})` : `(${fn.body})`;
      expanded = expanded.replace(callRegex, replacement);
    }
  }

  if (expanded === expr) return expanded;
  return expandCondition(expanded, functions, depth + 1);
}

function stripOuterParens(expr: string): string {
  let s = expr.trim();
  while (s.startsWith('(') && s.endsWith(')')) {
    let depth = 0;
    let wrapsWhole = true;
    for (let i = 0; i < s.length - 1; i += 1) {
      if (s[i] === '(') depth += 1;
      else if (s[i] === ')') depth -= 1;
      if (depth === 0) {
        wrapsWhole = false;
        break;
      }
    }
    if (!wrapsWhole) break;
    s = s.slice(1, -1).trim();
  }
  return s;
}

function isLiteralTrue(expr: string): boolean {
  return stripOuterParens(expr) === 'true';
}

function isLiteralFalse(expr: string): boolean {
  return stripOuterParens(expr) === 'false';
}

function hasAuthCheck(expr: string): boolean {
  return /\brequest\.auth\b/.test(expr);
}

function hasIdentityOrRoleCheck(expr: string): boolean {
  return (
    /\brequest\.auth\.uid\s*==/.test(expr) ||
    /==\s*request\.auth\.uid\b/.test(expr) ||
    /\brequest\.auth\.uid\s+in\b/.test(expr) ||
    /\brequest\.auth\.token\./.test(expr) ||
    /\b(get|exists|getAfter|existsAfter)\s*\(/.test(expr)
  );
}

function hasValidationCheck(expr: string): boolean {
  return (
    /\bis\s+(string|int|float|bool|number|timestamp|list|map|latlng|path)\b/.test(expr) ||
    /\.size\s*\(\s*\)/.test(expr) ||
    /\.matches\s*\(/.test(expr) ||
    /\.keys\s*\(\s*\)\s*\.\s*(hasOnly|hasAll)\s*\(/.test(expr) ||
    /\.diff\s*\(/.test(expr)
  );
}

function isWriteOp(ops: string[]): boolean {
  return ops.some((op) => op === 'write' || op === 'create' || op === 'update' || op === 'delete');
}

function isReadOp(ops: string[]): boolean {
  return ops.some((op) => op === 'read' || op === 'list' || op === 'get');
}

function getPathSegments(fullPath: string): string[] {
  return fullPath
    .split('/')
    .map((s) => s.trim())
    .filter((s) => s.length > 0 && !s.startsWith('{'));
}

export function auditFirestoreRules(rulesContent: string, filePath?: string): AuditReport {
  const findings: AuditFinding[] = [];
  const trimmed = rulesContent.trim();

  if (!trimmed) {
    findings.push({
      ruleId: 'FS-RULE-014',
      severity: 'info',
      category: 'rules',
      title: 'Empty rules file',
      message: 'The firestore.rules content is empty.',
      recommendation:
        "Add rules_version = '2'; and explicit service cloud.firestore match blocks with least-privilege rules.",
      line: 1,
    });
    return {
      target: 'rules',
      filePath,
      summary: summarizeFindings(findings),
      findings,
    };
  }

  const parsed = parseFirestoreRules(rulesContent);

  // FS-RULE-003: Missing or legacy rules_version
  if (parsed.rulesVersion !== '2') {
    findings.push({
      ruleId: 'FS-RULE-003',
      severity: 'high',
      category: 'rules',
      title: parsed.rulesVersion ? `Legacy rules_version '${parsed.rulesVersion}'` : 'Missing rules_version declaration',
      message: parsed.rulesVersion
        ? `rules_version is set to '${parsed.rulesVersion}'. Version 1 has deprecated recursive wildcard behavior and lacks collection group security semantics.`
        : "No rules_version = '2'; declaration found. Firestore defaults to v1 semantics when omitted.",
      recommendation: "Add `rules_version = '2';` at the top of firestore.rules.",
      line: 1,
    });
  }

  if (!parsed.hasFirestoreService || parsed.matches.length === 0) {
    findings.push({
      ruleId: 'FS-RULE-014',
      severity: 'info',
      category: 'rules',
      title: 'No Firestore match blocks found',
      message: 'No `service cloud.firestore` match blocks were parsed from the rules content.',
      recommendation: 'Ensure your rules define `service cloud.firestore { match /databases/{database}/documents { ... } }`.',
      line: 1,
    });
  }

  const allExpandedTexts: string[] = [];

  for (const m of parsed.matches) {
    const isRecursiveWildcard = m.rawPath.includes('=**');
    const pathSegments = getPathSegments(m.fullPath).map((s) => s.toLowerCase());
    const isSensitivePath = pathSegments.some((seg) => SENSITIVE_COLLECTIONS.has(seg));

    let createExpanded: string | null = null;
    let updateExpanded: string | null = null;
    let updateLine: number | undefined;
    let updateSnippet: string | undefined;

    for (const allow of m.allows) {
      const expanded = expandCondition(allow.condition, parsed.functions);
      allExpandedTexts.push(expanded);

      if (allow.operations.includes('create')) {
        createExpanded = createExpanded ? `${createExpanded} || ${expanded}` : expanded;
      }
      if (allow.operations.includes('update')) {
        updateExpanded = updateExpanded ? `${updateExpanded} || ${expanded}` : expanded;
        updateLine = allow.line;
        updateSnippet = allow.snippet;
      }

      if (isLiteralFalse(expanded)) {
        continue;
      }

      const literalTrue = isLiteralTrue(expanded);
      const writes = isWriteOp(allow.operations);
      const reads = isReadOp(allow.operations);

      // FS-RULE-001: Open / unrestricted access
      if (literalTrue) {
        findings.push({
          ruleId: 'FS-RULE-001',
          severity: 'critical',
          category: 'rules',
          title: 'Unrestricted public access',
          message: `Rule allows ${allow.operations.join(', ')} unconditionally (${allow.hasIf ? 'if true' : 'missing if condition'}) on ${m.fullPath}.`,
          recommendation:
            'Restrict access with explicit authentication, ownership, or role checks instead of allowing unconditional access.',
          line: allow.line,
          matchPath: m.fullPath,
          snippet: allow.snippet,
        });
      }

      // FS-RULE-002: Recursive wildcard with overly permissive access
      if (isRecursiveWildcard && (literalTrue || (writes && !hasIdentityOrRoleCheck(expanded)))) {
        findings.push({
          ruleId: 'FS-RULE-002',
          severity: 'critical',
          category: 'rules',
          title: 'Overly permissive recursive wildcard match',
          message: `Recursive wildcard \`${m.rawPath}\` grants broad ${allow.operations.join(', ')} access across all nested documents and subcollections.`,
          recommendation:
            'Replace recursive wildcard grants with explicit per-collection match blocks and keep a catch-all `allow read, write: if false;` if needed.',
          line: allow.line,
          matchPath: m.fullPath,
          snippet: allow.snippet,
        });
      }

      // FS-RULE-004: Broad authenticated write without ownership/role check
      if (writes && !literalTrue && hasAuthCheck(expanded) && !hasIdentityOrRoleCheck(expanded)) {
        findings.push({
          ruleId: 'FS-RULE-004',
          severity: 'high',
          category: 'rules',
          title: 'Broad authenticated write without ownership or role check',
          message: `Any signed-in user can perform ${allow.operations.join(', ')} on ${m.fullPath} without an ownership (\`request.auth.uid == ...\`) or role/claim check.`,
          recommendation:
            'Verify document ownership (e.g. `resource.data.userId == request.auth.uid`) or custom claims (`request.auth.token.admin == true`).',
          line: allow.line,
          matchPath: m.fullPath,
          snippet: allow.snippet,
        });
      }

      // FS-RULE-005: Unverified email check
      if (
        /\brequest\.auth\.token\.email\b/.test(expanded) &&
        !/\brequest\.auth\.token\.email_verified\b/.test(expanded)
      ) {
        findings.push({
          ruleId: 'FS-RULE-005',
          severity: 'high',
          category: 'rules',
          title: 'Email authorization without email_verified check',
          message: `Rule checks \`request.auth.token.email\` on ${m.fullPath} without verifying \`request.auth.token.email_verified == true\`.`,
          recommendation:
            'Require `request.auth.token.email_verified == true` alongside any `request.auth.token.email` comparison.',
          line: allow.line,
          matchPath: m.fullPath,
          snippet: allow.snippet,
        });
      }

      // FS-RULE-007: Untrusted authority source (request.resource.data for role/isAdmin)
      const untrustedAuthMatch = /\brequest\.resource\.data\.(isAdmin|admin|role|roles|permissions)\s*==/.exec(
        expanded,
      );
      if (
        untrustedAuthMatch &&
        (allow.operations.includes('update') || allow.operations.includes('write')) &&
        !new RegExp(
          `\\bresource\\.data\\.${untrustedAuthMatch[1]}\\s*==\\s*request\\.resource\\.data\\.${untrustedAuthMatch[1]}\\b`,
        ).test(expanded)
      ) {
        findings.push({
          ruleId: 'FS-RULE-007',
          severity: 'high',
          category: 'rules',
          title: 'Potential privilege escalation via user-supplied authority field',
          message: `Rule inspects user-supplied \`request.resource.data.${untrustedAuthMatch[1]}\` on ${m.fullPath}. Relying on incoming payload fields for authorization or failing to lock them on update enables privilege escalation.`,
          recommendation:
            'Source roles/admin status from `request.auth.token` custom claims or immutable server-managed documents, and prevent clients from modifying sensitive fields.',
          line: allow.line,
          matchPath: m.fullPath,
          snippet: allow.snippet,
        });
      }

      // FS-RULE-008: hasOnly() / diff() without identity/ownership check
      if (
        writes &&
        (/\bhasOnly\s*\(/.test(expanded) || /\.diff\s*\(/.test(expanded)) &&
        !hasIdentityOrRoleCheck(expanded)
      ) {
        findings.push({
          ruleId: 'FS-RULE-008',
          severity: 'medium',
          category: 'rules',
          title: 'Field-level restriction without identity/ownership check',
          message: `Rule uses \`hasOnly()\` or \`diff()\` on ${m.fullPath} to restrict fields, but does not verify who is allowed to modify the document.`,
          recommendation:
            'Combine field-level `diff()`/`hasOnly()` checks with an ownership or role check (e.g. `resource.data.uid == request.auth.uid`).',
          line: allow.line,
          matchPath: m.fullPath,
          snippet: allow.snippet,
        });
      }

      // FS-RULE-009: Sensitive collection read/list exposure
      if (
        isSensitivePath &&
        reads &&
        !literalTrue &&
        hasAuthCheck(expanded) &&
        !hasIdentityOrRoleCheck(expanded)
      ) {
        findings.push({
          ruleId: 'FS-RULE-009',
          severity: 'medium',
          category: 'rules',
          title: 'Broad read/list access on sensitive collection',
          message: `Any authenticated user can ${allow.operations.join('/')} documents under sensitive path ${m.fullPath}, risking PII exposure or collection enumeration.`,
          recommendation:
            'Restrict reads to the owning user (`request.auth.uid == userId` or `resource.data.uid == request.auth.uid`) or authorized roles, and separate `get` from `list` if needed.',
          line: allow.line,
          matchPath: m.fullPath,
          snippet: allow.snippet,
        });
      }

      // FS-RULE-010: Missing input validation on create/update/write
      if (
        !literalTrue &&
        allow.operations.some((op) => op === 'create' || op === 'update' || op === 'write') &&
        !hasValidationCheck(expanded)
      ) {
        findings.push({
          ruleId: 'FS-RULE-010',
          severity: 'medium',
          category: 'rules',
          title: 'Missing data type or size validation on write',
          message: `Write rule (${allow.operations.join(', ')}) on ${m.fullPath} does not validate field types (\`is string\`, \`is int\`, etc.) or size limits (\`.size()\`).`,
          recommendation:
            'Validate incoming `request.resource.data` types, allowed keys (`hasOnly`), and string/list `.size()` bounds to prevent data corruption and storage DoS.',
          line: allow.line,
          matchPath: m.fullPath,
          snippet: allow.snippet,
        });
      }

      // FS-RULE-011: Time-bomb / test-mode expiration rule
      const timeBombMatch = /request\.time\s*<\s*timestamp\.date\(\s*(\d{4})\s*,\s*(\d{1,2})\s*,\s*(\d{1,2})\s*\)/.exec(
        expanded,
      );
      if (timeBombMatch) {
        const year = Number(timeBombMatch[1]);
        const month = Number(timeBombMatch[2]);
        const day = Number(timeBombMatch[3]);
        const expiry = new Date(Date.UTC(year, month - 1, day));
        const isExpired = expiry.getTime() < Date.now();
        findings.push({
          ruleId: 'FS-RULE-011',
          severity: 'medium',
          category: 'rules',
          title: isExpired ? 'Expired test-mode time-bomb rule' : 'Temporary test-mode time-bomb rule',
          message: `Rule on ${m.fullPath} uses \`request.time < timestamp.date(${year}, ${month}, ${day})\` (${isExpired ? 'already expired' : 'temporary dev window'}).`,
          recommendation:
            'Replace temporary date-based test rules with permanent authentication and authorization checks.',
          line: allow.line,
          matchPath: m.fullPath,
          snippet: allow.snippet,
        });
      }

      // FS-RULE-012: Cost/performance anti-pattern — excessive get/exists or get on list
      const lookupMatches = expanded.match(/\b(get|exists|getAfter|existsAfter)\s*\(/g) ?? [];
      if (lookupMatches.length > 2) {
        findings.push({
          ruleId: 'FS-RULE-012',
          severity: 'low',
          category: 'rules',
          title: 'High document lookup count in single rule',
          message: `Rule on ${m.fullPath} performs ${lookupMatches.length} \`get()\`/\`exists()\` calls, which increases billed reads and risks hitting Firestore's 10-call limit.`,
          recommendation:
            'Use Firebase Auth custom claims (`request.auth.token`) or denormalize authorization fields onto the document.',
          line: allow.line,
          matchPath: m.fullPath,
          snippet: allow.snippet,
        });
      } else if (
        lookupMatches.length > 0 &&
        (allow.operations.includes('list') || allow.operations.includes('read'))
      ) {
        findings.push({
          ruleId: 'FS-RULE-012',
          severity: 'low',
          category: 'rules',
          title: 'Document lookup inside read/list rule',
          message: `Rule on ${m.fullPath} invokes \`get()\`/\`exists()\` on a \`${allow.operations.join(', ')}\` rule, incurring extra billed reads on queries.`,
          recommendation:
            'Prefer custom claims or query-filterable fields on `resource.data` for `list` rules.',
          line: allow.line,
          matchPath: m.fullPath,
          snippet: allow.snippet,
        });
      }

      // FS-RULE-013: Broad allow write instead of granular create/update/delete
      if (allow.operations.includes('write') && !literalTrue) {
        findings.push({
          ruleId: 'FS-RULE-013',
          severity: 'low',
          category: 'rules',
          title: 'Coarse-grained `allow write` rule',
          message: `Rule on ${m.fullPath} combines create, update, and delete into a single \`allow write\`, which often obscures immutable-field or deletion checks.`,
          recommendation:
            'Split `allow write` into explicit `create`, `update`, and `delete` rules with tailored validation for each lifecycle operation.',
          line: allow.line,
          matchPath: m.fullPath,
          snippet: allow.snippet,
        });
      }
    }

    // FS-RULE-006: Create vs Update validation bypass
    if (createExpanded && updateExpanded && !isLiteralFalse(updateExpanded)) {
      const createValidates = hasValidationCheck(createExpanded);
      const updateValidates = hasValidationCheck(updateExpanded);
      if (createValidates && !updateValidates) {
        findings.push({
          ruleId: 'FS-RULE-006',
          severity: 'high',
          category: 'rules',
          title: 'Create vs. update validation bypass',
          message: `On ${m.fullPath}, \`create\` validates incoming document fields, but \`update\` omits validation/diff checks—allowing a user to create a valid document and update it into an invalid or privileged state.`,
          recommendation:
            'Enforce the same schema/type/size checks on `update` and lock immutable fields using `request.resource.data.diff(resource.data).affectedKeys()`.',
          line: updateLine ?? m.line,
          matchPath: m.fullPath,
          snippet: updateSnippet,
        });
      }

      // Check sensitive field mutation protection on update when create mentions sensitive fields
      for (const field of SENSITIVE_FIELDS) {
        const fieldRegex = new RegExp(`\\b${field}\\b`);
        const createMentionsField = fieldRegex.test(createExpanded);
        const updateProtectsField =
          fieldRegex.test(updateExpanded) ||
          /\.diff\s*\(\s*resource\.data\s*\)\s*\.\s*affectedKeys\s*\(\s*\)\s*\.\s*hasOnly\s*\(/.test(
            updateExpanded,
          );
        if (createMentionsField && !updateProtectsField) {
          findings.push({
            ruleId: 'FS-RULE-007',
            severity: 'high',
            category: 'rules',
            title: `Sensitive field \`${field}\` unprotected on update`,
            message: `On ${m.fullPath}, \`create\` constrains \`${field}\`, but \`update\` does not prevent clients from modifying \`${field}\`.`,
            recommendation: `Ensure \`update\` checks \`request.resource.data.${field} == resource.data.${field}\` or uses \`!request.resource.data.diff(resource.data).affectedKeys().hasAny(['${field}'])\`.`,
            line: updateLine ?? m.line,
            matchPath: m.fullPath,
            snippet: updateSnippet,
          });
          break;
        }
      }
    }
  }

  // Ensure allExpandedTexts is used to suppress unused var (no-op reference avoided by not keeping dead var)
  void allExpandedTexts;

  const sorted = sortFindings(findings);
  return {
    target: 'rules',
    filePath,
    summary: summarizeFindings(sorted),
    findings: sorted,
  };
}
