import { sortFindings, summarizeFindings } from '../scoring.js';
import type { AuditFinding, AuditReport } from '../types.js';
import {
  analyzeCondition,
  Check,
  DEFAULT_WORK_BUDGET,
  expandCondition,
  findLookups,
  isOwnerField,
  MAX_LOOKUPS,
  parseFunctionBody,
  skipString,
  type AnalysisBudget,
  type FunctionScope,
  type WaysIn,
} from './conditions.js';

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
  scope: FunctionScope;
}

interface ParsedRules {
  rulesVersion: string | null;
  rulesVersionLine: number;
  hasFirestoreService: boolean;
  /** Whether every `{` has its `}`. What follows an open block was not read. */
  allBlocksClosed: boolean;
  matches: ParsedMatch[];
  /** Lines of `allow`, `match`, `function` and `service` statements that could not be parsed. */
  unreadLines: number[];
  /** Line of a statement -> rule IDs that the comment on the line above it turns off. */
  suppressions: Map<number, Set<string>>;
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

/** Collections whose documents usually belong to the user who creates them. */
const USER_OWNED_COLLECTIONS = new Set([
  'users',
  'user',
  'profiles',
  'accounts',
  'orders',
  'payments',
  'invoices',
  'messages',
  'chats',
  'posts',
  'comments',
  'reviews',
  'notes',
  'todos',
  'carts',
  'likes',
  'bookmarks',
  'favorites',
  'uploads',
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

const SUPPRESSION =
  /^\/\/\s*firestore-guard-disable-next-line\s+(FS-RULE-\d{3}(?:\s*,\s*FS-RULE-\d{3})*)(?=\s|$)/;

/** Blanks out comments, keeping every offset, and reports the line comments it removed. */
function stripComments(source: string, onLineComment: (offset: number, text: string) => void): string {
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
      const start = i;
      while (i < source.length && source[i] !== '\n') {
        out += ' ';
        i += 1;
      }
      onLineComment(start, source.slice(start, i));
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

/** Returns a lookup from an offset in the source to its 1-based line. */
function createLineLookup(source: string): (offset: number) => number {
  const lineStarts = [0];
  for (let i = source.indexOf('\n'); i !== -1; i = source.indexOf('\n', i + 1)) lineStarts.push(i + 1);

  return (offset) => {
    let low = 0;
    let high = lineStarts.length - 1;
    while (low < high) {
      const middle = Math.ceil((low + high) / 2);
      if (lineStarts[middle]! <= offset) low = middle;
      else high = middle - 1;
    }
    return low + 1;
  };
}

/** For each `{` outside a string, the offset of the `}` that closes it. `open` lists those that nothing closes. */
function matchBraces(source: string): { pairs: Map<number, number>; open: number[] } {
  const pairs = new Map<number, number>();
  const open: number[] = [];
  for (let i = 0; i < source.length; i += 1) {
    const ch = source[i];
    if (ch === "'" || ch === '"') {
      i = skipString(source, i) - 1;
    } else if (ch === '{') {
      open.push(i);
    } else if (ch === '}' && open.length > 0) {
      pairs.set(open.pop()!, i);
    }
  }
  return { pairs, open };
}

const NEXT_STATEMENT = /(?<![\w.$])(?:allow\s+(?:read|get|list|write|create|update|delete)\b|match\s+\/|function\s+\w+\s*\()/y;

/**
 * Offset where the statement ends: its `;`, or the next statement when the `;` is missing.
 * Neither counts inside a string.
 */
function findStatementEnd(source: string, from: number, end: number): number {
  for (let i = from; i < end; i += 1) {
    const ch = source[i];
    if (ch === "'" || ch === '"') {
      i = skipString(source, i) - 1;
    } else if (ch === ';') {
      return i;
    } else if (ch === 'a' || ch === 'm' || ch === 'f') {
      NEXT_STATEMENT.lastIndex = i;
      if (NEXT_STATEMENT.test(source)) return i;
    }
  }
  return end;
}

function joinMatchPath(parent: string, child: string): string {
  const normParent = parent.replace(/\/+$/, '');
  const normChild = child.startsWith('/') ? child : `/${child}`;
  return `${normParent}${normChild}`;
}

function parseFirestoreRules(source: string): ParsedRules {
  const lineAt = createLineLookup(source);
  const suppressions = new Map<number, Set<string>>();
  const clean = stripComments(source, (offset, text) => {
    const directive = SUPPRESSION.exec(text);
    if (directive) suppressions.set(lineAt(offset) + 1, new Set(directive[1]!.split(/\s*,\s*/)));
  });
  const { pairs: braces, open: openBraces } = matchBraces(clean);
  const matches: ParsedMatch[] = [];
  const unreadLines: number[] = [];
  let hasFirestoreService = false;

  const parseBlock = (
    start: number,
    end: number,
    parentPath: string,
    scope: FunctionScope,
    currentAllows?: ParsedAllow[],
  ): void => {
    let i = start;
    while (i < end) {
      while (i < end && /\s/.test(clean[i]!)) i += 1;
      if (i >= end) break;

      const slice = clean.slice(i, end);

      const fnMatch = /^function\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)\s*\{/.exec(slice);
      if (fnMatch) {
        const openBrace = i + fnMatch[0].length - 1;
        const closeBrace = braces.get(openBrace);
        if (closeBrace === undefined || closeBrace > end) {
          unreadLines.push(lineAt(i));
          break;
        }
        scope.functions.set(fnMatch[1]!, {
          params: fnMatch[2]!
            .split(',')
            .map((param) => param.trim())
            .filter(Boolean),
          ...parseFunctionBody(clean.slice(openBrace + 1, closeBrace).trim()),
          scope,
        });
        i = closeBrace + 1;
        continue;
      }

      const serviceMatch = /^service\s+([A-Za-z0-9_.]+)\s*\{/.exec(slice);
      if (serviceMatch) {
        const openBrace = i + serviceMatch[0].length - 1;
        const closeBrace = braces.get(openBrace);
        if (closeBrace === undefined || closeBrace > end) {
          unreadLines.push(lineAt(i));
          break;
        }
        if (serviceMatch[1] === 'cloud.firestore') hasFirestoreService = true;
        parseBlock(openBrace + 1, closeBrace, parentPath, { functions: new Map(), parent: scope });
        i = closeBrace + 1;
        continue;
      }

      const matchHeader = /^match\s+((?:[^\s{}]|\{[^\s{}]+\})+)(?<!\/)\s*\{/.exec(slice);
      if (matchHeader) {
        const openBrace = i + matchHeader[0].length - 1;
        const closeBrace = braces.get(openBrace);
        if (closeBrace === undefined || closeBrace > end) {
          unreadLines.push(lineAt(i));
          break;
        }
        const rawPath = matchHeader[1]!.trim();
        const fullPath = parentPath ? joinMatchPath(parentPath, rawPath) : rawPath;
        const allows: ParsedAllow[] = [];
        const innerScope: FunctionScope = { functions: new Map(), parent: scope };
        matches.push({ rawPath, fullPath, line: lineAt(i), allows, scope: innerScope });
        parseBlock(openBrace + 1, closeBrace, fullPath, innerScope, allows);
        i = closeBrace + 1;
        continue;
      }

      const allowMatch = /^allow\s+([A-Za-z]+(?:\s*,\s*[A-Za-z]+)*)\s*(?:(:)\s*if\b|(?=;))/.exec(slice);
      if (allowMatch && currentAllows) {
        const hasIf = allowMatch[2] !== undefined;
        const conditionStart = i + allowMatch[0].length;
        const statementEnd = findStatementEnd(clean, conditionStart, end);
        const nextStatement = clean[statementEnd] === ';' ? statementEnd + 1 : statementEnd;
        currentAllows.push({
          operations: allowMatch[1]!.split(',').map((op) => op.trim()),
          condition: hasIf ? clean.slice(conditionStart, statementEnd).trim() : 'true',
          hasIf,
          line: lineAt(i),
          snippet: clean
            .slice(i, nextStatement)
            .replace(/\s+/g, ' ')
            .trim(),
        });
        i = nextStatement;
        continue;
      }

      // Advance past an unknown statement, such as `rules_version`
      const skippedFrom = i;
      while (i < end && clean[i] !== ';' && clean[i] !== '{') {
        i = clean[i] === "'" || clean[i] === '"' ? skipString(clean, i) : i + 1;
      }
      i = clean[i] === '{' ? (braces.get(i) ?? end) + 1 : i + 1;
      if (/\b(?:allow|match|function|service)\b/.test(clean.slice(skippedFrom, i))) {
        unreadLines.push(lineAt(skippedFrom));
      }
    }
  };

  const root: FunctionScope = { functions: new Map(), parent: null };
  // The built-in `debug(value)` returns its argument.
  root.functions.set('debug', { params: ['value'], lets: [], returns: 'value', scope: root });
  parseBlock(0, clean.length, '', root);

  if (openBraces.length > 0 && unreadLines.length === 0) unreadLines.push(lineAt(openBraces[0]!));

  const versionMatch = /rules_version\s*=\s*['"]([0-9]+)['"]\s*;/.exec(clean);
  return {
    rulesVersion: versionMatch ? versionMatch[1]! : null,
    rulesVersionLine: versionMatch ? lineAt(versionMatch.index) : 1,
    hasFirestoreService,
    allBlocksClosed: openBraces.length === 0,
    matches,
    unreadLines,
    suppressions,
  };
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

/** Finds a way in that makes every check in `has` and none of the checks in `lacks`. */
function findWay(ways: WaysIn, has: number, lacks: number): string | undefined {
  for (const [checks, text] of ways) {
    if ((checks & has) === has && (checks & lacks) === 0) return text;
  }
  return undefined;
}

interface WeakWrite {
  way: string;
  title: string;
  problem: string;
  recommendation: string;
}

/** Finds the least protected way to satisfy a write condition, if any falls short of proving who is calling. */
function findWeakWrite(ways: WaysIn, operations: string[], path: string): WeakWrite | undefined {
  const action = `${operations.join(', ')} on ${path}`;
  const recommendation =
    'Verify document ownership (e.g. `resource.data.userId == request.auth.uid`) or custom claims (`request.auth.token.admin == true`).';

  const noSignIn = findWay(ways, 0, Check.AUTH);
  if (noSignIn !== undefined) {
    return {
      way: noSignIn,
      title: 'Write allowed without sign-in',
      problem: `Nothing in this rule checks who is calling, so anyone can perform ${action} without signing in.`,
      recommendation,
    };
  }

  const anySignedIn = findWay(ways, Check.AUTH, Check.IDENTITY | Check.CLAIMED);
  if (anySignedIn !== undefined) {
    return {
      way: anySignedIn,
      title: 'Broad authenticated write without ownership or role check',
      problem: `Any signed-in user can perform ${action} without an ownership (\`request.auth.uid == ...\`) or role/claim check.`,
      recommendation,
    };
  }

  const claimed = findWay(ways, Check.CLAIMED, Check.IDENTITY);
  if (claimed !== undefined && operations.some((op) => op === 'update' || op === 'write')) {
    return {
      way: claimed,
      title: 'Document takeover through caller-supplied owner',
      problem: `The rule for ${action} compares the caller only with \`request.resource.data\`, which the caller writes. A signed-in user can update someone else's document by putting their own ID in it.`,
      recommendation:
        'On update, compare the caller with the stored document (e.g. `resource.data.ownerId == request.auth.uid`) and keep the owner field unchanged.',
    };
  }
  return undefined;
}

function describeUnconditional(allow: ParsedAllow, wayCount: number): string {
  if (!allow.hasIf) return 'missing if condition';
  return wayCount > 1 ? 'one `||` branch is always true' : 'if true';
}

/**
 * Decides whether documents at this path belong to a user, and which check would prove it.
 * Goes by the path wildcard, then the owner field these rules mention, then the collection name.
 */
function findOwnership(fullPath: string, conditions: string): { check: string; byPath: boolean } | null {
  const segments = fullPath.split('/').filter(Boolean);
  const wildcard = segments
    .map((segment) => /^\{(\w+)\}$/.exec(segment)?.[1])
    .find((name) => name !== undefined && isOwnerField(name));
  if (wildcard) return { check: `request.auth.uid == ${wildcard}`, byPath: true };

  const compared =
    /\bresource\.data\.(\w+)\s*==\s*request\.auth\.uid\b/.exec(conditions) ??
    /\brequest\.auth\.uid\s*==\s*(?:request\.)?resource\.data\.(\w+)/.exec(conditions);
  const mentioned = [...conditions.matchAll(/\bresource\.data\.(\w+)/g)]
    .map((match) => match[1]!)
    .find(isOwnerField);
  const field = compared?.[1] ?? mentioned;
  const collection = segments.filter((segment) => !segment.startsWith('{')).at(-1)?.toLowerCase();
  if (!field && !USER_OWNED_COLLECTIONS.has(collection ?? '')) return null;
  return { check: `request.resource.data.${field ?? 'ownerId'} == request.auth.uid`, byPath: false };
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
      summary: summarizeFindings(findings, false),
      findings,
    };
  }

  const parsed = parseFirestoreRules(rulesContent);
  const budget: AnalysisBudget = { remainingWork: DEFAULT_WORK_BUDGET };

  const reportUnread = (line: number, matchPath?: string, snippet?: string): void => {
    findings.push({
      ruleId: 'FS-RULE-016',
      severity: 'high',
      category: 'rules',
      title: 'Rule could not be fully analyzed',
      message: `This statement${matchPath ? ` on ${matchPath}` : ''} is malformed, recursive, or nested too deeply to analyze, so access it grants may be missing from this report.`,
      recommendation:
        'Fix any syntax error, remove recursive helper functions, and keep helper calls within the 20 levels Firestore allows.',
      line,
      matchPath,
      snippet,
    });
  };
  for (const line of parsed.unreadLines) reportUnread(line);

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
      line: parsed.rulesVersionLine,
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

  for (const m of parsed.matches) {
    const isRecursiveWildcard = m.rawPath.includes('=**');
    const pathSegments = getPathSegments(m.fullPath).map((s) => s.toLowerCase());
    // `/{document=**}` and `/{collection}/{id}` name no collection, so they match the sensitive ones too.
    const inDatabase = m.fullPath.replace(/^\/databases\/[^/]+(?:\/documents)?(?=\/|$)/, '');
    const coversEverything = inDatabase !== '' && getPathSegments(inDatabase).length === 0;
    const isSensitivePath = coversEverything || pathSegments.some((seg) => SENSITIVE_COLLECTIONS.has(seg));

    let createExpanded: string | null = null;
    let updateExpanded: string | null = null;
    let updateLine: number | undefined;
    let updateSnippet: string | undefined;

    const allows = m.allows.map((allow) => {
      const expansion = expandCondition(allow.condition, m.scope, budget);
      const { ways, complete } = analyzeCondition(expansion.text, budget);
      return { allow, expanded: expansion.text, ways, complete: complete && expansion.complete };
    });
    const ownership = findOwnership(m.fullPath, allows.map((a) => a.expanded).join('\n'));

    for (const { allow, expanded, ways, complete } of allows) {
      if (!complete) reportUnread(allow.line, m.fullPath, allow.snippet);

      // No way to satisfy the condition, as in `if false`
      if (ways.size === 0) continue;

      if (allow.operations.includes('create')) {
        createExpanded = createExpanded ? `${createExpanded} || ${expanded}` : expanded;
      }
      if (allow.operations.includes('update')) {
        updateExpanded = updateExpanded ? `${updateExpanded} || ${expanded}` : expanded;
        updateLine = allow.line;
        updateSnippet = allow.snippet;
      }

      const unconditional = ways.has(0);
      const writes = isWriteOp(allow.operations);
      const reads = isReadOp(allow.operations);

      // A condition is only as strong as the weakest way to satisfy it.
      const weakWrite = writes ? findWeakWrite(ways, allow.operations, m.fullPath) : undefined;

      // Next to an ownership or role check, a branch that reads the document, as in
      // `resource.data.public == true`, is a deliberate opening.
      const identified = Check.IDENTITY | Check.CLAIMED;
      const hasStrongWay = findWay(ways, Check.IDENTITY, 0) !== undefined || findWay(ways, Check.CLAIMED, 0) !== undefined;
      const accepted = hasStrongWay ? identified | Check.DATA : identified;
      const publicRead = findWay(ways, 0, accepted | Check.AUTH);
      const weakRead = reads && (hasStrongWay || isSensitivePath) ? (publicRead ?? findWay(ways, 0, accepted)) : undefined;
      const weakest = weakWrite?.way ?? (coversEverything ? weakRead : undefined);
      const via = (way: string | undefined): string =>
        ways.size > 1 && way ? ` The \`||\` branch \`${way}\` is enough on its own.` : '';

      // FS-RULE-001: Open / unrestricted access
      if (unconditional) {
        findings.push({
          ruleId: 'FS-RULE-001',
          severity: 'critical',
          category: 'rules',
          title: 'Unrestricted public access',
          message: `Rule allows ${allow.operations.join(', ')} unconditionally (${describeUnconditional(allow, ways.size)}) on ${m.fullPath}.`,
          recommendation:
            'Restrict access with explicit authentication, ownership, or role checks instead of allowing unconditional access.',
          line: allow.line,
          matchPath: m.fullPath,
          snippet: allow.snippet,
        });
      }

      // FS-RULE-002: Recursive wildcard with overly permissive access
      if (isRecursiveWildcard && (unconditional || weakest !== undefined)) {
        findings.push({
          ruleId: 'FS-RULE-002',
          severity: 'critical',
          category: 'rules',
          title: 'Overly permissive recursive wildcard match',
          message: `Recursive wildcard \`${m.rawPath}\` grants broad ${allow.operations.join(', ')} access across all nested documents and subcollections.${via(weakest)}`,
          recommendation:
            'Replace recursive wildcard grants with explicit per-collection match blocks and keep a catch-all `allow read, write: if false;` if needed.',
          line: allow.line,
          matchPath: m.fullPath,
          snippet: allow.snippet,
        });
      }

      // FS-RULE-004: Write without an ownership or role check
      if (weakWrite && !unconditional) {
        findings.push({
          ruleId: 'FS-RULE-004',
          severity: 'high',
          category: 'rules',
          title: weakWrite.title,
          message: `${weakWrite.problem}${via(weakWrite.way)}`,
          recommendation: weakWrite.recommendation,
          line: allow.line,
          matchPath: m.fullPath,
          snippet: allow.snippet,
        });
      }

      // FS-RULE-005: Unverified email check
      if (findWay(ways, Check.EMAIL, Check.EMAIL_VERIFIED) !== undefined) {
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
      if (writes && findWay(ways, Check.FIELDS, Check.IDENTITY | Check.CLAIMED) !== undefined) {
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

      // FS-RULE-009: Sensitive collection read/list exposure. An ownership or role check in another
      // branch marks the collection as sensitive too, whatever its name.
      if (!unconditional && weakRead !== undefined) {
        const place = coversEverything ? `${m.fullPath}, which covers every collection` : m.fullPath;
        findings.push({
          ruleId: 'FS-RULE-009',
          severity: 'medium',
          category: 'rules',
          title: coversEverything
            ? 'Broad read/list access on every collection'
            : isSensitivePath
              ? 'Broad read/list access on sensitive collection'
              : 'Ownership or role check bypassed on read',
          message: `${publicRead === undefined ? 'Any authenticated user' : 'Anyone, signed in or not,'} can ${allow.operations.join('/')} documents under ${isSensitivePath && !coversEverything ? 'sensitive path ' : ''}${place}, risking PII exposure or collection enumeration.${via(weakRead)}`,
          recommendation:
            'Restrict reads to the owning user (`request.auth.uid == userId` or `resource.data.uid == request.auth.uid`) or authorized roles, and separate `get` from `list` if needed.',
          line: allow.line,
          matchPath: m.fullPath,
          snippet: allow.snippet,
        });
      }

      // FS-RULE-010: Missing input validation on create/update/write
      if (
        !unconditional &&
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
      const lookupMatches = findLookups(expanded);
      if (lookupMatches.length > 2) {
        findings.push({
          ruleId: 'FS-RULE-012',
          severity: 'low',
          category: 'rules',
          title: 'High document lookup count in single rule',
          message: `Rule on ${m.fullPath} performs ${lookupMatches.length}${lookupMatches.length === MAX_LOOKUPS ? ' or more' : ''} \`get()\`/\`exists()\` calls, which increases billed reads and risks hitting Firestore's 10-call limit.`,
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

      // FS-RULE-015: Owner of a new document is not tied to the caller
      const forgeable = findWay(
        ways,
        Check.AUTH,
        ownership?.byPath ? Check.OWNER_BOUND : Check.OWNER_BOUND | Check.NO_OWNER_FIELD,
      );
      if (
        ownership &&
        !unconditional &&
        (allow.operations.includes('create') || allow.operations.includes('write')) &&
        forgeable !== undefined
      ) {
        findings.push({
          ruleId: 'FS-RULE-015',
          severity: 'high',
          category: 'rules',
          title: 'Spoofable owner on create',
          message: `A signed-in user can create a document on ${m.fullPath} in another user's name, because the rule never ties the new document to \`request.auth.uid\`.${via(forgeable)}`,
          recommendation: `Require \`${ownership.check}\` when creating documents.`,
          line: allow.line,
          matchPath: m.fullPath,
          snippet: allow.snippet,
        });
      }

      // FS-RULE-013: Broad allow write instead of granular create/update/delete
      if (allow.operations.includes('write') && !unconditional) {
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
    if (createExpanded && updateExpanded) {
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

  const matchLineOf = new Map(parsed.matches.flatMap((m) => m.allows.map((a) => [a.line, m.line])));
  const isSuppressed = ({ ruleId, line = 0 }: AuditFinding): boolean =>
    [line, matchLineOf.get(line) ?? line].some((l) => parsed.suppressions.get(l)?.has(ruleId));

  const sorted = sortFindings(findings.filter((finding) => !isSuppressed(finding)));
  return {
    target: 'rules',
    filePath,
    summary: summarizeFindings(sorted, parsed.hasFirestoreService && parsed.allBlocksClosed),
    findings: sorted,
  };
}
