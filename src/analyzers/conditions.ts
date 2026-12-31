/**
 * Reads the condition of an `allow` statement: expands helper functions, then
 * splits the result into the separate ways it can be satisfied.
 *
 * Browser-safe: no `node:*` imports.
 */

export interface RulesFunction {
  params: string[];
  /** `let` bindings in source order. */
  lets: Array<{ name: string; value: string }>;
  returns: string;
  scope: FunctionScope;
}

/** Functions are visible in the block that declares them and in every block nested inside it. */
export interface FunctionScope {
  functions: Map<string, RulesFunction>;
  parent: FunctionScope | null;
}

/** Shared by every condition in one file, so hostile input cannot multiply its way to a hang. */
export interface AnalysisBudget {
  /** One unit per character expanded and per pair of ways combined. */
  remainingWork: number;
}

export interface Expansion {
  text: string;
  /** False when a helper could not be expanded in full. */
  complete: boolean;
}

/** What one way of satisfying a condition checks. A way with no flags at all is unconditional. */
export const Check = {
  /** Something about the caller's authentication. */
  AUTH: 1,
  /** Something that is not about authentication. */
  OTHER: 2,
  /** Which user is calling, proven against something the caller cannot choose. */
  IDENTITY: 4,
  /**
   * A caller cannot create a document in someone else's name: the caller is tied to the
   * new document, holds a privileged role, or the test needs a document that exists already.
   */
  OWNER_BOUND: 8,
  /** Restricts which fields may be written. */
  FIELDS: 16,
  /** Restricts the written fields to a list that has no owner field in it. */
  NO_OWNER_FIELD: 32,
  EMAIL: 64,
  EMAIL_VERIFIED: 128,
  /** Reads a field of a stored document, so the document itself decides who gets in. */
  DATA: 256,
  /**
   * Which user is calling, but proven only against the incoming document. Enough on create.
   * On update the caller can write their own ID over someone else's.
   */
  CLAIMED: 512,
} as const;

/** How many different claims on the incoming document one condition can keep apart. */
const MAX_TRACKED_CLAIMS = 3;
const CLAIM_SHIFT = 10;
const LOCK_SHIFT = CLAIM_SHIFT + MAX_TRACKED_CLAIMS;
const TRACKING = (1 << (LOCK_SHIFT + MAX_TRACKED_CLAIMS)) - (1 << CLAIM_SHIFT);

/** Flag set -> readable text of one way in that has exactly those flags. */
export type WaysIn = Map<number, string>;

export interface ConditionAnalysis {
  ways: WaysIn;
  /** False when the condition was malformed or nested too deeply to read. */
  complete: boolean;
}

/** Firestore refuses to evaluate function calls nested deeper than this. */
const MAX_CALL_DEPTH = 20;
const MAX_NESTING = 200;
const MAX_WAY_TEXT = 160;

export const DEFAULT_WORK_BUDGET = 4_000_000;

const OWNER_FIELD =
  /^(?:owner|author|creator|user|sender|customer|(?:created|posted|added|submitted|uploaded)_?by|uid)(?:_?(?:id|uid))?$/i;
const PRIVILEGED = /admin|role|moderator|staff|editor|owner|permission|manager/i;
/** Token entries every signed-in user has, so testing them does not tell one user from another. */
const COMMON_CLAIMS = new Set([
  'email_verified',
  'firebase',
  'name',
  'picture',
  'auth_time',
  'iat',
  'exp',
  'iss',
  'aud',
  'size',
  'keys',
  'values',
]);
/** A lookup of the caller's own profile. Users can usually create it themselves. */
const OWN_PROFILE =
  /^(?:get|exists)(?:After)?\(\/databases\/[^/]+\/documents\/(?:users?|(?:user_?)?(?:profile|account)s?|customers?)\/\$\(request\.auth\.uid\)\)(?:\.data)?$/i;
/** Claims every user of some sign-in method has. Only their value tells one user from another. */
const PERSONAL_CLAIMS = new Set(['email', 'phone_number', 'sub', 'user_id']);

export function isOwnerField(name: string): boolean {
  return OWNER_FIELD.test(name);
}

type TokenKind = 'space' | 'string' | 'word' | 'path' | 'op';

interface Token {
  kind: TokenKind;
  text: string;
}

const OPEN_TO_CLOSE: Record<string, string> = { '(': ')', '$(': ')', '[': ']', '{': '}' };

/**
 * Splits an expression into tokens. Joining the token texts gives the source back.
 * Path literals (`/users/$(uid)`) keep their fixed segments as `path` tokens, so a
 * parameter named `users` never rewrites the path segment `users`.
 */
function tokenize(expr: string): Token[] {
  const tokens: Token[] = [];
  const openers: string[] = [];
  let previous: Token | undefined;
  let i = 0;

  const push = (kind: TokenKind, text: string): void => {
    const token = { kind, text };
    tokens.push(token);
    if (kind !== 'space') previous = token;
    i += text.length;
  };

  const readPath = (): void => {
    let end = i;
    while (end < expr.length && !/[\s,()[\]{}|&;]/.test(expr[end]!)) {
      if (expr[end] === '$' && expr[end + 1] === '(') break;
      end += 1;
    }
    if (end > i) push('path', expr.slice(i, end));
    if (expr[i] === '$' && expr[i + 1] === '(') {
      openers.push('$(');
      push('op', '$(');
    }
  };

  while (i < expr.length) {
    const ch = expr[i]!;

    if (/\s/.test(ch)) {
      let end = i + 1;
      while (end < expr.length && /\s/.test(expr[end]!)) end += 1;
      push('space', expr.slice(i, end));
    } else if (ch === "'" || ch === '"') {
      push('string', expr.slice(i, skipString(expr, i)));
    } else if (/[A-Za-z0-9_]/.test(ch)) {
      let end = i + 1;
      while (end < expr.length && /[A-Za-z0-9_]/.test(expr[end]!)) end += 1;
      push('word', expr.slice(i, end));
    } else if (ch === '/' && startsOperand(previous)) {
      readPath();
    } else {
      const pair = expr.slice(i, i + 2);
      const text = ['||', '&&', '==', '!=', '<=', '>=', '$('].includes(pair) ? pair : ch;
      if (OPEN_TO_CLOSE[text]) openers.push(text);
      push('op', text);
      if (text === ')' || text === ']' || text === '}') {
        const closedPathVariable = openers.pop() === '$(';
        if (closedPathVariable) readPath();
      }
    }
  }

  return tokens;
}

function startsOperand(previous: Token | undefined): boolean {
  if (!previous) return true;
  if (previous.kind === 'op') return previous.text !== ')' && previous.text !== ']' && previous.text !== '}';
  return previous.kind === 'word' && (previous.text === 'in' || previous.text === 'return');
}

/** Index just past the string literal that opens at `start`. */
export function skipString(source: string, start: number): number {
  const quote = source[start];
  let i = start + 1;
  while (i < source.length) {
    if (source[i] === '\\') i += 2;
    else if (source[i] === quote) return i + 1;
    else i += 1;
  }
  return source.length;
}

/** For each opening bracket token, the index of its partner. Missing when unbalanced. */
function matchBrackets(tokens: Token[]): Map<number, number> {
  const pairs = new Map<number, number>();
  const stack: number[] = [];
  tokens.forEach((token, index) => {
    if (token.kind !== 'op') return;
    if (OPEN_TO_CLOSE[token.text]) {
      stack.push(index);
    } else if (token.text === ')' || token.text === ']' || token.text === '}') {
      const open = stack.pop();
      if (open !== undefined && OPEN_TO_CLOSE[tokens[open]!.text] === token.text) pairs.set(open, index);
    }
  });
  return pairs;
}

function textOf(tokens: Token[], from: number, to: number): string {
  let text = '';
  for (let i = from; i < to; i += 1) text += tokens[i]!.text;
  return text;
}

function skipSpaces(tokens: Token[], from: number): number {
  let i = from;
  while (tokens[i]?.kind === 'space') i += 1;
  return i;
}

function findFunction(scope: FunctionScope | null, name: string): RulesFunction | undefined {
  for (let s = scope; s; s = s.parent) {
    const fn = s.functions.get(name);
    if (fn) return fn;
  }
  return undefined;
}

/** Splits a function body into its `let` bindings and its returned expression. */
export function parseFunctionBody(body: string): Pick<RulesFunction, 'lets' | 'returns'> {
  const lets: RulesFunction['lets'] = [];
  let returns = '';
  for (const statement of splitStatements(body)) {
    const letMatch = /^let\s+([A-Za-z_]\w*)\s*=\s*([\s\S]+)$/.exec(statement);
    if (letMatch) {
      lets.push({ name: letMatch[1]!, value: letMatch[2]! });
      continue;
    }
    const returnMatch = /^return\b\s*([\s\S]+)$/.exec(statement);
    if (returnMatch) returns = returnMatch[1]!;
  }
  return { lets, returns: returns || body };
}

function splitStatements(body: string): string[] {
  const statements: string[] = [];
  let start = 0;
  let i = 0;
  while (i < body.length) {
    if (body[i] === "'" || body[i] === '"') {
      i = skipString(body, i);
      continue;
    }
    if (body[i] === ';') {
      statements.push(body.slice(start, i).trim());
      start = i + 1;
    }
    i += 1;
  }
  statements.push(body.slice(start).trim());
  return statements.filter(Boolean);
}

/** Replaces every helper call with the helper's body, using the arguments of that call. */
export function expandCondition(expr: string, scope: FunctionScope, budget: AnalysisBudget): Expansion {
  let complete = true;

  const expand = (
    source: string,
    fromScope: FunctionScope,
    variables: ReadonlyMap<string, string>,
    depth: number,
  ): string => {
    budget.remainingWork -= source.length;
    if (depth > MAX_CALL_DEPTH || budget.remainingWork < 0) {
      complete = false;
      return source;
    }

    const tokens = tokenize(source);
    const brackets = matchBrackets(tokens);
    let out = '';
    let memberAccess = false;

    for (let i = 0; i < tokens.length; i += 1) {
      if (budget.remainingWork < 0) {
        complete = false;
        return out + textOf(tokens, i, tokens.length);
      }
      const token = tokens[i]!;
      const isName = token.kind === 'word' && !memberAccess;
      if (token.kind !== 'space') memberAccess = token.kind === 'op' && token.text === '.';

      if (isName) {
        const open = skipSpaces(tokens, i + 1);
        const isCall = tokens[open]?.kind === 'op' && tokens[open]!.text === '(';
        const fn = isCall ? findFunction(fromScope, token.text) : undefined;
        const close = brackets.get(open);
        if (fn && close !== undefined) {
          const args = splitOn(tokens, brackets, open + 1, close, ',').map(([a, b]) =>
            expand(textOf(tokens, a, b).trim(), fromScope, variables, depth),
          );
          out += callFunction(fn, args, depth + 1);
          i = close;
          continue;
        }
        const value = isCall ? undefined : variables.get(token.text);
        if (value !== undefined) {
          budget.remainingWork -= value.length;
          out += asOperand(value);
          continue;
        }
      }
      out += token.text;
    }
    return out;
  };

  const callFunction = (fn: RulesFunction, args: string[], depth: number): string => {
    const variables = new Map<string, string>();
    fn.params.forEach((param, index) => {
      const arg = args[index];
      if (arg !== undefined) variables.set(param, arg);
    });
    for (const binding of fn.lets) {
      variables.set(binding.name, expand(binding.value, fn.scope, variables, depth));
    }
    return asOperand(expand(fn.returns, fn.scope, variables, depth));
  };

  return { text: expand(expr, scope, new Map(), 0).trim(), complete };
}

/** Splits a range on an operator that is not inside brackets. */
function splitOn(
  tokens: Token[],
  brackets: Map<number, number>,
  from: number,
  to: number,
  operator: string,
): Array<[number, number]> {
  const parts: Array<[number, number]> = [];
  let start = from;
  for (let i = from; i < to; i += 1) {
    const close = brackets.get(i);
    if (close !== undefined) {
      i = close;
    } else if (tokens[i]!.kind === 'op' && tokens[i]!.text === operator) {
      parts.push([start, i]);
      start = i + 1;
    }
  }
  parts.push([start, to]);
  return parts;
}

/** Parenthesizes anything that could change meaning when dropped into a larger expression. */
function asOperand(value: string): string {
  const text = value.trim();
  return /^[\w.]+$/.test(text) || LITERAL.test(text) ? text : `(${text})`;
}

type Condition =
  | { kind: 'constant'; value: boolean }
  | { kind: 'test'; text: string; compares: boolean }
  | { kind: 'not'; of: Condition }
  | { kind: 'and' | 'or'; of: Condition[]; whenTrue?: WaysIn; whenFalse?: WaysIn };

interface Reading {
  budget: AnalysisBudget;
  /** Fields of the incoming document that a test holds against the caller, one entry per kind of test. */
  claims: string[][];
}

/**
 * Works out every way the condition can be satisfied, as the set of checks each way makes.
 * Ways with the same checks are merged, so the result stays small however many `||`
 * and `&&` the condition combines.
 */
export function analyzeCondition(
  expr: string,
  budget: AnalysisBudget = { remainingWork: DEFAULT_WORK_BUDGET },
): ConditionAnalysis {
  const reading: Reading = { budget, claims: [] };
  const tokens = tokenize(expr);
  const brackets = matchBrackets(tokens);
  const bracketCount = tokens.filter((t) => t.kind === 'op' && /^(?:\$?\(|[)[\]{}])$/.test(t.text)).length;
  let complete = bracketCount === brackets.size * 2;

  const isOp = (index: number, text: string): boolean =>
    tokens[index]?.kind === 'op' && tokens[index]!.text === text;

  /** Finds the `?` and matching `:` of a conditional expression, if this range is one. */
  const findTernary = (from: number, to: number): [number, number] | undefined => {
    let question = -1;
    let depth = 0;
    for (let i = from; i < to; i += 1) {
      const close = brackets.get(i);
      if (close !== undefined) i = close;
      else if (isOp(i, '?')) {
        if (question === -1) question = i;
        depth += 1;
      } else if (question !== -1 && isOp(i, ':')) {
        depth -= 1;
        if (depth === 0) return [question, i];
      }
    }
    return undefined;
  };

  const parse = (start: number, end: number, nesting: number): Condition => {
    let from = start;
    let to = end;
    for (;;) {
      from = skipSpaces(tokens, from);
      while (to > from && tokens[to - 1]!.kind === 'space') to -= 1;
      if (!(isOp(from, '(') && brackets.get(from) === to - 1)) break;
      from += 1;
      to -= 1;
    }

    if (from >= to || nesting > MAX_NESTING) {
      complete = false;
      return { kind: 'test', text: from >= to ? '' : textOf(tokens, from, to), compares: false };
    }

    const ternary = findTernary(from, to);
    if (ternary) {
      const [question, colon] = ternary;
      const condition = parse(from, question, nesting + 1);
      return {
        kind: 'or',
        of: [
          { kind: 'and', of: [condition, parse(question + 1, colon, nesting + 1)] },
          { kind: 'and', of: [{ kind: 'not', of: condition }, parse(colon + 1, to, nesting + 1)] },
        ],
      };
    }

    for (const [operator, kind] of [
      ['||', 'or'],
      ['&&', 'and'],
    ] as const) {
      const parts = splitOn(tokens, brackets, from, to, operator);
      if (parts.length > 1) {
        return { kind, of: parts.map(([a, b]) => parse(a, b, nesting + 1)) };
      }
    }

    // `(a || b) == true` hides a disjunction, and `(a != null) == true` a comparison.
    for (const operator of ['==', '!='] as const) {
      const sides = splitOn(tokens, brackets, from, to, operator);
      if (sides.length !== 2) continue;
      for (const [side, other] of [sides, [...sides].reverse()] as Array<Array<[number, number]>>) {
        const literal = textOf(tokens, other![0], other![1]).trim();
        if (literal !== 'true' && literal !== 'false') continue;
        const inner = parse(side![0], side![1], nesting + 1);
        if (inner.kind === 'test' && !inner.compares) continue;
        const sameSense = (literal === 'true') === (operator === '==');
        return sameSense ? inner : { kind: 'not', of: inner };
      }
    }

    if (isOp(from, '!') && !hasComparison(from + 1, to)) {
      return { kind: 'not', of: parse(from + 1, to, nesting + 1) };
    }

    for (const operator of ['==', '!=', '<', '>', '<=', '>=']) {
      const sides = splitOn(tokens, brackets, from, to, operator);
      if (sides.length !== 2) continue;
      const [left, right] = sides.map(([a, b]) => withoutParentheses(textOf(tokens, a, b)));
      const value = compareLiterals(left!, operator, right!);
      if (value !== undefined) return { kind: 'constant', value };
    }

    const text = textOf(tokens, from, to).replace(/\s+/g, ' ');
    if (text === 'true' || text === 'false') return { kind: 'constant', value: text === 'true' };
    const fields = claimedFields(text);
    if (fields.length > 0 && claimIndex(reading, fields) === -1 && reading.claims.length < MAX_TRACKED_CLAIMS) {
      reading.claims.push(fields);
    }
    return { kind: 'test', text, compares: hasComparison(from, to) };
  };

  const hasComparison = (from: number, to: number): boolean => {
    for (let i = from; i < to; i += 1) {
      const close = brackets.get(i);
      if (close !== undefined) i = close;
      else if (tokens[i]!.kind === 'op' && ['==', '!=', '<', '>', '<=', '>='].includes(tokens[i]!.text)) return true;
      else if (tokens[i]!.kind === 'word' && ['in', 'is'].includes(tokens[i]!.text)) return true;
    }
    return false;
  };

  const root = parse(0, tokens.length, 0);
  const ways = waysIn(root, true, reading);
  return { ways, complete: complete && budget.remainingWork >= 0 };
}

function waysIn(node: Condition, wanted: boolean, reading: Reading): WaysIn {
  switch (node.kind) {
    case 'constant':
      return node.value === wanted ? new Map([[0, '']]) : new Map();
    case 'test':
      return new Map([[checksOf(node.text, wanted, reading), wanted ? node.text : `!(${node.text})`]]);
    case 'not':
      return waysIn(node.of, !wanted, reading);
    default: {
      const key = wanted ? 'whenTrue' : 'whenFalse';
      const known = node[key];
      if (known) return known;
      const parts = node.of.map((child) => waysIn(child, wanted, reading));
      // By De Morgan, a negated `&&` is satisfied like an `||`, and the reverse.
      const result = (node.kind === 'or') === wanted ? eitherOf(parts) : allOf(parts, reading.budget);
      node[key] = result;
      return result;
    }
  }
}

function eitherOf(parts: WaysIn[]): WaysIn {
  const result: WaysIn = new Map();
  for (const part of parts) {
    for (const [checks, text] of part) keepShortest(result, checks, text);
  }
  return result;
}

function allOf(parts: WaysIn[], budget: AnalysisBudget): WaysIn {
  let result: WaysIn = new Map([[0, '']]);
  for (const part of parts) {
    budget.remainingWork -= result.size * part.size;
    if (budget.remainingWork < 0) return result;
    const next: WaysIn = new Map();
    for (const [leftChecks, leftText] of result) {
      for (const [rightChecks, rightText] of part) {
        const checks = settleClaims(leftChecks | rightChecks);
        const existing = next.get(checks);
        if (existing !== undefined && existing.length <= leftText.length) continue;
        keepShortest(next, checks, joinText(leftText, rightText));
      }
    }
    result = next;
  }
  return result;
}

/** A claim on a field that this same way keeps from changing is as good as reading the stored field. */
function settleClaims(checks: number): number {
  const locked = (checks >> CLAIM_SHIFT) & (checks >> LOCK_SHIFT) & ((1 << MAX_TRACKED_CLAIMS) - 1);
  if (!locked && !(checks & Check.IDENTITY)) return checks;
  return (checks | Check.IDENTITY) & ~(Check.CLAIMED | TRACKING);
}

function keepShortest(ways: WaysIn, checks: number, text: string): void {
  const existing = ways.get(checks);
  if (existing === undefined || text.length < existing.length) ways.set(checks, text);
}

function joinText(left: string, right: string): string {
  if (!left || !right) return left || right;
  if (left.endsWith('…')) return left;
  const joined = `${left} && ${right}`;
  return joined.length > MAX_WAY_TEXT ? `${joined.slice(0, MAX_WAY_TEXT)}…` : joined;
}

const LITERAL = /^(?:-?\d{1,15}(?:\.\d{1,15})?|'[^'\\]*'|"[^"\\]*"|null)$/;

/** The outcome of comparing two values written out in the rules, or undefined when it is not certain. */
function compareLiterals(left: string, operator: string, right: string): boolean | undefined {
  if (!LITERAL.test(left) || !LITERAL.test(right)) return undefined;
  const [a, b] = [left, right].map((text) => (/^['"]/.test(text) ? text.slice(1, -1) : text === 'null' ? null : Number(text)));
  if (operator === '==') return a === b;
  if (operator === '!=') return a !== b;
  if (typeof a !== 'number' || typeof b !== 'number') return undefined;
  if (operator === '<') return a < b;
  if (operator === '>') return a > b;
  return operator === '<=' ? a <= b : a >= b;
}

// These two match any spelling, such as `request['auth']` or `(request.resource).data`. Missing one
// would mistake what the caller sends for something to check the caller against.
const MENTIONS_CALLER = /\brequest\W+auth\b/;
const READS_STORED = /(?<![\w.])resource\.data\b/;
/** `getAfter()` sees the database as this very request would leave it. */
const READS_INCOMING = /\brequest\W+resource\b|\b(?:get|exists)After\s*\(/;
const LISTS_UID = /^\[\s*request\.auth\.uid\s*\]$/;

const FALLBACK = `(?:null|true|false|-?\\d+|'[^']*'|"[^"]*"|\\[\\]|\\{\\})`;
const GET_FIELD = new RegExp(`\\.(data|token)\\.get\\(\\s*(['"])([A-Za-z_]\\w*)\\2\\s*,\\s*${FALLBACK}\\s*\\)`, 'g');
const GET_BY_UID = new RegExp(`\\.get\\(\\s*request\\.auth\\.uid\\s*,\\s*${FALLBACK}\\s*\\)`, 'g');

/** Writes field access one way, so `data['uid']` and `data.get('uid', null)` read like `data.uid`. */
function normalize(source: string): string {
  return source
    .replace(/\s*\.\s*/g, '.')
    .replace(GET_FIELD, '.$1.$3')
    .replace(GET_BY_UID, '[request.auth.uid]')
    .replace(/\.auth\[\s*(['"])(\w+)\1\s*\]/g, '.auth.$2')
    .replace(/\.(data|token)\[\s*(['"])([A-Za-z_]\w*)\2\s*\]/g, '.$1.$3');
}

/** Firestore allows at most 20 lookups in one request. */
export const MAX_LOOKUPS = 25;

/**
 * Distinct document lookups, up to MAX_LOOKUPS. Firestore bills repeated reads of one document
 * once per request.
 */
export function findLookups(expr: string): string[] {
  const lookups = new Set<string>();
  for (const call of expr.matchAll(/(?<![\w.])(?:get|exists|getAfter|existsAfter)\s*\(/g)) {
    if (lookups.size === MAX_LOOKUPS) break;
    let depth = 0;
    let end = call.index;
    do {
      if (expr[end] === '(') depth += 1;
      else if (expr[end] === ')') depth -= 1;
      end += 1;
    } while (end < expr.length && (depth > 0 || end < call.index + call[0].length));
    lookups.add(expr.slice(call.index, end).replace(/\s+/g, ''));
  }
  return [...lookups];
}

/** Whether the fallback in `.get(key, fallback)` satisfies the test, which lets in callers without an entry. */
function passesOnFallback(source: string): boolean {
  const { subject, left, right, operator } = readTest(source);
  const fallback = (side: string): string => /\.\s*get\s*\([^()]*,\s*([^(),]+?)\s*\)$/.exec(side)?.[1] ?? side;
  if (left === undefined || right === undefined) return operator === undefined && fallback(subject) === 'true';
  if (operator === 'in') return fallback(left) !== left && right.includes(fallback(left));
  return compareLiterals(fallback(left), operator!, fallback(right)) === true;
}

/** Fields of the incoming document that a test about the caller reads. */
function claimedFields(source: string): string[] {
  const text = normalize(source);
  if (!MENTIONS_CALLER.test(text)) return [];
  const fields = [...text.matchAll(/\brequest\.resource\.data\.(\w+)/g)].map((match) => match[1]!);
  return [...new Set(fields)].sort();
}

function claimIndex(reading: Reading, fields: string[]): number {
  return reading.claims.findIndex((claim) => claim.join() === fields.join());
}

/** The strings in a list literal, or undefined when the list is not written out in the rules. */
function listedNames(source: string): string[] | undefined {
  const names: string[] = [];
  const rest = source.replace(/'([^']*)'|"([^"]*)"/g, (_, single?: string, double?: string) => {
    names.push(single ?? double ?? '');
    return '';
  });
  return /^[\s()[\],]*$/.test(rest.replace(/\.(?:concat|toSet)\b/g, '')) ? names : undefined;
}

/** Whether this test rules out that the write replaces someone's value of a field with another one. */
function keepsField(test: Test, holds: boolean, field: string): boolean {
  const { subject, left, right, operator } = test;
  const stored = `resource.data.${field}`;
  // There is no document yet, or it has no value here.
  if (operator === 'exists') return !holds && (subject === 'resource' || subject === stored);
  if (operator === '==') {
    const sides = [left, right];
    const creates = sides.includes('request.method') && /^['"]create['"]$/.test(left === 'request.method' ? right! : left!);
    return holds && (creates || (sides.includes(stored) && sides.includes(`request.${stored}`)));
  }
  const affected = /^(?:request\.)?resource\.data\.diff(?:request\.)?resource\.data\.affectedKeys(?:\.(hasOnly|hasAny))?(.*)$/;
  const [, call, list] = affected.exec((operator === 'in' ? right! : subject).replace(/[()\s]/g, '')) ?? [];
  if (list === undefined || !READS_STORED.test(subject) || !READS_INCOMING.test(subject)) return false;
  const names = listedNames(operator === 'in' ? left! : list);
  if (!names) return false;
  if (call === 'hasOnly') return holds && !names.includes(field);
  return (call === 'hasAny' || operator === 'in') && !holds && names.includes(field);
}

/** Classifies a single test, such as `request.auth.uid == userId`. */
function checksOf(source: string, wanted: boolean, reading: Reading): number {
  const text = normalize(source);
  const aboutCaller = MENTIONS_CALLER.test(text);
  const test = readTest(text);
  // Being on a list lets someone in. Not being on one (`!=`, `== false`, `!`) lets in everyone else.
  const holds = wanted !== test.negated;
  let checks: number = aboutCaller ? Check.AUTH : Check.OTHER;

  if (/\bhasOnly\s*\(/.test(text) || /\.diff\s*\(/.test(text)) checks |= Check.FIELDS;
  if (/\brequest\.auth\.token\.email\b/.test(text)) checks |= Check.EMAIL;
  if (/\brequest\.auth\.token\.email_verified\b/.test(text)) checks |= Check.EMAIL_VERIFIED;

  // `resource` is null on create, so a test that reads it can never pass there.
  if (READS_STORED.test(text)) checks |= Check.OWNER_BOUND;

  const allowedKeys = /^request\.resource\.data\.keys\(\)\.hasOnly\(([\s\S]*)\)$/.exec(test.subject);
  const names = allowedKeys && holds ? listedNames(allowedKeys[1]!) : undefined;
  if (names && !names.some(isOwnerField)) checks |= Check.NO_OWNER_FIELD;

  reading.claims.forEach((fields, index) => {
    if (fields.every((field) => keepsField(test, holds, field))) checks |= 1 << (LOCK_SHIFT + index);
  });

  if (!aboutCaller) return dependsOnStoredData(test, holds) ? checks | Check.DATA : checks;
  if (!holds || passesOnFallback(source)) return checks;

  const { proofs, tiesNewDocument } = identify(text, test);
  if (tiesNewDocument) checks |= Check.OWNER_BOUND;
  if (proofs.some((parts) => !restsOnIncoming(parts))) return checks | Check.IDENTITY;
  if (proofs.length === 0) return checks;
  const claim = claimIndex(reading, claimedFields(text));
  return checks | Check.CLAIMED | (claim === -1 ? 0 : 1 << (CLAIM_SHIFT + claim));
}

/** Whether the stored documents decide the outcome. A test that any document passes does not count. */
function dependsOnStoredData({ subject, left, right, operator }: Test, holds: boolean): boolean {
  if (operator === 'exists') return subject === 'resource' && !holds;
  if (operator === 'is' || (left !== undefined && left === right) || /\.size\(\)/.test(subject)) return false;
  return /(?<![\w.])resource\.data\.(?!(?:keys|values|diff)\b)\w/.test(subject) || findLookups(subject).length > 0;
}

/**
 * Finds what ties the caller to something in this test. Each proof lists the text it rests on,
 * most telling part first. No proof means that every signed-in user could pass.
 */
function identify(text: string, test: Test): { proofs: string[][]; tiesNewDocument: boolean } {
  const { subject, left, right, operator } = test;
  if (operator === 'is') return { proofs: [], tiesNewDocument: false };

  // Comparing the caller with the caller, as in `isOwner(request.auth.uid)`, proves nothing.
  const isIndependent = (side: string): boolean => !MENTIONS_CALLER.test(side) && !/^(?:''|"")$/.test(side);
  const equals: string[] = [];
  const contains: string[] = [];
  // That the profile exists proves nothing. What it says, such as a role, does.
  const looksUp: string[][] = OWN_PROFILE.test(subject.replace(/\s+/g, ''))
    ? []
    : findLookups(text)
        .filter((lookup) => /\$\([^$]*\brequest\.auth\./.test(lookup))
        .map((lookup) => [lookup, text]);

  const indexed = /^([\s\S]*[\w)\]])\[\s*request\.auth\.uid\s*\]/.exec(text)?.[1];
  if (indexed && isIndependent(indexed)) looksUp.push([indexed, text]);

  if (left !== undefined && right !== undefined) {
    if (operator === '==' && holdsUid(left)) equals.push(right);
    if (operator === '==' && holdsUid(right)) equals.push(left);
    if (operator === 'in' && holdsUid(left)) contains.push(right);
    if (operator === 'in' && LISTS_UID.test(right)) equals.push(left);
  } else if (operator === undefined) {
    const [, receiver, method, argument] = /^([\s\S]*)\.(matches|hasAny|hasAll|hasOnly)\(([\s\S]*)\)$/.exec(subject) ?? [];
    if (method === 'matches') {
      // A pattern with alternatives, such as `uid + '|.*'`, may match without the ID.
      if (holdsUid(argument!) && !argument!.includes('|')) equals.push(receiver!);
    } else if (method) {
      if (LISTS_UID.test(withoutParentheses(argument!))) contains.push(receiver!);
      if (LISTS_UID.test(withoutParentheses(receiver!))) contains.push(argument!);
    }
  }

  const same = equals.filter(isIndependent);
  const listed = contains.filter(isIndependent);
  const claimed = testsClaim(text, test, isIndependent) ? [[text]] : [];
  const members = [...listed.map((side) => [side]), ...looksUp];

  const incoming = /\brequest\.resource\.data\b/.test(text);
  const fixedList = operator === 'in' && listed.some((side) => side.startsWith('['));
  const privileged = PRIVILEGED.test(text.replace(/\brequest\.auth\b/g, ''));
  return {
    proofs: [...same.map((side) => [side]), ...members, ...claimed],
    tiesNewDocument:
      same.length > 0 || claimed.length > 0 || (members.length > 0 && (incoming || fixedList || privileged)),
  };
}

/** Whether the test depends on a token claim that tells this user from other signed-in users. */
function testsClaim(text: string, test: Test, isIndependent: (side: string) => boolean): boolean {
  const { left, right, operator } = test;
  if (operator === 'exists') return false;
  if (left !== undefined && !isIndependent(left) && !isIndependent(right!)) return false;

  const names = [...text.matchAll(/\brequest\.auth\.token\.(\w+)/g)].map((match) => match[1]!);
  const isCustom = (name: string): boolean => !COMMON_CLAIMS.has(name) && !PERSONAL_CLAIMS.has(name);
  if (names.some(isCustom) || /\brequest\.auth\.token(?:\[|\.firebase\.tenant\b)/.test(text)) return true;

  // `'admin' in request.auth.token`
  if (/\brequest\.auth\.token(?:\.keys\(\)|\)*$)/.test(text)) {
    return [...text.matchAll(/'(\w+)'|"(\w+)"/g)].some((match) => isCustom(match[1] ?? match[2]!));
  }

  // A pattern without fixed letters, such as `.*` or `[^@]+@[^@]+`, matches everyone's value.
  const pattern = /\.matches\(\s*(?:'([^']*)'|"([^"]*)")/.exec(text);
  const fixedPart = (pattern?.[1] ?? pattern?.[2])?.replace(/\\+\w|\[[^\]]*\]|\{[^}]*\}/g, '');
  const matchesPattern = /\.matches\(/.test(text) && (fixedPart === undefined || /\w/.test(fixedPart));
  const comparesValue = operator === '==' || operator === 'in' || matchesPattern;
  return comparesValue && !/\.size\(\)/.test(text) && names.some((name) => PERSONAL_CLAIMS.has(name));
}

/** Whether a proof falls back on the incoming document, which the caller writes. */
function restsOnIncoming(parts: string[]): boolean {
  const isFixed = (part: string): boolean =>
    READS_STORED.test(part) ||
    findLookups(part).some((lookup) => looksUpPath(lookup) && !READS_INCOMING.test(lookup));
  const deciding = parts.find((part) => READS_INCOMING.test(part) || isFixed(part));
  return deciding !== undefined && !isFixed(deciding);
}

/** Whether a lookup picks its document by a wildcard of the match path. */
function looksUpPath(lookup: string): boolean {
  const documents = lookup.indexOf('/documents/');
  return documents !== -1 && /\$\(\w+\)/.test(lookup.slice(documents));
}

/** `request.auth.uid`, also when joined to other text or used as a segment of a document path. */
function holdsUid(side: string): boolean {
  if (side.startsWith('/')) return /\$\(request\.auth\.uid\)/.test(side);
  const tokens = tokenize(side);
  return splitOn(tokens, matchBrackets(tokens), 0, tokens.length, '+').some(([from, to]) =>
    /^(?:request\.auth\.uid|string\(request\.auth\.uid\))$/.test(withoutParentheses(textOf(tokens, from, to))),
  );
}

interface Test {
  /** The test without its comparison to `true`, `false`, or `null`. */
  subject: string;
  left?: string;
  right?: string;
  /** `exists` is a comparison to `null`. Undefined for a plain call or value. */
  operator?: string;
  /** The test holds when the comparison it is written as fails, as in `!=` and `== false`. */
  negated: boolean;
}

function readTest(text: string): Test {
  const tokens = tokenize(text);
  const brackets = matchBrackets(tokens);
  // `in` and `is` bind tighter than `==`.
  for (const operators of [
    ['==', '!='],
    ['<', '>', '<=', '>=', 'in', 'is'],
  ]) {
    for (let i = 0; i < tokens.length; i += 1) {
      const close = brackets.get(i);
      if (close !== undefined) {
        i = close;
        continue;
      }
      const { kind, text: operator } = tokens[i]!;
      if ((kind !== 'op' && kind !== 'word') || !operators.includes(operator)) continue;

      const left = withoutParentheses(textOf(tokens, 0, i));
      const right = withoutParentheses(textOf(tokens, i + 1, tokens.length));
      const equality = operators.includes('==');
      const constant = equality ? [right, left].find((side) => /^(?:true|false|null)$/.test(side)) : undefined;
      const negated = operator === '!=';
      if (constant === undefined) {
        return { subject: text, left, right, operator: equality ? '==' : operator, negated };
      }
      const subject = constant === right ? left : right;
      if (constant === 'null') return { subject, operator: 'exists', negated: !negated };
      return { subject, negated: negated !== (constant === 'false') };
    }
  }
  return { subject: withoutParentheses(text), negated: false };
}

function withoutParentheses(source: string): string {
  const tokens = tokenize(source);
  const brackets = matchBrackets(tokens);
  let from = 0;
  let to = tokens.length;
  for (;;) {
    from = skipSpaces(tokens, from);
    while (to > from && tokens[to - 1]!.kind === 'space') to -= 1;
    if (!(tokens[from]?.text === '(' && brackets.get(from) === to - 1)) break;
    from += 1;
    to -= 1;
  }
  return textOf(tokens, from, to);
}
