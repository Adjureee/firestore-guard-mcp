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
  remainingChars: number;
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
  /** Which user is calling: ownership, membership, role, or claim. */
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
} as const;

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

export const DEFAULT_BUDGET_CHARS = 4_000_000;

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
]);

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
    budget.remainingChars -= source.length;
    if (depth > MAX_CALL_DEPTH || budget.remainingChars < 0) {
      complete = false;
      return source;
    }

    const tokens = tokenize(source);
    const brackets = matchBrackets(tokens);
    let out = '';
    let memberAccess = false;

    for (let i = 0; i < tokens.length; i += 1) {
      if (budget.remainingChars < 0) {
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
          const args = splitArguments(tokens, brackets, open + 1, close).map((arg) =>
            expand(arg, fromScope, variables, depth),
          );
          out += callFunction(fn, args, depth + 1);
          i = close;
          continue;
        }
        const value = isCall ? undefined : variables.get(token.text);
        if (value !== undefined) {
          budget.remainingChars -= value.length;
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

function splitArguments(
  tokens: Token[],
  brackets: Map<number, number>,
  from: number,
  to: number,
): string[] {
  const args: string[] = [];
  let start = from;
  for (let i = from; i < to; i += 1) {
    const close = brackets.get(i);
    if (close !== undefined) {
      i = close;
    } else if (tokens[i]!.kind === 'op' && tokens[i]!.text === ',') {
      args.push(textOf(tokens, start, i).trim());
      start = i + 1;
    }
  }
  args.push(textOf(tokens, start, to).trim());
  return args;
}

/** Parenthesizes anything that could change meaning when dropped into a larger expression. */
function asOperand(value: string): string {
  const text = value.trim();
  return /^[\w.]+$/.test(text) ? text : `(${text})`;
}

type Condition =
  | { kind: 'constant'; value: boolean }
  | { kind: 'test'; text: string }
  | { kind: 'not'; of: Condition }
  | { kind: 'and' | 'or'; of: Condition[]; whenTrue?: WaysIn; whenFalse?: WaysIn };

/**
 * Works out every way the condition can be satisfied, as the set of checks each way makes.
 * Ways with the same checks are merged, so the result stays small however many `||`
 * and `&&` the condition combines.
 */
export function analyzeCondition(expr: string): ConditionAnalysis {
  const tokens = tokenize(expr);
  const brackets = matchBrackets(tokens);
  const bracketCount = tokens.filter((t) => t.kind === 'op' && /^(?:\$?\(|[)[\]{}])$/.test(t.text)).length;
  let complete = bracketCount === brackets.size * 2;

  const isOp = (index: number, text: string): boolean =>
    tokens[index]?.kind === 'op' && tokens[index]!.text === text;

  /** Splits on an operator that is not inside brackets. */
  const splitOn = (from: number, to: number, operator: string): Array<[number, number]> => {
    const parts: Array<[number, number]> = [];
    let start = from;
    for (let i = from; i < to; i += 1) {
      const close = brackets.get(i);
      if (close !== undefined) i = close;
      else if (isOp(i, operator)) {
        parts.push([start, i]);
        start = i + 1;
      }
    }
    parts.push([start, to]);
    return parts;
  };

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
      return { kind: 'test', text: from >= to ? '' : textOf(tokens, from, to) };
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
      const parts = splitOn(from, to, operator);
      if (parts.length > 1) {
        return { kind, of: parts.map(([a, b]) => parse(a, b, nesting + 1)) };
      }
    }

    // `(a || b) == true` hides a disjunction inside a comparison.
    for (const operator of ['==', '!='] as const) {
      const sides = splitOn(from, to, operator);
      if (sides.length !== 2) continue;
      const [first, second] = sides.map(([a, b]) => textOf(tokens, a, b).trim());
      if (first === second && LITERAL.test(first!)) {
        return { kind: 'constant', value: operator === '==' };
      }
      for (const [side, other] of [sides, [...sides].reverse()] as Array<Array<[number, number]>>) {
        const literal = textOf(tokens, other![0], other![1]).trim();
        if (literal !== 'true' && literal !== 'false') continue;
        const inner = parse(side![0], side![1], nesting + 1);
        if (inner.kind === 'test') continue;
        const sameSense = (literal === 'true') === (operator === '==');
        return sameSense ? inner : { kind: 'not', of: inner };
      }
    }

    if (isOp(from, '!') && !hasComparison(from + 1, to)) {
      return { kind: 'not', of: parse(from + 1, to, nesting + 1) };
    }

    const text = textOf(tokens, from, to).replace(/\s+/g, ' ');
    if (text === 'true' || text === 'false') return { kind: 'constant', value: text === 'true' };
    return { kind: 'test', text };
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
  return { ways: waysIn(root, true), complete };
}

function waysIn(node: Condition, wanted: boolean): WaysIn {
  switch (node.kind) {
    case 'constant':
      return node.value === wanted ? new Map([[0, '']]) : new Map();
    case 'test':
      return new Map([[checksOf(node.text, wanted), wanted ? node.text : `!(${node.text})`]]);
    case 'not':
      return waysIn(node.of, !wanted);
    default: {
      const key = wanted ? 'whenTrue' : 'whenFalse';
      const known = node[key];
      if (known) return known;
      const parts = node.of.map((child) => waysIn(child, wanted));
      // By De Morgan, a negated `&&` is satisfied like an `||`, and the reverse.
      const result = (node.kind === 'or') === wanted ? eitherOf(parts) : allOf(parts);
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

function allOf(parts: WaysIn[]): WaysIn {
  let result: WaysIn = new Map([[0, '']]);
  for (const part of parts) {
    const next: WaysIn = new Map();
    for (const [leftChecks, leftText] of result) {
      for (const [rightChecks, rightText] of part) {
        const checks = leftChecks | rightChecks;
        const existing = next.get(checks);
        if (existing !== undefined && existing.length <= leftText.length) continue;
        keepShortest(next, checks, joinText(leftText, rightText));
      }
    }
    result = next;
  }
  return result;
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

const LITERAL = /^(?:-?\d+(?:\.\d+)?|'[^'\\]*'|"[^"\\]*"|null)$/;
const UID = 'request\\.auth\\.uid';

/** Classifies a single test, such as `request.auth.uid == userId`. */
function checksOf(source: string, wanted: boolean): number {
  const text = source.replace(/\s*\.\s*/g, '.');
  const aboutAuth = /\brequest\.auth\b/.test(text);
  let checks: number = aboutAuth ? Check.AUTH : Check.OTHER;

  if (/\bhasOnly\s*\(/.test(text) || /\.diff\s*\(/.test(text)) checks |= Check.FIELDS;
  if (/\brequest\.auth\.token\.email\b/.test(text)) checks |= Check.EMAIL;
  if (/\brequest\.auth\.token\.email_verified\b/.test(text)) checks |= Check.EMAIL_VERIFIED;

  // `resource` is null on create, so a test that reads it can never pass there.
  if (/(?<![\w.])resource\.data\b/.test(text)) checks |= Check.OWNER_BOUND;

  const allowedKeys = /\brequest\.resource\.data\.keys\(\)\.hasOnly\(([\s\S]*)/.exec(text);
  if (wanted && allowedKeys) {
    const names = allowedKeys[1]!.match(/[\w.]+/g) ?? [];
    if (!names.some(isOwnerField)) checks |= Check.NO_OWNER_FIELD;
  }

  if (!aboutAuth) return checks;

  // Being on a list lets someone in. Not being on one (`!=`, `== false`, `!`) lets in everyone else.
  const { left, right, operator } = splitComparison(text);
  let affirmative = wanted;
  if (operator === '!=') affirmative = !affirmative;
  if (left === 'false' || right === 'false') affirmative = !affirmative;
  if (!affirmative || left === 'null' || right === 'null') return checks;
  // Comparing the caller with the caller, as in `isOwner(request.auth.uid)`, proves nothing.
  if (left?.startsWith('request.auth.') && right?.startsWith('request.auth.')) return checks;

  const comparesUid =
    operator !== undefined &&
    ((left === 'request.auth.uid' && !isEmptyString(right)) ||
      (right === 'request.auth.uid' && !isEmptyString(left)));
  const listsUid =
    new RegExp(`\\b${UID}\\s+in\\b`).test(text) || new RegExp(`\\[\\s*${UID}\\s*\\]`).test(text);
  const looksUpCaller = /(?<![\w.])(?:get|exists|getAfter|existsAfter)\s*\(/.test(text);
  const claims = [...text.matchAll(/\brequest\.auth\.token\.(\w+)/g)].map((match) => match[1]!);
  const testsClaim =
    /\brequest\.auth\.token(?:\s*\[|\.firebase\.tenant\b)/.test(text) || claims.some((claim) => !COMMON_CLAIMS.has(claim));

  if (comparesUid || listsUid || looksUpCaller || testsClaim) checks |= Check.IDENTITY;

  const tiedToNewDocument = /\brequest\.resource\.data\b/.test(text) && (listsUid || looksUpCaller);
  const fixedList = new RegExp(`\\b${UID}\\s+in[\\s(]*\\[`).test(text);
  const privileged = PRIVILEGED.test(text.replace(/\brequest\.auth\b/g, '')) && (listsUid || looksUpCaller);
  if (comparesUid || testsClaim || tiedToNewDocument || fixedList || privileged) checks |= Check.OWNER_BOUND;

  return checks;
}

function isEmptyString(text: string | undefined): boolean {
  return text === "''" || text === '""';
}

function splitComparison(text: string): { left?: string; right?: string; operator?: '==' | '!=' } {
  const tokens = tokenize(text);
  const brackets = matchBrackets(tokens);
  for (let i = 0; i < tokens.length; i += 1) {
    const close = brackets.get(i);
    if (close !== undefined) {
      i = close;
      continue;
    }
    const token = tokens[i]!;
    if (token.kind === 'op' && (token.text === '==' || token.text === '!=')) {
      return {
        operator: token.text,
        left: withoutParentheses(textOf(tokens, 0, i)),
        right: withoutParentheses(textOf(tokens, i + 1, tokens.length)),
      };
    }
  }
  return {};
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
