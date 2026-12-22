// Finds values that are secret because of the name next to them: `password=...`, "apiKey": "...", --token ...

const KEYWORD = '(?:password|passwd|passphrase|pwd|secret|token|api[_-]?key|(?:access|secret|private|auth|account|encryption)[_-]?key|\u043f\u0430\u0440\u043e\u043b[\u044c\u044f\u0435\u044e]|(?<=[_-])pass)';
const SUFFIX = '(?:[_-]?(?:base|hash|prod|production|dev|staging|test|live|old|new|\\d{1,3}))?';
const ASSIGNED = new RegExp(`(${KEYWORD})${SUFFIX}(?:\\\\*["'\`])?\\]?[ \\t]*(=>|:=|={1,3}|:|\\uff1a)[ \\t]*`, 'giu');
const FLAG = new RegExp(`--[\\w-]{0,40}?(${KEYWORD})[ \\t]+(?=[^\\s=-])`, 'giu');
const XML = new RegExp(`<([\\w.:-]{0,40}?${KEYWORD})>([^<>\\r\\n]{1,500})</`, 'giu');
const AUTH_HEADER = /\b(?:Bearer|Basic|Token)[ \t]+([A-Za-z0-9._~+/=-]{16,})/g;

const NOT_A_VALUE = new Set(`true false null none nil undefined string str text number bool boolean bytes object any
  required optional missing invalid expired empty unknown hidden redacted secret token password passwd passwort
  contrase\u00f1a \u043f\u0430\u0440\u043e\u043b\u044c input field varchar env vault prompt yes no`.split(/\s+/));

/** A variable, a template slot or a mask, not a real value. */
export function isTemplate(value) {
  const v = value.trim();
  return v === ''
    || /^\$(?:\w+|\{[^}]*\}|\([^)]*\)?|\{\{.*\}\})$/.test(v)
    || /^(?:\{\{.*\}\}|\{[\w.]*\}|%\w+%|%[sd]|<[^<>]*>|\[[^\]]*\]|[*\u2022.xX_-]+|\?|:\w+)$/.test(v)
    || /^(?:your|my|insert|enter)[-_ ].*(?:here|key|token|secret|password)$/i.test(v)
    || /^(?:process\.env|os\.environ|import\.meta)\b/.test(v)
    || NOT_A_VALUE.has(v.toLowerCase());
}

const TOKEN_LIKE = /token|key$/i;
const PASSWORD_LIKE = /pass|pwd|\u043f\u0430\u0440\u043e\u043b/iu;

export function* findAssignedSecrets(text) {
  const assigned = new RegExp(ASSIGNED);
  for (let m; (m = assigned.exec(text));) {
    const span = readValue(text, m);
    if (!span) continue;
    yield span;
    assigned.lastIndex = Math.max(assigned.lastIndex, span.end);
  }
  for (const m of text.matchAll(FLAG)) {
    const start = m.index + m[0].length;
    const quoted = readQuoted(text, start);
    const span = quoted ?? tokenAt(text, start);
    const value = text.slice(span.start, span.end);
    if (!isTemplate(value) && (quoted || /\d/.test(value)) && !/^[\w.]+\(/.test(value)) yield quoted ?? whole(text, span);
  }
  for (const m of text.matchAll(XML)) {
    if (isTemplate(m[2])) continue;
    const start = m.index + m[1].length + 2;
    yield { start, end: start + m[2].length };
  }
  for (const m of text.matchAll(AUTH_HEADER)) {
    if (/\d/.test(m[1])) yield { start: m.index + m[0].length - m[1].length, end: m.index + m[0].length };
  }
}

function readValue(text, match) {
  const [assignment, keyword, separator] = match;
  let start = match.index + assignment.length;
  // `password: str = "x"`: step over the type annotation.
  const annotation = separator === ':' && /^[\w<>[\].| ?]{1,40}=[ \t]*(?=["'])/.exec(text.slice(start, start + 60));
  if (annotation) start += annotation[0].length;

  const quoted = readQuoted(text, start);
  if (quoted) return acceptQuoted(text.slice(quoted.start, quoted.end), keyword) ? quoted : null;
  if (separator.startsWith('==') || separator === '=>') return null;
  return readBare(text, match, start);
}

/** Reads "...", also inside escaped JSON where the quotes themselves look like \". */
function readQuoted(text, at) {
  const open = /(?:[brfu@$]{1,2})?(\\*)(["'`])/iy;
  open.lastIndex = at;
  const m = open.exec(text);
  if (!m) return null;
  const start = at + m[0].length;
  const depth = m[1].length;
  const limit = Math.min(text.length, start + 65536);
  let slashes = 0;
  for (let i = start; i < limit; i++) {
    const ch = text[i];
    if (ch === '\n' || ch === '\r') return { start, end: i };
    if (ch === '\\') { slashes++; continue; }
    if (ch === m[2] && (depth ? slashes === depth : slashes % 2 === 0)) return { start, end: i - depth };
    slashes = 0;
  }
  const newline = text.indexOf('\n', limit);
  return { start, end: newline < 0 ? text.length : newline };
}

function acceptQuoted(value, keyword) {
  if (isTemplate(value) || /^[~^]?\d+\.\d+\.\d+$/.test(value)) return false; // "x-password": "1.2.1" in package.json
  if (/^\s*[),;](?:[\s),;]|$)/.test(value)) return false; // prompt('New password: ') - this quote closes a string
  if (/\s/.test(value)) {
    // Mostly labels and messages ("Enter your password"), except real passphrases and app passwords.
    return /passphrase/i.test(keyword) || /^(?:[a-z]{4} ){3}[a-z]{4}$/.test(value) || (keyword === keyword.toUpperCase() && /\d/.test(value));
  }
  if (TOKEN_LIKE.test(keyword)) return value.length >= 8 && /\d/.test(value);
  return true;
}

function readBare(text, match, start) {
  const [assignment, keyword, separator] = match;
  const tight = !/\s/.test(assignment);
  const from = Math.max(0, match.index - 80);
  const line = text.slice(from, match.index).split('\n');
  const ownLine = (from === 0 || line.length > 1) && /^[ \t]*(?:export |set |ENV |- )?[\w.-]*$/.test(line.at(-1));

  const span = tokenAt(text, start, ownLine && tight);
  let value = text.slice(span.start, span.end);
  if (isTemplate(value) || /^(?:\/\/|\()/.test(value)) return null;
  // `Password=x;Database=y` and `token=x&user=y`: stop where the next pair begins.
  const next = /[;&,][ \t]*[\p{L}\w .-]{1,40}=/u.exec(value) ?? (ownLine ? /;$/.exec(value) : /[;&,]/.exec(value));
  if (next) value = value.slice(0, next.index);
  if (!(ownLine && tight)) value = value.replace(/[)\]}>.,;]+$/, '');
  if (isTemplate(value)) return null;
  const end = span.start + value.length;

  if (/^[\w$.]+[([]/.test(value)) return null; // a call or an index: code, not a value
  if (/^[A-Za-z_$][\w$]*(?:\??\.[A-Za-z_$][\w$]*)+$/.test(value) && !/\d{3}/.test(value)) return null; // req.body.token
  if (/^(?:[/~]|\.{1,2}\/|[A-Za-z]:[\\/])/.test(value) && /pwd/i.test(keyword)) return null; // PWD=/some/dir
  if (separator !== '=' && /^[!|>&{[]/.test(value) && !/\d/.test(value)) return null; // YAML tags and blocks
  if (!PASSWORD_LIKE.test(keyword) && (value.length < 8 || !/\d/.test(value) || !/\D/.test(value))) return null;
  if (!/^[\p{L}_$][\p{L}_$-]*$/u.test(value)) return whole(text, { start: span.start, end });

  // Only letters: a password in config files, a variable in code.
  const after = text.slice(end, end + 40);
  const alone = /^[ \t]*(?:\r?\n|$|[;&][\p{L}\w .-]+=)/u.test(after);
  if (/[),}]/.test(text[end] ?? '')) return null;
  return alone && (tight || separator !== '=') ? { start: span.start, end } : null;
}

// Judging a value needs only its beginning. Without the cap, a minified one-line file would take quadratic time.
const CAP = 1024;

function tokenAt(text, start, withQuotes = false) {
  const re = withQuotes ? /\S{1,1024}/y : /[^\s"'`]{1,1024}/y;
  re.lastIndex = start;
  return { start, end: start + (re.exec(text)?.[0].length ?? 0) };
}

/** An accepted value that reached the cap goes on to its real end. */
function whole(text, { start, end }) {
  if (end - start < CAP) return { start, end };
  const rest = /[^\s"'`]*/y;
  rest.lastIndex = end;
  return { start, end: end + rest.exec(text)[0].length };
}
