import { ibanChecksum, inn, luhn, snils } from './checksums.js';
import { findAssignedSecrets, isTemplate } from './secrets.js';

/** Order matters: when two detectors find the same span, the first type names it. */
export const TYPES = {
  'private-key': { label: 'PRIVATE_KEY', about: 'PEM, OpenSSH and PGP private key blocks' },
  jwt: { label: 'JWT', about: 'JSON Web Tokens (the header must decode)' },
  'api-key': { label: 'API_KEY', about: 'keys with a known prefix: OpenAI, Anthropic, GitHub, GitLab, AWS, Google, Slack, Stripe, npm...' },
  secret: { label: 'SECRET', about: 'password=, "apiKey": "...", --token, Bearer ..., passwords inside URLs' },
  iban: { label: 'IBAN', about: 'bank accounts (country length and mod 97 checked)' },
  card: { label: 'CARD', about: 'payment cards (known prefix, Luhn checked)' },
  snils: { label: 'SNILS', about: 'Russian pension number (checksum checked)' },
  inn: { label: 'INN', about: 'Russian taxpayer number (checksum; 10 digits only if the text mentions INN)' },
  email: { label: 'EMAIL', about: 'email addresses' },
  phone: { label: 'PHONE', about: '+ international, Russian 8 (9xx), US (415) 555-0100' },
  ip: { label: 'IP', about: 'IPv4 addresses, except loopback, masks and version numbers' },
};

const NOT_IN_WORD = '(?<![A-Za-z0-9_-])';
const KEY_PATTERNS = [
  'sk-(?=[A-Za-z_-]*\\d)[A-Za-z0-9_-]{20,}', // OpenAI, Anthropic, DeepSeek, OpenRouter
  'gh[pousr]_[A-Za-z0-9]{30,}', 'github_pat_[A-Za-z0-9_]{22,}', 'gl(?:pat|dt|rt|ptt)-[A-Za-z0-9_-]{20,}',
  '(?:AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16}(?![A-Za-z0-9])',
  'AIza[A-Za-z0-9_-]{35}', 'GOCSPX-[A-Za-z0-9_-]{20,}', 'ya29\\.[A-Za-z0-9_-]{20,}',
  'xox[abeoprs]-[A-Za-z0-9-]{10,}', 'xapp-[A-Za-z0-9-]{20,}',
  '(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}', 'whsec_[A-Za-z0-9+/=]{24,}',
  'npm_[A-Za-z0-9]{36}', 'pypi-[A-Za-z0-9_-]{50,}', 'hf_[A-Za-z0-9]{30,}', 'gsk_[A-Za-z0-9]{40,}', 'xai-[A-Za-z0-9]{40,}',
  'pplx-[A-Za-z0-9]{40,}', 'r8_[A-Za-z0-9]{37}', 'SG\\.[A-Za-z0-9_-]{22}\\.[A-Za-z0-9_-]{43}',
  '\\d{8,10}:AA[A-Za-z0-9_-]{33}', 'do[opr]_v1_[a-f0-9]{64}', 'shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}', 'dapi[a-f0-9]{32}',
  'lin_api_[A-Za-z0-9]{40}', 'ntn_[A-Za-z0-9]{40,}', 'hv[sb]\\.[A-Za-z0-9_-]{24,}', 'sbp_[a-f0-9]{40}',
  'AGE-SECRET-KEY-1[0-9A-Z]{58}', 'AQVN[A-Za-z0-9_-]{35,}',
].map((p) => new RegExp(NOT_IN_WORD + p, 'g'));
const WEBHOOK = /https:\/\/(?:hooks\.slack\.com\/services|(?:\w+\.)?discord(?:app)?\.com\/api\/webhooks)\/([A-Za-z0-9_/-]{20,})/g;

const DETECTORS = {
  'private-key': privateKeys,
  jwt: jwts,
  *'api-key'(text) {
    for (const re of KEY_PATTERNS) yield* matches(text, re);
    for (const m of text.matchAll(WEBHOOK)) yield { start: m.index + m[0].length - m[1].length, end: m.index + m[0].length };
  },
  *secret(text) {
    yield* urlPasswords(text);
    yield* findAssignedSecrets(text);
  },
  iban: ibans,
  card: cards,
  *snils(text) {
    yield* matches(text, /(?<![\d-])\d{3}-\d{3}-\d{3}[ -]\d{2}(?![\d-])/g, snils);
    if (/\u0441\u043d\u0438\u043b\u0441|snils/i.test(text)) yield* matches(text, /(?<![\w.+-])\d{11}(?![\w-]|\.\d)/g, snils);
  },
  *inn(text) {
    yield* matches(text, /(?<![\w.+-])\d{12}(?![\w-]|\.\d)/g, inn);
    // One random 10-digit number in eleven has a valid checksum (Unix timestamps!), so a mention is required.
    if (/(?<!\p{L})(?:\u0438\u043d\u043d|inn)(?!\p{L})/iu.test(text)) yield* matches(text, /(?<![\w.+-])\d{10}(?![\w-]|\.\d)/g, inn);
  },
  email: emails,
  phone: phones,
  ip: ips,
};

/**
 * @param {string} text
 * @param {{ types?: string[] }} [options]
 * @returns {{ type: string, start: number, end: number }[]} possibly overlapping spans
 */
export function detect(text, { types = Object.keys(TYPES) } = {}) {
  return types.flatMap((type) => Array.from(DETECTORS[type](text), ({ start, end }) => ({ type, start, end })))
    .filter((span) => span.end > span.start);
}

function* matches(text, re, accept = () => true) {
  for (const m of text.matchAll(re)) if (accept(m[0], m)) yield { start: m.index, end: m.index + m[0].length };
}

function* privateKeys(text) {
  const begin = /-----BEGIN ([A-Z0-9 ]{0,30}PRIVATE KEY(?: BLOCK)?)-----/g;
  for (let m; (m = begin.exec(text));) {
    const bodyStart = begin.lastIndex;
    const footer = `-----END ${m[1]}-----`;
    const nextBegin = text.indexOf('-----BEGIN ', bodyStart);
    const footerAt = text.slice(bodyStart, nextBegin < 0 ? undefined : nextBegin).indexOf(footer);
    let end;
    if (footerAt >= 0) end = bodyStart + footerAt + footer.length;
    else {
      // Cut off before the footer: take every following line that still looks like base64 or a PEM header.
      const body = /(?:(?:\s|\\r|\\n)*(?:[A-Za-z0-9+/=]{16,}|[A-Za-z0-9+/=]+(?=\s*$)|(?:Proc-Type|DEK-Info|Version|Comment): [^\r\n]*))*/y;
      body.lastIndex = bodyStart;
      end = bodyStart + body.exec(text)[0].length;
    }
    yield { start: m.index, end };
    begin.lastIndex = end;
  }
}

function* jwts(text) {
  yield* matches(text, /(?<![\w-])eyJ[\w-]{8,}\.[\w-]{4,}\.[\w-]*/g, (jwt) => {
    try {
      const header = JSON.parse(Buffer.from(jwt.split('.')[0], 'base64url').toString());
      return Boolean(header.alg || header.typ || header.enc);
    } catch { return false; }
  });
}

function* urlPasswords(text) {
  for (const m of text.matchAll(/(?<![\w+.-])([a-z][a-z0-9+.-]{1,30}):\/\/([^\s:@/"'`<>]{0,200}):/gi)) {
    const start = m.index + m[0].length;
    const web = /^(?:https?|wss?|ftp)$/i.test(m[1]);
    // Database passwords are often pasted unescaped, so `/` and `@` may be part of them.
    const rest = (web ? /[^\s"'`<>/]{1,1000}/y : /[^\s"'`]{1,1000}/y);
    rest.lastIndex = start;
    const tail = rest.exec(text)?.[0] ?? '';
    const at = web ? tail.lastIndexOf('@') : lastAtBeforeHost(tail);
    if (at < 1 || /^\d+[/,]/.test(tail)) continue;
    if (!isTemplate(tail.slice(0, at))) yield { start, end: start + at };
  }
}

function lastAtBeforeHost(tail) {
  const beforeQuery = tail.split('?')[0];
  const area = beforeQuery.includes('@') ? beforeQuery : tail;
  let last = -1;
  for (const m of area.matchAll(/@(?=[\w.[-]+(?::\d+)?(?:[/?,]|$))/g)) last = m.index;
  return last >= 0 ? last : area.lastIndexOf('@');
}

const IBAN_LENGTH = Object.fromEntries(`AD24 AE23 AL28 AT20 AZ28 BA20 BE16 BG22 BH22 BR29 BY28 CH21 CR22 CY28 CZ24 DE22 DK18 DO28 EE20 EG29
  ES24 FI18 FO18 FR27 GB22 GE22 GI23 GL18 GR27 GT28 HR21 HU28 IE22 IL23 IQ23 IS26 IT27 JO30 KW30 KZ20 LB28 LC32 LI21 LT20 LU20
  LV21 LY25 MC27 MD24 ME22 MK19 MR27 MT31 MU30 NL18 NO15 PK24 PL28 PS29 PT25 QA29 RO24 RS22 SA24 SC31 SE24 SI19 SK24 SM27 ST25
  SV28 TL23 TN24 TR26 UA29 VA22 VG24 XK20`.split(/\s+/).map((s) => [s.slice(0, 2), Number(s.slice(2))]));

function* ibans(text) {
  for (const m of text.matchAll(/(?<![A-Za-z0-9])([A-Z]{2})\d{2}(?=[ -]?[A-Z0-9]{4})/g)) {
    const length = IBAN_LENGTH[m[1]];
    if (!length) continue;
    const re = new RegExp(`[A-Z0-9](?:[ -]?[A-Z0-9]){${length - 1}}(?![A-Za-z0-9])`, 'y');
    re.lastIndex = m.index;
    const found = re.exec(text)?.[0];
    if (found && ibanChecksum(found.replace(/[ -]/g, ''))) yield { start: m.index, end: m.index + found.length };
  }
}

const CARD_SHAPES = [
  /\d{4}([ -]?)\d{4}\1\d{4}\1\d{4}(?!\d)/y,
  /\d{4}([ -]?)\d{4}\1\d{4}\1\d{4}\1\d{3}(?!\d)/y,
  /\d{4}([ -]?)\d{6}\1\d{4,5}(?!\d)/y,
  /\d{16,19}(?!\d)/y,
  /\d{13}(?!\d)/y,
];
const CARD_PREFIX = [
  [/^4/, [13, 16, 19]], [/^(?:5[1-5]|2[2-7])/, [16]], [/^3[47]/, [15]], [/^(?:30[0-5]|3[689])/, [14]],
  [/^(?:6011|65|64[4-9])/, [16, 19]], [/^35/, [16]], [/^62/, [16, 17, 18, 19]], [/^220[0-4]/, [16, 17, 18, 19]],
];

function isCard(text) {
  const n = text.replace(/\D/g, '');
  return CARD_PREFIX.some(([re, lengths]) => re.test(n) && lengths.includes(n.length)) && luhn(n);
}

function* cards(text) {
  for (const m of text.matchAll(/(?<![\w.])(?<!\d[ -])\d{4}/g)) {
    for (const shape of CARD_SHAPES) {
      shape.lastIndex = m.index;
      const found = shape.exec(text)?.[0];
      if (found && isCard(found) && !/^\.\d|^[A-Za-z_]/.test(text.slice(m.index + found.length, m.index + found.length + 2))) {
        yield { start: m.index, end: m.index + found.length };
        break;
      }
    }
  }
}

const FILE_LIKE = /\.(?:png|jpe?g|gif|svg|webp|avif|ico|css|js|mjs|ts|tsx|jsx|json|map|tgz|zip|md|html?|woff2?)$/i;

function* emails(text) {
  const re = /(?<![\p{L}\p{N}._%+-])[\p{L}\p{N}_%+-][\p{L}\p{N}._%+'-]{0,63}@[\p{L}\p{N}](?:[\p{L}\p{N}.-]{0,200}[\p{L}\p{N}])?\.\p{L}[\p{L}\p{N}-]{0,22}\p{L}(?![\p{L}\p{N}_-])/gu;
  for (const m of text.matchAll(re)) {
    // git@github.com:org/repo is an address of a repository, not of a person.
    if (FILE_LIKE.test(m[0]) || /^git@/i.test(m[0])) continue;
    yield { start: m.index, end: m.index + m[0].length };
  }
}

function* phones(text) {
  const s = '[ \\u00a0().\\u2011-]{0,3}';
  yield* matches(text, new RegExp(`(?<![\\w+.])\\+[17](?:${s}\\d){10}(?![\\d])`, 'g'));
  yield* matches(text, new RegExp(`(?<![\\w+.])\\+[2-689](?:${s}\\d){7,14}(?![\\d])`, 'g'));
  yield* matches(text, /(?<![\w.+/-])8[ \u00a0-]?\(?9\d{2}\)?[ \u00a0-]?\d{3}[ \u00a0-]?\d{2}[ \u00a0-]?\d{2}(?![\w-]|\.\d)/g);
  yield* matches(text, /(?<![\w.+/-])8[ \u00a0-]?\([348]\d{2,4}\)[ \u00a0-]?\d{1,3}[ \u00a0-]\d{2}[ \u00a0-]?\d{2}(?![\w-]|\.\d)/g);
  yield* matches(text, /(?<![\w.+/-])(?:1[ -])?(?:\([2-9]\d{2}\) ?|[2-9]\d{2}-)[2-9]\d{2}-\d{4}(?![\w-]|\.\d)/g);
}

const PRODUCT_VERSION = /(?:Chrome|Chromium|CriOS|Edg\w*|OPR|YaBrowser|Safari|Firefox|Electron|Version|HeadlessChrome)\/$/;

function* ips(text) {
  for (const m of text.matchAll(/(?<![\w.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![\w]|\.\d|-[a-z])/g)) {
    if (/^(?:127\.|0\.0\.0\.0$|255\.255\.)/.test(m[0])) continue;
    const before = text.slice(Math.max(0, m.index - 40), m.index);
    if (isVersionContext(before, m[0])) continue;
    yield { start: m.index, end: m.index + m[0].length };
  }
}

function isVersionContext(before, address) {
  return /(?:version|ver\.?|release|build|v|\u0432\u0435\u0440\u0441\u0438[\u044f\u0438\u044e\u0439])["']?\s*[=:>]?\s*["']?$/iu.test(before)
    || /(?:[@^~]|[=<>]=|[\p{L}\d]-)\s*$/u.test(before)
    || /(?<![a-z])oid(?![a-z])/i.test(before) || /_OID_/.test(before) // ASN.1 object identifiers
    || PRODUCT_VERSION.test(before)
    || (/\p{L}\/$/u.test(before) && address.endsWith('.0.0'))
    || /(?:^|\n)#{1,6} $/.test(before);
}
