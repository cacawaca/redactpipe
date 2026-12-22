import { detect, TYPES } from './detect.js';

const PLACEHOLDER = /<[A-Z][A-Z_]*_\d+>/g;
// Forms that a model or a web page makes of a placeholder: EMAIL_1, [EMAIL_1], \<EMAIL_1\>, &lt;EMAIL_1&gt;, \u003cEMAIL_1\u003e
const CHANGED_PLACEHOLDER = /(?:&lt;|\\u003[cC]|\\<|\[|(?<![A-Za-z0-9_]))([A-Z][A-Z_]*_\d+)(?![A-Za-z0-9_])(?:&gt;|\\u003[eE]|\\?>|\])?/g;
const PRIORITY = ['custom', ...Object.keys(TYPES)];
const labelOf = (type) => (type === 'custom' ? 'CUSTOM' : TYPES[type].label);

export const emptyMap = () => ({ values: {}, reserved: [] });

/**
 * Replaces sensitive values with placeholders. Restoring the result with the returned map gives the
 * input back exactly, unless the input already contained a placeholder of the map passed in.
 *
 * @param {string} text
 * @param {{ types?: string[], keep?: string[], custom?: string[], map?: ReturnType<typeof emptyMap> }} [options]
 *   map: an earlier map to extend, so the same value keeps its placeholder
 */
export function redact(text, { types, keep = [], custom = [], map = emptyMap() } = {}) {
  const kept = new Set(keep);
  const spans = [...withoutUrlHosts(text, detect(text, { types })), ...findTerms(text, custom)]
    .filter(({ start, end }) => !kept.has(text.slice(start, end)));
  const known = Object.entries(map.values).map(([placeholder, value]) => ({ placeholder, value }));
  const merged = merge([...spans, ...repeats(text, spans, known, kept)]);

  const values = { ...map.values };
  const placeholderOf = new Map(known.map(({ placeholder, value }) => [value, placeholder]));
  // A name that is already in the text must not get a second meaning.
  const literal = (text.match(PLACEHOLDER) ?? []).filter((p) => !(p in map.values));
  const reserved = new Set([...map.reserved, ...literal]);
  const counters = {};

  const findings = [];
  let out = '';
  let last = 0;
  for (const { type, start, end } of merged) {
    const value = text.slice(start, end);
    let placeholder = placeholderOf.get(value);
    if (!placeholder) {
      const label = labelOf(type);
      do {
        counters[label] = (counters[label] ?? 0) + 1;
        placeholder = `<${label}_${counters[label]}>`;
      } while (reserved.has(placeholder) || placeholder in values);
      values[placeholder] = value;
      placeholderOf.set(value, placeholder);
    }
    findings.push({ type, placeholder, start, end });
    out += text.slice(last, start) + placeholder;
    last = end;
  }
  return { text: out + text.slice(last), findings, map: { values, reserved: [...reserved] } };
}

/**
 * Puts the originals back in one pass, so restored values are never scanned again.
 * @param {{ loose?: boolean }} [options] loose: also accept EMAIL_1, [EMAIL_1] and &lt;EMAIL_1&gt;
 */
export function restore(text, map, { loose = false } = {}) {
  const used = new Set();
  const unknown = new Set();
  const altered = new Set();
  const has = (p) => Object.hasOwn(map.values, p);

  const looseForms = (part) => part.replace(CHANGED_PLACEHOLDER, (found, name) => {
    const placeholder = `<${name}>`;
    if (!has(placeholder)) return found;
    if (!loose) { altered.add(placeholder); return found; }
    used.add(placeholder);
    return map.values[placeholder];
  });

  // Exact placeholders are cut out first: in `\<EMAIL_1>` the backslash belongs to the text around it.
  let out = '';
  let last = 0;
  for (const { 0: found, index } of text.matchAll(PLACEHOLDER)) {
    out += looseForms(text.slice(last, index));
    if (has(found)) used.add(found);
    else if (!map.reserved.includes(found)) unknown.add(found);
    out += has(found) ? map.values[found] : found;
    last = index + found.length;
  }
  out += looseForms(text.slice(last));
  return { text: out, used: [...used], unknown: [...unknown], altered: [...altered] };
}

/** In postgres://app:pw@db.example.org the part `pw@db.example.org` is a password and a host, not an email. */
function withoutUrlHosts(text, spans) {
  const secretEnds = new Set(spans.filter((s) => s.type === 'secret').map((s) => s.end));
  return spans.filter(({ type, start, end }) => type !== 'email' || !secretEnds.has(start + text.slice(start, end).indexOf('@')));
}

const escapeRegExp = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

function findTerms(text, terms) {
  return terms.filter(Boolean).flatMap((term) => {
    const left = /^[\p{L}\p{N}_]/u.test(term) ? '(?<![\\p{L}\\p{N}_])' : '';
    const right = /[\p{L}\p{N}_]$/u.test(term) ? '(?![\\p{L}\\p{N}_])' : '';
    const re = new RegExp(left + escapeRegExp(term) + right, 'giu');
    return Array.from(text.matchAll(re), (m) => ({ type: 'custom', start: m.index, end: m.index + m[0].length }));
  });
}

const NEEDS_CONTEXT = ['secret', 'api-key', 'jwt', 'private-key', 'custom'];
const typeOfPlaceholder = (p) => PRIORITY.find((type) => p.startsWith(`<${labelOf(type)}_`) && /^\d+>$/.test(p.slice(labelOf(type).length + 2))) ?? 'secret';

/** A password found once in `password=...` is also replaced where it appears without a hint. */
function repeats(text, spans, known, kept) {
  const values = new Map(known.map(({ placeholder, value }) => [value, typeOfPlaceholder(placeholder)]));
  for (const { type, start, end } of spans) {
    const value = text.slice(start, end);
    if (!values.has(value)) values.set(value, type);
  }
  // The other types have a shape of their own, so the detectors see them everywhere anyway.
  for (const [value, type] of values) if (!NEEDS_CONTEXT.includes(type)) values.delete(value);
  const found = [];
  for (const [value, type] of values) {
    // Short or plain-word values ("postgres") would hit ordinary text.
    if (kept.has(value) || value.length < 6 || !/[^\p{L}]/u.test(value) || !/\p{L}/u.test(value)) continue;
    for (let at = text.indexOf(value); at >= 0; at = text.indexOf(value, at + value.length)) {
      found.push({ type, start: at, end: at + value.length });
    }
  }
  return found;
}

/** Joins overlapping spans, so no part of either is left readable. The widest one gives the type. */
function merge(spans) {
  const sorted = spans.map((s) => ({ ...s, size: s.end - s.start, rank: PRIORITY.indexOf(s.type) }))
    .sort((a, b) => a.start - b.start || b.end - a.end || a.rank - b.rank);
  const out = [];
  for (const span of sorted) {
    const prev = out.at(-1);
    if (!prev || span.start >= prev.end) { out.push(span); continue; }
    if (span.size > prev.size) Object.assign(prev, { type: span.type, size: span.size });
    prev.end = Math.max(prev.end, span.end);
  }
  return out;
}
