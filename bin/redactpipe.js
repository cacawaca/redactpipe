#!/usr/bin/env node
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { emptyMap, parseMap, redact, restore, serializeMap, TYPES } from '../src/index.js';

const USAGE = `redactpipe - replace secrets and personal data with placeholders, and put them back later

Usage:
  redactpipe [file] --map <map.json>       redact a file or stdin, save the originals to the map
  redactpipe [file]                        redact only; cannot be restored
  redactpipe --restore <map.json> [file]   put the originals back into the answer
  redactpipe --check [file]                print nothing but a summary; exit 1 if something was found

Options:
  --map <file>       created if missing, extended if it is a redactpipe map
  --only <types>     detect only these types (comma separated)
  --skip <types>     detect everything except these types
  --hide <text>      also replace this exact text, any letter case, e.g. a name (repeatable)
  --keep <text>      never replace this exact value (repeatable)
  --loose            with --restore: accept placeholders without the brackets, or HTML-escaped
  --json             { text, counts, findings } without the originals
  --quiet            no summary on stderr
  --types            list the types
  --version, --help

It finds known patterns only and can miss things. Read the output before you paste it.
Exit codes: 0 done, 1 --check found something, 2 bad usage or unreadable input.
`;

class UserError extends Error {}

function main() {
  const { values: opt, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      map: { type: 'string' }, restore: { type: 'string' }, only: { type: 'string' }, skip: { type: 'string' },
      hide: { type: 'string', multiple: true, default: [] }, keep: { type: 'string', multiple: true, default: [] },
      check: { type: 'boolean' }, loose: { type: 'boolean' }, json: { type: 'boolean' }, quiet: { type: 'boolean', short: 'q' },
      types: { type: 'boolean' }, help: { type: 'boolean', short: 'h' }, version: { type: 'boolean', short: 'v' },
    },
  });
  if (opt.version) return print(`${JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version}\n`);
  if (opt.help) return print(USAGE);
  if (opt.types) return print(Object.entries(TYPES).map(([type, { about }]) => `${type.padEnd(12)} ${about}\n`).join(''));
  if (positionals.length > 1) throw new UserError('Give one file, or pipe the text in.');
  if (opt.restore !== undefined && (opt.map !== undefined || opt.check)) throw new UserError('--restore cannot be combined with --map or --check.');
  if (opt.loose && opt.restore === undefined) throw new UserError('--loose works only with --restore.');

  const types = pickTypes(opt);
  if (!positionals[0] && process.stdin.isTTY) { process.stderr.write(USAGE); return 2; }
  const note = (line) => { if (!opt.quiet) process.stderr.write(`redactpipe: ${line}\n`); };

  if (opt.restore !== undefined) return runRestore(opt, positionals[0], note);
  return runRedact(opt, types, positionals[0], note);
}

function runRedact(opt, types, file, note) {
  const map = opt.map !== undefined && existsSync(opt.map) ? readMap(opt.map) : emptyMap();
  const input = readInput(file);
  const result = redact(input.text, { types, keep: opt.keep, custom: opt.hide, map });
  const counts = {};
  for (const { type } of result.findings) counts[type] = (counts[type] ?? 0) + 1;
  const summary = Object.entries(counts).map(([type, n]) => `${n} ${type}`).join(', ');

  if (opt.map !== undefined && !opt.check) {
    // The map goes first: redacted text without its map could not be restored.
    try { writeFileSync(opt.map, serializeMap(result.map), { mode: 0o600 }); } catch (error) { throw new UserError(`Cannot write ${opt.map}: ${error.code}`); }
  }
  if (opt.json) print(`${JSON.stringify({ ...(opt.check ? {} : { text: result.text }), counts, findings: withLines(input.text, result.findings) }, null, 2)}\n`);
  else if (!opt.check) print(input.encode(result.text));

  note(summary ? `${opt.check ? 'found' : 'replaced'} ${summary}` : 'nothing found. That does not prove the text is clean.');
  if (opt.map !== undefined && !opt.check) note(`${opt.map} holds the originals: do not commit or share it.`);
  return opt.check && summary ? 1 : 0;
}

function runRestore(opt, file, note) {
  const map = readMap(opt.restore);
  const input = readInput(file);
  const { text, used, unknown, altered } = restore(input.text, map, { loose: opt.loose });
  print(opt.json ? `${JSON.stringify({ text, used, unknown, altered }, null, 2)}\n` : input.encode(text));
  note(`restored ${used.length} of ${Object.keys(map.values).length} values in the map`);
  if (unknown.length) note(`not in the map, left as is: ${unknown.join(' ')}`);
  if (altered.length) note(`written differently, left as is: ${altered.join(' ')} (use --loose to restore them)`);
  return 0;
}

function pickTypes({ only, skip }) {
  const all = Object.keys(TYPES);
  const list = (value) => value.split(',').map((s) => s.trim()).filter(Boolean);
  if (only !== undefined && skip !== undefined) throw new UserError('Use --only or --skip, not both.');
  const named = list(only ?? skip ?? '');
  const wrong = named.filter((t) => !all.includes(t));
  if (wrong.length || ((only ?? skip) !== undefined && !named.length)) throw new UserError(`Unknown type: ${wrong.join(', ') || '(empty)'}. Known: ${all.join(', ')}`);
  return only !== undefined ? all.filter((t) => named.includes(t)) : all.filter((t) => !named.includes(t));
}

function readMap(path) {
  let json;
  try { json = readFileSync(path, 'utf8'); } catch (error) { throw new UserError(`Cannot read ${path}: ${error.code}`); }
  try { return parseMap(json); } catch (error) { throw new UserError(`${path} is ${error.message}. Nothing was changed.`); }
}

/** Decodes without losing a byte, so the round trip also holds for files. */
function readInput(file) {
  let bytes;
  try { bytes = readFileSync(file ?? 0); } catch (error) {
    if (!file && error.code === 'EOF') bytes = Buffer.alloc(0);
    else throw new UserError(`Cannot read ${file ?? 'stdin'}: ${error.code}`);
  }
  const utf16 = bytes[0] === 0xff && bytes[1] === 0xfe;
  try {
    const text = new TextDecoder(utf16 ? 'utf-16le' : 'utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
    return { text, encode: (s) => Buffer.from(s, utf16 ? 'utf16le' : 'utf8') };
  } catch {
    throw new UserError(`${file ?? 'stdin'} is not valid UTF-8 text. Convert it first; nothing was printed.`);
  }
}

function withLines(text, findings) {
  let line = 1;
  let lineStart = 0;
  return findings.map(({ type, placeholder, start }) => {
    for (let nl = text.indexOf('\n', lineStart); nl >= 0 && nl < start; nl = text.indexOf('\n', lineStart)) { line++; lineStart = nl + 1; }
    return { type, placeholder, line, column: start - lineStart + 1 };
  });
}

function print(data) { process.stdout.write(data); return 0; }

process.stdout.on('error', (error) => { if (error.code !== 'EPIPE') throw error; });
try {
  process.exitCode = main();
} catch (error) {
  const usage = error.code?.startsWith?.('ERR_PARSE_ARGS');
  if (!usage && !(error instanceof UserError)) throw error;
  process.stderr.write(usage ? `${error.message}\n\n${USAGE}` : `redactpipe: ${error.message}\n`);
  process.exitCode = 2;
}
