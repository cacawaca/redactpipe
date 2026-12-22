import { after, test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const BIN = fileURLToPath(new URL('../bin/redactpipe.js', import.meta.url));
const dir = mkdtempSync(join(tmpdir(), 'redactpipe-'));
after(() => rmSync(dir, { recursive: true, force: true }));
const run = (args, input = '') => spawnSync(process.execPath, [BIN, ...args], { input, cwd: dir });
const text = (result) => result.stdout.toString();

test('redact with a map and restore: the same bytes come back', () => {
  const inputs = { crlf: Buffer.from('\ufeffmail a@example.org\r\nPASSWORD=hunter2\r\n'), utf16: Buffer.from('\ufeffmail a@example.org\r\n', 'utf16le') };
  for (const [name, input] of Object.entries(inputs)) {
    const redacted = run(['--map', `${name}.json`], input);
    assert.equal(redacted.status, 0);
    assert.equal(redacted.stdout.includes(Buffer.from('a@example.org', name === 'utf16' ? 'utf16le' : 'utf8')), false);
    assert.deepEqual(run(['--restore', `${name}.json`], redacted.stdout).stdout, input);
  }
});

test('the map warns about its content and is extended, not replaced', () => {
  run(['--map', 'm.json'], 'a@example.org');
  assert.equal(text(run(['--map', 'm.json'], 'b@example.org a@example.org')), '<EMAIL_2> <EMAIL_1>');
  const saved = JSON.parse(readFileSync(join(dir, 'm.json'), 'utf8'));
  assert.match(saved.warning, /original secrets/);
  assert.equal(Object.keys(saved.values).length, 2);
});

test('refuses to overwrite a file that is not its map', () => {
  writeFileSync(join(dir, 'package.json'), '{"name":"x"}');
  const { status, stdout, stderr } = run(['--map', 'package.json'], 'a@example.org');
  assert.deepEqual([status, stdout.length], [2, 0]);
  assert.match(stderr.toString(), /not a redactpipe map/);
  assert.equal(readFileSync(join(dir, 'package.json'), 'utf8'), '{"name":"x"}');
});

test('--check and --json never show originals or write a map', () => {
  assert.equal(run(['--check'], 'nothing here').status, 0);
  const found = run(['--check', '--map', 'never.json'], 'a@example.org');
  assert.deepEqual([found.status, text(found)], [1, '']);
  assert.equal(existsSync(join(dir, 'never.json')), false);
  const json = run(['--json'], 'x\ny a@example.org');
  assert.equal(json.stdout.includes('a@example.org'), false);
  assert.deepEqual(JSON.parse(text(json)).findings, [{ type: 'email', placeholder: '<EMAIL_1>', line: 2, column: 3 }]);
});

test('--only and --skip', () => {
  const input = 'a@example.org 203.0.113.7';
  assert.equal(text(run(['--only', 'ip'], input)), 'a@example.org <IP_1>');
  assert.equal(text(run(['--skip', 'ip'], input)), '<EMAIL_1> 203.0.113.7');
});

test('bad usage: exit 2, one line, nothing on stdout', () => {
  const cases = [['--nope'], ['--only', 'emails'], ['--only', ''], ['missing.txt'], ['--restore', 'missing.json'], ['--restore', 'm.json', '--map', 'x'], ['a', 'b'], ['--loose'], ['--map', 'no/such/dir.json']];
  for (const args of cases) {
    const { status, stdout, stderr } = run(args, 'a@example.org');
    assert.deepEqual([status, stdout.length], [2, 0], args.join(' '));
    assert.doesNotMatch(stderr.toString(), /\n\s+at /);
  }
  assert.equal(run([], Buffer.from([0x61, 0xff, 0x62])).status, 2);
});

test('--help and --version', () => {
  assert.match(text(run(['--help'])), /Exit codes/);
  assert.match(text(run(['--version'])), /^\d+\.\d+\.\d+\n$/);
});
