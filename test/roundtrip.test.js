import { test } from 'node:test';
import assert from 'node:assert/strict';
import { emptyMap, parseMap, redact, restore, serializeMap } from '../src/index.js';
import { JWT, KEYS, pem, random } from './helpers.js';

const SECRETS = [...Object.values(KEYS), JWT, pem(), pem('', '\\n'), 'postgres://u:p@s/s1@db.example/x', 'DB_PASSWORD=hunter2!', '"password": "a\\"b1"', 'maria@example.org',
  '+7 (916) 123-45-67', '4111 1111 1111 1111', 'DE89 3704 0044 0532 0130 00', '112-233-445 95', '\u0418\u041d\u041d 7707083893', '203.0.113.7', '--token abcd1234efgh'];
const NOISE = ['<EMAIL_1>', '<SECRET_2>', '<IP_1>', '<API_KEY_1>', '<', '>', '_1>', '<EMAIL_', 'EMAIL_1', '&lt;EMAIL_1&gt;', ' ', '\n', '\r\n', '\t', '"', "'", '\\', '=', ':', '@', '-', '.', ',', '$&', '$1', '$$',
  '\u0000', '\ufeff', '\u200b', '\ud83d\ude00', '\ud800', '\u043f\u0430\u0440\u043e\u043b\u044c: ', 'token=', 'password', 'ordinary words', '123', '7707083893', '__proto__', 'constructor'];

function randomText(r) {
  let text = '';
  for (let n = r.int(14); n >= 0; n--) text += r.next() < 0.45 ? r.pick(SECRETS) : r.pick(NOISE);
  return text;
}

test('redact then restore gives identical text (4000 random texts, map saved and read back)', () => {
  const r = random(20260302);
  let replaced = 0;
  for (let i = 0; i < 4000; i++) {
    const text = randomText(r);
    const { text: safe, map, findings } = redact(text);
    replaced += findings.length;
    assert.equal(restore(safe, parseMap(serializeMap(map))).text, text, JSON.stringify(text));
  }
  assert.ok(replaced > 4000, 'the generator must really produce secrets');
});

test('one map shared by several texts restores all of them', () => {
  const r = random(7);
  for (let round = 0; round < 300; round++) {
    let map = emptyMap();
    const done = [];
    for (let i = 0; i < 4; i++) {
      const text = randomText(r);
      // The documented exception: a text that already contains a placeholder of this map.
      if (Object.keys(map.values).some((p) => text.includes(p))) continue;
      const result = redact(text, { map });
      map = result.map;
      done.push([text, result.text]);
    }
    for (const [text, safe] of done) assert.equal(restore(safe, map).text, text);
  }
});

test('every detected value is gone from the output', () => {
  const text = Object.values(KEYS).join('\n');
  const { text: safe } = redact(text);
  for (const key of Object.values(KEYS)) assert.equal(safe.includes(key), false);
});

test('same value, same placeholder; a password is also hidden where nothing names it', () => {
  const { text } = redact('password=hunter2!\nmail a@example.org, a@example.org, b@example.org\nI typed hunter2! twice');
  assert.equal(text, 'password=<SECRET_1>\nmail <EMAIL_1>, <EMAIL_1>, <EMAIL_2>\nI typed <SECRET_1> twice');
  assert.equal(redact('password=postgres\npostgres is a database').text, 'password=<SECRET_1>\npostgres is a database');
});

test('a placeholder that was already in the text keeps its meaning', () => {
  const { text, map } = redact('literal <EMAIL_1>, real a@example.org');
  assert.equal(text, 'literal <EMAIL_1>, real <EMAIL_2>');
  const second = redact('b@example.org', { map });
  assert.equal(second.text, '<EMAIL_3>');
  assert.equal(restore(text, second.map).text, 'literal <EMAIL_1>, real a@example.org');
});

test('overlapping findings never leave a readable rest', () => {
  const { text } = redact(`password="${KEYS.github}!tail9"`);
  assert.equal(text, 'password="<SECRET_1>"');
});

test('a URL password in front of a host name is not taken for an email', () => {
  assert.equal(redact('postgres://shop:Tr0ub4dor@db.example.org/shop').text, 'postgres://shop:<SECRET_1>@db.example.org/shop');
  assert.equal(redact('postgres://shop:a/b1@db.example.org/shop').text, 'postgres://shop:<SECRET_1>@db.example.org/shop');
});

test('hide and keep', () => {
  const { text, map } = redact('Falcon and falcon, not Falconry. help@example.org', { custom: ['falcon'], keep: ['help@example.org'] });
  assert.equal(text, '<CUSTOM_1> and <CUSTOM_2>, not Falconry. help@example.org');
  assert.equal(restore('<CUSTOM_1>', map).text, 'Falcon');
});

test('restore: values are inserted literally and not scanned again', () => {
  const map = { values: { '<SECRET_1>': '$& <SECRET_2> $1', '<SECRET_2>': 'x', '<SECRET_10>': 'ten' }, reserved: [] };
  assert.equal(restore('<SECRET_1>|<SECRET_2>|<SECRET_10>', map).text, '$& <SECRET_2> $1|x|ten');
});

test('restore: reports what it could not do; --loose accepts changed brackets', () => {
  const { map } = redact('a@example.org');
  const answer = 'Ask EMAIL_1 or &lt;EMAIL_1&gt; or [EMAIL_1] or \\<EMAIL_1\\>, not <EMAIL_9> or MY_EMAIL_1';
  const strict = restore(answer, map);
  assert.equal(strict.text, answer);
  assert.deepEqual([strict.unknown, strict.altered], [['<EMAIL_9>'], ['<EMAIL_1>']]);
  const m = 'a@example.org';
  assert.equal(restore(answer, map, { loose: true }).text, `Ask ${m} or ${m} or ${m} or ${m}, not <EMAIL_9> or MY_EMAIL_1`);
});
