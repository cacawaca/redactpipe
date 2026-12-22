import { test } from 'node:test';
import assert from 'node:assert/strict';
import { detect, redact } from '../src/index.js';
import { ibanChecksum, inn, luhn, snils } from '../src/checksums.js';
import { filler, join, JWT, KEYS, pem } from './helpers.js';

const found = (text, type) => detect(text, { types: [type] }).map(({ start, end }) => text.slice(start, end));
const finds = (type, text, ...values) => assert.deepEqual(found(text, type), values, text);
const ignores = (type, ...texts) => { for (const text of texts) assert.deepEqual(found(text, type), [], text); };

test('checksums agree with published numbers', () => {
  // Test card numbers from payment providers, IBAN examples from the SWIFT registry, public company INNs.
  for (const card of ['4111111111111111', '5555555555554444', '378282246310005', '6011111111111117', '30569309025904', '2200000000000004']) assert.ok(luhn(card), card);
  assert.equal(luhn('4111111111111112'), false);
  for (const iban of ['GB29NWBK60161331926819', 'DE89370400440532013000', 'FR1420041010050500013M02606', 'NO9386011117947']) assert.ok(ibanChecksum(iban), iban);
  assert.equal(ibanChecksum('GB29NWBK60161331926818'), false);
  assert.ok(inn('7707083893') && inn('7736050003') && inn('500100732259'));
  assert.equal(inn('7707083894'), false);
  assert.equal(inn('500100732258'), false);
  assert.ok(snils('112-233-445 95'));
  assert.equal(snils('112-233-445 96'), false);
});

test('api keys with known prefixes', () => {
  for (const [name, key] of Object.entries(KEYS)) assert.deepEqual(found(`key is ${key}, ok`, 'api-key'), [key], name);
  const hook = join('https://hooks.slack', '.com/services/', 'T0AAAAAAA/B0AAAAAAA/', filler(24));
  finds('api-key', hook, hook.split('/services/')[1]);
  ignores('api-key', 'class="sk-fading-circle-container-large"', 'task-12345678901234567890123', 'sk-short1', 'the AKIA prefix', `x${KEYS.github}`);
});

test('private keys: whole block, escaped newlines, two blocks, cut-off block', () => {
  finds('private-key', `a\n${pem()}\nb`, pem());
  finds('private-key', `"key": "${pem('', '\\n')}"`, pem('', '\\n'));
  finds('private-key', `${pem()}\ntext\n${pem('EC ')}`, pem(), pem('EC '));
  const cut = pem().split('\n').slice(0, 3).join('\n');
  finds('private-key', `${cut}\n\nThis is what I see.`, cut);
  ignores('private-key', pem().replaceAll('PRIVATE', 'PUBLIC'), 'the BEGIN PRIVATE KEY line');
});

test('jwt: only when the header decodes', () => {
  finds('jwt', `cookie=${JWT}; path=/`, JWT);
  ignores('jwt', 'eyJhbGciOi.notajson.x', 'eyJxxxxxxxxxxxx.yyyyyyyy.zzzz');
});

test('passwords inside URLs, also unescaped ones', () => {
  finds('secret', 'postgres://app:s3cret@db:5432/main', 's3cret');
  finds('secret', 'postgres://app:p@ss/w0rd!@db.internal:5432/main?x=1', 'p@ss/w0rd!');
  finds('secret', 'redis://:qwerty@localhost:6379/0', 'qwerty');
  finds('secret', 'https://bob:hunter2@example.com/a@b', 'hunter2');
  finds('secret', 'postgres://u:pw1@host/db?email=a@b.com', 'pw1');
  ignores('secret', 'http://localhost:3000/@vite/client', 'postgres://app:${DB_PASS}@db/main', 'postgres://user:<password>@host/db',
    'https://example.com:8080/x', 'mongodb://h1:27017,h2:27017/db?u=a@b.com', 'postgres://user:****@host/db');
});

test('values named as secrets in config, code, JSON and prose', () => {
  finds('secret', 'DB_PASSWORD=hunter2', 'hunter2');
  finds('secret', 'export API_KEY=abc;123&xyz#1\nX=1', 'abc;123&xyz#1');
  finds('secret', 'DB_PASS=letmein\n', 'letmein');
  finds('secret', '{"password": "a\\"b1", "x": 1}', 'a\\"b1');
  finds('secret', '"{\\"password\\": \\"hunter2!\\"}"', 'hunter2!');
  finds('secret', 'Server=db;Password=Str0ng!;Database=x', 'Str0ng!');
  finds('secret', 'https://x.com/cb?token=abcd1234efgh&user=1', 'abcd1234efgh');
  finds('secret', "const clientSecret = 'abcd1234'", 'abcd1234');
  finds('secret', 'password: str = "hunter2"', 'hunter2');
  finds('secret', 'mytool --password hunter2 --verbose', 'hunter2');
  finds('secret', '<password>hunter2</password>', 'hunter2');
  finds('secret', 'spring.datasource.password: Qwerty1', 'Qwerty1');
  finds('secret', '\u043f\u0430\u0440\u043e\u043b\u044c: \u0441\u043e\u043b\u043d\u044b\u0448\u043a\u043e', '\u0441\u043e\u043b\u043d\u044b\u0448\u043a\u043e');
  finds('secret', `Authorization: Bearer ${filler(30)}`, filler(30));
});

test('very long values are hidden to the end', () => {
  const long = filler(9000);
  for (const text of [`TOKEN=${long}`, `x --token ${long} y`, `"token": "${long}"`, `token: ${long}`]) finds('secret', text, long);
});

test('does not flag code, types, templates, labels and token counts', () => {
  ignores('secret', 'const password = req.body.password;', 'password: string;', 'function f(password: string, token: string) {}',
    'login(password=password)', 'token = tokens[0]', 'const token = getToken(user1)', 'max_tokens: 4096', '"token": 1234567890',
    'PASSWORD=${DB_PASSWORD}', 'password: {{ vault_password }}', 'API_KEY=<your-key>', 'api_key: "YOUR_API_KEY_HERE"', 'API_KEY=your-api-key',
    '"password": "Enter your password"', 'password: ********', 'token_type: bearer', 'secret_name: my-app-1', 'PWD=/srv/app',
    "ask('New password: ');", 'if (password === other1) {}', 'password: !vault |', 'token: process.env.TOKEN', '"pbkdf2-password": "1.2.1"',
    'Password: required', 'Reset your password: click the link below', 'const redactPassword = (value) => 1');
});

test('emails, also with non-Latin letters, but not file names, packages or git remotes', () => {
  finds('email', 'Write to <maria.petrova+x@mail.example.org>.', 'maria.petrova+x@mail.example.org');
  const cyrillic = '\u0438\u0432\u0430\u043d@\u043f\u043e\u0447\u0442\u0430.\u0440\u0444';
  finds('email', `\u041f\u043e\u0447\u0442\u0430: ${cyrillic}, \u0442\u0435\u043b.`, cyrillic);
  ignores('email', 'logo@2x.png', 'react@18.2.0', 'git@github.com:org/repo.git', '@scope/name', 'a@b', '@media.screen');
});

test('phones: international, Russian and US forms', () => {
  for (const phone of ['+7 (916) 123-45-67', '+79161234567', '8 (916) 123-45-67', '8 916 123 45 67', '89161234567', '8 (495) 123-45-67', '+44 20 7946 0958', '+1 415 555 2671', '(415) 555-2671', '415-555-2671']) {
    finds('phone', `tel. ${phone}, thanks`, phone);
  }
  ignores('phone', '1734567890123', '2026-03-02 10:15:22', '+0300', '1e+1234567890', 'id 84951234567', '12-34-56', '550e8400-e29b-41d4-a716-446655440000', '+12345');
});

test('cards need a known prefix and a valid checksum', () => {
  finds('card', 'pay 4111 1111 1111 1111 123 12/28', '4111 1111 1111 1111');
  finds('card', '3782-822463-10005 and 5555555555554444.', '3782-822463-10005', '5555555555554444');
  ignores('card', '4111111111111112', '1234567812345670', '41111111111111110000000', 'a4111111111111111', '0.4111111111111111');
});

test('iban, snils, inn', () => {
  finds('iban', 'IBAN DE89 3704 0044 0532 0130 00 please', 'DE89 3704 0044 0532 0130 00');
  finds('iban', 'GB29NWBK60161331926819', 'GB29NWBK60161331926819');
  ignores('iban', 'DE89 3704 0044 0532 0130 01', 'ZZ89370400440532013000');
  finds('snils', '112-233-445 95', '112-233-445 95');
  finds('snils', '\u0421\u041d\u0418\u041b\u0421 11223344595', '11223344595');
  ignores('snils', '112-233-445 96', 'id 11223344595');
  finds('inn', '\u0418\u041d\u041d 7707083893', '7707083893');
  finds('inn', 'payer 500100732259', '500100732259');
  ignores('inn', 'ts 7707083893', '\u0418\u041d\u041d 7707083894', '\u0432\u0438\u043d\u043d\u044b\u0439 7707083893');
});

test('ip addresses, not versions, masks, loopback or object identifiers', () => {
  finds('ip', 'from 203.0.113.7:443, http://10.0.0.5/x and 10.1.0.0/16', '203.0.113.7', '10.0.0.5', '10.1.0.0');
  ignores('ip', 'v1.2.3.4', 'version 1.2.3.4', '"Version": "1.2.3.4"', '<Version>1.2.3.4</Version>', 'Chrome/120.0.0.0 Safari', 'pkg-1.2.3.4.tgz', 'pkg@1.2.3.4', 'x>=1.2.3.4',
    '1.2.3.4.5', '127.0.0.1', '0.0.0.0', '255.255.255.0', '999.1.1.1', '### 1.2.3.4 Overview', "OID = '2.5.29.14'", '\u0432\u0435\u0440\u0441\u0438\u044f 1.2.3.4');
});

test('large and hostile input stays fast', () => {
  const inputs = ['a'.repeat(1e6), '1 '.repeat(5e5), '4'.repeat(1e6), 'a.'.repeat(5e5), 'password='.repeat(1e5), join('-----BEGIN ', 'PRIVATE KEY-----').repeat(2e4),
    'ab://b:'.repeat(1e5), 'token:e.x(),'.repeat(1e5), '"\\'.repeat(3e5), '<password>'.repeat(5e4), '1.1.1.'.repeat(1e5), 'eyJ'.repeat(2e5), 'x@'.repeat(3e5), '+1('.repeat(2e5), 'DE89 '.repeat(1e5)];
  for (const input of inputs) {
    const started = performance.now();
    redact(input);
    const ms = performance.now() - started;
    assert.ok(ms < 3000, `${input.slice(0, 30)}...: ${Math.round(ms)} ms`);
  }
});
