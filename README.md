# redactpipe

![redactpipe: Secrets out before the AI sees them, back in after](docs/cover.svg)

**You want to paste a log into an AI chat, and it is full of passwords, emails and card numbers.**

[Русская версия](README.ru.md)

redactpipe replaces them with placeholders. The AI still sees that `<EMAIL_1>` in line 1 and in line 40 is the same person. When you get the answer, one command puts the real values back.

```console
$ npx github:cacawaca/redactpipe error.log --map map.json
10:15:22 ERROR checkout failed for <EMAIL_1> (<IP_1>)
  DATABASE_URL=postgres://shop:<SECRET_1>@db.internal:5432/shop
  card <CARD_1>, phone <PHONE_1>
  retry with password <SECRET_1> also failed, client v1.2.3.4
redactpipe: replaced 1 email, 1 ip, 2 secret, 1 card, 1 phone
redactpipe: map.json holds the originals: do not commit or share it.

$ npx github:cacawaca/redactpipe --restore map.json answer.txt
Ask maria.petrova@example.org to check the card 4111 1111 1111 1111. The password Tr0ub4dor is rejected by the database, so rotate it.
redactpipe: restored 3 of 5 values in the map
```

The password in the last log line has no `password=` in front of it. It was replaced because the same value was found in the URL above. The version number stayed.

**It can miss things.** redactpipe knows patterns, not meaning. Names, addresses, company names and unusual key formats go through unless you list them with `--hide`. Read the output before you paste it.

## Usage

Needs Node.js 20 or newer. No dependencies, no network, nothing is sent anywhere.

```bash
cat error.log | npx github:cacawaca/redactpipe --map map.json      # stdin works too
npx github:cacawaca/redactpipe notes.txt --hide "Project Falcon"   # your own words
npx github:cacawaca/redactpipe --check report.md                   # exit 1 if something is found
```

Without `--map` the text is only redacted and cannot be restored. Use the same map for a whole conversation: known values keep their placeholder, new ones are added.

## What it detects

| Type | What | How false alarms are avoided |
| :- | :- | :- |
| `private-key` | PEM, OpenSSH, PGP blocks, also cut off | |
| `jwt` | JSON Web Tokens | the header must decode |
| `api-key` | OpenAI, Anthropic, GitHub, GitLab, AWS, Google, Slack, Stripe, npm and about 20 more | known prefix and length |
| `secret` | `password=...`, `"apiKey": "..."`, `--token ...`, `Bearer ...`, passwords in URLs | skips variables, types, `${TEMPLATES}`, labels, token counts |
| `iban` | bank accounts | country length and mod 97 |
| `card` | payment cards, including Mir | known prefix and Luhn |
| `inn`, `snils` | Russian taxpayer and pension numbers | checksums; 10-digit INN only if the text mentions INN |
| `email` | also with Cyrillic letters | skips `logo@2x.png`, `react@18.2.0`, `git@github.com` |
| `phone` | `+...`, Russian `8 (9xx)`, US `(415) 555-0100` | length by country code for +1 and +7 |
| `ip` | IPv4 | skips versions, masks, loopback |

## Options

| Option | Effect |
| :- | :- |
| `--map <file>` | save the originals; an existing map is extended, any other file is refused |
| `--restore <map>` | put the originals back |
| `--loose` | on restore, accept `EMAIL_1`, `[EMAIL_1]` and `&lt;EMAIL_1&gt;` too |
| `--only a,b` / `--skip a,b` | choose types (`--types` lists them) |
| `--hide <text>` / `--keep <text>` | always / never replace this text |
| `--check`, `--json`, `--quiet` | for scripts; `--json` never contains the originals |

Exit codes: 0 done, 1 `--check` found something, 2 bad usage or unreadable input. From JavaScript: `import { redact, restore } from 'redactpipe'`.

## What is guaranteed

Redacting a text and restoring it gives back the same bytes. This is tested on thousands of random texts that mix secrets with broken placeholders, control characters and `$&`. If the text already contains `<EMAIL_1>`, that name is not used for a new value.

One exception: if you pass an existing map and the new text already contains placeholders from it, they are treated as those values.

## Limits

- The map is plain text and holds every original. Do not commit it; delete it when you are done.
- Not detected: names, postal addresses, passport numbers, IPv6, secrets with no known prefix and no telling name next to them.
- `password = letmein` with spaces and no digits looks like code and is left alone. `password=letmein` is replaced.
- Input must be UTF-8, or UTF-16 with a BOM. The whole input is read into memory.
- Some chats hide `<EMAIL_1>` as if it were an HTML tag. Copy the raw answer, or ask for it in a code block.

**Related:** [Microsoft Presidio](https://github.com/microsoft/presidio) uses language models to find names and places and suits server pipelines. [gitleaks](https://github.com/gitleaks/gitleaks) searches repositories and git history for secrets.

<!-- family -->
## More tools

Small, no dependencies, one job each.

| | |
| :- | :- |
| **Saving tokens** | [bigreads](https://github.com/cacawaca/bigreads) · [cachebreak](https://github.com/cacawaca/cachebreak) · [codeskim](https://github.com/cacawaca/codeskim) · [ctxbill](https://github.com/cacawaca/ctxbill) · [jsonslim](https://github.com/cacawaca/jsonslim) · [schemabrief](https://github.com/cacawaca/schemabrief) · [abbench](https://github.com/cacawaca/abbench) |
| **Design** | [a11ypeek](https://github.com/cacawaca/a11ypeek) · [contrastfix](https://github.com/cacawaca/contrastfix) · [darkgap](https://github.com/cacawaca/darkgap) · [design-direction](https://github.com/cacawaca/design-direction) · [huekit](https://github.com/cacawaca/huekit) · [offgrid](https://github.com/cacawaca/offgrid) · [sloplook](https://github.com/cacawaca/sloplook) · [spriteproof](https://github.com/cacawaca/spriteproof) |
| **Safety** | [hiddenink](https://github.com/cacawaca/hiddenink) · [skillguard](https://github.com/cacawaca/skillguard) · [staylane](https://github.com/cacawaca/staylane) |
| **Code and agents** | [shiftbook](https://github.com/cacawaca/shiftbook) · [agentsync](https://github.com/cacawaca/agentsync) · [diffdesk](https://github.com/cacawaca/diffdesk) · [envgap](https://github.com/cacawaca/envgap) · [ghostimport](https://github.com/cacawaca/ghostimport) · [handoff](https://github.com/cacawaca/handoff) · [lazyscan](https://github.com/cacawaca/lazyscan) · [realapi](https://github.com/cacawaca/realapi) · [truexit](https://github.com/cacawaca/truexit) · [winwise](https://github.com/cacawaca/winwise) |
| **Building AI apps** | [anytoken](https://github.com/cacawaca/anytoken) · [fakellm](https://github.com/cacawaca/fakellm) · [jsonmend](https://github.com/cacawaca/jsonmend) · [mcpcheck](https://github.com/cacawaca/mcpcheck) · [mdchunk](https://github.com/cacawaca/mdchunk) · [minieval](https://github.com/cacawaca/minieval) · [sturdyfetch](https://github.com/cacawaca/sturdyfetch) |
| **Text and data** | [csvpeek](https://github.com/cacawaca/csvpeek) · [deslop](https://github.com/cacawaca/deslop) · [i18ngap](https://github.com/cacawaca/i18ngap) · [keepaccents](https://github.com/cacawaca/keepaccents) · [readmeproof](https://github.com/cacawaca/readmeproof) · [texttraps](https://github.com/cacawaca/texttraps) · [srtcheck](https://github.com/cacawaca/srtcheck) |
<!-- /family -->

## License

MIT
