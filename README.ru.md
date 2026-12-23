# redactpipe

![redactpipe: убирает секреты перед отправкой в ИИ](docs/cover.svg)

**Нужно вставить лог в чат с ИИ, а в нём пароли, почта и номера карт.**

[English version](README.md)

redactpipe заменяет их метками. ИИ по-прежнему видит, что `<EMAIL_1>` в первой и в сороковой строке — один и тот же человек. Когда ответ готов, одна команда возвращает настоящие значения.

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

В последней строке лога перед паролем нет `password=`. Он заменён, потому что то же значение нашлось выше, в адресе базы. Номер версии остался на месте.

**Что-то может проскочить.** redactpipe знает шаблоны, а не смысл. Имена, адреса, названия компаний и редкие форматы ключей пройдут, если не указать их через `--hide`. Просмотрите результат, прежде чем вставлять его в чат.

## Как пользоваться

Нужен Node.js 20 или новее. Без зависимостей и без сети: данные никуда не отправляются.

```bash
cat error.log | npx github:cacawaca/redactpipe --map map.json      # можно через stdin
npx github:cacawaca/redactpipe notes.txt --hide "Проект Сокол"     # свои слова
npx github:cacawaca/redactpipe --check report.md                   # код 1, если что-то найдено
```

Без `--map` текст только очищается, вернуть значения будет нельзя. На весь разговор берите один файл: известные значения сохранят свои метки, новые добавятся.

## Что находит

| Тип | Что это | Как избегает ложных срабатываний |
| :- | :- | :- |
| `private-key` | блоки PEM, OpenSSH, PGP, в том числе обрезанные | |
| `jwt` | JSON Web Token | заголовок должен декодироваться |
| `api-key` | OpenAI, Anthropic, GitHub, GitLab, AWS, Google, Slack, Stripe, npm и ещё около 20 | известный префикс и длина |
| `secret` | `password=...`, `пароль: ...`, `"apiKey": "..."`, `--token ...`, `Bearer ...`, пароли в URL | пропускает переменные, типы, `${ШАБЛОНЫ}`, подписи полей, счётчики токенов |
| `iban` | банковские счета | длина для страны и mod 97 |
| `card` | карты, включая «Мир» | известный префикс и алгоритм Луна |
| `inn`, `snils` | ИНН и СНИЛС | контрольные суммы; 10-значный ИНН только если в тексте есть слово «ИНН» |
| `email` | в том числе с кириллицей | пропускает `logo@2x.png`, `react@18.2.0`, `git@github.com` |
| `phone` | `+...`, `8 (9xx)`, американские `(415) 555-0100` | длина по коду страны для +1 и +7 |
| `ip` | IPv4 | пропускает версии, маски, loopback |

## Параметры

| Параметр | Что делает |
| :- | :- |
| `--map <файл>` | сохранить оригиналы; готовая карта дополняется, любой другой файл не трогается |
| `--restore <карта>` | вернуть оригиналы |
| `--loose` | при восстановлении принимать и `EMAIL_1`, `[EMAIL_1]`, `&lt;EMAIL_1&gt;` |
| `--only a,b` / `--skip a,b` | выбрать типы (список: `--types`) |
| `--hide <текст>` / `--keep <текст>` | всегда / никогда не заменять этот текст |
| `--check`, `--json`, `--quiet` | для скриптов; в `--json` оригиналов нет |

Коды возврата: 0 — готово, 1 — `--check` что-то нашёл, 2 — ошибка в параметрах или файл не читается. Из JavaScript: `import { redact, restore } from 'redactpipe'`.

## Что гарантируется

Если очистить текст и восстановить его, получатся те же байты. Это проверяется на тысячах случайных текстов, где секреты перемешаны с испорченными метками, управляющими символами и `$&`. Если в тексте уже есть `<EMAIL_1>`, это имя не займёт новое значение.

Одно исключение: если передать готовую карту, а в новом тексте уже стоят метки из неё, они считаются теми же значениями.

## Ограничения

- Карта — обычный текст со всеми оригиналами. Не коммитьте её и удалите, когда закончите.
- Не находит имена, почтовые адреса, паспорта, IPv6 и секреты без известного префикса и без говорящего имени рядом.
- `password = letmein` с пробелами и без цифр похоже на код и остаётся. `password=letmein` заменяется.
- Текст должен быть в UTF-8 или в UTF-16 с BOM. Весь ввод читается в память.
- Некоторые чаты прячут `<EMAIL_1>`, принимая его за HTML-тег. Копируйте исходный текст ответа или попросите ответить в блоке кода.

**Похожие проекты:** [Microsoft Presidio](https://github.com/microsoft/presidio) находит имена и места с помощью языковых моделей и подходит для серверных конвейеров. [gitleaks](https://github.com/gitleaks/gitleaks) ищет секреты в репозиториях и истории git.

## Лицензия

<!-- family -->
## Другие инструменты

Маленькие, без зависимостей, каждый делает одно дело.

| | |
| :- | :- |
| **Экономия токенов** | [bigreads](https://github.com/cacawaca/bigreads) · [cachebreak](https://github.com/cacawaca/cachebreak) · [codeskim](https://github.com/cacawaca/codeskim) · [ctxbill](https://github.com/cacawaca/ctxbill) · [jsonslim](https://github.com/cacawaca/jsonslim) · [schemabrief](https://github.com/cacawaca/schemabrief) · [abbench](https://github.com/cacawaca/abbench) |
| **Дизайн** | [a11ypeek](https://github.com/cacawaca/a11ypeek) · [contrastfix](https://github.com/cacawaca/contrastfix) · [darkgap](https://github.com/cacawaca/darkgap) · [design-direction](https://github.com/cacawaca/design-direction) · [huekit](https://github.com/cacawaca/huekit) · [offgrid](https://github.com/cacawaca/offgrid) · [sloplook](https://github.com/cacawaca/sloplook) · [spriteproof](https://github.com/cacawaca/spriteproof) |
| **Безопасность** | [hiddenink](https://github.com/cacawaca/hiddenink) · [skillguard](https://github.com/cacawaca/skillguard) · [staylane](https://github.com/cacawaca/staylane) |
| **Код и агенты** | [shiftbook](https://github.com/cacawaca/shiftbook) · [agentsync](https://github.com/cacawaca/agentsync) · [diffdesk](https://github.com/cacawaca/diffdesk) · [envgap](https://github.com/cacawaca/envgap) · [ghostimport](https://github.com/cacawaca/ghostimport) · [handoff](https://github.com/cacawaca/handoff) · [lazyscan](https://github.com/cacawaca/lazyscan) · [realapi](https://github.com/cacawaca/realapi) · [truexit](https://github.com/cacawaca/truexit) · [winwise](https://github.com/cacawaca/winwise) |
| **Разработка ИИ-приложений** | [anytoken](https://github.com/cacawaca/anytoken) · [fakellm](https://github.com/cacawaca/fakellm) · [jsonmend](https://github.com/cacawaca/jsonmend) · [mcpcheck](https://github.com/cacawaca/mcpcheck) · [mdchunk](https://github.com/cacawaca/mdchunk) · [minieval](https://github.com/cacawaca/minieval) · [sturdyfetch](https://github.com/cacawaca/sturdyfetch) |
| **Тексты и данные** | [csvpeek](https://github.com/cacawaca/csvpeek) · [deslop](https://github.com/cacawaca/deslop) · [i18ngap](https://github.com/cacawaca/i18ngap) · [keepaccents](https://github.com/cacawaca/keepaccents) · [readmeproof](https://github.com/cacawaca/readmeproof) · [texttraps](https://github.com/cacawaca/texttraps) · [srtcheck](https://github.com/cacawaca/srtcheck) |
<!-- /family -->

MIT
