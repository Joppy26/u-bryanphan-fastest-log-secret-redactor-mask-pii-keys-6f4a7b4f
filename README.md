# Fastest Log Secret Redactor: Mask PII & Keys

[![make.fun · u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![rank](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/Joppy26/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/rank.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/leaderboard?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![reward](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/Joppy26/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/reward.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)

## Description

A make.fun entry that scrubs API keys, email addresses, and 16-digit card
numbers from raw log text in pure Node.js, leaving every other byte
untouched. Replacements run in the brief's exact order:

1. `/(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g` becomes `[KEY]`
2. `/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g` becomes `[EMAIL]`
3. `/\b(?:\d{4}[- ]?){3}\d{4}\b/g` becomes `[CARD]`

Output is byte-for-byte identical to those three `replace` calls,
including the tricky interactions between passes (a key inside an email
destroys the email; a card glued to an email becomes a card once the
email is `[EMAIL]`).

## How it is fast

- The input is processed as a latin1 byte string. Every character the
  patterns name is ASCII, and every byte of a multi-byte UTF-8 sequence
  is a non-matching, non-word character just like the decoded character,
  so results agree with text processing and bytes round-trip exactly
  (CRLF, missing trailing newline, and non-ASCII text are preserved).
- Keys and cards use equivalent regex shapes that V8 executes faster.
- Emails use a manual scan anchored on `@` instead of the regex. The
  naive email regex backtracks over every long alphanumeric run that
  contains no `@`, which dominates its runtime on log text; the manual
  scan reproduces the regex's leftmost, greedy-with-backtracking match
  exactly in linear time.

Verified against the naive three-replace reference on 62,000+ fuzzed
inputs (random soup, structured tokens, adversarial near-misses) plus
the public sample, with zero mismatches.

## Run

Grading mode reads the single `/input/<id>.in` file (or
`$MAKEFUN_INPUT_DIR`) and writes `/output/<id>.out` (or
`$MAKEFUN_OUTPUT_DIR`):

```sh
node main.ts
```

With no mounted input it reads stdin and writes stdout, so the public
sample works as a pipe:

```sh
echo 'user=alice@example.com token=sk_live_AbCd1234EfGh card=4532-1111-2222-3333 ok=200' | node main.ts
# user=[EMAIL] token=[KEY] card=[CARD] ok=200
```

Requires Node.js 22 or later. No dependencies.
