# Redaction contract (rules v2+)

The shared `stage_core::redact::Redactor` is the only redactor at the capture, write,
export, import, doctor, log and API-response boundaries. This document is the fixed target
for it. The executable form is `crates/stage-core/tests/redaction_corpus.rs` (LEAK_CASES /
KEEP_CASES), also included by the `stage-platform` streaming tests.

## Fail-safe rule
When unsure whether a token is a secret value, redact it. Over-redaction is acceptable.
A leak is not. KEEP_CASES are the only over-redaction guards: operator-facing remediation,
commands, error codes, non-home paths and text that follows a closed secret.

## Scope and guarantee per input class
| Class | Guarantee |
|---|---|
| Free text / logs | A key word (`password`, `passwd`, `pass`, `pwd`, `secret`, `token`, `api key`, `credential(s)`, `private key`, `auth`) followed by `:`/`=`/whitespace: the value is redacted. The value may sit on the next non-blank line (pending key). A quoted value may span lines. An unterminated quote redacts to the end of the stream. |
| Bare credentials | Redacted without a key: `sk-`/`sk_`, `ghp_`/`gho_`/`ghs_`/`ghu_`/`github_pat_`, `glpat-`, `xox[abpr]-`, AWS `AKIA`/`ASIA` ids, JWTs (`eyJ…`.`…`.`…`), PEM `PRIVATE KEY` bodies (every line between BEGIN and END). |
| JSON (structured) | A value under a sensitive key is replaced entirely, including nested values. |
| JSON (as text) | Same as free text. The escapes `\n`, `\r`, `\t` inside strings count as whitespace and line breaks for separators and continuations. |
| YAML-ish | Nested maps: key-only lines keep the key pending. A list under a secret key: every item until a line at or above the key's indent that does not start with `-`. A list of maps under a secret key: every scalar value in that list. Block scalars (`key: \|` / `>`): every more-indented line. A comment-only value (`key: # …`) keeps the key pending. |
| INI | `key = value`. Section headers never satisfy or clear a pending key wrongly. |
| Env dumps | `NAME=value` where NAME contains a key word or ends in `_KEY`, `_PASS`, `_PWD`, `_SECRET`, `_TOKEN`, `_AUTH` or `_CREDENTIAL(S)`, including `export NAME=` and quoted values. |
| HTTP headers | `Authorization`/`Proxy-Authorization` with any scheme (Bearer, Basic, Digest, token), split across lines too. Every `Cookie` value. The `Set-Cookie` value. `X-Api-Key`, `X-Auth-Token`, and any header whose name contains token/secret/key/auth. |
| URLs | The userinfo password (`scheme://user:PASS@host`, any host form). Query parameters named token, access_token, api_key, key, password, secret, code, sig, signature, `X-Amz-Signature`, `X-Amz-Credential`. |
| Shell transcripts | `--password v`, `--password=v`, `-p<v>` attached, `-p v` after `login`/`mysql`/`psql`/`sshpass`, `-u`/`--user user:pass`, and any inline header or env assignment above. |
| Temp paths | The temp root (`/tmp`, `/private/tmp`, `/var/folders/…/…/…`) and its first component become `<TMP>`. The rest of the path stays, so an error names its file (`<TMP>/xdg/state/stage/journal.jsonl`). A trailing `:` belongs to the message, not the path. |
| Identities | Configured homes and accounts, home-directory paths, discovered names (from the first mention on), private IPv4, emails, `.local` and configured hostnames, external ids. |
| Known secrets | Configured values matched literally. A multi-line secret is matched line by line. |

## Streaming
- Output must be byte-identical: for every input and every cut the stream scanner can choose,
  the concatenated streamed output equals `scrub_str(whole)`. The only exception is the
  account-name residual below. Rule counts should match too.
- Bounded state: the carry (`ScrubCarry`) does not grow with input size. It holds a pending key
  kind, an open quote, small indentation contexts (list, block scalar), a PEM flag and the
  discovered-name set (capped; past the cap the export fails).
- No unbounded buffering: pending text is bounded by `stream_max_pending_bytes`. Exceeding it
  is an error (fail closed), never truncation and never unredacted pass-through.
- Carry state resets per stream, archive entry, string value and API response.

## Documented residuals (not blockers)
1. When streaming, an account name discovered from a home path is not redacted before its
   first path mention. Reason: retroactive redaction needs unbounded buffering. Follow-up:
   two-pass export for seekable sources.
2. Known secrets that are transformed (base64, URL or `\u` escaping, terminal wrapping
   mid-token) are not matched. Reason: matching is literal.
3. Bare high-entropy strings with no key, prefix or configuration are not redacted.
   Reason: there is no signal that doesn't redact hashes and ids too.
4. Key words in languages other than English.
5. Key and value split across separate JSON string values or separate files. Reason: each
   value is scrubbed with fresh carry. Structured sensitive keys cover the common case.
6. Binary and visual artifacts. They are excluded from exports and doctor bundles by
   default and are never text-redacted.
7. When streaming, a single token longer than the stream carry window (16 KB) that starts
   with `login` (or a client word) followed by a non-word character, for example
   `tool login-<16 KB of token…> -p X`. If the stream cuts inside that token, its start has
   already been emitted. Reason: a whitespace-only gap cannot leak, because the only token
   start inside it is `login` itself and that cut is withdrawn; only a token that begins with
   the word and runs past the window ends up cut before it is complete.

## Rules-version policy
`REDACTION_RULES_VERSION` goes up whenever the output for any input changes (a new rule, a
changed pattern, changed carry semantics). It never goes down. Import always re-runs the
current rules, whatever the bundle's version. LEAK_CASES are never removed or weakened.
A KEEP case may move to redacted only with a written reason in the PR.
A change that makes a rule redact less (fixing over-redaction) must add LEAK cases for the
neighbouring forms the narrowed rule still has to catch, in the same commit.

## Blocker bar for future reviews
A merge blocker is (a) a secret value that survives on an input of a class in the table
above, or (b) a regression against a previous rules version: an input redacted before that
leaks now. Everything else is a follow-up plus a new corpus entry:
- new, narrower cases outside these classes;
- cosmetic streamed/whole differences in where the redaction marks fall (no leak);
- over-redaction outside KEEP_CASES.
Reviewers add the corpus entry in the same review.
