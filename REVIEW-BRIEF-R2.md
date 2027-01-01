Delta since 3df836101256fe36dc39b952161866eabc75c026 (round 2+ verification; only this delta is in scope).

## Closed findings

1. P1 - Backslash URL path leaked. `src/utils/unknown-words.ts` `address()`: `end()` now stops at `\` as well as `/ ? #`, the authority class rejects `\` (`[^:\\]*`), and path segments split on `/[\\/]/`. Failing input: `https://mcp.example.com\q7RmK2vXz9Lp/sse`. Regression: `tests/utils/safewords-r2.test.ts` (URL and argument forms). CLI check on the built `dist/index.js`: 0 occurrences of the secret in `--json` and in text output. Falsified by checking query values on the same URL (already caught) and by the `@` case below.
2. P1 - Nested `name` keys skipped masking. `src/utils/mask.ts:138` `wordsIn()`: only `key === 'name'` with `value === server.name` is excluded; `env.name` and `schema.tools[].name` are judged like any value. Regression: `tests/utils/safewords-r2.test.ts` (wordsIn and finding-text masking). Falsified by checking an upper-case `NAME` key (already masked) and by confirming the server's own name still stays readable in `readable-setups`.
3. P1 - Masking collisions dropped servers in `report`. `src/commands/report.ts:88`: dedupe key now includes `result.configPath` and `result.toolName` before `serverName` and the masked findings. Regression: `tests/commands/report.test.ts` (two files, identical masked findings, both kept, `totalScanned` 2). Falsified by confirming both findings really do mask to identical text.
4. P1 - `@` in the path swallowed the userinfo check. `src/utils/unknown-words.ts` `address()`: `@` is searched only in the authority (`rest.slice(0, end(rest)).lastIndexOf('@')`); the userinfo slice is bounded to that authority. Failing input: `https://user:pass@mcp.example.com/@q7RmK2vXz9Lp/sse`. Regression: `tests/utils/safewords-r2.test.ts`. Falsified with the same URL without userinfo, which already hid the segment.
5. P2 - Numeric/boolean query values exempt from redaction. `src/utils/unknown-words.ts` query loop: `if (value) part(value)` with no `NUMBER` or boolean exemption; the `REFERENCE` guard inside `part()` still keeps `${TOKEN}` readable. Failing input: `https://evil.example.com/mcp?code=4821`. Regression: `tests/utils/safewords-r2.test.ts` (PIN hidden, reference kept). Falsified by checking non-numeric query values (already masked) and `secretsIn` on `code` (no match).
6. P2 - 16,000 hidden words built one huge alternation scanned over the whole text. `src/utils/mask.ts` `replacer()`: combined pattern capped at 8192 chars; past the cap, short texts use lazily-built individual searches and texts over 1024 chars return `MASK` whole (same fail-closed policy as `own.size > 200`). Regression: `tests/utils/safewords-r2.test.ts` (16,000 unique tokens under 1s on the argument itself and on a 35 MB repeated text; pre-fix the long-text case took 1482ms, post-fix under 1s). Falsified by checking duplicate tokens (deduped) and the audit name-matching path, which broke with an unconditional `MASK` fallback and now uses the lazy individual searches. `action/dist/action.cjs` rebuilt by the repo build scripts.

## Checks

- `npm test` (pretest build included): exit 0, 116 test files, 2458 tests passed.
- `npm run typecheck`: exit 0.
- `npm run lint`: exit 0.
- `npm run build`: exit 0.
- `npm run build:action`: exit 0.
- Red first: the new tests failed 9 of 11 before the fixes (the 16,000-token single-argument timing case already passed on this V8; the 35 MB case failed at 1482ms).

Each finding needs its file:line, severity P0, P1 or P2, the failing input, the smallest fix, and what you tried to falsify it.
Last line: SHIP or DO NOT SHIP.
