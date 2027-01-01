Delta since 3df836101256fe36dc39b952161866eabc75c026 (round 2+ verification; only this delta is in scope).

## Scope

Round 1 findings were closed in the commits up to `3df8361` (recall round, action rebuilt) and are outside this delta. The six round 2 findings were closed at HEAD `70a7554` and are restated below for completeness. This delta closes the two findings left by the round 2 verification review (`20270101T115438-mcp-scan-safewords-r2-7785.out.md`): P1 masked-identity dedupe collision and P2 high-alternative combined scan.

## Round 2 findings (already at HEAD 70a7554)

1. P1 - Backslash URL path leaked. `src/utils/unknown-words.ts` `address()`: path segments split on `/[\\/]/`, authority rejects `\`. Regression: `tests/utils/safewords-r2.test.ts`.
2. P1 - Nested `name` keys skipped masking. `src/utils/mask.ts` `wordsIn()`: only the server's own `name` is exempt. Regression: `tests/utils/safewords-r2.test.ts`.
3. P1 - Masking collisions dropped servers in `report`. `src/commands/report.ts`: dedupe key included `configPath` and `toolName`. Regression: `tests/commands/report.test.ts`. This was the partial fix the round 2 verification showed was not enough (see below).
4. P1 - `@` in the path swallowed the userinfo check. `src/utils/unknown-words.ts` `address()`: `@` searched only in the authority. Regression: `tests/utils/safewords-r2.test.ts`.
5. P2 - Numeric/boolean query values exempt from redaction. `src/utils/unknown-words.ts` query loop: no `NUMBER` or boolean exemption. Regression: `tests/utils/safewords-r2.test.ts`.
6. P2 - 16,000 hidden words built one huge alternation. `src/utils/mask.ts` `replacer()`: combined pattern capped at 8192 chars; long texts fail closed to `[redacted]`. Regression: `tests/utils/safewords-r2.test.ts`.

## This delta: round 2 verification findings

### P1 - Masked server identity still collides in `report` dedupe

File/line: `src/commands/report.ts:90` (dedupe key), `src/utils/mask.ts:280` (`where()` masking `serverName`/`toolName`/`configPath`).

Failing input (a): one config file with two servers named `abcdefghijklmnopqrstuvwx` and `bcdefghijklmnopqrstuvwxy` (24 distinct characters each, entropy log2(24) > 4.5, so both are treated as secrets and mask to `[redacted]`), with empty findings. Both masked results had identical `configPath`, `toolName`, `serverName` and `findings`, so the second was dropped and `totalScanned` was 1 instead of 2.

Failing input (b): two config files named after those same names, each holding a server of the same name. The secret segment masks out of `configPath`, `toolName` and `serverName` in both, so both results were byte-identical after masking and the second was dropped.

Fix: `src/utils/mask.ts` `maskReport()` now records, before masking, a SHA-256 digest of the unmasked `configPath`, `toolName`, `serverName` and unmasked findings in a `WeakMap<ServerScanResult, string>` keyed by the masked result object, so the digest never appears in `JSON.stringify` or text output. Re-masking propagates the stored digest instead of hashing masked fields. New exported helper `resultIdentity(result)` returns the digest, falling back to the previous masked-fields key when a result never went through `maskReport` (mocked results). `src/commands/report.ts` dedupes on `resultIdentity(result)`.

Red first: new `tests/commands/report-e2e.test.ts` (real `runScan`/`maskReport`, no mock of `scan.js`) failed all 3 tests before the fix: (a) and (b) returned 1 result instead of 2, and `resultIdentity` was not a function. After the fix all 3 pass, including JSON and text output checks that neither raw name or secret segment appears and `totalScanned === 2` / `2 servers scanned`.

### P2 - 8192-character cap does not stop high-alternative combined scans

File/line: `src/utils/mask.ts:226-227, 233`.

Failing input: 1,000 unique four-character tokens (`t000`..`t999`, combined length 4,999 <= 8192) scanned against `'z'.repeat(1_000_000)`. The old `sources.length > 200 && combined.length > 8192` guard built the 1,000-branch combined lookahead and scanned it at every position, never reaching the `text.length > 1024` fail-closed branch.

Fix: `const oversized = sources.length > 200 || combined.length > 8192;` in `src/utils/mask.ts`. Over 200 sources never construct the combined alternation; long texts fail closed to `MASK`.

Red first: new test in `tests/utils/safewords-r2.test.ts` failed before the fix (returned the 1 MB text unmasked instead of `[redacted]`). After the fix it returns `[redacted]` well under 1s.

## Checks (exact commands, all run in this repo)

- `npm run build && npm run build:action` - exit 0. `action/dist/action.cjs` rebuilt (contains the `sources.length > 200 || combined.length > 8192` guard; minified, identifiers renamed).
- `npm test` - exit 0. 117 test files, 2462 tests passed (includes the 3 new `report-e2e` tests and the new P2 test; the two touched files pass 14/14).
- `npm run typecheck` - exit 0.
- `npm run lint` - exit 0.
- Red-first runs: `npx vitest run tests/utils/safewords-r2.test.ts -t 'many short hidden words'` (failed) and `npx vitest run tests/commands/report-e2e.test.ts` (3 failed), both before the fixes.

Each finding needs its file:line, severity P0, P1 or P2, the failing input, the smallest fix, and what you tried to falsify it.
Last line: SHIP or DO NOT SHIP.
