# TQ-S-03 fix round evidence (2026-12-22)

Base: GitLab tag v2.3.0 (commit 30079ad). Built dist from this tag matched the
npm mcp-scan@2.3.0 package byte-for-byte: 39 of 39 dist files identical.
Tarball sha512 recorded in the study repo PROTOCOL.md addendum.
Working branch: recall-fixes. Nothing pushed.

Baseline full suite at v2.3.0 (npm test): 1765 passed, 1 failed
(tests/commands/proxy-lifecycle.test.ts timing timeout), 1766 total.
That one test passed 11/11 when rerun alone. Test files: 95 passed, 1 failed.

One red-then-green test per ticket. Each ticket is one commit.

| Ticket | Red first | Green after fix | Commit |
|---|---|---|---|
| 1 pinning (@latest HIGH, missing MEDIUM) | 7 failed (scanPinning missing) | 33 passed (pinning + package + lib-exports) | c8fb696 |
| 2 docker privileged / host root mount | 2 failed, 4 passed | 34 passed (permission + false-positives) | 5a5e953 |
| 3 tilde subfolders + bare home HIGH | 4 failed, 8 passed | 40 passed (permission + false-positives) | b57f4b5 |
| 4 entropy HIGH under credential key names | 1 failed, 32 passed | 61 passed (secret + false-positives) | 1b0d52d |
| 5 typosquat unscoped names + uvx | 3 failed, 8 passed | 156 passed (typosquat + registry + package) | 6c6f00c |
| 6 stateless CI (no audit/baseline writes) | 1 failed | 91 passed (ci-stateless, ci, ci.max-severity, audit-logger x2, baseline-key-path). First fix attempt kept the read-only baseline-key assert after its existing test failed; only writes are gated. | cb07cf7 |

Severity pick for ticket 1, from README-MEASURE.md: 32 official example configs,
10 missing a version, 0 using @latest, 1 red at HIGH today. Missing-as-HIGH would
newly redden 10 of 32 (31%). So @latest is HIGH and missing is MEDIUM.

Regression on the seen 400 configs (study repo, results/regression-results.json):
sensitivity 0.585 -> 0.875, specificity 0.900 -> 1.000, false positives 20 -> 0.
Per class: broad 50/50, exposed_secret 50/50, typosquat 50/50, unpinned 25/50
(@latest half at HIGH, missing half MEDIUM by the pick above). This is a
regression score on configs the fixes were written against, not the published
after number. That needs the unseen set.

Final full suite after all fixes (npm test): 1788 passed, 1 failed, 1789 total.
The 1 failure is the same proxy-lifecycle timing test that failed at baseline
(it passes alone; see baseline note above). Golden CLI files were refreshed in
a follow-up commit after the pinning rule changed fixture output: the golden
diff adds only unpinned-package findings (6 lines).
