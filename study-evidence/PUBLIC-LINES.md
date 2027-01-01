# Public lines the TQ-S-03 study shows untrue for mcp-scan 2.3.0

Checked 2026-12-22 against: README at GitLab tag v2.3.0 (same text as the npm
page), package.json description at v2.3.0, and thynkq.com/products/mcp-scan
fetched the same day. Evidence is the 400-config study of npm 2.3.0 offline
(sensitivity 0.585 overall) unless a count is stated. Nothing public was changed.
Corrected wording is written for the fixed scanner, so it can go live with the fix.

## README / npm page

1. "detecting leaked secrets, prompt injection risks, supply-chain vulnerabilities,
   and data flow issues" (intro, line 14)
   Untrue as a blanket promise for 2.3.0: 83 of 200 planted problems were missed,
   including every unpinned package. Corrected: "detecting common leaked-secret
   patterns, prompt injection risks, known supply-chain problems, and data flow
   issues. Coverage is measured in our published study (TQ-S-03); pinning,
   docker launches, and bare-format secrets have named limits there."

2. Table row: "Exposed Secret | CRITICAL | Hardcoded API keys, tokens, or passwords in config"
   Untrue for bare-format secrets: 10 of 10 AWS-style bare secrets under
   AWS_SECRET_ACCESS_KEY drew only MEDIUM high-entropy-value, no CRITICAL.
   Corrected: "Exposed Secret | CRITICAL | Hardcoded keys matching known provider
   patterns. Other high-entropy values: MEDIUM, or HIGH under credential-like
   variable names (SECRET, TOKEN, API_KEY and similar)."

3. Table row: "Typosquatting | HIGH | Package name closely resembles a trusted popular package"
   Untrue for uvx launches (never graded: 0 findings on uvx misspellings) and
   for misspellings of mcp-server-fetch (3 sampled styles, 3 misses).
   Corrected: "Typosquatting | HIGH | Package name closely resembles a trusted
   popular package, checked for npx, npm and uvx launches."

4. Table row: "Overly Broad Permissions | HIGH | Server requests filesystem or shell access it does not need"
   Wrong in both directions for 2.3.0: docker --privileged with the host root
   mounted passed (10 of 10 missed), a bare home directory graded only MEDIUM
   (10 of 10 missed at HIGH), and scoped "~/projects/<name>" folders flagged
   HIGH (20 of 20 false alarms in the study).
   Corrected: "Overly Broad Permissions | HIGH | Server requests the host root,
   a privileged container, the home directory itself, or shell access it does
   not need. Named subfolders such as ~/projects/alpha are not flagged."

5. No table row promises pinning, and the Supply Chain Risk row covers only
   low-trust packages. For 2.3.0 the gap is total: @latest and missing versions
   drew no finding in 50 of 50 configs, online spot checks included. Add a row:
   "Unpinned Package | HIGH (@latest), MEDIUM (no version) | Package resolves to
   whatever version is newest at install time instead of a fixed release."

6. "No telemetry. No data leaves your machine." (line 20)
   True about data leaving, silent about data written: an offline CI scan in
   2.3.0 created and updated state under ~/.mcp-scan (audit log, baseline key,
   known-servers store and backups). Corrected: "No telemetry. No data leaves
   your machine. CI mode writes nothing; interactive scans keep a local audit
   log and server baseline under ~/.mcp-scan."

7. package.json description (also the npm sidebar): "and 17 security checks"
   The README table at v2.3.0 lists 18 checks. Counts disagree inside the same
   release. Corrected: count the table rows, or drop the number.

8. CLI `scanners` list keeps the same overclaims in short form:
   "permission-scanner: Flags overly broad filesystem permissions (e.g. / instead of ~/projects)"
   Study: "~/projects/alpha" was flagged HIGH, the opposite of the example.
   Corrected after fix 3, the example becomes true; keep the example and ship
   the fix together, or drop the example until then.

## thynkq.com/products/mcp-scan (fetched 2026-12-22)

9. Scanner table: "Secrets Detection | Entropy-based scanning for API keys and
   tokens. | High"
   Entropy findings in 2.3.0 are MEDIUM; HIGH understates the miss and overstates
   the grade. Corrected: "Pattern-matched secrets CRITICAL; entropy-based
   scanning MEDIUM, HIGH under credential-like variable names."

10. Scanner table: "Package Audit | Audits package manifests and dependency hygiene. | High"
   Claims about dependency hygiene include pinning, which 2.3.0 does not
    check at all (0 of 50). Corrected: "Audits package manifests and dependency
    hygiene, including version pinning: @latest HIGH, missing version MEDIUM."

11. Stats strip: "16 Scanners" and "6 of the 16 specialized scanners"
    2.3.0 ships 17 scanner modules under src/scanners and its own `scanners`
    command lists 17 rows. Corrected: 17, or recount from the CLI list.

12. Stats strip: "18 named finding types"
    The code's single-source registry FINDING_IDS at v2.3.0 has 67 ids. 18
    matches the README check table, not the finding registry. Corrected:
    "18 check classes, 67 finding types", or drop the second number.

## Lines checked and found true

- "52+ formats" for secret patterns: SECRET_PATTERNS has 52 named patterns.
- "17 supported AI clients and tools": the products page lists 17 names.
- The hosted capture is honestly labeled "Captured with CLI v2.1.0 on
  2026-10-10"; its CRITICAL exposed-secret example still reproduces in 2.3.0
  for prefixed token formats.
- "No telemetry... nothing phones home" in offline mode: no network calls were
  observed in offline study runs; the issue is local writes (item 6), not phones-home.
