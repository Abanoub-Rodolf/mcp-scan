# Missing-version severity measurement (2026-12-22)

32 public example configs from the official modelcontextprotocol/servers
reference server READMEs (7 servers, links in readme-configs/SOURCES.md),
scanned offline with mcp-scan 2.3.0 built from tag v2.3.0.

- Red at HIGH today: 1 of 32.
- Version states: missing 10, pinned 2, remote 6, other 14 (docker and
  local/python launches without an npx/uvx package spec).
- "@latest" appears in 0 of 32 examples.
- If a missing version were HIGH, 10 more configs turn red: 10 of 32 (31%).

Pick: "@latest" on npx/uvx is HIGH. A missing version is MEDIUM.
Missing-is-HIGH would make roughly a third of official example configs
fail a HIGH CI gate, most of them the documented install path itself.
MEDIUM keeps the finding visible in reports without blocking at HIGH.
