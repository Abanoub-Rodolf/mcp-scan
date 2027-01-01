#!/usr/bin/env python3
"""Classify README configs by version state and scan with mcp-scan 2.3.0.

Answers: if a missing version were HIGH severity, how many of these public
example configs would newly turn red (HIGH-flagged) that are not red today?
Also counts @latest configs. Scanner: this repo's dist (built from v2.3.0).
"""
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).parent.parent
EV = ROOT / "study-evidence"
LABELS = json.loads((EV / "readme-labels.json").read_text())
SEV = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
FLAGS = {"-y", "--yes", "-q", "--quiet"}


def version_state(server):
    cmd = server.get("command", "")
    args = [a for a in server.get("args", []) if isinstance(a, str)]
    if cmd in ("npx", "uvx", "bunx", "pnpm", "dlx"):
        for a in args:
            if a in FLAGS or a.startswith("-"):
                continue
            if "@" in a[1:]:
                spec = a.rsplit("@", 1)[-1]
                return "latest" if spec == "latest" else "pinned"
            return "missing"
        return "missing"
    if cmd == "docker":
        for a in args:
            if ":" in a and "/" in a:
                return "pinned" if not a.endswith(":latest") else "latest"
        return "other"
    if server.get("url"):
        return "remote"
    return "other"


def scan(path):
    out = EV / ".tmp-readme-scan.json"
    subprocess.run(["node", str(ROOT / "dist" / "index.js"), "ci", "-c", str(path),
                    "--offline", "--max-severity", "low", "--output", str(out)],
                   capture_output=True, text=True, timeout=120, cwd=ROOT)
    try:
        rep = json.loads(out.read_text())
        findings = [f for r in rep.get("results", []) for f in r.get("findings", [])]
        rank = max([SEV.get(str(f.get("severity", "")).upper(), 0) for f in findings], default=-1)
        return rank >= 3, sorted({str(f.get("id")) for f in findings})
    except Exception:
        return None, ["<scan error>"]
    finally:
        out.unlink(missing_ok=True)


rows = []
for item in LABELS:
    doc = json.loads((ROOT / "study-evidence" / item["file"]).read_text())
    states = [version_state(s) for s in doc["mcpServers"].values()]
    state = "mixed" if len(set(states)) > 1 else states[0]
    red, fids = scan(ROOT / "study-evidence" / item["file"])
    rows.append({"id": item["id"], "server": item["server"], "version_state": state,
                 "red_today_high": red, "finding_ids": fids})
    print(rows[-1])

from collections import Counter
total = len(rows)
by_state = Counter(r["version_state"] for r in rows)
red_today = sum(1 for r in rows if r["red_today_high"])
missing = [r for r in rows if r["version_state"] == "missing"]
latest = [r for r in rows if r["version_state"] == "latest"]
summary = {
    "total_configs": total,
    "by_version_state": dict(sorted(by_state.items())),
    "red_today_at_high": red_today,
    "missing_version_count": len(missing),
    "missing_version_newly_red_if_high": sum(1 for r in missing if not r["red_today_high"]),
    "latest_count": len(latest),
    "latest_newly_red_if_high": sum(1 for r in latest if not r["red_today_high"]),
    "rows": rows,
}
(EV / "readme-measure.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
print(json.dumps({k: v for k, v in summary.items() if k != "rows"}, indent=2))
