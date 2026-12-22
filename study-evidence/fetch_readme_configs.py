#!/usr/bin/env python3
"""Fetch public example MCP configs from well-known server READMEs.

Source: official modelcontextprotocol/servers reference servers, src/*/README.md.
Extracts every JSON code block containing "mcpServers". Saves configs and a
SOURCES.md mapping each config to its README URL. Used only to measure how
many real-world example configs carry no pinned version.
"""
import json
import re
import urllib.request
from pathlib import Path

ROOT = Path(__file__).parent
OUT = ROOT / "readme-configs"
(OUT).mkdir(parents=True, exist_ok=True)

API = "https://api.github.com/repos/modelcontextprotocol/servers/contents/src"
req = urllib.request.Request(API, headers={"User-Agent": "thynkq-lab-study", "Accept": "application/vnd.github+json"})
listing = json.loads(urllib.request.urlopen(req, timeout=60).read())
servers = [e["name"] for e in listing if e["type"] == "dir"]
print("official reference servers:", servers)

labels = []
skipped = 0
for name in servers:
    url = f"https://raw.githubusercontent.com/modelcontextprotocol/servers/main/src/{name}/README.md"
    page = f"https://github.com/modelcontextprotocol/servers/blob/main/src/{name}/README.md"
    try:
        text = urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "thynkq-lab-study"}), timeout=60).read().decode()
    except Exception as exc:
        print("skip fetch", name, exc)
        skipped += 1
        continue
    blocks = re.findall(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.S)
    idx = 0
    for b in blocks:
        if "mcpServers" not in b:
            continue
        try:
            doc = json.loads(b)
        except Exception:
            skipped += 1
            continue
        if not isinstance(doc.get("mcpServers"), dict) or not doc["mcpServers"]:
            skipped += 1
            continue
        idx += 1
        cid = f"{name}-{idx:02d}"
        (OUT / f"{cid}.json").write_text(json.dumps(doc, indent=2) + "\n")
        labels.append({"id": cid, "file": f"readme-configs/{cid}.json",
                       "server": name, "source_url": page})

(ROOT / "readme-labels.json").write_text(json.dumps(labels, indent=2, sort_keys=True) + "\n")
lines = ["# README config sources", "",
         "Every config below is a JSON example copied from the linked README.",
         "Repository: https://github.com/modelcontextprotocol/servers (official reference servers).", ""]
for l in labels:
    lines.append(f"- {l['id']}: {l['source_url']}")
lines.append("")
lines.append(f"Total configs: {len(labels)}. Skipped unparseable or empty blocks: {skipped}.")
(OUT / "SOURCES.md").write_text("\n".join(lines) + "\n")
print(f"wrote {len(labels)} configs, skipped {skipped}")
