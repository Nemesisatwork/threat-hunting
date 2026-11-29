#!/usr/bin/env python3
"""Generate a MITRE ATT&CK Navigator v4.5 JSON layer from repository hunts.

Scans platform directories (kql/, spl/, cql/) for hunt Markdown briefs,
extracts Hunt IDs, titles, tactics, platforms, and MITRE ATT&CK technique IDs,
and writes an ATT&CK Navigator Enterprise layer JSON file.

Usage:
    python3 scripts/generate_navigator_layer.py
    python3 scripts/generate_navigator_layer.py --output attack-navigator-layer.json
    python3 scripts/generate_navigator_layer.py --check
"""

from __future__ import annotations

import argparse
from collections import defaultdict
import json
from pathlib import Path
import re
import sys
from typing import Any

PLATFORMS = ("kql", "spl", "cql")
HUNT_ID_RE = re.compile(r"\bTH-(?:KQL|SPL|CQL)-\d{4}\b")
TECHNIQUE_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")

# Coverage color ramp by number of hunts covering a technique
COLOR_SINGLE = "#9ecae1"   # 1 hunt
COLOR_DOUBLE = "#4292c6"   # 2 hunts
COLOR_MULTI = "#08519c"    # 3+ hunts


def extract_title(text: str, fallback_stem: str) -> str:
    """Extract hunt title from YAML frontmatter or first Markdown H1 heading."""
    fm_match = re.match(r"^---\s*\n(.*?)\n---\s*\n", text, flags=re.DOTALL)
    if fm_match:
        for line in fm_match.group(1).splitlines():
            m = re.match(r"^\s*title\s*:\s*['\"]?(.+?)['\"]?\s*$", line, flags=re.IGNORECASE)
            if m:
                return m.group(1).strip()

    for line in text.splitlines():
        if line.startswith("# "):
            heading = line[2:].strip()
            # Strip leading "TH-XXX-0000:" prefix if present
            heading = re.sub(r"^TH-(?:KQL|SPL|CQL)-\d{4}\s*[:\-–—]\s*", "", heading)
            return heading.strip()

    return fallback_stem.replace("-", " ").title()


def extract_techniques(text: str) -> list[str]:
    """Extract unique MITRE ATT&CK technique/sub-technique IDs in sorted order."""
    # Prefer metadata block (first 40 lines) if present, then fall back to full text
    header_chunk = "\n".join(text.splitlines()[:40])
    found = set(TECHNIQUE_RE.findall(header_chunk))
    if not found:
        found = set(TECHNIQUE_RE.findall(text))
    return sorted(found)


def discover_hunts(repo_root: Path) -> list[dict[str, Any]]:
    """Discover all hunt Markdown briefs under kql/, spl/, and cql/."""
    hunts: list[dict[str, Any]] = []

    for platform in PLATFORMS:
        platform_dir = repo_root / platform
        if not platform_dir.is_dir():
            continue

        for md_path in sorted(platform_dir.rglob("*.md")):
            if md_path.name.lower() == "readme.md":
                continue

            text = md_path.read_text(encoding="utf-8")
            rel_parts = md_path.relative_to(platform_dir).parts
            tactic = rel_parts[0] if len(rel_parts) > 1 else "uncategorized"

            id_match = HUNT_ID_RE.search(text)
            hunt_id = id_match.group(0) if id_match else md_path.stem.upper()
            title = extract_title(text, md_path.stem)
            techniques = extract_techniques(text)

            if not techniques:
                continue

            hunts.append(
                {
                    "id": hunt_id,
                    "platform": platform.upper(),
                    "tactic": tactic,
                    "title": title,
                    "path": md_path.relative_to(repo_root).as_posix(),
                    "techniques": techniques,
                }
            )

    return hunts


def build_navigator_layer(
    hunts: list[dict[str, Any]],
    layer_name: str = "Threat Hunting Coverage",
    attack_version: str = "17",
) -> dict[str, Any]:
    """Build a MITRE ATT&CK Navigator v4.5 Enterprise layer dictionary."""
    by_technique: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for hunt in hunts:
        for tech_id in hunt["techniques"]:
            by_technique[tech_id].append(hunt)

    technique_entries: list[dict[str, Any]] = []
    for tech_id in sorted(by_technique):
        entries = sorted(by_technique[tech_id], key=lambda h: h["id"])
        score = len(entries)
        platforms = sorted({h["platform"] for h in entries})

        if score >= 3:
            color = COLOR_MULTI
        elif score == 2:
            color = COLOR_DOUBLE
        else:
            color = COLOR_SINGLE

        comment_lines = [
            f"{h['id']} ({h['platform']}): {h['title']}" for h in entries
        ]

        technique_entries.append(
            {
                "techniqueID": tech_id,
                "score": score,
                "color": color,
                "comment": "\n".join(comment_lines),
                "enabled": True,
                "metadata": [
                    {"name": "Platforms", "value": ", ".join(platforms)},
                    {"name": "Hunts", "value": ", ".join(h["id"] for h in entries)},
                ],
                "showSubtechniques": "." in tech_id,
            }
        )

    platform_counts: dict[str, int] = defaultdict(int)
    for hunt in hunts:
        platform_counts[hunt["platform"]] += 1

    summary_parts = [f"{p}: {platform_counts[p]}" for p in ("KQL", "SPL", "CQL") if platform_counts[p]]
    description = (
        f"Automated ATT&CK coverage map for {len(hunts)} threat hunts "
        f"({', '.join(summary_parts)}) across {len(technique_entries)} techniques."
    )

    return {
        "name": layer_name,
        "versions": {
            "attack": attack_version,
            "navigator": "5.1.0",
            "layer": "4.5",
        },
        "domain": "enterprise-attack",
        "description": description,
        "filters": {
            "platforms": [
                "Windows",
                "Linux",
                "macOS",
                "Identity Provider",
                "Office Suite",
                "SaaS",
                "IaaS",
                "Network Devices",
            ]
        },
        "sorting": 3,
        "layout": {
            "layout": "side",
            "aggregateFunction": "average",
            "showID": True,
            "showName": True,
            "showAggregateScores": False,
            "countUnscored": False,
        },
        "hideDisabled": False,
        "techniques": technique_entries,
        "gradient": {
            "colors": [COLOR_SINGLE, COLOR_DOUBLE, COLOR_MULTI],
            "minValue": 1,
            "maxValue": 3,
        },
        "legendItems": [
            {"label": "1 Hunt", "color": COLOR_SINGLE},
            {"label": "2 Hunts", "color": COLOR_DOUBLE},
            {"label": "3+ Hunts", "color": COLOR_MULTI},
        ],
        "metadata": [],
        "links": [],
        "showTacticRowBackground": False,
        "tacticRowBackground": "#dddddd",
        "selectTechniquesAcrossTactics": True,
        "selectSubtechniquesWithParent": False,
    }


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Generate a MITRE ATT&CK Navigator JSON layer from hunt briefs."
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Repository root directory (default: parent of scripts/).",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Output JSON path (default: <root>/attack-navigator-layer.json).",
    )
    parser.add_argument(
        "--name",
        default="Threat Hunting Coverage",
        help="Display name for the Navigator layer.",
    )
    parser.add_argument(
        "--attack-version",
        default="17",
        help="MITRE ATT&CK version string (default: 17; T1204.004 needs v17+).",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Exit non-zero if the existing output file is missing or out of date.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    repo_root = args.root.resolve()
    output_path = (args.output or (repo_root / "attack-navigator-layer.json")).resolve()

    hunts = discover_hunts(repo_root)
    if not hunts:
        print("Error: No hunts with MITRE ATT&CK technique IDs were found.", file=sys.stderr)
        return 1

    layer = build_navigator_layer(
        hunts=hunts,
        layer_name=args.name,
        attack_version=args.attack_version,
    )
    rendered = json.dumps(layer, indent=2) + "\n"

    if args.check:
        if not output_path.exists():
            print(f"Error: {output_path} does not exist. Run scripts/generate_navigator_layer.py.", file=sys.stderr)
            return 1
        existing = output_path.read_text(encoding="utf-8")
        if existing != rendered:
            print(
                f"Error: {output_path} is out of date. Run scripts/generate_navigator_layer.py and commit the update.",
                file=sys.stderr,
            )
            return 1
        print(f"OK: {output_path} is up to date ({len(hunts)} hunts, {len(layer['techniques'])} techniques).")
        return 0

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(rendered, encoding="utf-8")
    print(f"Generated {output_path} ({len(hunts)} hunts, {len(layer['techniques'])} techniques).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
