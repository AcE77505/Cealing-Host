#!/usr/bin/env python3
"""Append a Markdown summary of update-report.json to $GITHUB_STEP_SUMMARY."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path


def main() -> int:
    report_path = Path(sys.argv[1] if len(sys.argv) > 1 else "update-report.json")
    out = sys.stdout
    summary_file = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_file:
        out = open(summary_file, "a", encoding="utf-8")

    if not report_path.exists():
        print("## Cealing-Host rules update\n\nno report produced", file=out)
        return 0

    r = json.loads(report_path.read_text(encoding="utf-8"))
    print("## Cealing-Host rules update\n", file=out)
    print(f"- total rules: **{r['total']}**", file=out)
    print(f"- added by source: `{json.dumps(r['added_by_source'], ensure_ascii=False)}`", file=out)
    print(f"- skipped: `{json.dumps(r['skipped'], ensure_ascii=False)}`", file=out)
    print("\n| source | ok | rules | url |", file=out)
    print("|---|---|---|---|", file=out)
    for s in r.get("sources", []):
        print(
            f"| {s['name']} | {s.get('ok')} | {s.get('rules', '-')} | "
            f"{s.get('url', s.get('error', '-'))} |",
            file=out,
        )
    p = r.get("probe", {})
    if p.get("enabled"):
        print(
            f"\n- probe: {p['probed'] - p['failed']}/{p['probed']} ok, {p['failed']} failed",
            file=out,
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
