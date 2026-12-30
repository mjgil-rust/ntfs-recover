#!/usr/bin/env python3
"""Merge conformance JSON reports into a Markdown scoreboard."""

from __future__ import annotations

import argparse
import json
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--reports", nargs="+", required=True)
    parser.add_argument("--output", default="-")
    args = parser.parse_args()

    lines = [
        "## NTFS conformance scoreboard",
        "",
        "| report | platform | oracle | passed | failed | skipped |",
        "|---|---|---|---:|---:|---:|",
    ]
    failures: list[str] = []
    requirement_hits: dict[str, set[str]] = {}
    for path in args.reports:
        report_path = Path(path)
        if not report_path.exists():
            lines.append(f"| {report_path.name} | missing | - | 0 | 0 | 0 |")
            failures.append(f"{report_path.name}: report missing")
            continue
        data = json.loads(report_path.read_text(encoding="utf-8"))
        summary = data.get("summary", {})
        platform_name = str(data.get("platform", "?"))
        oracle = str(data.get("oracle", "?"))
        lines.append(
            f"| {report_path.name} | {platform_name} | {oracle} | "
            f"{summary.get('passed', 0)} | {summary.get('failed', 0)} | "
            f"{summary.get('skipped', 0)} |"
        )
        for result in data.get("results", []):
            if result.get("status") == "pass":
                for requirement in result.get("requirements", []):
                    requirement_hits.setdefault(requirement, set()).add(
                        f"{report_path.name}:{result['fixture']}:{result['scenario']}"
                    )
            elif result.get("status") == "fail":
                failures.append(
                    f"{report_path.name}: {result.get('fixture')} :: "
                    f"{result.get('scenario')}: {result.get('detail')}"
                )

    lines += ["", "### Failed scenarios", ""]
    if failures:
        lines += [f"- {item}" for item in failures]
    else:
        lines.append("None.")

    lines += ["", "### Requirement coverage (passed scenarios)", ""]
    lines += [
        "| requirement | passing scenario references |",
        "|---|---:|",
    ]
    for requirement in sorted(requirement_hits):
        lines.append(f"| {requirement} | {len(requirement_hits[requirement])} |")

    text = "\n".join(lines) + "\n"
    if args.output == "-":
        print(text)
    else:
        Path(args.output).write_text(text, encoding="utf-8")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
