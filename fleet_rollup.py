#!/usr/bin/env python3
"""Cross-platform fleet rollup for Check-OpenClaw.ps1 and check-openclaw.sh JSON reports."""
from __future__ import annotations

import argparse
import html
import json
import sys
from pathlib import Path
from typing import Any


def load_reports(paths: list[Path]) -> list[dict[str, Any]]:
    reports: list[dict[str, Any]] = []
    files: list[Path] = []
    for p in paths:
        if p.is_dir():
            files.extend(sorted(p.rglob("*.json")))
        elif p.is_file():
            files.append(p)
    for f in files:
        try:
            data = json.loads(f.read_text(encoding="utf-8-sig"))
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(data, dict) and data.get("tool") == "Check-OpenClaw":
            data["_source"] = f.name
            reports.append(data)
    return reports


def summarize_fleet(reports: list[dict[str, Any]]) -> dict[str, Any]:
    counts = {"exposed": 0, "warning": 0, "clean": 0}
    rows: list[dict[str, Any]] = []
    for r in reports:
        verdict = str(r.get("verdict", "clean")).lower()
        counts[verdict] = counts.get(verdict, 0) + 1
        port = r.get("port") or {}
        key_leaks = r.get("plaintextKeyStores") or []
        folders = r.get("configFolders") or []
        procs = r.get("processes") or []
        rows.append({
            "computer": str(r.get("computer", "unknown")),
            "platform": str(r.get("platform", "Windows")),
            "verdict": verdict,
            "port_listening": bool(port.get("listening")),
            "port_exposed": bool(port.get("exposed")),
            "process_count": len(procs) if isinstance(procs, list) else 0,
            "folder_count": len(folders) if isinstance(folders, list) else 0,
            "key_leak_count": len(key_leaks) if isinstance(key_leaks, list) else 0,
            "generated_at": str(r.get("generatedAt", "")),
        })
    rank = {"exposed": 0, "warning": 1, "clean": 2}
    rows.sort(key=lambda x: (rank.get(x["verdict"], 3), -x["key_leak_count"], x["computer"]))
    total = len(rows)
    fleet_status = "EXPOSED" if counts["exposed"] else ("WARNING" if counts["warning"] else "CLEAN")
    return {
        "fleet_status": fleet_status,
        "total_hosts": total,
        "counts": counts,
        "hosts_with_plaintext_keys": sum(1 for x in rows if x["key_leak_count"] > 0),
        "hosts": rows,
    }


def render_html(summary: dict[str, Any]) -> str:
    rows_html = "".join(
        f"<tr><td><b>{html.escape(h['computer'])}</b></td>"
        f"<td>{html.escape(h['platform'])}</td>"
        f"<td><span class='b {html.escape(h['verdict'])}'>{html.escape(h['verdict'].upper())}</span></td>"
        f"<td>{'EXPOSED' if h['port_exposed'] else ('LOCAL' if h['port_listening'] else 'closed')}</td>"
        f"<td>{h['process_count']}</td><td>{h['folder_count']}</td>"
        f"<td class='{'crit' if h['key_leak_count'] else 'ok'}'>{h['key_leak_count']}</td></tr>"
        for h in summary["hosts"]
    )
    st = summary["fleet_status"].lower()
    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        "<title>OpenClaw Detector — Fleet Security Rollup</title>"
        "<style>body{font-family:system-ui,sans-serif;background:#0b111c;color:#e6edf3;margin:0;padding:24px}"
        ".wrap{max-width:1100px;margin:0 auto}.hdr{display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid #263244;padding-bottom:12px;margin-bottom:18px}"
        ".kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin-bottom:18px}"
        ".kpi{background:#131c2b;border:1px solid #263244;border-radius:10px;padding:14px}.kpi small{color:#8b9bb0;text-transform:uppercase;font-size:11px}.kpi b{display:block;font-size:24px;margin-top:4px}"
        "table{width:100%;border-collapse:collapse;background:#131c2b;border:1px solid #263244;border-radius:10px;overflow:hidden;font-size:13px}"
        "th,td{padding:10px 12px;border-bottom:1px solid #263244;text-align:left}th{background:#182436;color:#79c0ff}"
        ".b{padding:3px 9px;border-radius:6px;font-weight:700;font-size:11px}.b.exposed{background:#da3633;color:#fff}.b.warning{background:#d29922;color:#0b111c}.b.clean{background:#238636;color:#fff}"
        ".crit{color:#f85149;font-weight:700}.ok{color:#3fb950}</style></head><body><div class='wrap'>"
        f"<div class='hdr'><h2 style='margin:0'>OpenClaw / MoltBot / ClawdBot Fleet Rollup</h2><span class='b {st}'>FLEET: {html.escape(summary['fleet_status'])}</span></div>"
        f"<div class='kpis'>"
        f"<div class='kpi'><small>Total Hosts</small><b>{summary['total_hosts']}</b></div>"
        f"<div class='kpi'><small>Exposed</small><b style='color:#f85149'>{summary['counts']['exposed']}</b></div>"
        f"<div class='kpi'><small>Warning</small><b style='color:#e3b341'>{summary['counts']['warning']}</b></div>"
        f"<div class='kpi'><small>Plaintext Key Stores</small><b style='color:#f85149'>{summary['hosts_with_plaintext_keys']}</b></div>"
        f"</div>"
        "<table><thead><tr><th>Host</th><th>Platform</th><th>Verdict</th><th>TCP 18789</th><th>Processes</th><th>Config Dirs</th><th>Plaintext Key Files</th></tr></thead>"
        f"<tbody>{rows_html or '<tr><td colspan=7>No OpenClaw JSON reports found.</td></tr>'}</tbody></table></div></body></html>\n"
    )


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Aggregate Windows/macOS/Linux OpenClaw detector JSON reports.")
    p.add_argument("inputs", nargs="+", type=Path, help="JSON report files or directories")
    p.add_argument("--format", choices=["json", "html"], default="html")
    p.add_argument("--out", type=Path, default=None, help="Optional output file path")
    args = p.parse_args(argv)

    reports = load_reports(args.inputs)
    summary = summarize_fleet(reports)
    rendered = render_html(summary) if args.format == "html" else json.dumps(summary, indent=2) + "\n"
    if args.out:
        args.out.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
    return 2 if summary["counts"]["exposed"] else (1 if summary["counts"]["warning"] else 0)


if __name__ == "__main__":
    raise SystemExit(main())
