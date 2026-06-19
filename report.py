#!/usr/bin/env python3
# X-Seti Thu 18 June 2026 - Drive Free Space Writer - Version 3
# report.py - Shared JSON and plain-text report/certificate generation.
#
# Used by wiper.py (wipe certificates) and verifier.py (scan findings),
# and available standalone for converting an existing JSON result into
# a readable text certificate.

import argparse
import json
import platform
import sys
import time

VERSION = "3.0"


def write_json_report(filepath: str, report_type: str, data: dict) -> None:
    """Write a JSON report wrapping data with common metadata fields."""
    envelope = {
        "report_type": report_type,
        "tool": "DFSW",
        "tool_version": VERSION,
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S %z"),
        "hostname": platform.node(),
        "platform": platform.platform(),
        "data": data,
    }
    with open(filepath, "w") as f:
        json.dump(envelope, f, indent=2)


def render_text_certificate(envelope: dict) -> str:
    """Render a JSON report envelope (as produced by write_json_report)
    into a human-readable plain-text certificate, suitable for printing
    or attaching to compliance paperwork.
    """
    lines = []
    lines.append("=" * 70)
    lines.append(f"DFSW {envelope.get('report_type', 'REPORT').upper()} CERTIFICATE")
    lines.append("=" * 70)
    lines.append(f"Tool          : DFSW v{envelope.get('tool_version', '?')}")
    lines.append(f"Generated     : {envelope.get('generated_at', '?')}")
    lines.append(f"Host          : {envelope.get('hostname', '?')}")
    lines.append(f"Platform      : {envelope.get('platform', '?')}")
    lines.append("")

    data = envelope.get("data", {})

    if envelope.get("report_type") == "wipe":
        target = data.get("device") or data.get("path", "?")
        lines.append(f"Target        : {target}")
        lines.append(f"Mode          : {data.get('mode', '?')}")
        lines.append(f"Method        : {data.get('method', '?')}")
        lines.append(f"Started       : {data.get('started_at', '?')}")
        lines.append(f"Finished      : {data.get('finished_at', '?')}")
        lines.append("")
        lines.append("Passes:")
        for p in data.get("passes", []):
            lines.append(
                f"  Pass {p.get('pass_number')}: {p.get('pass_name', '?'):<24} "
                f"avg {p.get('average_speed_mb_s', 0):.2f} MB/s"
            )
        if "verification" in data:
            v = data["verification"]
            status = "PASS" if v.get("mismatches", 1) == 0 else "FAIL"
            lines.append("")
            lines.append(f"Verification  : {status} "
                          f"({v.get('mismatches', '?')}/{v.get('sectors_checked', '?')} mismatches)")
        lines.append("")
        lines.append("-" * 70)
        lines.append("IMPORTANT: On SSD/flash/SD media, software overwrite passes")
        lines.append("cannot guarantee physical erasure of all flash cells due to")
        lines.append("wear-leveling. This certificate confirms the requested overwrite")
        lines.append("pattern was written and (if verification ran) read back")
        lines.append("correctly. It does NOT certify physical destruction of the")
        lines.append("original data at the flash-cell level. For that guarantee, use")
        lines.append("hardware ATA Secure Erase / NVMe Sanitize where supported.")
        lines.append("-" * 70)

    elif envelope.get("report_type") == "scan":
        target = data.get("device") or data.get("path", "?")
        lines.append(f"Target        : {target}")
        lines.append(f"Mode          : {data.get('mode', '?')}")
        lines.append("")
        lines.append("Classification breakdown:")
        counts = data.get("classification_counts", {})
        total = sum(counts.values()) or 1
        for ctype, count in sorted(counts.items(), key=lambda x: -x[1]):
            pct = 100 * count / total
            lines.append(f"  {ctype:<24} {count:>8}  ({pct:5.1f}%)")
        if data.get("dfsw_pattern_hit_count"):
            lines.append("")
            lines.append(f"DFSW pattern remnants found: {data['dfsw_pattern_hit_count']}")
        if data.get("file_fragment_hit_count"):
            lines.append(f"File fragments found: {data['file_fragment_hit_count']}")

    else:
        lines.append(json.dumps(data, indent=2))

    lines.append("")
    return "\n".join(lines)


def run_report_cli():
    parser = argparse.ArgumentParser(
        prog="dfsw-report",
        description="Convert a DFSW JSON report into a readable text certificate.",
    )
    parser.add_argument("json_file", help="Path to a JSON report produced by wiper.py or verifier.py")
    parser.add_argument("--out", help="Write text certificate to this file instead of stdout")
    args = parser.parse_args()

    try:
        with open(args.json_file) as f:
            envelope = json.load(f)
    except (OSError, json.JSONDecodeError) as e:
        sys.exit(f"Error reading {args.json_file}: {e}")

    text = render_text_certificate(envelope)
    if args.out:
        with open(args.out, "w") as f:
            f.write(text)
        print(f"Certificate written to: {args.out}")
    else:
        print(text)


if __name__ == "__main__":
    run_report_cli()
