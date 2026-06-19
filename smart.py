#!/usr/bin/env python3
# X-Seti Thu 18 June 2026 - Drive Free Space Writer - Version 3
# smart.py - SMART/NVMe health data, via smartctl or nvme-cli.
#
# This is read-only and informational. It does not affect wipe or scan
# logic at all, but the drive model/serial/health figures are useful
# context to attach to a wipe certificate or scan report -- "this is
# the exact physical drive that was wiped/scanned, and here is its
# reported health at the time" is the kind of detail compliance
# paperwork wants.
#
# Requires smartmontools (smartctl) and/or nvme-cli to be installed.
# Neither is bundled; this module just shells out to them and parses
# what it can, degrading gracefully if they are missing.

import argparse
import json
import shutil
import subprocess
import sys

VERSION = "3.0"


def _run(cmd: list) -> tuple:
    """Run a command, return (returncode, stdout, stderr). Never raises
    for a missing binary or non-zero exit; callers check returncode."""
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        return proc.returncode, proc.stdout, proc.stderr
    except FileNotFoundError:
        return -1, "", f"{cmd[0]}: not installed"
    except subprocess.TimeoutExpired:
        return -2, "", f"{cmd[0]}: timed out"
    except Exception as e:
        return -3, "", str(e)


def tools_available() -> dict:
    """Report which underlying tools are present on this system."""
    return {
        "smartctl": shutil.which("smartctl") is not None,
        "nvme": shutil.which("nvme") is not None,
        "hdparm": shutil.which("hdparm") is not None,
    }


def get_smart_info_ata(device_path: str) -> dict:
    """Return parsed SMART info for an ATA/SATA device via smartctl -a.

    Falls back to returning raw text if smartctl's JSON output (-j) is
    not supported by the installed version.
    """
    if shutil.which("smartctl") is None:
        return {"available": False, "error": "smartctl not installed"}

    code, out, err = _run(["smartctl", "-a", "-j", device_path])
    if code not in (0, 4):  # smartctl uses bit-flags in exit code, 4 = some SMART check failed but data is valid
        # Try without -j as a fallback for older smartctl versions
        code2, out2, err2 = _run(["smartctl", "-a", device_path])
        return {
            "available": code2 == 0 or bool(out2),
            "raw_text": out2,
            "error": err2 if not out2 else None,
        }

    try:
        parsed = json.loads(out)
    except json.JSONDecodeError:
        return {"available": True, "raw_text": out, "json_parse_error": True}

    summary = {
        "available": True,
        "model": parsed.get("model_name"),
        "serial": parsed.get("serial_number"),
        "firmware": parsed.get("firmware_version"),
        "capacity_bytes": parsed.get("user_capacity", {}).get("bytes"),
        "rotation_rate": parsed.get("rotation_rate"),  # 0 = SSD
        "power_on_hours": parsed.get("power_on_time", {}).get("hours"),
        "power_cycle_count": parsed.get("power_cycle_count"),
        "temperature_celsius": parsed.get("temperature", {}).get("current"),
        "smart_overall_health": parsed.get("smart_status", {}).get("passed"),
        "attributes": {},
    }

    # Pull out the attributes most relevant to flash wear and failure risk
    interesting = {
        5: "reallocated_sectors",
        9: "power_on_hours_raw",
        12: "power_cycle_count_raw",
        171: "ssd_program_fail_count",
        172: "ssd_erase_fail_count",
        173: "ssd_wear_leveling_count",
        174: "unexpected_power_loss_count",
        177: "wear_leveling_count",
        179: "used_reserved_block_count",
        180: "unused_reserved_block_count",
        181: "program_fail_count",
        182: "erase_fail_count",
        187: "reported_uncorrectable_errors",
        194: "temperature",
        196: "reallocated_event_count",
        197: "current_pending_sector_count",
        198: "offline_uncorrectable",
        199: "udma_crc_error_count",
        202: "data_address_mark_errors",
        231: "ssd_life_left_percent",
        232: "available_reserved_space",
        233: "media_wearout_indicator",
    }

    for attr in parsed.get("ata_smart_attributes", {}).get("table", []):
        attr_id = attr.get("id")
        if attr_id in interesting:
            summary["attributes"][interesting[attr_id]] = {
                "value": attr.get("value"),
                "raw": attr.get("raw", {}).get("value"),
            }

    return summary


def get_smart_info_nvme(device_path: str) -> dict:
    """Return parsed health info for an NVMe device via nvme smart-log."""
    if shutil.which("nvme") is None:
        return {"available": False, "error": "nvme-cli not installed"}

    code, out, err = _run(["nvme", "smart-log", device_path, "-o", "json"])
    if code != 0:
        code2, out2, err2 = _run(["nvme", "smart-log", device_path])
        return {"available": bool(out2), "raw_text": out2, "error": err2 if not out2 else None}

    try:
        parsed = json.loads(out)
    except json.JSONDecodeError:
        return {"available": True, "raw_text": out, "json_parse_error": True}

    code_id, out_id, _ = _run(["nvme", "id-ctrl", device_path, "-o", "json"])
    model, serial = None, None
    try:
        ctrl = json.loads(out_id)
        model = ctrl.get("mn", "").strip()
        serial = ctrl.get("sn", "").strip()
    except (json.JSONDecodeError, TypeError):
        pass

    return {
        "available": True,
        "model": model,
        "serial": serial,
        "critical_warning": parsed.get("critical_warning"),
        "temperature_kelvin_minus_273": parsed.get("temperature"),
        "available_spare_percent": parsed.get("avail_spare"),
        "available_spare_threshold_percent": parsed.get("spare_thresh"),
        "percentage_used": parsed.get("percent_used"),
        "data_units_read": parsed.get("data_units_read"),
        "data_units_written": parsed.get("data_units_written"),
        "power_cycles": parsed.get("power_cycles"),
        "power_on_hours": parsed.get("power_on_hours"),
        "unsafe_shutdowns": parsed.get("unsafe_shutdowns"),
        "media_errors": parsed.get("media_errors"),
    }


def get_health_summary(device_path: str) -> dict:
    """Auto-detect ATA vs NVMe and return the appropriate summary."""
    if "nvme" in device_path:
        return get_smart_info_nvme(device_path)
    return get_smart_info_ata(device_path)


def interpret_health(summary: dict) -> list:
    """Translate raw figures into plain-language flags worth a user's attention."""
    findings = []
    if not summary.get("available"):
        findings.append("No SMART/health data available for this device.")
        return findings

    if summary.get("smart_overall_health") is False:
        findings.append("SMART overall health check: FAILED. This drive may be failing.")

    attrs = summary.get("attributes", {})
    if "reallocated_sectors" in attrs and (attrs["reallocated_sectors"].get("raw") or 0) > 0:
        findings.append(
            f"Reallocated sectors: {attrs['reallocated_sectors']['raw']}. "
            f"Some sectors have already failed and been remapped. Non-zero "
            f"and growing is a warning sign on any drive."
        )
    if "ssd_life_left_percent" in attrs:
        val = attrs["ssd_life_left_percent"].get("value")
        if val is not None and val < 20:
            findings.append(f"SSD life remaining: {val}%. This drive is nearing end of rated write endurance.")

    if "percentage_used" in summary and summary["percentage_used"] is not None:
        if summary["percentage_used"] >= 90:
            findings.append(
                f"NVMe percentage_used: {summary['percentage_used']}%. "
                f"This figure exceeding 100 indicates the drive has been "
                f"used beyond its rated endurance, though it may still "
                f"function."
            )
    if summary.get("media_errors"):
        findings.append(f"NVMe media errors reported: {summary['media_errors']}.")

    if not findings:
        findings.append("No specific health concerns flagged from available SMART/NVMe data.")
    return findings


def run_smart_cli():
    parser = argparse.ArgumentParser(
        prog="dfsw-smart",
        description=(
            f"DFSW SMART/health reader v{VERSION} -- read-only drive health "
            "info via smartctl (ATA/SATA) or nvme-cli (NVMe). Useful "
            "context for wipe certificates and scan reports."
        ),
    )
    parser.add_argument("--device", required=True, help="Device to query, e.g. /dev/sda or /dev/nvme0n1")
    parser.add_argument("--report", help="Write full JSON to this file path")
    args = parser.parse_args()

    avail = tools_available()
    if not any(avail.values()):
        sys.exit(
            "Error: neither smartctl nor nvme-cli is installed.\n"
            "Install smartmontools (for ATA/SATA) and/or nvme-cli (for NVMe) "
            "to use this feature."
        )

    print(f"DFSW SMART reader v{VERSION}  |  {args.device}")
    summary = get_health_summary(args.device)

    print()
    for key, value in summary.items():
        if key in ("attributes", "raw_text"):
            continue
        print(f"  {key:<32}: {value}")

    if summary.get("attributes"):
        print("\n  SMART attributes of interest:")
        for name, vals in summary["attributes"].items():
            print(f"    {name:<32}: value={vals.get('value')}  raw={vals.get('raw')}")

    print("\nFindings:")
    for line in interpret_health(summary):
        print(f"  - {line}")

    if args.report:
        with open(args.report, "w") as f:
            json.dump(summary, f, indent=2)
        print(f"\nFull data written to: {args.report}")


if __name__ == "__main__":
    run_smart_cli()
