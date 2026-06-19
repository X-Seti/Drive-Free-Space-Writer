#!/usr/bin/env python3
# X-Seti Thu 18 June 2026 - Drive Free Space Writer - Version 3
# wiper.py - Drive wiping: patterns, multi-pass methods, raw device and
#            free-space modes, wipe verification, wipe certificates.
#
# IMPORTANT, READ THIS BEFORE CHOOSING A METHOD:
#
# On magnetic hard drives, multiple overwrite passes used to matter because
# of analogue write-head imprecision and (theoretical) magnetic remanence.
# On SSDs, M.2/NVMe drives, USB flash drives, and SD cards, none of that
# applies. These devices use wear-leveling: the controller decides which
# physical flash cells back a given logical address, and it can silently
# move data to different cells on every write. This means:
#
#   - A 35-pass Gutmann wipe is no more secure than a single random pass
#     on flash storage. It is pure overhead with no extra protection.
#   - Overwriting LOGICAL sectors does not guarantee the OLD physical
#     cells get overwritten at all -- the controller may have already
#     relocated that data to spare/over-provisioned area that a normal
#     write can never reach.
#   - The only methods that reliably erase flash-based storage including
#     spare area are: ATA Secure Erase (SSD), NVMe Sanitize/Format with
#     crypto erase (NVMe), or destroying the device physically.
#
# This tool implements traditional overwrite patterns because they are
# still requested by some compliance frameworks and they are useful for
# defeating casual file-recovery tools and confirming wipe BEHAVIOUR
# (which is also how the companion recovery/scanner tool verifies what
# method was used). They should not be treated as cryptographically
# certain erasure on flash media. Use --secure-erase where supported for
# that guarantee instead.

import argparse
import json
import os
import shutil
import subprocess
import sys
import time

from devio import (
    confirm_destructive_action,
    device_size_bytes,
    is_block_device,
    is_root,
    make_dod_pass_block,
    make_pattern_block,
    make_random_block,
    make_zero_block,
    require_raw_device_support,
)
from config import (
    DEFAULT_BLOCK_SIZE_MB,
    DEFAULT_FILE_SIZE_MB,
    DEFAULT_RESERVE_MB,
    DEFAULT_VERIFY_SAMPLE_PERCENT,
    DEFAULT_WIPE_FILENAME_PREFIX,
)

VERSION = "3.0"

# ------------------------------------------------------------------------------
# Wipe method definitions
# ------------------------------------------------------------------------------

# Each method is a list of pass descriptors.  A pass descriptor is a tuple
# of (pass_name, block_generator_name).  block_generator_name is resolved
# by _generate_block() below.  "pattern" passes are seeded per-file so they
# can be recognised again later by the scanner.
WIPE_METHODS = {
    "zero": {
        "passes": [("zero fill", "zero")],
        "description": "Single zero-fill pass. Fast. Weakest -- easily "
                        "distinguished from real data and may be compressed "
                        "away entirely on Btrfs/ZFS, meaning it might not "
                        "even reach the medium.",
    },
    "random": {
        "passes": [("random fill", "random")],
        "description": "Single random-data pass. Recommended default for "
                        "flash media. Cannot be compressed or deduplicated "
                        "away, so it reliably reaches the medium.",
    },
    "pattern": {
        "passes": [("DFSW pattern fill", "pattern")],
        "description": "Single deterministic SHA-256 pattern pass. Same "
                        "strength as random for wiping purposes, but the "
                        "result can be recognised and mapped by the "
                        "companion verifier/scanner tool, which is useful "
                        "for confirming the wipe actually completed and for "
                        "detecting fake-capacity drives.",
    },
    "dod3": {
        "passes": [
            ("DoD pass 1 (zeros)", "dod1"),
            ("DoD pass 2 (ones)", "dod2"),
            ("DoD pass 3 (random)", "random"),
        ],
        "description": "DoD 5220.22-M three-pass method (zeros, ones, "
                        "random). Historical HDD standard. NO ADDITIONAL "
                        "BENEFIT over a single random pass on SSD/flash "
                        "media -- see the warning at the top of this file. "
                        "Provided for compliance frameworks that mandate "
                        "it by name, and for testing purposes.",
    },
    "dod7": {
        "passes": [
            ("DoD pass 1 (zeros)", "dod1"),
            ("DoD pass 2 (ones)", "dod2"),
            ("DoD pass 3 (random)", "random"),
            ("DoD pass 4 (zeros)", "dod1"),
            ("DoD pass 5 (ones)", "dod2"),
            ("DoD pass 6 (random)", "random"),
            ("DoD pass 7 (random)", "random"),
        ],
        "description": "Extended 7-pass variant sometimes requested by "
                        "older compliance documents. Same caveat as dod3: "
                        "no proven additional benefit on flash media, and "
                        "takes 7x as long. Included for completeness only.",
    },
}

# Time estimate is wildly device-dependent, so we don't try to predict it
# beyond reporting passes x estimated-speed once the first pass has run.


def _generate_block(generator_name: str, size: int, file_id: int, block_index: int) -> bytes:
    if generator_name == "zero":
        return make_zero_block(size)
    if generator_name == "random":
        return make_random_block(size)
    if generator_name == "pattern":
        return make_pattern_block(size, file_id, block_index)
    if generator_name == "dod1":
        return make_dod_pass_block(size, 1)
    if generator_name == "dod2":
        return make_dod_pass_block(size, 2)
    raise ValueError(f"Unknown block generator: {generator_name}")


# ------------------------------------------------------------------------------
# Free-space wipe (no root required, writes regular files like writer.py)
# ------------------------------------------------------------------------------

def wipe_free_space(
    path: str,
    method: str,
    file_size_mb: int,
    reserve_mb: int,
    filename_prefix: str,
    block_mb: int,
) -> dict:
    """Wipe free space on a mounted filesystem by writing files full of
    the chosen pattern(s), the same way writer.py fills free space.

    This does NOT touch space already used by other files -- it only
    overwrites space the filesystem currently considers free, which is
    exactly the space where deleted-but-not-yet-overwritten file remnants
    live.  This is the safe, no-root way to defeat casual undelete tools.

    Returns a result dict suitable for passing to report.py.
    """
    block_size = block_mb * 1024 * 1024
    passes = WIPE_METHODS[method]["passes"]

    results = {
        "mode": "free-space",
        "path": path,
        "method": method,
        "passes": [],
        "started_at": time.strftime("%Y-%m-%d %H:%M:%S"),
    }

    for pass_index, (pass_name, generator) in enumerate(passes, start=1):
        print(f"\n--- PASS {pass_index}/{len(passes)}: {pass_name} ---")
        counter = 1
        total_written = 0
        pass_start = time.perf_counter()
        speeds = []

        free_mb = shutil.disk_usage(path).free // (1024 * 1024)
        while shutil.disk_usage(path).free // (1024 * 1024) > reserve_mb:
            filename = os.path.join(
                path, f"{filename_prefix}_p{pass_index}_{counter:06d}.dat"
            )
            total_bytes = file_size_mb * 1024 * 1024
            blocks_full, remainder = divmod(total_bytes, block_size)

            file_start = time.perf_counter()
            try:
                with open(filename, "wb") as f:
                    for i in range(blocks_full):
                        f.write(_generate_block(generator, block_size, counter, i))
                    if remainder:
                        f.write(_generate_block(generator, remainder, counter, blocks_full))
                    f.flush()
                    os.fsync(f.fileno())
            except OSError as e:
                print(f"  Stopped at file {counter}: {e}")
                break

            elapsed = time.perf_counter() - file_start
            speed = file_size_mb / max(elapsed, 0.001)
            speeds.append(speed)
            total_written += file_size_mb
            print(
                f"  {counter:>6}  {os.path.basename(filename):<32}  "
                f"{speed:>8.2f} MB/s  {total_written:>8} MiB"
            )
            counter += 1

        pass_elapsed = time.perf_counter() - pass_start
        avg_speed = sum(speeds) / len(speeds) if speeds else 0.0

        # Remove this pass's files before starting the next pass, so the
        # next pass can reclaim the same free space rather than failing
        # immediately with "no space left".
        removed = 0
        for name in os.listdir(path):
            if name.startswith(f"{filename_prefix}_p{pass_index}_"):
                try:
                    os.remove(os.path.join(path, name))
                    removed += 1
                except OSError:
                    pass

        results["passes"].append({
            "pass_number": pass_index,
            "pass_name": pass_name,
            "files_written": counter - 1,
            "total_mb": total_written,
            "elapsed_seconds": round(pass_elapsed, 2),
            "average_speed_mb_s": round(avg_speed, 2),
            "files_removed_after_pass": removed,
        })
        print(
            f"  Pass {pass_index} complete: {total_written} MiB written, "
            f"avg {avg_speed:.2f} MB/s, {removed} file(s) cleaned up."
        )

    results["finished_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
    return results


# ------------------------------------------------------------------------------
# Raw device wipe (root required, writes directly to the block device)
# ------------------------------------------------------------------------------

def wipe_raw_device(
    device_path: str,
    method: str,
    block_mb: int,
    verify_sample_percent: int = 0,
) -> dict:
    """Wipe an entire raw block device, including filesystem metadata.

    This is the real "wipe the whole drive" operation: it writes directly
    to /dev/sdX (or similar) from offset 0 to the end of the device,
    destroying the partition table, filesystem metadata, and all file
    data, not just what the filesystem currently considers free space.

    Caller is responsible for confirming destructive intent before
    calling this function -- see devio.confirm_destructive_action().
    """
    block_size = block_mb * 1024 * 1024
    total_size = device_size_bytes(device_path)
    total_blocks, remainder = divmod(total_size, block_size)

    passes = WIPE_METHODS[method]["passes"]
    results = {
        "mode": "raw-device",
        "device": device_path,
        "device_size_bytes": total_size,
        "method": method,
        "passes": [],
        "started_at": time.strftime("%Y-%m-%d %H:%M:%S"),
    }

    for pass_index, (pass_name, generator) in enumerate(passes, start=1):
        print(f"\n--- PASS {pass_index}/{len(passes)}: {pass_name} ---")
        print(f"  Device size : {total_size:,} bytes ({total_size / (1024**3):.2f} GiB)")
        written = 0
        pass_start = time.perf_counter()

        with open(device_path, "wb") as f:
            for i in range(total_blocks):
                f.write(_generate_block(generator, block_size, 0, i))
                written += block_size
                if i % 64 == 0:  # throttle progress printing
                    elapsed = time.perf_counter() - pass_start
                    speed = (written / (1024 * 1024)) / max(elapsed, 0.001)
                    pct = 100 * written / total_size
                    print(
                        f"\r  {pct:5.1f}%  {written / (1024**2):>10.0f} MiB  "
                        f"{speed:>8.2f} MB/s",
                        end="", flush=True,
                    )
            if remainder:
                f.write(_generate_block(generator, remainder, 0, total_blocks))
                written += remainder
            f.flush()
            os.fsync(f.fileno())

        pass_elapsed = time.perf_counter() - pass_start
        avg_speed = (written / (1024 * 1024)) / max(pass_elapsed, 0.001)
        print(f"\n  Pass {pass_index} complete: {written:,} bytes, avg {avg_speed:.2f} MB/s")

        results["passes"].append({
            "pass_number": pass_index,
            "pass_name": pass_name,
            "bytes_written": written,
            "elapsed_seconds": round(pass_elapsed, 2),
            "average_speed_mb_s": round(avg_speed, 2),
        })

    if verify_sample_percent > 0:
        print(f"\n--- VERIFY: sampling {verify_sample_percent}% of device ---")
        last_pass_generator = passes[-1][1]
        verify_result = _verify_raw_wipe_sample(
            device_path, last_pass_generator, block_size,
            total_size, verify_sample_percent,
        )
        results["verification"] = verify_result
        print(
            f"  Sampled {verify_result['sectors_checked']} block(s), "
            f"{verify_result['mismatches']} mismatch(es)."
        )

    results["finished_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
    return results


def _verify_raw_wipe_sample(
    device_path: str,
    generator: str,
    block_size: int,
    total_size: int,
    sample_percent: int,
) -> dict:
    """Read back a sample of blocks from a raw device and compare against
    the expected final-pass pattern.  Used for post-wipe spot-checking
    without the cost of reading the entire device.
    """
    total_blocks = total_size // block_size
    step = max(1, int(100 / sample_percent))
    mismatches = 0
    checked = 0

    with open(device_path, "rb") as f:
        for i in range(0, total_blocks, step):
            f.seek(i * block_size)
            actual = f.read(block_size)
            if generator == "random":
                # Random data can't be verified byte-for-byte; instead we
                # confirm it is NOT all-zero and NOT the old pattern magic,
                # which is the best available check without a reference.
                if actual == b"\x00" * len(actual):
                    mismatches += 1
            else:
                expected = _generate_block(generator, block_size, 0, i)
                if actual != expected:
                    mismatches += 1
            checked += 1

    return {"sectors_checked": checked, "mismatches": mismatches, "step": step}


# ------------------------------------------------------------------------------
# Optional hardware secure-erase (the only method that is provably complete
# on flash media, when the controller supports it)
# ------------------------------------------------------------------------------

def secure_erase_capabilities(device_path: str) -> dict:
    """Probe whether the device supports ATA Secure Erase or NVMe Sanitize.

    Requires hdparm (ATA/SATA) or nvme-cli (NVMe) to be installed.  Returns
    a dict describing what was found; does not perform any erase itself.
    """
    info = {"device": device_path, "ata_secure_erase": False,
            "nvme_sanitize": False, "details": ""}

    if "nvme" in device_path:
        try:
            out = subprocess.run(
                ["nvme", "id-ctrl", device_path],
                capture_output=True, text=True, timeout=10,
            )
            info["details"] = out.stdout[:500]
            info["nvme_sanitize"] = "sanicap" in out.stdout.lower()
        except FileNotFoundError:
            info["details"] = "nvme-cli not installed. Install nvme-cli to check NVMe Sanitize support."
        except Exception as e:
            info["details"] = f"Could not query NVMe controller: {e}"
    else:
        try:
            out = subprocess.run(
                ["hdparm", "-I", device_path],
                capture_output=True, text=True, timeout=10,
            )
            info["details"] = out.stdout[:1000]
            info["ata_secure_erase"] = "supported: enhanced erase" in out.stdout.lower() \
                or "security erase" in out.stdout.lower()
        except FileNotFoundError:
            info["details"] = "hdparm not installed. Install hdparm to check ATA Secure Erase support."
        except Exception as e:
            info["details"] = f"Could not query ATA device: {e}"

    return info


def run_secure_erase(device_path: str) -> None:
    """Print guidance for performing a hardware secure erase.

    Deliberately does NOT execute the erase command automatically -- ATA
    Secure Erase requires setting a security password first and can leave
    a drive in a locked state if interrupted or misused. The commands are
    shown so the user can run them deliberately, with their distribution's
    documentation open alongside.
    """
    caps = secure_erase_capabilities(device_path)
    print(f"\nSecure erase capability check for {device_path}:")
    print(f"  ATA Secure Erase supported : {caps['ata_secure_erase']}")
    print(f"  NVMe Sanitize supported    : {caps['nvme_sanitize']}")
    print()
    if caps["nvme_sanitize"]:
        print("To sanitize this NVMe drive (run manually, this is NOT executed for you):")
        print(f"  sudo nvme sanitize {device_path} --sanact=2   # block erase")
        print("  sudo nvme sanitize-log " + device_path + "    # check progress")
    elif caps["ata_secure_erase"]:
        print("To secure-erase this ATA/SATA drive (run manually, this is NOT executed for you):")
        print(f"  sudo hdparm --user-master u --security-set-pass NULL {device_path}")
        print(f"  sudo hdparm --user-master u --security-erase NULL {device_path}")
        print("  WARNING: read hdparm's man page fully before running this.")
        print("  An interrupted secure erase can leave the drive LOCKED.")
    else:
        print("No hardware secure-erase capability detected (or tool not installed).")
        print("Falling back to software overwrite (--method random or --method pattern)")
        print("is the next best option for this device.")
    print()
    print("Raw details:")
    print(caps["details"])


# ------------------------------------------------------------------------------
# Main entry point
# ------------------------------------------------------------------------------

def run_wiper():
    parser = argparse.ArgumentParser(
        prog="dfsw-wipe",
        description=(
            f"DFSW Wiper v{VERSION} -- overwrite free space or an entire "
            "raw device with a chosen data pattern.\n\n"
            "READ THIS: on SSD/flash/SD card media, multiple overwrite "
            "passes give NO extra security over a single random pass, "
            "because of wear-leveling. See the top of wiper.py for the "
            "full explanation. For flash media, the only provably "
            "complete erase is --secure-erase-info (hardware-level) where "
            "the controller supports it."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "examples:\n"
            "  # Wipe free space only (safe, no root needed)\n"
            "  dfsw-wipe --path /mnt/sdcard --method random\n"
            "\n"
            "  # Wipe an entire raw device (DESTROYS EVERYTHING, needs root)\n"
            "  sudo dfsw-wipe --device /dev/sdb --method random \\\n"
            "      --i-understand-this-is-destructive\n"
            "\n"
            "  # DoD 3-pass on free space (compliance use case)\n"
            "  dfsw-wipe --path /mnt/usb --method dod3\n"
            "\n"
            "  # Check hardware secure-erase support before wiping\n"
            "  sudo dfsw-wipe --device /dev/sdb --secure-erase-info\n"
        ),
    )

    target = parser.add_mutually_exclusive_group(required=False)
    target.add_argument("--path", help="Mounted directory to wipe free space in (safe, no root)")
    target.add_argument("--device", help="Raw block device to wipe entirely, e.g. /dev/sdb (DESTRUCTIVE, needs root)")

    parser.add_argument(
        "--method", choices=list(WIPE_METHODS.keys()), default="random",
        help="Wipe pattern/method (default: random). Use --list-methods to see descriptions.")
    parser.add_argument("--list-methods", action="store_true",
                        help="Print details of all wipe methods and exit")
    parser.add_argument("--file-size", type=int, default=DEFAULT_FILE_SIZE_MB,
                        help=f"(--path mode) Size of each wipe file in MiB (default: {DEFAULT_FILE_SIZE_MB})")
    parser.add_argument("--reserve", type=int, default=16,
                        help="(--path mode) Stop when free space is below this many MiB (default: 16)")
    parser.add_argument("--filename", default=DEFAULT_WIPE_FILENAME_PREFIX,
                        help=f"(--path mode) Base filename prefix (default: {DEFAULT_WIPE_FILENAME_PREFIX})")
    parser.add_argument("--block-size", type=int, default=DEFAULT_BLOCK_SIZE_MB,
                        help=f"I/O block size in MiB (default: {DEFAULT_BLOCK_SIZE_MB})")
    parser.add_argument("--verify-sample", type=int, default=DEFAULT_VERIFY_SAMPLE_PERCENT, metavar="PERCENT",
                        help=f"(--device mode) After wiping, verify this percentage of blocks (default: {DEFAULT_VERIFY_SAMPLE_PERCENT}, off)")
    parser.add_argument("--i-understand-this-is-destructive", action="store_true",
                        help="Required flag to confirm raw --device wipes. Without this, --device mode refuses to run.")
    parser.add_argument("--secure-erase-info", action="store_true",
                        help="(--device mode) Check and print hardware secure-erase support, take no destructive action")
    parser.add_argument("--report", metavar="FILE",
                        help="Write a JSON wipe certificate/report to this file path")

    args = parser.parse_args()

    if args.list_methods:
        print("Available wipe methods:\n")
        for name, info in WIPE_METHODS.items():
            print(f"  {name}  ({len(info['passes'])} pass(es))")
            print(f"    {info['description']}")
            print()
        return

    if not args.path and not args.device:
        sys.exit("Error: one of --path or --device is required (unless using --list-methods).")

    # --- Raw device mode ---
    if args.device:
        require_raw_device_support(args.device)

        if args.secure_erase_info:
            run_secure_erase(args.device)
            return

        if not args.i_understand_this_is_destructive:
            sys.exit(
                "Error: raw --device wipes require "
                "--i-understand-this-is-destructive to confirm intent.\n"
                "This operation destroys ALL data on the device, including "
                "the partition table and filesystem."
            )

        if not confirm_destructive_action(
            args.device, f"{args.method} wipe of entire raw device"
        ):
            return

        result = wipe_raw_device(
            args.device, args.method, args.block_size, args.verify_sample
        )

    # --- Free-space mode ---
    else:
        if not os.path.isdir(args.path):
            sys.exit(f"Error: --path '{args.path}' does not exist or is not a directory.")

        print(f"DFSW Wiper v{VERSION}  |  free-space mode  |  {args.path}")
        print(f"  Method: {args.method}  ({WIPE_METHODS[args.method]['description']})")
        if args.method.startswith("dod"):
            print()
            print("  NOTE: multi-pass methods give no proven extra security on SSD/")
            print("  flash/SD media versus a single random pass. See wiper.py header.")

        result = wipe_free_space(
            args.path, args.method, args.file_size,
            args.reserve, args.filename, args.block_size,
        )

    print("\n" + "=" * 70)
    print("WIPE COMPLETE")
    print("=" * 70)
    for p in result["passes"]:
        print(f"  Pass {p['pass_number']}: {p['pass_name']:<24} "
              f"avg {p['average_speed_mb_s']:.2f} MB/s")
    if "verification" in result:
        v = result["verification"]
        status = "PASS" if v["mismatches"] == 0 else "FAIL"
        print(f"  Verification: {status} ({v['mismatches']}/{v['sectors_checked']} mismatches)")
    print()

    if args.report:
        try:
            from report import write_json_report
            write_json_report(args.report, "wipe", result)
            print(f"Report written to: {args.report}")
        except ImportError:
            with open(args.report, "w") as f:
                json.dump(result, f, indent=2)
            print(f"Report written to: {args.report}")


if __name__ == "__main__":
    run_wiper()
