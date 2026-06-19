#!/usr/bin/env python3
# X-Seti Thu 18 June 2026 - Drive Free Space Writer - Version 3
# cleanup.py - Standalone cleanup utility.
#
# writer.py already has --clean built in (python3 dfsw.py --path X --clean).
# This module exists for two reasons:
#
#   1. A standalone `python3 cleanup.py` entry point for people who only
#      want the cleanup behaviour and don't want to think about writer.py's
#      other flags.
#   2. Cleanup logic for the WIPE file naming scheme used by wiper.py
#      (WIPE_p1_NNNNNN.dat, WIPE_p2_NNNNNN.dat, etc, one prefix per pass),
#      which writer.py's --clean does not know about since it only matches
#      the simpler PREFIX_NNNNNN.dat pattern.
#
# Both use the same underlying directory scan; this file is intentionally
# thin and delegates to writer.find_test_files for the common case.

import argparse
import os
import sys

from writer import find_test_files

VERSION = "3.0"


def find_wipe_files(path: str, prefix: str) -> list:
    """Return sorted list of wipe file paths matching prefix_pN_NNNNNN.dat.

    Matches the naming scheme used by wiper.py's free-space mode, which
    includes a pass number in the filename (e.g. WIPE_p1_000001.dat).
    """
    files = []
    for name in os.listdir(path):
        if name.startswith(prefix + "_p") and name.endswith(".dat"):
            files.append(os.path.join(path, name))
    return sorted(files)


def remove_files(files: list, dry_run: bool = False) -> dict:
    """Remove the given file paths. Returns counts of removed/failed."""
    removed, failed = 0, 0
    for f in files:
        if dry_run:
            print(f"  Would remove: {os.path.basename(f)}")
            removed += 1
            continue
        try:
            os.remove(f)
            removed += 1
            print(f"  Removed: {os.path.basename(f)}")
        except OSError as e:
            failed += 1
            print(f"  ERROR removing {os.path.basename(f)}: {e}")
    return {"removed": removed, "failed": failed}


def run_cleanup():
    parser = argparse.ArgumentParser(
        prog="dfsw-cleanup",
        description=f"DFSW Cleanup v{VERSION} -- remove DFSW test/wipe files from a directory.",
        epilog=(
            "examples:\n"
            "  dfsw-cleanup --path /mnt/sdcard --filename DFSW\n"
            "  dfsw-cleanup --path /mnt/sdcard --filename WIPE --wipe-files\n"
            "  dfsw-cleanup --path /mnt/sdcard --filename DFSW --dry-run\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--path", required=True, help="Directory to clean")
    parser.add_argument("--filename", default="DFSW", help="Filename prefix to match (default: DFSW)")
    parser.add_argument("--wipe-files", action="store_true",
                        help="Match wiper.py's PREFIX_pN_NNNNNN.dat naming instead of writer.py's PREFIX_NNNNNN.dat")
    parser.add_argument("--dry-run", action="store_true", help="List what would be removed without deleting anything")
    args = parser.parse_args()

    if not os.path.isdir(args.path):
        sys.exit(f"Error: --path '{args.path}' does not exist or is not a directory.")

    if args.wipe_files:
        files = find_wipe_files(args.path, args.filename)
    else:
        files = find_test_files(args.path, args.filename)

    if not files:
        print(f"No matching files found in {args.path} with prefix '{args.filename}'.")
        return

    print(f"Found {len(files)} file(s) matching prefix '{args.filename}'"
          f"{' (dry run)' if args.dry_run else ''}.")
    result = remove_files(files, args.dry_run)
    verb = "Would remove" if args.dry_run else "Removed"
    suffix = f" ({result['failed']} failed)" if result["failed"] else ""
    print(f"\n{verb} {result['removed']} of {len(files)} file(s).{suffix}")


if __name__ == "__main__":
    run_cleanup()
