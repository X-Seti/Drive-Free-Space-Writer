#!/usr/bin/env python3
# X-Seti Thu 18 June 2026 - Drive Free Space Writer - Version 3
# dfsw.py - Unified entry point.
#
# Backwards compatible: running with the old writer.py-style flags
# (--path, --file-size, --verify, --clean, etc, with no subcommand)
# behaves exactly as before, dispatching straight to writer.run_writer().
#
# New subcommands give access to the wipe engine, the forensic scanner,
# the SMART/health reader, and the standalone cleanup tool, e.g.:
#
#   dfsw.py write   --path /mnt/sdcard --file-size 256
#   dfsw.py wipe    --path /mnt/sdcard --method random
#   dfsw.py scan    --device /dev/sdb
#   dfsw.py smart   --device /dev/sda
#   dfsw.py cleanup --path /mnt/sdcard --filename DFSW

import sys

VERSION = "3.0"

SUBCOMMANDS = {"write", "wipe", "scan", "smart", "cleanup"}


def main():
    args = sys.argv[1:]

    # No args, or first arg looks like a flag (old-style invocation,
    # or --help with no subcommand): fall through to the original
    # writer.py behaviour for full backwards compatibility.
    if not args or args[0].startswith("-"):
        from writer import run_writer
        sys.argv = [sys.argv[0]] + args
        run_writer()
        return

    subcommand = args[0]
    remaining = args[1:]

    if subcommand not in SUBCOMMANDS:
        print(f"Unknown subcommand: {subcommand}")
        print(f"Available subcommands: {', '.join(sorted(SUBCOMMANDS))}")
        print("Or omit the subcommand entirely to use classic write/verify/clean mode.")
        print("Run 'dfsw.py <subcommand> --help' for subcommand-specific options.")
        sys.exit(1)

    sys.argv = [sys.argv[0]] + remaining

    if subcommand == "write":
        from writer import run_writer
        run_writer()
    elif subcommand == "wipe":
        from wiper import run_wiper
        run_wiper()
    elif subcommand == "scan":
        from verifier import run_verifier
        run_verifier()
    elif subcommand == "smart":
        from smart import run_smart_cli
        run_smart_cli()
    elif subcommand == "cleanup":
        from cleanup import run_cleanup
        run_cleanup()


if __name__ == "__main__":
    main()
