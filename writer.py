#!/usr/bin/env python3
# X-Seti Thu 18 June 2026 - Drive Free Space Writer - Version 3
# writer.py - Core fill, write-speed measurement, fake-card detection, and verify

import argparse
import hashlib
import os
import shutil
import sys
import time

from config import MIN_FILES_BEFORE_CHECK, SPEED_DROP_RATIO, SPEED_DROP_WINDOW

VERSION = "3.0"

# ------------------------------------------------------------------------------
# Helpers
# ------------------------------------------------------------------------------

def free_space_mb(path: str) -> int:
    """Return free space in MiB for the filesystem containing path."""
    return shutil.disk_usage(path).free // (1024 * 1024)


def total_space_mb(path: str) -> int:
    return shutil.disk_usage(path).total // (1024 * 1024)


def hr(width: int = 68) -> str:
    """Return a plain ASCII horizontal rule."""
    return "-" * width


def banner(title: str, width: int = 68) -> str:
    """Return a plain ASCII section banner."""
    return f"--- {title} " + "-" * max(0, width - 5 - len(title))


# ------------------------------------------------------------------------------
# Data block generators
# ------------------------------------------------------------------------------

def _make_block_random(size: int) -> bytes:
    """Return size bytes of OS random data.

    os.urandom cannot be compressed or deduplicated by Btrfs/ZFS/NTFS
    compression, so write speed reflects genuine physical throughput.
    This is the recommended default for all honest benchmarking.
    """
    return os.urandom(size)


def _make_block_zero(size: int) -> bytes:
    """Return size zero bytes.

    WARNING: Btrfs, ZFS, and NTFS compressed volumes may silently discard
    zero runs without writing them to the medium.  Reported speed will be
    inflated and is NOT a reliable measure of real throughput.
    Only use --zero when you specifically want to test compression behaviour.
    """
    return b"\x00" * size


def _make_block_pattern(size: int, file_id: int, block_index: int) -> bytes:
    """Return a deterministic SHA-256-seeded block.

    Reproducible across runs, which makes it usable for a verify pass:
    re-generate the expected bytes and compare to what was read back.
    Slightly slower to generate than --random due to the hash work.
    """
    seed = f"{file_id}:{block_index}".encode()
    data = hashlib.sha256(seed).digest()   # 32 bytes
    repeats, remainder = divmod(size, len(data))
    return data * repeats + data[:remainder]


# ------------------------------------------------------------------------------
# File writer
# ------------------------------------------------------------------------------

def write_test_file(
    filename: str,
    size_mb: int,
    file_id: int,
    mode: str = "random",
    block_mb: int = 4,
) -> tuple[float, float]:
    """Write one test file.  Returns (elapsed_seconds, speed_mb_s).

    Parameters
    ----------
    filename   : destination path
    size_mb    : total file size in MiB
    file_id    : seed for the 'pattern' mode, ignored otherwise
    mode       : 'random' | 'zero' | 'pattern'
    block_mb   : I/O block size in MiB (larger = fewer syscalls)
    """
    block_size = block_mb * 1024 * 1024
    total_bytes = size_mb * 1024 * 1024
    blocks_full, remainder = divmod(total_bytes, block_size)

    start = time.perf_counter()
    with open(filename, "wb") as f:
        for i in range(blocks_full):
            if mode == "random":
                f.write(_make_block_random(block_size))
            elif mode == "zero":
                f.write(_make_block_zero(block_size))
            else:
                f.write(_make_block_pattern(block_size, file_id, i))
        if remainder:
            if mode == "random":
                f.write(_make_block_random(remainder))
            elif mode == "zero":
                f.write(_make_block_zero(remainder))
            else:
                f.write(_make_block_pattern(remainder, file_id, blocks_full))
        f.flush()
        os.fsync(f.fileno())   # flush page cache so timing is honest

    elapsed = time.perf_counter() - start
    speed   = size_mb / max(elapsed, 0.001)
    return elapsed, speed


# ------------------------------------------------------------------------------
# File verifier (pattern mode only)
# ------------------------------------------------------------------------------

def verify_test_file(
    filename: str,
    size_mb: int,
    file_id: int,
    block_mb: int = 4,
) -> tuple[bool, int, float]:
    """Read back a pattern-mode file and verify every byte.

    Returns (passed, bad_block_count, speed_mb_s).
    A bad block means at least one byte differed from the expected pattern.
    """
    block_size  = block_mb * 1024 * 1024
    total_bytes = size_mb * 1024 * 1024
    blocks_full, remainder = divmod(total_bytes, block_size)
    bad_blocks  = 0

    start = time.perf_counter()
    with open(filename, "rb") as f:
        for i in range(blocks_full):
            expected = _make_block_pattern(block_size, file_id, i)
            actual   = f.read(block_size)
            if actual != expected:
                bad_blocks += 1
        if remainder:
            expected = _make_block_pattern(remainder, file_id, blocks_full)
            actual   = f.read(remainder)
            if actual != expected:
                bad_blocks += 1

    elapsed = time.perf_counter() - start
    speed   = size_mb / max(elapsed, 0.001)
    return (bad_blocks == 0), bad_blocks, speed


# ------------------------------------------------------------------------------
# Fake-card / speed-cliff heuristic
# ------------------------------------------------------------------------------
# SPEED_DROP_RATIO, SPEED_DROP_WINDOW, MIN_FILES_BEFORE_CHECK are imported
# from config.py at the top of this file, kept in one place so writer.py
# and any future tooling agree on what counts as a suspicious speed cliff.


def check_for_fake(
    speed_history: list[float],
    peak_speed: float,
    files_written: int,
) -> str | None:
    """Return a warning string if the write pattern looks like a fake card.

    Fake and counterfeit cards use a small fast flash buffer backed by a
    much slower (often circular-overwriting) store.  The signature is a
    hard speed cliff: many fast writes, then a sudden and sustained drop.
    Returns None if the pattern looks normal.
    """
    if files_written < MIN_FILES_BEFORE_CHECK or peak_speed < 1:
        return None
    recent = speed_history[-SPEED_DROP_WINDOW:]
    if len(recent) < SPEED_DROP_WINDOW:
        return None
    threshold = peak_speed * SPEED_DROP_RATIO
    if all(s < threshold for s in recent):
        avg_recent = sum(recent) / len(recent)
        return (
            f"WARNING: POSSIBLE FAKE OR FAILING CARD DETECTED\n"
            f"  Peak speed was {peak_speed:.1f} MB/s.\n"
            f"  Last {SPEED_DROP_WINDOW} files averaged {avg_recent:.1f} MB/s"
            f" ({100 * avg_recent / peak_speed:.0f}% of peak).\n"
            f"  This pattern is consistent with a small fast cache fronting"
            f" slow or fake storage."
        )
    return None


# ------------------------------------------------------------------------------
# Cleanup helper
# ------------------------------------------------------------------------------

def find_test_files(path: str, prefix: str) -> list[str]:
    """Return sorted list of test file paths matching prefix_NNNNNN.dat."""
    files = []
    for name in os.listdir(path):
        if name.startswith(prefix + "_") and name.endswith(".dat"):
            files.append(os.path.join(path, name))
    return sorted(files)


# ------------------------------------------------------------------------------
# Main entry point
# ------------------------------------------------------------------------------

def run_writer():
    parser = argparse.ArgumentParser(
        prog="dfsw",
        description=(
            "Drive Free Space Writer v{v}  --  fill a drive with test files\n"
            "to measure real write speed and detect fake or failing storage.\n"
            "\n"
            "Modes of operation:\n"
            "  write   Fill free space with test files (default)\n"
            "  verify  Read back pattern files and check every byte\n"
            "  clean   Delete all test files created by a previous write\n"
        ).format(v=VERSION),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "examples:\n"
            "  # Fill an SD card, keep 64 MiB free, files named SDTEST_xxxxxx.dat\n"
            "  dfsw --path /mnt/sdcard --file-size 256 --reserve 64 --filename SDTEST\n"
            "\n"
            "  # Fill with random data (default, recommended for all real benchmarking)\n"
            "  dfsw --path /mnt/sdcard --file-size 512 --random\n"
            "\n"
            "  # Write pattern files then verify them (fake-card detection)\n"
            "  dfsw --path /mnt/sdcard --file-size 256 --pattern\n"
            "  dfsw --path /mnt/sdcard --file-size 256 --verify\n"
            "\n"
            "  # Remove test files when done\n"
            "  dfsw --path /mnt/sdcard --clean\n"
            "\n"
            "  # Zero fill (only useful when testing compression behaviour)\n"
            "  dfsw --path /mnt/sdcard --file-size 512 --zero\n"
        ),
    )

    parser.add_argument(
        "--path", required=True,
        help="Target directory (mount point of the drive under test)")
    parser.add_argument(
        "--file-size", type=int, default=256,
        help="Size of each test file in MiB (default: 256)")
    parser.add_argument(
        "--reserve", type=int, default=512,
        help="Stop writing when free space is below this many MiB (default: 512)")
    parser.add_argument(
        "--filename", default="DFSW",
        help="Base name prefix for test files (default: DFSW)")
    parser.add_argument(
        "--block-size", type=int, default=4,
        help="I/O block size in MiB per write call (default: 4)")

    # Operation modes
    op_group = parser.add_mutually_exclusive_group()
    op_group.add_argument(
        "--verify", action="store_true",
        help="Read back pattern-mode files and verify every byte")
    op_group.add_argument(
        "--clean", action="store_true",
        help="Delete all test files matching --filename prefix and exit")

    # Data pattern (write mode only)
    data_group = parser.add_mutually_exclusive_group()
    data_group.add_argument(
        "--random", action="store_true",
        help="Write OS random data -- honest speed, defeats filesystem compression (default)")
    data_group.add_argument(
        "--zero", action="store_true",
        help="Write zeroes -- WARNING: speed is inflated on Btrfs/ZFS/compressed volumes")
    data_group.add_argument(
        "--pattern", action="store_true",
        help="Write deterministic SHA-256 pattern -- required for --verify pass")

    args = parser.parse_args()

    # Validate path
    if not os.path.isdir(args.path):
        sys.exit(f"Error: --path '{args.path}' does not exist or is not a directory.")

    # ------------------------------------------------------------------
    # Clean mode
    # ------------------------------------------------------------------
    if args.clean:
        files = find_test_files(args.path, args.filename)
        if not files:
            print(f"No test files found in {args.path} with prefix '{args.filename}'.")
            return
        print(f"Found {len(files)} test file(s) to remove.")
        removed = 0
        for f in files:
            try:
                os.remove(f)
                removed += 1
                print(f"  Removed: {os.path.basename(f)}")
            except OSError as e:
                print(f"  ERROR removing {os.path.basename(f)}: {e}")
        print(f"\nRemoved {removed} of {len(files)} file(s).")
        return

    # ------------------------------------------------------------------
    # Verify mode
    # ------------------------------------------------------------------
    if args.verify:
        files = find_test_files(args.path, args.filename)
        if not files:
            print(
                f"No test files found in {args.path} with prefix '{args.filename}'.\n"
                f"Run a --pattern write first to create files for verification."
            )
            return

        print(banner("DFSW VERIFY"))
        print(f"  Path        : {args.path}")
        print(f"  Prefix      : {args.filename}")
        print(f"  Files found : {len(files)}")
        print(f"  File size   : {args.file_size} MiB each (assumed)")
        print()
        print(f"  {'#':>6}  {'Filename':<36}  {'Result':<8}  {'Bad blk':>7}  {'Speed':>10}")
        print(f"  {'-'*6}  {'-'*36}  {'-'*8}  {'-'*7}  {'-'*10}")

        total_bad = 0
        speeds    = []

        for idx, filepath in enumerate(files, start=1):
            # Extract file_id from the filename suffix
            basename = os.path.basename(filepath)
            try:
                file_id = int(basename.split("_")[-1].replace(".dat", ""))
            except ValueError:
                file_id = idx

            try:
                passed, bad_blocks, speed = verify_test_file(
                    filepath, args.file_size, file_id, args.block_size
                )
            except OSError as e:
                print(f"  {idx:>6}  {basename:<36}  READ ERR  {'?':>7}  {'?':>10}")
                print(f"  Error: {e}")
                continue

            result = "PASS" if passed else "FAIL"
            speeds.append(speed)
            total_bad += bad_blocks
            print(
                f"  {idx:>6}  {basename:<36}  {result:<8}  {bad_blocks:>7}  {speed:>8.2f} MB/s"
            )

        print()
        print(hr())
        avg_speed = sum(speeds) / len(speeds) if speeds else 0.0
        print(f"  Files checked  : {len(files)}")
        print(f"  Total bad blks : {total_bad}")
        print(f"  Avg read speed : {avg_speed:.2f} MB/s")
        if total_bad > 0:
            print()
            print("  RESULT: FAIL -- data corruption detected.")
            print("  This drive may be fake, failing, or have a circular write buffer.")
        else:
            print()
            print("  RESULT: PASS -- all data verified correctly.")
        print()
        return

    # ------------------------------------------------------------------
    # Write mode
    # ------------------------------------------------------------------
    if args.zero:
        mode       = "zero"
        mode_label = "zeroes  NOTE: speed may be inflated on Btrfs/ZFS"
    elif args.pattern:
        mode       = "pattern"
        mode_label = "deterministic SHA-256 pattern (verifiable)"
    else:
        mode       = "random"
        mode_label = "random (os.urandom) -- recommended"

    total_mb  = total_space_mb(args.path)
    free_mb   = free_space_mb(args.path)
    target_mb = free_mb - args.reserve

    if target_mb <= 0:
        sys.exit(
            f"Error: only {free_mb} MiB free but --reserve is {args.reserve} MiB. "
            "Nothing to write."
        )

    print(banner(f"DFSW WRITE v{VERSION}"))
    print(f"  Path        : {args.path}")
    print(f"  Drive total : {total_mb:,} MiB  ({total_mb / 1024:.2f} GiB)")
    print(f"  Free space  : {free_mb:,} MiB  ({free_mb / 1024:.2f} GiB)")
    print(f"  Target fill : {target_mb:,} MiB  (reserve {args.reserve} MiB)")
    print(f"  File size   : {args.file_size} MiB")
    print(f"  Block size  : {args.block_size} MiB")
    print(f"  Data mode   : {mode_label}")
    print()
    print(f"  {'#':>6}  {'Filename':<36}  {'Size':>7}  {'Speed':>10}  {'Written':>10}")
    print(f"  {'-'*6}  {'-'*36}  {'-'*7}  {'-'*10}  {'-'*10}")

    counter       = 1
    total_written = 0
    speed_history: list[float] = []
    peak_speed    = 0.0
    fake_warned   = False

    while free_space_mb(args.path) > args.reserve:
        filename = os.path.join(args.path, f"{args.filename}_{counter:06d}.dat")
        try:
            elapsed, speed = write_test_file(
                filename, args.file_size, counter, mode, args.block_size
            )
        except OSError as e:
            print(f"\nWrite error on file {counter}: {e}")
            break

        total_written += args.file_size
        speed_history.append(speed)
        peak_speed = max(peak_speed, speed)

        short_name = os.path.basename(filename)
        print(
            f"  {counter:>6}  {short_name:<36}  "
            f"{args.file_size:>5} MiB  {speed:>8.2f} MB/s  {total_written:>8} MiB"
        )

        if not fake_warned:
            warning = check_for_fake(speed_history, peak_speed, counter)
            if warning:
                print()
                print(warning)
                print()
                fake_warned = True

        counter += 1

    # Summary
    avg_speed = sum(speed_history) / len(speed_history) if speed_history else 0.0
    min_speed = min(speed_history) if speed_history else 0.0

    print()
    print(hr())
    print(f"  Files written  : {counter - 1}")
    print(f"  Total written  : {total_written:,} MiB  ({total_written / 1024:.2f} GiB)")
    print(f"  Peak speed     : {peak_speed:.2f} MB/s")
    print(f"  Average speed  : {avg_speed:.2f} MB/s")
    print(f"  Minimum speed  : {min_speed:.2f} MB/s")
    if fake_warned:
        print()
        print("  WARNING: Speed cliff was detected during this run.")
        print("  See the WARNING printed above for details.")
    if mode == "pattern":
        print()
        print("  TIP: Run with --verify to check data integrity.")
    print()


if __name__ == "__main__":
    run_writer()
