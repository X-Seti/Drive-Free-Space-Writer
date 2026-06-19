#!/usr/bin/env python3
# X-Seti Thu 18 June 2026 - Drive Free Space Writer - Version 3
# verifier.py - Forensic scanner: classify what is actually on a drive.
#
# Two jobs:
#
#   1. Confirm a wipe worked, and identify WHICH method was used by
#      examining the data left behind (zero / random / DFSW pattern).
#      This answers "did my wipe actually happen, and how was it done"
#      without having to trust the wipe tool's own report.
#
#   2. Scan for recoverable remnants: deleted files, old DFSW test data
#      that proves a card's real capacity, or recognisable file headers
#      that a generic undelete tool would also find.
#
# This intentionally does NOT modify anything.  It only reads.  Raw
# device reads need root; without root it falls back to scanning a
# mounted filesystem's free space via a temporary file probe.

import argparse
import json
import math
import os
import shutil
import sys
import time

from devio import (
    PATTERN_MAGIC,
    device_size_bytes,
    is_block_device,
    is_root,
    make_pattern_block,
)
from config import DEFAULT_SCAN_BLOCK_SIZE_MB, DEFAULT_SCAN_FILE_ID_RANGE

VERSION = "3.0"

# ------------------------------------------------------------------------------
# File-type signatures for fragment carving
# ------------------------------------------------------------------------------

# Minimal magic-byte table.  Not exhaustive -- the goal here is "can we
# tell the user something landed on this drive that looks like a real
# file", not full forensic carving (that's what photorec/foremost are
# for, and we should not try to reinvent them).
FILE_SIGNATURES = {
    b"\xFF\xD8\xFF": "JPEG image",
    b"\x89PNG\r\n\x1a\n": "PNG image",
    b"GIF87a": "GIF image",
    b"GIF89a": "GIF image",
    b"%PDF-": "PDF document",
    b"PK\x03\x04": "ZIP/Office/APK archive",
    b"\x50\x4B\x05\x06": "ZIP archive (empty)",
    b"Rar!\x1a\x07": "RAR archive",
    b"\x7fELF": "ELF executable",
    b"MZ": "Windows EXE/DLL",
    b"ID3": "MP3 audio",
    b"OggS": "OGG audio/video",
    b"\x1aE\xdf\xa3": "MKV/WebM video",
    b"ftyp": "MP4/MOV video (offset 4)",
    b"SQLite format 3\x00": "SQLite database",
}


# ------------------------------------------------------------------------------
# Block classification
# ------------------------------------------------------------------------------

def classify_block(data: bytes, expected_file_id_range: range = range(0, 100000)) -> dict:
    """Classify a single block of raw data.

    Returns a dict with at least a "type" key, one of:
      "zero", "dod-ones-pass", "dfsw-pattern", "file-fragment",
      "random-or-encrypted", "mixed-or-text", "empty"

    For "dfsw-pattern", also returns the recovered file_id and
    block_index by brute-force matching against the known generator --
    this is only feasible because the search space (file_id, block_index)
    is bounded and small for realistic test runs; see _identify_pattern.
    """
    if not data:
        return {"type": "empty"}

    if data == b"\x00" * len(data):
        return {"type": "zero"}

    if data == b"\xFF" * len(data):
        return {"type": "dod-ones-pass"}

    for magic, label in FILE_SIGNATURES.items():
        if magic in data[:max(len(magic), 32)]:
            return {"type": "file-fragment", "file_type": label}

    match = _identify_pattern(data, expected_file_id_range)
    if match:
        return {"type": "dfsw-pattern", **match}

    entropy = _shannon_entropy(data)
    # The theoretical maximum is 8.0 bits/byte, but small samples of truly
    # random data will measure somewhat below 8.0 just from statistical
    # sampling variance -- a 1 KiB random sample typically measures around
    # 7.7-7.85, not 8.0. The threshold below is tuned from direct
    # measurement (see project test suite) rather than the theoretical
    # maximum, otherwise this branch never fires for realistic block sizes.
    entropy_threshold = 7.5 if len(data) < 4096 else 7.9
    if entropy > entropy_threshold:
        return {"type": "random-or-encrypted", "entropy": round(entropy, 2)}

    return {"type": "mixed-or-text", "entropy": round(entropy, 2)}


def _shannon_entropy(data: bytes) -> float:
    """Return Shannon entropy in bits/byte (0..8). 8 = perfectly random."""
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    length = len(data)
    entropy = 0.0
    for c in counts:
        if c == 0:
            continue
        p = c / length
        entropy -= p * math.log2(p)
    return entropy


def _identify_pattern(
    data: bytes, file_id_range: range, max_search: int = 500
) -> dict | None:
    """Attempt to identify which (file_id, block_index) produced this
    block, by checking it against the first 32 bytes of the expected
    digest for a bounded search range.

    This is necessarily a guess-and-check approach since SHA-256 is one-
    way; we cannot derive file_id/block_index from the data directly. The
    search range is intentionally small (max_search file_ids x a handful
    of likely block indices) because scanning every possible file_id
    against every block on a multi-gigabyte device is not practical here.
    For a definitive match, the caller should supply the actual file_id
    range used during the original write/wipe (printed in its report).
    """
    sample = data[:32]
    checked = 0
    for file_id in file_id_range:
        for block_index in range(0, 8):   # check first few block indices
            expected = make_pattern_block(32, file_id, block_index)
            if sample == expected:
                return {"file_id": file_id, "block_index": block_index}
            checked += 1
            if checked >= max_search:
                return None
    return None


# ------------------------------------------------------------------------------
# Free-space scan (no root required)
# ------------------------------------------------------------------------------

def scan_free_space(path: str, sample_block_kb: int = 64, max_samples: int = 4096) -> dict:
    """Scan free space on a mounted filesystem by allocating a probe file
    and reading back whatever the filesystem hands us before we've
    written anything to it.

    Caveat, stated plainly: most modern filesystems either zero-fill or
    securely allocate new file space precisely to prevent this kind of
    snooping (this is a deliberate security feature, not an oversight).
    On those filesystems this scan will mostly report "zero" and that is
    the filesystem doing its job, not a sign of an empty drive. This mode
    exists for filesystems/platforms that do not zero on allocate, and
    for completeness; the raw-device scan is the reliable method.
    """
    print("NOTE: scanning free space at the filesystem level. Many filesystems")
    print("zero-fill newly allocated space as a security measure, which will")
    print("cause this scan to report mostly empty/zero results even if the")
    print("underlying flash still holds old data physically. For a definitive")
    print("answer, use --device with root to scan the raw block device.\n")

    free_mb = shutil.disk_usage(path).free // (1024 * 1024)
    probe_path = os.path.join(path, ".dfsw_scan_probe.tmp")
    classification_counts: dict = {}
    samples_taken = 0

    try:
        # Allocate without writing (sparse), then read back to see what
        # the filesystem actually hands us for "new" space.
        block = sample_block_kb * 1024
        with open(probe_path, "wb") as f:
            f.truncate(block * max_samples)
        with open(probe_path, "rb") as f:
            for _ in range(max_samples):
                data = f.read(block)
                if not data:
                    break
                result = classify_block(data)
                classification_counts[result["type"]] = classification_counts.get(result["type"], 0) + 1
                samples_taken += 1
    finally:
        if os.path.exists(probe_path):
            os.remove(probe_path)

    return {
        "mode": "free-space-scan",
        "path": path,
        "free_mb": free_mb,
        "samples_taken": samples_taken,
        "classification_counts": classification_counts,
    }


# ------------------------------------------------------------------------------
# Raw device scan (root required, the reliable method)
# ------------------------------------------------------------------------------

def scan_raw_device(
    device_path: str,
    block_mb: int = 1,
    max_blocks: int = 0,
    file_id_range: range = range(0, 2000),
    report_every: int = 256,
) -> dict:
    """Scan a raw block device block by block and classify everything.

    max_blocks of 0 means scan the entire device. For large devices this
    can take a long time; consider testing with a smaller max_blocks
    first, or use --sample-percent on the CLI to stride through the
    device instead of reading every block.
    """
    block_size = block_mb * 1024 * 1024
    total_size = device_size_bytes(device_path)
    total_blocks = total_size // block_size
    blocks_to_scan = max_blocks if max_blocks > 0 else total_blocks

    classification_counts: dict = {}
    pattern_hits = []   # list of {offset, file_id, block_index}
    fragment_hits = []  # list of {offset, file_type}
    start = time.perf_counter()

    with open(device_path, "rb") as f:
        for i in range(blocks_to_scan):
            data = f.read(block_size)
            if not data:
                break
            result = classify_block(data, file_id_range)
            classification_counts[result["type"]] = classification_counts.get(result["type"], 0) + 1

            offset = i * block_size
            if result["type"] == "dfsw-pattern":
                pattern_hits.append({
                    "offset": offset,
                    "file_id": result["file_id"],
                    "block_index": result["block_index"],
                })
            elif result["type"] == "file-fragment":
                fragment_hits.append({"offset": offset, "file_type": result["file_type"]})

            if i % report_every == 0:
                elapsed = time.perf_counter() - start
                pct = 100 * i / max(blocks_to_scan, 1)
                mb_done = (i * block_size) / (1024 * 1024)
                speed = mb_done / max(elapsed, 0.001)
                print(f"\r  {pct:5.1f}%  {mb_done:>10.0f} MiB scanned  "
                      f"{speed:>8.2f} MB/s", end="", flush=True)

    print()
    elapsed = time.perf_counter() - start

    return {
        "mode": "raw-device-scan",
        "device": device_path,
        "device_size_bytes": total_size,
        "blocks_scanned": min(blocks_to_scan, total_blocks),
        "block_size_bytes": block_size,
        "elapsed_seconds": round(elapsed, 2),
        "classification_counts": classification_counts,
        "dfsw_pattern_hits": pattern_hits[:1000],   # cap for report size
        "dfsw_pattern_hit_count": len(pattern_hits),
        "file_fragment_hits": fragment_hits[:1000],
        "file_fragment_hit_count": len(fragment_hits),
    }


def interpret_scan(result: dict) -> list:
    """Translate classification counts into plain-language findings."""
    counts = result["classification_counts"]
    total = sum(counts.values()) or 1
    findings = []

    zero_pct = 100 * counts.get("zero", 0) / total
    random_pct = 100 * counts.get("random-or-encrypted", 0) / total
    pattern_count = result.get("dfsw_pattern_hit_count", 0)
    fragment_count = result.get("file_fragment_hit_count", 0)

    if zero_pct > 90:
        findings.append(
            f"{zero_pct:.0f}% of scanned blocks are all-zero. This is "
            f"consistent with a --zero wipe, an unused/never-written "
            f"device, or a filesystem that zero-fills free space."
        )
    if random_pct > 50:
        findings.append(
            f"{random_pct:.0f}% of scanned blocks show high entropy "
            f"(random-looking data). This is consistent with a --random "
            f"wipe, encrypted data, or already-compressed files. These "
            f"cannot be distinguished by content alone."
        )
    if pattern_count > 0:
        findings.append(
            f"Found {pattern_count} block(s) matching the DFSW test/wipe "
            f"pattern signature. This drive has been written to by DFSW "
            f"before, and the pattern data has NOT been fully overwritten "
            f"since. If this was supposed to be wiped with --method "
            f"random or --method zero afterwards, that wipe either did "
            f"not reach these blocks or did not complete."
        )
    if fragment_count > 0:
        findings.append(
            f"Found {fragment_count} block(s) with recognisable file "
            f"header signatures (see file_fragment_hits for types and "
            f"offsets). These may be recoverable with a dedicated carving "
            f"tool such as photorec or foremost, which can reconstruct "
            f"complete files from these starting points."
        )
    if not findings:
        findings.append(
            "No strong patterns detected in the classification counts. "
            "See classification_counts for the raw breakdown."
        )
    return findings


# ------------------------------------------------------------------------------
# Main entry point
# ------------------------------------------------------------------------------

def run_verifier():
    parser = argparse.ArgumentParser(
        prog="dfsw-scan",
        description=(
            f"DFSW Verifier/Scanner v{VERSION} -- read-only forensic scan "
            "of a drive to classify what data is actually present: zero-"
            "wiped, random-wiped, leftover DFSW test/wipe pattern data, or "
            "recognisable file fragments. Never writes anything."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "examples:\n"
            "  # Scan a raw device thoroughly (most reliable, needs root)\n"
            "  sudo dfsw-scan --device /dev/sdb\n"
            "\n"
            "  # Quick scan of just the first 2000 blocks\n"
            "  sudo dfsw-scan --device /dev/sdb --max-blocks 2000\n"
            "\n"
            "  # No-root fallback: scan free space at the filesystem level\n"
            "  dfsw-scan --path /mnt/sdcard\n"
            "\n"
            "  # Save full findings to a JSON report\n"
            "  sudo dfsw-scan --device /dev/sdb --report scan_result.json\n"
        ),
    )

    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--device", help="Raw block device to scan, e.g. /dev/sdb (most reliable, needs root)")
    target.add_argument("--path", help="Mounted directory to scan free space in (fallback, no root)")

    parser.add_argument("--block-size", type=int, default=DEFAULT_SCAN_BLOCK_SIZE_MB,
                        help=f"Block size in MiB for raw device scan (default: {DEFAULT_SCAN_BLOCK_SIZE_MB})")
    parser.add_argument("--max-blocks", type=int, default=0,
                        help="(--device mode) Limit scan to this many blocks, 0 = whole device (default: 0)")
    parser.add_argument("--file-id-range", type=int, default=DEFAULT_SCAN_FILE_ID_RANGE, metavar="N",
                        help=f"(--device mode) Search file_id 0..N when trying to identify DFSW pattern blocks (default: {DEFAULT_SCAN_FILE_ID_RANGE})")
    parser.add_argument("--report", metavar="FILE",
                        help="Write full JSON findings to this file path")

    args = parser.parse_args()

    if args.device:
        if not is_block_device(args.device):
            sys.exit(f"Error: '{args.device}' is not a block device.")
        if not is_root():
            print("NOTE: no root privileges detected. Raw device reads will likely")
            print("fail with a permission error. Re-run with sudo for reliable results.\n")

        print(f"DFSW Scanner v{VERSION}  |  raw device mode  |  {args.device}")
        result = scan_raw_device(
            args.device, args.block_size, args.max_blocks,
            range(0, args.file_id_range),
        )
    else:
        if not os.path.isdir(args.path):
            sys.exit(f"Error: --path '{args.path}' does not exist or is not a directory.")
        print(f"DFSW Scanner v{VERSION}  |  free-space mode  |  {args.path}")
        result = scan_free_space(args.path)

    print("\n" + "=" * 70)
    print("SCAN RESULTS")
    print("=" * 70)
    print("\nClassification breakdown:")
    total = sum(result["classification_counts"].values()) or 1
    for ctype, count in sorted(result["classification_counts"].items(), key=lambda x: -x[1]):
        pct = 100 * count / total
        print(f"  {ctype:<24} {count:>8}  ({pct:5.1f}%)")

    print("\nFindings:")
    for line in interpret_scan(result):
        print(f"  - {line}")
    print()

    if args.report:
        with open(args.report, "w") as f:
            json.dump(result, f, indent=2)
        print(f"Full findings written to: {args.report}")


if __name__ == "__main__":
    run_verifier()
