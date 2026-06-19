#!/usr/bin/env python3
# X-Seti Thu 18 June 2026 - Drive Free Space Writer - Version 3
# devio.py - Shared raw-device access and data-pattern helpers
#
# Used by wiper.py (writing) and verifier.py (scanning/reading).
# Kept separate from writer.py because writer.py only ever deals with
# regular files inside a mounted filesystem, whereas this module deals
# with raw block devices as well.

import hashlib
import os
import platform
import stat
import sys

# ------------------------------------------------------------------------------
# Pattern signature -- identifies DFSW's own test/wipe data on a drive
# ------------------------------------------------------------------------------

# Fixed string mixed into every pattern-mode block.  Having a fixed prefix
# means a scanner can recognise "this looks like DFSW data" cheaply (check
# the first few bytes of the expected hash) before doing the full per-block
# comparison.  Changing this string changes every pattern signature DFSW
# has ever produced, so it is deliberately never changed between versions.
PATTERN_MAGIC = b"DFSW-PATTERN-V1"


def make_pattern_block(size: int, file_id: int, block_index: int) -> bytes:
    """Return a deterministic SHA-256-seeded block of the given size.

    Same generator used by write (pattern mode), verify, wipe (pattern
    mode), and scan.  Keeping one implementation means a block written by
    any DFSW tool can be recognised by any other DFSW tool.
    """
    seed = PATTERN_MAGIC + f":{file_id}:{block_index}".encode()
    digest = hashlib.sha256(seed).digest()       # 32 bytes
    repeats, remainder = divmod(size, len(digest))
    return digest * repeats + digest[:remainder]


def make_random_block(size: int) -> bytes:
    """Return size bytes of OS random data.  See writer.py for rationale."""
    return os.urandom(size)


def make_zero_block(size: int) -> bytes:
    """Return size zero bytes.  See writer.py for the compression warning."""
    return b"\x00" * size


def make_dod_pass_block(size: int, pass_number: int) -> bytes:
    """Return the fixed-byte block used by DoD 5220.22-M passes 1 and 2.

    Pass 1 writes 0x00, pass 2 writes 0xFF, pass 3 is random and uses
    make_random_block instead.  pass_number is 1 or 2 here; the caller
    is responsible for using make_random_block on pass 3.
    """
    fill = b"\x00" if pass_number == 1 else b"\xFF"
    return fill * size


# ------------------------------------------------------------------------------
# Privilege and platform checks
# ------------------------------------------------------------------------------

def is_root() -> bool:
    """Return True if running with root/administrator privileges.

    On Windows this is a best-effort check via ctypes; raw device access
    on Windows additionally requires opening \\\\.\\PhysicalDriveN, which
    is out of scope for this initial implementation (Linux/macOS focus).
    """
    if platform.system() == "Windows":
        try:
            import ctypes
            return ctypes.windll.shell32.IsUserAnAdmin() != 0
        except Exception:
            return False
    try:
        return os.geteuid() == 0
    except AttributeError:
        return False


def is_block_device(path: str) -> bool:
    """Return True if path refers to a block device (e.g. /dev/sdb)."""
    try:
        return stat.S_ISBLK(os.stat(path).st_mode)
    except OSError:
        return False


def device_size_bytes(path: str) -> int:
    """Return the total size of a block device in bytes.

    Uses BLKGETSIZE64 via ioctl on Linux.  Falls back to seeking to the
    end of the device, which works on most platforms including macOS.
    """
    try:
        import fcntl
        import struct
        BLKGETSIZE64 = 0x80081272
        with open(path, "rb") as f:
            buf = fcntl.ioctl(f.fileno(), BLKGETSIZE64, b" " * 8)
            return struct.unpack("L", buf)[0]
    except Exception:
        pass
    # Fallback: seek to end
    with open(path, "rb") as f:
        f.seek(0, os.SEEK_END)
        return f.tell()


def confirm_destructive_action(path: str, description: str) -> bool:
    """Interactive confirmation gate for raw-device operations.

    Requires the user to type the exact device path back, which is the
    same pattern used by mkfs and similar destructive tools.  Returns
    True only if the user typed the path correctly.
    """
    print()
    print("=" * 70)
    print("DESTRUCTIVE OPERATION WARNING")
    print("=" * 70)
    print(f"  Target      : {path}")
    print(f"  Operation   : {description}")
    print("  This will PERMANENTLY DESTROY ALL DATA on the target device.")
    print("  This action cannot be undone.")
    print("=" * 70)
    print()
    try:
        typed = input(f"Type the device path exactly to confirm ({path}): ")
    except (EOFError, KeyboardInterrupt):
        print("\nAborted.")
        return False
    if typed.strip() != path:
        print("Path did not match. Aborted.")
        return False
    return True


def require_raw_device_support(path: str) -> None:
    """Exit with a clear error if raw device access is not viable here."""
    if platform.system() == "Windows":
        sys.exit(
            "Error: raw device wiping/scanning is not yet supported on "
            "Windows. Use free-space mode (--path pointing at a mounted "
            "drive letter) instead."
        )
    if not is_block_device(path):
        sys.exit(
            f"Error: '{path}' is not a block device. "
            f"Raw device mode expects a path like /dev/sdb or /dev/nvme0n1, "
            f"not a mounted directory."
        )
    if not is_root():
        sys.exit(
            "Error: raw device access requires root privileges. "
            "Re-run with sudo."
        )
