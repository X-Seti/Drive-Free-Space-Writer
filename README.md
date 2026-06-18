# DFSW -- Drive Free Space Writer

Version 3.0
X-Seti, June 2026

## What it does

DFSW fills the free space on a drive with test files and measures write
speed as it goes.  It is designed to:

- Give an honest write-speed profile across the full capacity of a drive
- Detect fake or counterfeit SD cards and USB flash drives
- Detect drives with small fast write caches that mask poor real performance
- Verify data integrity after a write (pattern mode only)

It works on any block device that can be mounted as a directory: SD cards,
USB sticks, M.2 drives, SSDs, HDDs, and eMMC.

## Why not just use dd?

`dd` writes one large sequential stream.  A drive with a 512 MB SLC write
cache will report its cache speed (often 80-100 MB/s) rather than its true
sustained write speed (often 5-15 MB/s for a cheap SD card).  DFSW writes
many smaller files and tracks per-file speed, so the cache exhaustion shows
up as a speed cliff partway through the test.

## Why use --random instead of --zero?

Filesystems with transparent compression (Btrfs with zstd/lzo, ZFS, NTFS
with compression enabled) will compress or deduplicate runs of zeroes
without writing them to the physical medium.  This inflates the reported
speed and hides the true write throughput.  Random data from os.urandom
cannot be compressed and forces genuine physical writes every time.

## Requirements

- Python 3.10 or newer (uses union type hints: str | None)
- No third-party libraries
- Linux, macOS, or Windows (os.fsync is supported on all three)

## Installation

Copy the project directory to wherever you like and run dfsw.py directly:

    python3 dfsw.py --path /mnt/sdcard --file-size 256

Optionally make it executable and add it to your PATH:

    chmod +x dfsw.py
    ln -s /path/to/dfsw.py ~/bin/dfsw

## Usage

### Write mode (default)

Fill free space with test files:

    python3 dfsw.py --path <dir> [options]

Options:

    --path DIR          Target directory (required)
    --file-size MiB     Size of each test file in MiB (default: 256)
    --reserve MiB       Stop when free space falls below this value (default: 512)
    --filename NAME     Base name for test files (default: DFSW)
    --block-size MiB    I/O block size per write call (default: 4)

Data mode (mutually exclusive, default is --random):

    --random            Write os.urandom data.  Recommended for all honest
                        benchmarking.  Defeats filesystem compression.

    --zero              Write zeroes.  WARNING: reported speed will be
                        inflated on Btrfs, ZFS, or any compressed volume.
                        Only useful when you want to test compression
                        behaviour specifically.

    --pattern           Write deterministic SHA-256 seeded data.  Required
                        if you intend to run --verify afterwards.  Slightly
                        slower to generate than --random.

### Verify mode

Read back pattern-mode files and check every byte:

    python3 dfsw.py --path <dir> --verify [--filename NAME] [--file-size MiB]

This is the definitive fake-card test.  A genuine card will pass.  A fake
card with a circular write buffer will return corrupted data -- the early
files will have been silently overwritten by later ones.

Run write then verify in sequence:

    python3 dfsw.py --path /mnt/sdcard --file-size 256 --pattern --filename TEST
    python3 dfsw.py --path /mnt/sdcard --file-size 256 --verify  --filename TEST

### Clean mode

Remove all test files created by a previous run:

    python3 dfsw.py --path <dir> --clean [--filename NAME]

Only files matching the pattern NAME_NNNNNN.dat are removed.  Other files
in the directory are not touched.

## Interpreting the output

### Normal output (healthy drive)

    --- DFSW WRITE v3.0 -------------------------------------------------
      Path        : /mnt/sdcard
      Drive total : 30,448 MiB  (29.73 GiB)
      Free space  : 30,192 MiB  (29.48 GiB)
      ...

         #  Filename                              Size       Speed     Written
      ------  ------------------------------------  -------  ----------  ----------
           1  DFSW_000001.dat                        256 MiB     78.34 MB/s     256 MiB
           2  DFSW_000002.dat                        256 MiB     79.10 MB/s     512 MiB
      ...

A steady or gradually declining speed is normal and expected as the drive
fills up.

### Speed cliff (suspicious)

    WARNING: POSSIBLE FAKE OR FAILING CARD DETECTED
      Peak speed was 82.4 MB/s.
      Last 3 files averaged 11.2 MB/s (14% of peak).
      This pattern is consistent with a small fast cache fronting slow or
      fake storage.

The drive wrote fast while its internal cache had room, then slowed to its
true sustained write speed once the cache was full.  This does not always
mean the card is fake -- genuine low-cost cards do use SLC caching -- but
a drop to below 40% of peak is worth investigating.

### Verify failure (fake card confirmed)

    RESULT: FAIL -- data corruption detected.
    This drive may be fake, failing, or have a circular write buffer.

The data read back from the card did not match what was written.  On a fake
card with a small real capacity, later writes loop around and silently
overwrite earlier blocks.  The verify pass catches this definitively.

## Fake card detection strategy

The most reliable test sequence for an untrusted card:

    1. Write pattern files to fill the card:
       python3 dfsw.py --path /mnt/card --pattern --filename FAKETEST

    2. Unmount and remount the card (to clear the OS page cache):
       umount /mnt/card && mount /dev/sdX1 /mnt/card

    3. Verify:
       python3 dfsw.py --path /mnt/card --verify --filename FAKETEST

    4. Clean up:
       python3 dfsw.py --path /mnt/card --clean --filename FAKETEST

If any file fails verification, the card has less real capacity than it
claims.  Cards with corrupted data in --verify should be discarded.

## Speed reference

Approximate expected write speeds for common media types.  Your results
will vary depending on the specific device and host controller.

    Media type          Typical sustained write
    ---------------     -----------------------
    SD card, Class 10   10-30 MB/s
    SD card, UHS-I U3   30-90 MB/s
    USB 3.x flash       20-150 MB/s
    SATA SSD            300-550 MB/s
    NVMe M.2 (PCIe 3)   1000-3500 MB/s
    NVMe M.2 (PCIe 4)   2000-7000 MB/s

A large gap between peak speed and sustained speed is the main thing to
watch.  A card advertising UHS-I U3 that sustains 8 MB/s after the first
few files is either misrepresented or defective.

## Files in this project

    dfsw.py         Entry point
    writer.py       All logic: write, verify, clean, fake-card detection
    verifier.py     Placeholder (verify logic is now in writer.py)
    benchmark.py    Placeholder (future: read-speed and IOPS benchmarks)
    cleanup.py      Placeholder (future: standalone cleanup utility)
    smart.py        Placeholder (future: SMART/NVMe health data via smartctl)
    report.py       Placeholder (future: save results to JSON/CSV)
    config.py       Placeholder (future: per-drive config files)

## Planned additions

- Read-speed benchmark (separate from write, uses existing test files)
- IOPS test (many small random reads and writes)
- SMART attribute reader via smartctl or nvme-cli
- JSON/CSV report output
- Progress bar option for long runs
- Resume interrupted fill from last written file

## License

Public domain.  Use for any purpose.
