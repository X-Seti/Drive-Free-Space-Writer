# DFSW -- Drive Free Space Writer

Version 3.0
X-Seti, June 2026

## What it does

DFSW is a toolkit for testing, wiping, and forensically scanning storage
media: HDDs, SSDs, M.2/NVMe drives, USB flash, SD cards, and eMMC. It is
designed to:

- Give an honest write-speed profile across the full capacity of a drive
- Detect fake or counterfeit SD cards and USB flash drives
- Detect drives with small fast write caches that mask poor real performance
- Verify data integrity after a write (pattern mode only)
- Wipe a drive using a chosen overwrite pattern, with a wipe certificate
- Forensically scan a drive to identify what data is actually present,
  including confirming which wipe method (if any) was used

It works on any block device that can be mounted as a directory, and on
raw devices directly (e.g. /dev/sdb) for full-drive wipe and scan modes.

## Subcommands

    dfsw.py write   --path <dir>      Fill free space with test files, measure speed
    dfsw.py wipe    --path <dir>      Overwrite free space with a chosen pattern
    dfsw.py wipe    --device <dev>    Overwrite an entire raw device (DESTRUCTIVE)
    dfsw.py scan    --device <dev>    Forensically classify what's actually on a drive
    dfsw.py scan    --path <dir>      Same, but at the filesystem free-space level (no root)
    dfsw.py smart   --device <dev>    Read SMART/NVMe health data
    dfsw.py cleanup --path <dir>      Remove DFSW test/wipe files from a directory

Running dfsw.py with no subcommand (just flags) uses the original
write/verify/clean interface directly -- this is preserved for backwards
compatibility with earlier scripts and muscle memory.

## Why not just use dd?

`dd` writes one large sequential stream. A drive with a 512 MB SLC write
cache will report its cache speed (often 80-100 MB/s) rather than its true
sustained write speed (often 5-15 MB/s for a cheap SD card). DFSW writes
many smaller files and tracks per-file speed, so the cache exhaustion shows
up as a speed cliff partway through the test.

## Why use --random instead of --zero?

Filesystems with transparent compression (Btrfs with zstd/lzo, ZFS, NTFS
with compression enabled) will compress or deduplicate runs of zeroes
without writing them to the physical medium. This inflates the reported
speed and hides the true write throughput. Random data from os.urandom
cannot be compressed and forces genuine physical writes every time.

## Requirements

- Python 3.10 or newer (uses union type hints: str | None)
- No third-party libraries required for write/verify/clean/wipe/scan
- smartmontools (smartctl) and/or nvme-cli, optionally, for the smart subcommand
- hdparm and/or nvme-cli, optionally, for hardware secure-erase support checks
- Linux or macOS for raw device modes (--device). Windows is supported for
  the filesystem-level modes (--path) only.
- Root/sudo required for any --device operation (raw block device access)

## Installation

Copy the project directory to wherever you like and run dfsw.py directly:

    python3 dfsw.py write --path /mnt/sdcard --file-size 256

Optionally make it executable and add it to your PATH:

    chmod +x dfsw.py
    ln -s /path/to/dfsw.py ~/bin/dfsw

---

## write: fill free space and measure speed

    python3 dfsw.py write --path <dir> [options]
    python3 dfsw.py --path <dir> [options]            (legacy form, equivalent)

Options:

    --path DIR          Target directory (required)
    --file-size MiB     Size of each test file in MiB (default: 256)
    --reserve MiB       Stop when free space falls below this value (default: 512)
    --filename NAME     Base name for test files (default: DFSW)
    --block-size MiB    I/O block size per write call (default: 4)

Data mode (mutually exclusive, default is --random):

    --random            Write os.urandom data. Recommended for all honest
                        benchmarking. Defeats filesystem compression.

    --zero              Write zeroes. WARNING: reported speed will be
                        inflated on Btrfs, ZFS, or any compressed volume.

    --pattern           Write deterministic SHA-256 seeded data. Required
                        if you intend to run --verify afterwards.

### verify (part of write mode)

    python3 dfsw.py write --path <dir> --verify [--filename NAME] [--file-size MiB]

Reads back pattern-mode files and checks every byte. This is the
definitive fake-card test for a no-root, filesystem-level check. A
genuine card will pass. A fake card with a circular write buffer will
return corrupted data -- the early files will have been silently
overwritten by later ones.

### clean (part of write mode)

    python3 dfsw.py write --path <dir> --clean [--filename NAME]

Removes all test files created by a previous write run. Only files
matching NAME_NNNNNN.dat are removed.

---

## wipe: overwrite free space or an entire device

**Read this first.** On SSD/flash/SD card media, multiple overwrite
passes give NO extra security over a single random pass. These devices
use wear-leveling: the controller decides which physical flash cells back
a given logical address and can move data between writes without telling
the OS. A 35-pass Gutmann wipe is no more secure than a single random
pass on flash storage, and overwriting a logical sector does not
guarantee the corresponding physical cells get touched at all if the
controller has already relocated that data to spare area.

The only methods that reliably erase flash-based storage including spare
area are ATA Secure Erase (SATA SSD) or NVMe Sanitize/crypto-erase
(NVMe). Use `--secure-erase-info` to check support before falling back to
a software overwrite pass.

### Free-space wipe (safe, no root needed)

    python3 dfsw.py wipe --path <dir> --method <method> [options]

Writes the chosen pattern into files that fill currently-free space, then
deletes them, repeating for each pass in a multi-pass method. This
overwrites exactly the space where deleted-file remnants live, without
touching any other data on the drive.

### Raw device wipe (DESTRUCTIVE, needs root)

    sudo python3 dfsw.py wipe --device /dev/sdb --method <method> \
        --i-understand-this-is-destructive

Writes the chosen pattern across the entire device from offset 0,
destroying the partition table and all data, not just free space. This
requires:

- Root privileges
- The target to actually be a block device (not a mounted directory)
- The `--i-understand-this-is-destructive` flag
- Interactive confirmation: typing the exact device path when prompted

### Available methods

Run `dfsw.py wipe --list-methods` for the full list with descriptions.
Summary:

    zero      1 pass, zeroes.            Fast, weakest.
    random    1 pass, os.urandom.        Recommended default.
    pattern   1 pass, SHA-256 pattern.   Same strength as random, but
                                        recognisable by the scan subcommand.
    dod3      3 passes (0/1/random).     Compliance-only, no extra benefit
                                        over random on flash media.
    dod7      7 passes.                  Same caveat, 7x slower.

### Hardware secure erase

    sudo python3 dfsw.py wipe --device /dev/sdb --secure-erase-info

Checks whether ATA Secure Erase (via hdparm) or NVMe Sanitize (via
nvme-cli) is supported by the device, and prints the manual commands to
run them. This deliberately does not execute the erase itself -- ATA
Secure Erase requires setting a security password first and can leave a
drive locked if interrupted, so the commands are shown for the user to
run deliberately with their distribution's documentation open alongside.

### Wipe certificates

    python3 dfsw.py wipe --path <dir> --method random --report wipe_cert.json
    python3 report.py wipe_cert.json

The JSON report can be rendered into a readable text certificate with
report.py. The certificate explicitly states what it does and does not
prove: it confirms the requested pattern was written (and verified, if
`--verify-sample` was used), but does not certify physical destruction at
the flash-cell level on wear-leveled media.

---

## scan: forensically classify what's on a drive

This is the companion tool to wipe, and answers exactly: "what is still
on this drive, and was it wiped with zero, random, or DFSW's own pattern?"
It never writes anything.

### Raw device scan (most reliable, needs root)

    sudo python3 dfsw.py scan --device /dev/sdb [--report findings.json]

Reads the device block by block and classifies each block as one of:

    zero                  All-zero bytes. Consistent with a --zero wipe.
    dod-ones-pass         All-0xFF bytes. Consistent with a DoD pass 2.
    dfsw-pattern          Matches DFSW's own SHA-256 pattern generator.
                        Reports exactly which file_id and block_index
                        produced it.
    file-fragment         Recognisable file header (JPEG, PNG, PDF, ZIP,
                        ELF, EXE, MP3, etc).
    random-or-encrypted   High entropy, no recognisable structure.
                        Cannot be distinguished from encrypted data by
                        content alone -- this is a fundamental limit,
                        not a bug.
    mixed-or-text         Doesn't match any of the above.

If DFSW pattern remnants are found, this proves the drive holds data from
a previous DFSW write or wipe pattern run that has not been overwritten
since -- useful for confirming a wipe actually reached every block, or for
proving a card's real usable capacity by checking whether early test
files survived later writes.

### Free-space scan (fallback, no root needed)

    python3 dfsw.py scan --path <dir>

Scans newly-allocated space at the filesystem level instead of the raw
device. Important caveat, stated directly in the tool's own output: most
modern filesystems zero-fill newly allocated space as a deliberate
security feature, so this mode will often report "zero" regardless of
what the underlying flash physically still holds. Use --device with root
for a result that reflects physical reality.

---

## smart: drive health

    python3 dfsw.py smart --device /dev/sda
    python3 dfsw.py smart --device /dev/nvme0n1 --report health.json

Reads SMART attributes (ATA/SATA, via smartctl) or NVMe health log data
(via nvme-cli), and flags anything concerning: reallocated sectors, low
SSD life remaining, high NVMe percentage_used, media errors, and overall
SMART pass/fail status. Read-only, informational. Requires the underlying
tools to be installed; degrades gracefully with a clear message if they
are not.

---

## cleanup: standalone file removal

    python3 dfsw.py cleanup --path <dir> --filename DFSW
    python3 dfsw.py cleanup --path <dir> --filename WIPE --wipe-files
    python3 dfsw.py cleanup --path <dir> --filename DFSW --dry-run

Removes files matching a DFSW naming pattern from a directory. Use
`--wipe-files` to match the wiper's multi-pass naming scheme
(PREFIX_pN_NNNNNN.dat) instead of the standard write naming
(PREFIX_NNNNNN.dat). `--dry-run` lists what would be removed without
deleting anything.

---

## Recommended workflows

### Spot a fake or failing SD card

    python3 dfsw.py write --path /mnt/card --pattern --filename FAKETEST
    umount /mnt/card && mount /dev/sdX1 /mnt/card     # clear OS page cache
    python3 dfsw.py write --path /mnt/card --verify --filename FAKETEST
    python3 dfsw.py write --path /mnt/card --clean --filename FAKETEST

If any file fails verification, the card has less real capacity than
claimed, or has a circular write buffer silently overwriting old data.

### Securely repurpose a drive before disposal/resale

    sudo python3 dfsw.py wipe --device /dev/sdb --secure-erase-info

If hardware secure erase is supported, follow the printed manual steps.
If not:

    sudo python3 dfsw.py wipe --device /dev/sdb --method random \
        --i-understand-this-is-destructive --verify-sample 5 --report wipe_cert.json
    sudo python3 dfsw.py scan --device /dev/sdb --report scan_after.json
    python3 report.py wipe_cert.json --out wipe_cert.txt

### Confirm what a previous wipe actually did

    sudo python3 dfsw.py scan --device /dev/sdb

If the classification breakdown shows mostly "zero", a --zero wipe (or an
unused device) is the likely explanation. Mostly "random-or-encrypted"
is consistent with --random or --pattern (note: pattern data degrades to
looking like high-entropy random once the brute-force search range is
exceeded -- widen --file-id-range if you know the original run used
higher file_id numbers). Any "dfsw-pattern" hits mean DFSW's own test
data is still present and was not overwritten by the wipe.

---

## Speed reference

Approximate expected write speeds for common media types. Your results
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
watch. A card advertising UHS-I U3 that sustains 8 MB/s after the first
few files is either misrepresented or defective.

## Files in this project

    dfsw.py         Unified entry point, dispatches to subcommands
    writer.py       write/verify/clean: fill free space, measure speed
    wiper.py        wipe: pattern definitions, free-space and raw-device wipe
    verifier.py     scan: forensic block classification, free-space and raw-device
    devio.py        Shared raw-device access and data-pattern generators
    report.py       JSON report writer and text certificate renderer
    smart.py        SMART/NVMe health reader (smartctl / nvme-cli wrapper)
    cleanup.py      Standalone cleanup CLI for both write and wipe file naming
    config.py       Shared default settings, kept in one place across modules
    benchmark.py    Placeholder (future: read-speed and IOPS benchmarks)

## Planned additions

- Read-speed benchmark (separate from write, uses existing test files)
- IOPS test (many small random reads and writes)
- Progress bar option for long runs
- Resume interrupted fill from last written file
- Stride/sample-percent option for scan on very large devices, to avoid
  reading every single block

## License

Public domain. Use for any purpose.
