#!/usr/bin/env python3
# X-Seti Thu 18 June 2026 - Drive Free Space Writer - Version 3
# config.py - Shared default settings.
#
# Centralises numbers that need to stay consistent across modules. The
# main case this matters for: wiper.py writes pattern data with file_id
# starting at some value, and verifier.py needs to search a wide enough
# file_id range to recognise it again. Keeping the range here means
# bumping it in one place updates both tools' defaults together.
#
# These are DEFAULTS only -- every value here is overridable by a CLI
# flag in the relevant tool. Nothing in this file is read silently
# without the user being able to see and change it via --help.

# writer.py / wiper.py defaults
DEFAULT_FILE_SIZE_MB = 256
DEFAULT_RESERVE_MB = 512
DEFAULT_BLOCK_SIZE_MB = 4
DEFAULT_WRITE_FILENAME_PREFIX = "DFSW"
DEFAULT_WIPE_FILENAME_PREFIX = "WIPE"

# verifier.py / scanner defaults
DEFAULT_SCAN_BLOCK_SIZE_MB = 1
DEFAULT_SCAN_FILE_ID_RANGE = 2000   # search file_id 0..N when identifying pattern blocks

# Fake-card / speed-cliff heuristic (writer.py check_for_fake)
SPEED_DROP_RATIO = 0.40
SPEED_DROP_WINDOW = 3
MIN_FILES_BEFORE_CHECK = 4

# wiper.py raw-device defaults
DEFAULT_RAW_BLOCK_SIZE_MB = 4
DEFAULT_VERIFY_SAMPLE_PERCENT = 0   # 0 = off

# smart.py
SMART_COMMAND_TIMEOUT_SECONDS = 15
