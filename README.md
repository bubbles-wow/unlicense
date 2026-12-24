# Unlicense <img src="https://raw.githubusercontent.com/ergrelet/unlicense/dev/assets/unlicense.ico" width="40">

[![GitHub release](https://img.shields.io/github/release/ergrelet/unlicense.svg)](https://github.com/ergrelet/unlicense/releases) [![Minimum Python version](https://img.shields.io/badge/python-3.9+-blue.svg)](https://www.python.org/downloads/) ![CI status](https://github.com/ergrelet/unlicense/actions/workflows/check.yml/badge.svg?branch=main)

A Python 3 tool to dynamically unpack executables protected with
Themida/WinLicense 2.x and 3.x.

Warning: This tool will execute the target executable. Make sure to use this
tool in a VM if you're unsure about what the target executable does.

Note: You need to use a 32-bit Python interpreter to dump 32-bit executables.

## Features

* Handles Themida/Winlicense 2.x and 3.x
* Handles 32-bit and 64-bit PEs (EXEs and DLLs)
* Handles 32-bit and 64-bit .NET assemblies (EXEs only)
* Recovers the original entry point (OEP) automatically
* Recovers the (obfuscated) import table automatically

## Known Limitations

* Doesn't handle .NET assembly DLLs
* Doesn't produce runnable dumps in most cases
* Resolving imports for 32-bit executables packed with Themida 2.x is pretty slow
* Requires a valid license file to unpack WinLicense-protected executables that
  require license files to start

## How To

### Download

You can either download the PyInstaller-generated executables from the "Releases"
section or fetch the project with `git` and install it with `pip`:
```
pip install git+https://github.com/ergrelet/unlicense.git
```

### Use

If you don't want to deal the command-line interface (CLI) you can simply
drag-and-drop the target binary on the appropriate (32-bit or 64-bit) `unlicense`
executable (which is available in the "Releases" section).

Otherwise here's what the CLI looks like:
```
unlicense --help
NAME
    unlicense.exe - Unpack executables protected with Themida/WinLicense 2.x and 3.x

SYNOPSIS
    unlicense.exe PE_TO_DUMP <flags>

DESCRIPTION
    Unpack executables protected with Themida/WinLicense 2.x and 3.x

    OEP strategies (--oep_strategy): 'poll' (default, scan all threads),
    'guard' (catch guard page exceptions), 'hook' (observe
    NtProtectVirtualMemory and then poll the unpacking thread at high
    frequency; for Themida 3.x when an earlier OEP capture is wanted).

POSITIONAL ARGUMENTS
    PE_TO_DUMP
        Type: str

FLAGS
    --verbose=VERBOSE
        Type: bool
        Default: False
    --pause_on_oep=PAUSE_ON_OEP
        Type: bool
        Default: False
    --no_imports=NO_IMPORTS
        Type: bool
        Default: False
    --force_oep=FORCE_OEP
        Type: Optional[Optional]
        Default: None
    --target_version=TARGET_VERSION
        Type: Optional[Optional]
        Default: None
    --timeout=TIMEOUT
        Type: int
        Default: 10
    --oep_strategy=OEP_STRATEGY
        Type: str
        Default: poll

NOTES
    You can also use flags syntax for POSITIONAL ARGUMENTS
```

#### OEP detection strategies

`--oep_strategy` selects how the original entry point is detected:

* `poll` (default): scans all target threads from startup and stops the first
  time one is sampled inside `.text` (EXEs only).
* `guard`: makes `.text` inaccessible and catches the first execution
  exception through a Frida exception handler.
* `hook`: intended for Themida 3.x when an earlier OEP capture is wanted. It
  observes the main module's `NtProtectVirtualMemory` calls without changing
  any page protection; once `.text` has been marked executable and those calls
  have been quiet for 300 ms, it polls only the unpacking thread at high
  frequency until its RIP enters `.text` (EXEs only). If the expected
  unpacking pattern is not observed within `--timeout`, or the targeted thread
  does not enter `.text` within 30 seconds, it fails with an error
  recommending `--oep_strategy poll` (there is no silent fallback).

With `poll` and `hook`, the target process is frozen as a whole immediately
after the OEP is reached, so it can be dumped before a target that exits on its
own shortly after the OEP terminates itself; all frozen-phase data is
prefetched and read through Win32 APIs instead of Frida RPCs.
