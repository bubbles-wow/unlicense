# Changelog

## [Unreleased]
### Added
- Add a `hook` OEP detection strategy (`--oep_strategy hook`): detects the OEP the same way as `poll` (first thread sampled in any original executable section of the main module), while observing main-module `NtProtectVirtualMemory` calls without altering page protections to raise sampling density and prioritize the calling threads; observation failures fall back to the regular-density all-thread scan with no error

### Changed
- OEP polling (`poll` and `hook`) now matches any original executable PE section of the main module (excluding the packer stub section that holds the packed entry point) instead of only `.text`
- Default OEP detection strategy is now `hook` (was `poll`): it detects the OEP the same way as `poll`, while observed main-module `NtProtectVirtualMemory` calls only raise sampling density and prioritize the calling threads, falling back to the regular-density all-thread scan when observation fails; `poll` and `guard` are still available via `--oep_strategy`
- In `poll` and `hook` modes, the thread that reached the OEP is suspended right away so target initialization does not proceed while the remaining threads keep resolving imports; the IAT candidate window is polled (up to ~10s) until the resolved import count stays unchanged for consecutive samples, then the whole target process is suspended and frozen and all data needed for dumping (module and export tables included) is prefetched through Win32 APIs instead of Frida RPCs, so targets that exit on their own shortly after the OEP can still be dumped; shell stub counts are only logged, a stalled poll freezes at the timeout with a warning, and a target that dies while waiting is reported with a distinct error
- In `poll` mode, the whole target process is now frozen at the OEP (after the import-resolution wait) and all memory reads, writes, protection changes, range lookups and module enumeration during dumping go through Win32 APIs (ReadProcessMemory/WriteProcessMemory/VirtualProtectEx/VirtualQueryEx), so the dump no longer depends on Frida RPCs on a suspended process

### Fixed
- In `poll` mode, module exports (including `kernel32.dll`) are now prefetched before freezing the target, and any unexpected Frida RPC on a frozen process fails fast instead of deadlocking, fixing the missing export lookup (e.g. `kernel32.dll!ExitProcess`) that hung the IAT unwrapping
- The IAT search now sizes the detected IAT window from the validated slot count instead of the remaining section size, avoiding oversized read/write-back windows for Themida/Winlicense 3.x; quick-scan candidates are extended page by page until a non-pointer boundary or the section end, so IATs spanning more than one page (e.g. 1296 slots) are no longer truncated to 512 slots
- The fixed IAT is now truncated on a slot boundary when unwrapping stops on consecutive failures, instead of keeping one extra byte from the next slot
- Dumped Themida/WinLicense 3.x executables now have their PE entry point corrected to the validated MSVC CRT entry stub found in the original executable section (validated via the `e8` target body, the `e9` `__scrt_common_main` chain and a unique `mov rbx` security-cookie seed); multiple hits are disambiguated by validation only, and the existing entry point is kept with a warning when no unique stub is found. This post-processing is skipped when `--force_oep` is given
- In `poll` and `hook` modes (Themida/WinLicense 3.x), the thread that reached the OEP is now parked until dumping finishes, so the target stops initializing while the other threads finish resolving imports; it is resumed during cleanup
- Report a clear error when writing the fixed IAT after the Frida script was destroyed, and log the Frida session detach reason
- Ignore emulated memory reads near the null page instead of forwarding them to unicorn

## [0.4.0] - 2023-08-14
### Added
- Add a `--no_imports` option that allows dumping PEs at the original entry point without fixing imports

### Fixed
- Fix a potential deadlock when dumping DLLs
- Improve version detection for Themida/Winlicense 2.x
- Improve version detection for Themida/Winlicense 3.x
- Improve .text section detection for Themida/Winlicense 3.x
- Fix `lief.not_found` exception happening when dumping certain MinGW EXEs
- Fix TLS callback detection for some 32-bit EXEs
- Handle wrapped imports from Themida/Winlicense 3.1.4.0
- Improve IAT search algorithm for Themida/Winlicense 3.x
- Allow unpacking EXEs that require admin privilege at medium integrity level
- Properly skip DllMain invocations on thread creation/deletion when dumping DLLs

### Changed
- Silence some misleading "error" logs that were emitted

## [0.3.0] - 2022-07-22
### Fixed
- Fix a couple of bugs with the IAT search and resolution for Themida/Winlicense 3.x
- Fix potentially invalid IAT truncations for Themida/WinLicense 3.x
- OEP detection now works in a runtime-agnostic manner (and handles virtualized entry points and Delphi executables)
- TLS callbacks are now properly detected and skipped

## [0.2.0] - 2022-05-31
### Added
- Handle unpacking of 32-bit and 64-bit DLLs
- Handle unpacking of 32-bit and 64-bit .NET assembly PEs (EXE only)
- OEP detection times out after 10 seconds by default. The duration can be
  changed through the CLI.

### Fixed
- Improve .text section detection for Themida/Winlicense 2.x

## [0.1.1] - 2022-04-06
### Fixed
- Fix IAT patching in some cases for Themida/Winlicense 3.x
- Fix inability to read remote chunks of memory bigger than 128 MiB
- Improve version detection to handle packed Delphi executables
- Improve IAT search algorithm for Themida/Winlicense 3.x
- Gracefully handle bitness mismatch between interpreter and target PEs
- Fix IAT truncation issue for IATs bigger than 4 KiB

## [0.1.0] - 2021-11-13

Initial release with support for Themida/Winlicense 2.x and 3.x.  
This release has been tested on Themida 2.4 and 3.0.
