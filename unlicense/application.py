import logging
import os
import sys
import threading
from pathlib import Path
from typing import List, Optional, Set

import fire  # type: ignore
import lief

from . import frida_exec, oep_polling, winlicense2, winlicense3
from .dump_utils import dump_dotnet_assembly, dump_pe, get_section_ranges, interpreter_can_dump_pe, probe_text_sections
from .lief_utils import lief_pe_sections
from .logger import setup_logger
from .process_control import MemoryRange
from .version_detection import detect_winlicense_version

# Supported Themida/WinLicense major versions
SUPPORTED_VERSIONS = [2, 3]
LOG = logging.getLogger("unlicense")


def main() -> None:
    fire.Fire(run_unlicense)


def _get_original_executable_sections(
        pe_file_path: str,
        text_section_ranges: List[MemoryRange]) -> List[MemoryRange]:
    """All executable PE sections except the packer stub section holding the
    packed entry point; probed .text sections are always included."""
    binary = lief.PE.parse(pe_file_path)
    if binary is None:
        LOG.warning("Failed to parse PE '%s'; using probed .text sections",
                    pe_file_path)
        return list(text_section_ranges)
    entry_point = binary.optional_header.addressof_entrypoint
    text_ranges = [(r.base, r.base + r.size) for r in text_section_ranges]
    ranges: List[MemoryRange] = []
    seen_bases: Set[int] = set()
    for section in lief_pe_sections(binary):
        if not section.has_characteristic(
                lief.PE.SECTION_CHARACTERISTICS.MEM_EXECUTE):
            continue
        va = section.virtual_address
        size = max(section.virtual_size, section.sizeof_raw_data)
        in_text = any(start <= va < end for start, end in text_ranges)
        is_stub = (va <= entry_point < va + size
                   or section.sizeof_raw_data == 0)
        if is_stub and not in_text:
            LOG.debug("Excluded packer stub section at (0x%x, 0x%x)", va, size)
            continue
        LOG.debug("Probed original executable section at (0x%x, 0x%x)", va,
                  size)
        ranges.append(MemoryRange(va, section.virtual_size or size, "r-x"))
        seen_bases.add(va)
    for text_range in text_section_ranges:
        if text_range.base not in seen_bases:
            ranges.append(text_range)
            seen_bases.add(text_range.base)
    return ranges


def run_unlicense(
    pe_to_dump: str,
    verbose: bool = False,
    pause_on_oep: bool = False,
    no_imports: bool = False,
    force_oep: Optional[int] = None,
    target_version: Optional[int] = None,
    timeout: int = 10,
    oep_strategy: str = "hook",
) -> None:
    """
    Unpack executables protected with Themida/WinLicense 2.x and 3.x

    OEP strategies (--oep_strategy): 'hook' (default, detect the same way as
    'poll'; observe NtProtectVirtualMemory only to raise the polling density
    and prioritize the calling threads, falling back to regular polling when
    nothing is observed), 'poll' (poll all threads for the first execution of
    any original executable section), 'guard' (catch guard page exceptions).
    """
    setup_logger(LOG, verbose)

    # Make sure child processes won't try to run as administrator
    _force_run_as_invoker()

    pe_path = Path(pe_to_dump)
    if not pe_path.is_file():
        LOG.error("'%s' isn't a file or doesn't exist", pe_path)
        sys.exit(1)

    # Detect Themida/Winlicense version if needed
    if target_version is None:
        target_version = detect_winlicense_version(pe_to_dump)
        if target_version is None:
            LOG.error("Failed to automatically detect packer version")
            sys.exit(2)
    elif target_version not in SUPPORTED_VERSIONS:
        LOG.error("Target version '%d' is not supported", target_version)
        sys.exit(2)
    LOG.info("Detected packer version: %d.x", target_version)

    # Check PE architecture and bitness
    if not interpreter_can_dump_pe(pe_to_dump):
        LOG.error("Target PE cannot be dumped with this interpreter. "
                  "This is most likely a 32 vs 64 bit mismatch.")
        sys.exit(3)

    if oep_strategy not in ("guard", "poll", "hook"):
        LOG.error(
            "Invalid OEP detection strategy: '%s' "
            "(expected 'guard', 'poll' or 'hook')", oep_strategy)
        sys.exit(2)
    if (oep_strategy in ("poll", "hook") and pe_path.suffix.lower() == ".dll"):
        LOG.error("The '%s' OEP detection strategy only supports EXE files",
                  oep_strategy)
        sys.exit(2)

    section_ranges = get_section_ranges(pe_to_dump)
    text_section_ranges = probe_text_sections(pe_to_dump)
    if text_section_ranges is None:
        LOG.error("Failed to automatically detect .text section")
        sys.exit(4)
    if oep_strategy == "guard":
        oep_section_ranges = text_section_ranges
    else:
        oep_section_ranges = _get_original_executable_sections(
            pe_to_dump, text_section_ranges)

    dumped_image_base = 0
    dumped_oep = 0
    is_dotnet = False
    process_frozen = False
    oep_reached = threading.Event()

    def notify_oep_reached(image_base: int, oep: int, dotnet: bool) -> None:
        nonlocal dumped_image_base
        nonlocal dumped_oep
        nonlocal is_dotnet
        dumped_image_base = image_base
        dumped_oep = oep
        is_dotnet = dotnet
        oep_reached.set()

    # Spawn the packed executable and instrument it to find its OEP
    process_controller = frida_exec.spawn_and_instrument(
        pe_path,
        oep_section_ranges,
        notify_oep_reached,
        oep_strategy=oep_strategy,
        park_oep_thread=target_version == 3)
    try:
        # Block until OEP is reached
        oep_found = oep_reached.wait(float(timeout))
        if not oep_found:
            LOG.error("Original entry point wasn't reached before timeout")
            sys.exit(4)

        LOG.info("OEP reached: OEP=%s BASE=%s DOTNET=%r", hex(dumped_oep),
                 hex(dumped_image_base), is_dotnet)
        if pause_on_oep:
            input("Thread blocked, press ENTER to proceed with the dumping.")

        if force_oep is not None:
            dumped_oep = dumped_image_base + force_oep
            LOG.info("Using given OEP RVA value instead (%s)", hex(force_oep))

        # Pick the range that contains the OEP
        text_section_range = text_section_ranges[0]
        for range in text_section_ranges:
            if range.contains(dumped_oep - dumped_image_base):
                text_section_range = range

        # .NET assembly dumping works the same way regardless of the version
        if is_dotnet:
            LOG.info("Dumping .NET assembly ...")
            if not dump_dotnet_assembly(process_controller, dumped_image_base):
                LOG.error(".NET assembly dump failed")
        # Do not bother recovering imports and start dumping if requested
        elif no_imports:
            dump_pe(process_controller, pe_to_dump, dumped_image_base,
                    dumped_oep, 0, 0, True)
        # Fix imports and dump the executable
        elif target_version == 2:
            winlicense2.fix_and_dump_pe(process_controller, pe_to_dump,
                                        dumped_image_base, dumped_oep,
                                        text_section_range)
        elif target_version == 3:
            if oep_strategy in ("poll", "hook"):
                # The thread that reached the OEP is already parked by the
                # watcher; let the remaining threads keep resolving the IAT
                # until it settles (or the bounded wait times out), then
                # freeze the whole process and fetch everything through Win32
                # APIs only.
                try:
                    oep_polling.wait_for_iat_resolution(
                        process_controller, dumped_image_base, section_ranges,
                        oep_section_ranges)
                except oep_polling.TargetProcessTerminatedError as exc:
                    LOG.error("%s", exc)
                    sys.exit(5)
                oep_polling.suspend_process(process_controller.pid)
                process_frozen = True
                process_controller.set_frozen(True)
                LOG.info("Process frozen at OEP")
                process_controller.preload_external_data()
            winlicense3.fix_and_dump_pe(process_controller,
                                        pe_to_dump,
                                        dumped_image_base,
                                        dumped_oep,
                                        section_ranges,
                                        text_section_range,
                                        oep_section_ranges=oep_section_ranges,
                                        skip_oep_fix=force_oep is not None)
    finally:
        if process_frozen:
            try:
                oep_polling.resume_process(process_controller.pid)
                process_controller.set_frozen(False)
            except OSError:
                LOG.warning("Failed to resume the target process")
        # Try to kill the process on exit
        process_controller.terminate_process()


def _force_run_as_invoker() -> None:
    os.environ["__COMPAT_LAYER"] = "RUNASINVOKER"
