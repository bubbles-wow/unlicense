import logging
import re
import struct
from typing import (Any, BinaryIO, Callable, Dict, Iterator, List, Optional,
                    Tuple)

from capstone import CS_ARCH_X86, CS_MODE_32, CS_MODE_64, Cs  # type: ignore

from .imports import find_wrapped_imports
from .dump_utils import dump_pe, pointer_size_to_fmt
from .emulation import resolve_wrapped_api
from .process_control import (Architecture, ProcessController, MemoryRange,
                              QueryProcessMemoryError, ReadProcessMemoryError)

LOG = logging.getLogger(__name__)
IAT_MAX_SUCCESSIVE_FAILURES = 2
MIN_IAT_SLOTS = 32
# IAT validation window size (in pointer slots) used for the 2%/75% heuristic.
IAT_VALIDATION_SLOTS = 100
# Largest candidate IAT run measured when deciding whether a hit is big enough.
IAT_MAX_RUN_SLOTS = 4096
# Chunk size used for the full scan of non-executable data sections.
IAT_SCAN_CHUNK_SIZE = 0x100000
IAT_POINTER_MIN_64 = 0x7ff000000000
IAT_POINTER_MAX_64 = 0x800000000000
IAT_POINTER_MIN_32 = 0x10000
IAT_POINTER_MAX_32 = 0x100000000
# MSVC CRT entry stub: sub rsp,0x28; call rel32; add rsp,0x28; jmp rel32
CRT_ENTRY_STUB_PATTERN = re.compile(
    rb"\x48\x83\xec\x28\xe8.{4}\x48\x83\xc4\x28\xe9.{4}", re.DOTALL)
MSVC_COOKIE_SEED_PATTERN = re.compile(rb"\x48\xbb(.{8})\x48\x3b\xc3",
                                      re.DOTALL)
CRT_E8_TARGET_PREFIX = bytes.fromhex("48895c241855488bec4883ec30")
CRT_E9_TARGET_PREFIX = bytes.fromhex("48895c2408")
CRT_E9_CHAIN_MARKERS = (
    bytes.fromhex("4883ec30"),
    bytes.fromhex("b901000000e8"),
    bytes.fromhex("84c0"),
)


def fix_and_dump_pe(process_controller: ProcessController,
                    pe_file_path: str,
                    image_base: int,
                    oep: int,
                    section_ranges: List[MemoryRange],
                    text_section_range: MemoryRange,
                    pre_dump_freeze: Optional[Callable[[], None]] = None,
                    post_dump_resume: Optional[Callable[[], None]] = None,
                    oep_section_ranges: Optional[List[MemoryRange]] = None,
                    skip_oep_fix: bool = False) -> None:
    """
    Main dumping routine for Themida/WinLicense 3.x.
    """
    LOG.info("Looking for the IAT...")
    iat_range = _find_iat(process_controller, image_base, section_ranges,
                          text_section_range)
    if iat_range is None:
        LOG.error("IAT not found")
        return
    iat_addr = iat_range.base
    LOG.info("IAT found: %s-%s", hex(iat_addr), hex(iat_addr + iat_range.size))

    LOG.info("Resolving imports ...")
    unwrap_res = _unwrap_iat(iat_range, process_controller)
    if unwrap_res is None:
        LOG.error("IAT unwrapping failed")
        return

    iat_size, resolved_import_count = unwrap_res
    LOG.info("Imports resolved: %d", resolved_import_count)
    LOG.info("Fixed IAT at %s, size=%s", hex(iat_addr), hex(iat_size))

    LOG.info("Dumping PE with OEP=%s ...", hex(oep))
    if pre_dump_freeze is not None:
        pre_dump_freeze()
    try:
        dumped = dump_pe(process_controller, pe_file_path, image_base, oep,
                         iat_addr, iat_size, False)
        if dumped and not skip_oep_fix:
            output_path = f"unpacked_{process_controller.main_module_name}"
            _fix_dumped_oep(output_path, oep_section_ranges)
    finally:
        if post_dump_resume is not None:
            post_dump_resume()


def _find_iat(process_controller: ProcessController, image_base: int,
              section_ranges: List[MemoryRange],
              text_section_range: MemoryRange) -> Optional[MemoryRange]:
    """
    Try to find the "obfuscated" IAT. It seems the start of the IAT is always
    at the "start" of a memory range of the main module.
    """
    exports_dict = process_controller.enumerate_exported_functions()
    LOG.debug("Exports count: %d", len(exports_dict))

    # First way: look for "good-looking" memory pages in the main module
    LOG.info("Performing linear scan in data sections...")
    linear_scan_result = _find_iat_from_data_sections(process_controller,
                                                      image_base,
                                                      section_ranges,
                                                      exports_dict)
    if linear_scan_result is not None:
        # Linear scan found something, return that
        return linear_scan_result

    # Second way: look for wrapped imports in the text section
    LOG.info("Looking for wrapped imports in code sections...")
    return _find_iat_from_code_sections(process_controller, image_base,
                                        text_section_range, exports_dict)


def _find_iat_from_data_sections(
        process_controller: ProcessController, image_base: int,
        section_ranges: List[MemoryRange],
        exports_dict: Dict[int, Dict[str, Any]]) -> Optional[MemoryRange]:
    """
    Look for "good-looking" memory pages in the main module.
    """
    page_size = process_controller.page_size
    pointer_size = process_controller.pointer_size
    best_range: Optional[MemoryRange] = None
    best_slots = 0

    def consider(data: bytes, data_base: int, remaining_size: int,
                 protection: str) -> None:
        nonlocal best_range, best_slots
        limit_addr = data_base + remaining_size
        while True:
            extended = False
            for start_offset, slot_count in _iter_iat_candidates(
                    data, exports_dict, process_controller):
                candidate_end = start_offset + slot_count * pointer_size
                if (0 < slot_count < IAT_MAX_RUN_SLOTS
                        and candidate_end >= len(data)
                        and data_base + len(data) < limit_addr):
                    grown = _extend_iat_candidate(process_controller, data,
                                                  data_base, start_offset,
                                                  limit_addr, exports_dict)
                    if len(grown) > len(data):
                        data = grown
                        extended = True
                        break
                if slot_count < MIN_IAT_SLOTS:
                    LOG.warning(
                        "IAT candidate at %s has only %d slots (< %d), "
                        "ignoring", hex(data_base + start_offset), slot_count,
                        MIN_IAT_SLOTS)
                    continue
                if slot_count > best_slots:
                    best_slots = slot_count
                    # Only keep the validated slots: the rest of the section
                    # is unrelated data and must not be read/written back as
                    # IAT.
                    best_range = MemoryRange(
                        data_base + start_offset,
                        min(slot_count * pointer_size,
                            remaining_size - start_offset), protection)
            if not extended:
                break

    # Look at the beginning of PE sections
    for section_range in section_ranges:
        page_addr = image_base + section_range.base
        data = process_controller.read_process_memory(page_addr, page_size)
        LOG.debug("Looking for the IAT at (%s, %s)", hex(page_addr),
                  hex(page_size))
        consider(data, page_addr, section_range.size, section_range.protection)

    # Look at memory ranges
    for m_range in process_controller.main_module_ranges:
        page_count = m_range.size // page_size
        # Empirical choice: look at the first 4 pages of each memory range
        for page_index in range(0, min(4, page_count)):
            page_addr = m_range.base + page_index * page_size
            data = process_controller.read_process_memory(page_addr, page_size)
            LOG.debug("Looking for the IAT at (%s, %s)", hex(page_addr),
                      hex(page_size))
            consider(data, page_addr, m_range.size - page_index * page_size,
                     m_range.protection)

    if best_range is not None:
        LOG.info("Found IAT candidate at %s with %d slots in data section",
                 hex(best_range.base), best_slots)
        return best_range

    # The quick scan is a legacy 3.0 optimization. Newer protectors place the
    # IAT deeper inside large data sections, so scan those sections fully in
    # large chunks and only feed pointer-run candidates to the validator.
    LOG.info("Performing full scan in non-executable data sections...")
    for section_range in section_ranges:
        section_va = image_base + section_range.base
        try:
            if 'x' in process_controller.query_memory_protection(section_va):
                continue
        except QueryProcessMemoryError:
            pass

        offset = 0
        while offset < section_range.size:
            chunk_size = min(IAT_SCAN_CHUNK_SIZE, section_range.size - offset)
            data = process_controller.read_process_memory(
                section_va + offset, chunk_size)
            for start_slot, end_slot in _scan_pointer_run_candidates(
                    data, exports_dict, pointer_size):
                start_byte = start_slot * pointer_size
                candidate_data = data[start_byte:end_slot * pointer_size]
                if not _contains_export(candidate_data, exports_dict,
                                        pointer_size):
                    continue
                candidate_base = section_va + offset + start_byte
                for start_offset, slot_count in _iter_iat_candidates(
                        candidate_data, exports_dict, process_controller):
                    address = candidate_base + start_offset
                    if slot_count < MIN_IAT_SLOTS:
                        LOG.warning(
                            "IAT candidate at %s has only %d slots (< %d), "
                            "ignoring", hex(address), slot_count,
                            MIN_IAT_SLOTS)
                        continue
                    if slot_count > best_slots:
                        best_slots = slot_count
                        best_range = MemoryRange(address,
                                                 slot_count * pointer_size,
                                                 section_range.protection)
            offset += chunk_size

    if best_range is not None:
        LOG.info("Found IAT candidate at %s with %d slots in data section",
                 hex(best_range.base), best_slots)
    return best_range


def _find_iat_from_code_sections(
        process_controller: ProcessController, image_base: int,
        text_section_range: MemoryRange,
        exports_dict: Dict[int, Dict[str, Any]]) -> Optional[MemoryRange]:
    """
    Look for wrapper imports in the text section, similarly to what's done for
    Themida 2.x.
    """
    # Convert RVA range to VA range and fetch data
    section_virtual_addr = image_base + text_section_range.base
    text_section_range = MemoryRange(
        section_virtual_addr, text_section_range.size, "r-x",
        process_controller.read_process_memory(section_virtual_addr,
                                               text_section_range.size))
    assert text_section_range.data is not None

    # Instanciate the disassembler
    arch = process_controller.architecture
    if arch == Architecture.X86_32:
        cs_mode = CS_MODE_32
    elif arch == Architecture.X86_64:
        cs_mode = CS_MODE_64
    else:
        raise NotImplementedError(f"Unsupported architecture: {arch}")
    md = Cs(CS_ARCH_X86, cs_mode)
    md.detail = True

    _, wrapper_set = find_wrapped_imports(text_section_range, exports_dict, md,
                                          process_controller)
    if len(wrapper_set) == 0:
        return None

    # Find biggest contiguous chunk
    ptr_it = map(lambda t: t[4], wrapper_set)
    valid_ptr_it = filter(lambda v: v is not None, ptr_it)
    ordered_ptr_list: List[int] = sorted(set(valid_ptr_it))  # type: ignore
    if len(ordered_ptr_list) == 0:
        return None

    LOG.info("Potential import wrappers found: %d", len(ordered_ptr_list))
    pointer_size = process_controller.pointer_size
    biggest_chunk_index = 0
    biggest_chunk_size = 0
    current_chunk_index = 0
    current_chunk_size = 0
    for i in range(1, len(ordered_ptr_list)):
        assert current_chunk_index + current_chunk_size == i - 1
        prev_ptr = ordered_ptr_list[i - 1]
        cur_ptr = ordered_ptr_list[i]

        if cur_ptr == prev_ptr + pointer_size:
            # Same chunk -> expand
            current_chunk_size += 1
        else:
            # New chunk -> reset
            current_chunk_index = i
            current_chunk_size = 0

        if current_chunk_size > biggest_chunk_size:
            # Update biggest chunk
            biggest_chunk_index = current_chunk_index
            biggest_chunk_size = current_chunk_size

    iat_candidate_addr = ordered_ptr_list[biggest_chunk_index]
    iat_candidate_size = biggest_chunk_size
    return MemoryRange(iat_candidate_addr, iat_candidate_size, "r--")


def _pointer_bounds(pointer_size: int) -> Tuple[int, int]:
    if pointer_size == 8:
        return IAT_POINTER_MIN_64, IAT_POINTER_MAX_64
    if pointer_size == 4:
        return IAT_POINTER_MIN_32, IAT_POINTER_MAX_32
    raise NotImplementedError("Platform not supported")


def _is_pointer_like(value: int, pointer_size: int,
                     exports: Dict[int, Dict[str, Any]]) -> bool:
    if value in exports:
        return True
    low, high = _pointer_bounds(pointer_size)
    return low <= value < high


def _count_iat_slots(data: bytes, start_offset: int,
                     exports: Dict[int, Dict[str,
                                             Any]], pointer_size: int) -> int:
    """
    Measure how many IAT-like slots follow `start_offset`. At most 20% of the
    slots may be zero or non-pointer values; trailing garbage is not counted.
    """
    pointer_format = pointer_size_to_fmt(pointer_size)
    first_slot = start_offset // pointer_size
    last_slot = min(len(data) // pointer_size, first_slot + IAT_MAX_RUN_SLOTS)
    slots = 0
    non_pointer_count = 0
    last_acceptable = 0
    for slot_index in range(first_slot, last_slot):
        value = struct.unpack_from(pointer_format, data,
                                   slot_index * pointer_size)[0]
        slots += 1
        if _is_pointer_like(value, pointer_size, exports):
            last_acceptable = slots
            continue
        non_pointer_count += 1
        if non_pointer_count > 2 and non_pointer_count * 5 > slots:
            break
        if value == 0:
            last_acceptable = slots
    return last_acceptable


def _extend_iat_candidate(process_controller: ProcessController, data: bytes,
                          data_base: int, start_offset: int, limit_addr: int,
                          exports: Dict[int, Dict[str, Any]]) -> bytes:
    """Read further pages while a candidate run reaches the buffer end."""
    pointer_size = process_controller.pointer_size
    while True:
        slot_count = _count_iat_slots(data, start_offset, exports,
                                      pointer_size)
        candidate_end = data_base + start_offset + slot_count * pointer_size
        window_end = data_base + len(data)
        if (slot_count <= 0 or slot_count >= IAT_MAX_RUN_SLOTS
                or candidate_end < window_end or window_end >= limit_addr):
            return data
        read_size = min(process_controller.page_size, limit_addr - window_end)
        if read_size <= 0:
            return data
        try:
            extra = process_controller.read_process_memory(
                window_end, read_size)
        except (ReadProcessMemoryError, QueryProcessMemoryError):
            return data
        if not extra:
            return data
        data += extra


def _scan_pointer_run_candidates(data: bytes, exports: Dict[int, Dict[str,
                                                                      Any]],
                                 pointer_size: int) -> List[Tuple[int, int]]:
    """
    Locally find runs of at least MIN_IAT_SLOTS QWORD slots with at most 20%
    zero/non-pointer values. Returns (start_slot, end_slot) pairs.
    """
    pointer_format = pointer_size_to_fmt(pointer_size)
    slot_count = len(data) // pointer_size
    if slot_count < MIN_IAT_SLOTS:
        return []
    values = struct.unpack(f"<{slot_count}{pointer_format[1]}",
                           data[:slot_count * pointer_size])
    good = bytearray(1 if _is_pointer_like(value, pointer_size, exports) else 0
                     for value in values)
    bad_prefix: List[int] = [0] * (slot_count + 1)
    bad_count = 0
    for index in range(slot_count):
        if not good[index]:
            bad_count += 1
        bad_prefix[index + 1] = bad_count

    runs: List[Tuple[int, int]] = []
    index = 0
    while index + MIN_IAT_SLOTS <= slot_count:
        window_bad = (bad_prefix[index + MIN_IAT_SLOTS] - bad_prefix[index])
        if window_bad * 5 <= MIN_IAT_SLOTS:
            start = index
            end = index + MIN_IAT_SLOTS
            while end < slot_count:
                total_bad = bad_prefix[end + 1] - bad_prefix[start]
                if total_bad * 5 <= end + 1 - start:
                    end += 1
                else:
                    break
            while (end > start and not good[end - 1] and values[end - 1] != 0):
                end -= 1
            if end - start >= MIN_IAT_SLOTS:
                runs.append((start, end))
            index = end
        else:
            index += 1
    return runs


def _contains_export(data: bytes, exports: Dict[int, Dict[str, Any]],
                     pointer_size: int) -> bool:
    pointer_format = pointer_size_to_fmt(pointer_size)
    slot_count = len(data) // pointer_size
    if slot_count == 0 or len(exports) == 0:
        return False
    values = struct.unpack(f"<{slot_count}{pointer_format[1]}",
                           data[:slot_count * pointer_size])
    return any(value in exports for value in values)


def _iter_iat_candidates(
        data: bytes, exports: Dict[int, Dict[str, Any]],
        process_controller: ProcessController) -> Iterator[Tuple[int, int]]:
    """
    Scan the whole buffer for IAT runs. Yields (start_offset, slot_count) for
    each run that passes the existing export/protection heuristic.
    """
    pointer_size = process_controller.pointer_size
    pointer_format = pointer_size_to_fmt(pointer_size)
    total_slots = len(data) // pointer_size
    next_slot = 0
    while next_slot < total_slots:
        found = False
        for slot_index in range(next_slot, total_slots):
            start_offset = slot_index * pointer_size
            ptr = struct.unpack_from(pointer_format, data, start_offset)[0]
            if ptr not in exports:
                # Avoid a protection RPC for values that cannot be user-mode
                # pointers (strings, machine code, small integers).
                if not _is_pointer_like(ptr, pointer_size, exports):
                    continue
                try:
                    if process_controller.query_memory_protection(
                            ptr) != "rwx":
                        continue
                except QueryProcessMemoryError:
                    continue

            elem_count = min(IAT_VALIDATION_SLOTS, total_slots - slot_index)
            non_null_count = 0
            valid_ptr_count = 0
            rx_dest_count = 0
            data_end = start_offset + elem_count * pointer_size
            for i in range(start_offset, data_end, pointer_size):
                ptr = struct.unpack_from(pointer_format, data, i)[0]
                if ptr != 0:
                    non_null_count += 1
                if ptr in exports:
                    valid_ptr_count += 1
                try:
                    prot = process_controller.query_memory_protection(ptr)
                    if prot[0] == 'r' and prot[2] == 'x':
                        rx_dest_count += 1
                except QueryProcessMemoryError:
                    pass

            required_valid_elements = int(1 + (non_null_count * 0.02))
            required_rx_elements = int(1 + (non_null_count * 0.75))
            if (valid_ptr_count >= required_valid_elements
                    and rx_dest_count >= required_rx_elements):
                slot_count = _count_iat_slots(data, start_offset, exports,
                                              pointer_size)
                next_slot = slot_index + max(1, slot_count)
                yield start_offset, slot_count
                found = True
                break
        if not found:
            return


def _find_iat_candidate(data: bytes,
                        exports: Dict[int, Dict[str, Any]],
                        process_controller: ProcessController,
                        min_slots: int = 0) -> Optional[Tuple[int, int]]:
    for start_offset, slot_count in _iter_iat_candidates(
            data, exports, process_controller):
        if slot_count >= min_slots:
            return start_offset, slot_count
    return None


def _find_iat_start(data: bytes, exports: Dict[int, Dict[str, Any]],
                    process_controller: ProcessController) -> Optional[int]:
    """
    Check whether `data` looks like an "obfuscated" IAT. Themida 3.x wraps
    most of the imports but not all of them (the threshold of 2% of valid
    imports and 75% of pointers to R*X memory has been chosen empirically).
    Returns `None` if this doesn't look like there's an obfuscated IAT in `data`,
    or if the detected table has fewer than MIN_IAT_SLOTS slots.
    """
    candidate = _find_iat_candidate(data, exports, process_controller,
                                    MIN_IAT_SLOTS)
    if candidate is None:
        return None
    return candidate[0]


def _iter_iat_pages(iat_addr: int, iat_size: int,
                    page_size: int) -> Iterator[Tuple[int, int]]:
    """
    Yield (read_addr, read_size) page slices covering exactly
    [iat_addr, iat_addr + iat_size), clipped at both window ends.
    """
    if iat_size <= 0:
        return
    end = iat_addr + iat_size
    page_start = iat_addr - (iat_addr % page_size)
    while page_start < end:
        page_end = page_start + page_size
        read_addr = max(page_start, iat_addr)
        read_end = min(page_end, end)
        yield read_addr, read_end - read_addr
        page_start = page_end


def _unwrap_iat(
        iat_range: MemoryRange,
        process_controller: ProcessController) -> Optional[Tuple[int, int]]:
    """
    Resolve wrapped imports from the IAT and fix it in the target process.
    """
    ptr_format = pointer_size_to_fmt(process_controller.pointer_size)
    ranges = process_controller.enumerate_module_ranges(
        process_controller.main_module_name)

    def in_main_module(address: int) -> bool:
        for m_range in ranges:
            if m_range.contains(address):
                return True
        return False

    exports_dict = process_controller.enumerate_exported_functions()
    exit_process_addr = process_controller.find_export_by_name(
        "kernel32.dll", "ExitProcess")
    new_iat_data = bytearray()
    resolved_import_count = 0
    successive_failures = 0
    last_resolution_offset = 0
    slot_size = process_controller.pointer_size
    # Drop a trailing partial slot so every read/unpack sees whole slots.
    iat_size = iat_range.size - iat_range.size % slot_size
    for current_addr, data_size in _iter_iat_pages(
            iat_range.base, iat_size, process_controller.page_size):
        page_data = process_controller.read_process_memory(
            current_addr, data_size)
        for i in range(0, len(page_data), process_controller.pointer_size):
            wrapper_start = struct.unpack(
                ptr_format,
                page_data[i:i + process_controller.pointer_size])[0]
            # Wrappers are located in one of the module's section
            if in_main_module(wrapper_start):
                resolved_api = resolve_wrapped_api(wrapper_start,
                                                   process_controller)
                if resolved_api not in exports_dict:
                    successive_failures += 1
                    # Note: When TLS callbacks are used, `kernel32.ExitProcess`
                    # is hooked via the IAT and thus might not resolved properly.
                    new_iat_data += struct.pack(ptr_format, exit_process_addr)
                else:
                    LOG.debug("Resolved API: %s -> %s", hex(wrapper_start),
                              hex(resolved_api))
                    new_iat_data += struct.pack(ptr_format, resolved_api)
                    resolved_import_count += 1
                    last_resolution_offset = len(new_iat_data)
                    if successive_failures > 0:
                        LOG.warning(
                            "A resolved API wasn't an export, "
                            "it's been replaced with 'kernel32.ExitProcess'.")
                        successive_failures = 0

                # Dumb check to detect the "end" of the IAT
                if resolved_api is None and successive_failures >= IAT_MAX_SUCCESSIVE_FAILURES:
                    # Remove the last elements
                    new_iat_data = new_iat_data[:last_resolution_offset]
                    # Ensure the range is writable
                    process_controller.set_memory_protection(
                        iat_range.base, len(new_iat_data), "rw-")
                    # Update IAT
                    process_controller.write_process_memory(
                        iat_range.base, list(new_iat_data))
                    return len(new_iat_data), resolved_import_count
            elif wrapper_start in exports_dict:
                # Not wrapped, add as is
                new_iat_data += struct.pack(ptr_format, wrapper_start)
                resolved_import_count += 1
                last_resolution_offset = len(new_iat_data)
                if successive_failures > 0:
                    LOG.warning(
                        "A resolved API wasn't an export, "
                        "it's been replaced with 'kernel32.ExitProcess'.")
                    successive_failures = 0
            else:
                # Junk pointer (most likely null). Keep for alignment
                new_iat_data += struct.pack(ptr_format, wrapper_start)

    # Update IAT with the our newly computed IAT
    if len(new_iat_data) > 0:
        # Ensure the range is writable
        process_controller.set_memory_protection(iat_range.base,
                                                 len(new_iat_data), "rw-")
        # Update IAT
        process_controller.write_process_memory(iat_range.base,
                                                list(new_iat_data))
        return len(new_iat_data), resolved_import_count

    return None


def _read_from_segments(segments: List[Tuple[int, bytes]], rva: int,
                        size: int) -> Optional[bytes]:
    for base, data in segments:
        if base <= rva < base + len(data):
            start = rva - base
            chunk = data[start:start + size]
            return chunk if len(chunk) == size else None
    return None


def _validate_crt_entry_stub(
        rva: int, segments: List[Tuple[int, bytes]]) -> Optional[str]:
    stub = _read_from_segments(segments, rva, 18)
    if stub is None:
        return None
    e8_rel = struct.unpack_from("<i", stub, 5)[0]
    e9_rel = struct.unpack_from("<i", stub, 14)[0]
    e8_target = rva + 9 + e8_rel
    e9_target = rva + 18 + e9_rel
    e8_body = _read_from_segments(segments, e8_target, 0x40)
    if e8_body is None or not e8_body.startswith(CRT_E8_TARGET_PREFIX):
        return None
    cookie_match = MSVC_COOKIE_SEED_PATTERN.search(e8_body)
    if cookie_match is None or cookie_match.start() >= 0x20:
        return None
    e9_body = _read_from_segments(segments, e9_target, 0x30)
    if e9_body is None or not e9_body.startswith(CRT_E9_TARGET_PREFIX):
        return None
    if not all(marker in e9_body[:0x28] for marker in CRT_E9_CHAIN_MARKERS):
        return None
    seed = cookie_match.group(1)
    seed_insn = b"\x48\xbb" + seed
    seed_count = sum(data.count(seed_insn) for _, data in segments)
    if seed_count != 1:
        return None
    return (f"e8->{hex(e8_target)} CRT init stub, "
            f"e9->{hex(e9_target)} __scrt_common_main chain, "
            f"cookie seed {seed.hex()} unique")


def _locate_crt_entry_in_segments(
        segments: List[Tuple[int,
                             bytes]]) -> Tuple[Optional[int], List[int], str]:
    hits: List[int] = []
    for base, data in segments:
        hits.extend(base + match.start()
                    for match in CRT_ENTRY_STUB_PATTERN.finditer(data))
    if not hits:
        return None, hits, "no MSVC CRT entry stub pattern match"
    validated: List[Tuple[int, str]] = []
    for rva in hits:
        evidence = _validate_crt_entry_stub(rva, segments)
        if evidence is not None:
            validated.append((rva, evidence))
    if len(hits) == 1:
        rva = hits[0]
        if validated:
            return rva, hits, validated[0][1]
        return rva, hits, "unique MSVC CRT entry stub pattern match"
    if len(validated) == 1:
        return validated[0][0], hits, validated[0][1]
    if not validated:
        return None, hits, "no hit passed call-target validation"
    return None, hits, f"{len(validated)} hits passed call-target validation"


def _locate_crt_entry_stub(
        data: bytes, rva_base: int) -> Tuple[Optional[int], List[int], str]:
    return _locate_crt_entry_in_segments([(rva_base, data)])


class _DumpedPeFile:
    """Minimal PE header/section view used to post-process a dump."""

    def __init__(self, path: str) -> None:
        self._handle: BinaryIO = open(path, "r+b")
        try:
            dos_header = self._handle.read(0x40)
            if len(dos_header) < 0x40 or dos_header[:2] != b"MZ":
                raise ValueError("missing MZ header")
            pe_offset = struct.unpack_from("<I", dos_header, 0x3C)[0]
            self._handle.seek(pe_offset)
            pe_header = self._handle.read(24)
            if len(pe_header) < 24 or pe_header[:4] != b"PE\0\0":
                raise ValueError("missing PE header")
            section_count = struct.unpack_from("<H", pe_header, 6)[0]
            optional_size = struct.unpack_from("<H", pe_header, 20)[0]
            optional_header = self._handle.read(optional_size)
            if len(optional_header) < 0x44:
                raise ValueError("truncated optional header")
            self.entry_point_rva = struct.unpack_from("<I", optional_header,
                                                      0x10)[0]
            self._entry_point_offset = pe_offset + 24 + 0x10
            raw_sections = self._handle.read(section_count * 40)
            if len(raw_sections) < section_count * 40:
                raise ValueError("truncated section table")
            self._sections: List[Tuple[int, int, int, int, bool]] = []
            for index in range(section_count):
                offset = index * 40
                virtual_size, virtual_address, raw_size, raw_offset = (
                    struct.unpack_from("<IIII", raw_sections, offset + 8))
                characteristics = struct.unpack_from("<I", raw_sections,
                                                     offset + 36)[0]
                self._sections.append(
                    (virtual_address, virtual_size, raw_offset, raw_size,
                     bool(characteristics & 0x20000000)))
        except Exception:
            self._handle.close()
            raise

    def read_executable_segments(
            self, oep_ranges: Optional[List[MemoryRange]]
    ) -> List[Tuple[int, bytes]]:
        segments: List[Tuple[int, bytes]] = []
        for (va, _virtual_size, raw_offset, raw_size,
             executable) in self._sections:
            if not executable or raw_size <= 0:
                continue
            section_end = va + raw_size
            if oep_ranges is None:
                spans = [(va, section_end)]
            else:
                spans = []
                for r in oep_ranges:
                    start = max(va, r.base)
                    end = min(section_end, r.base + r.size)
                    if start < end:
                        spans.append((start, end))
            for start, end in spans:
                self._handle.seek(raw_offset + (start - va))
                data = self._handle.read(end - start)
                if data:
                    segments.append((start, data))
        return segments

    def write_entry_point(self, rva: int) -> None:
        self._handle.seek(self._entry_point_offset)
        self._handle.write(struct.pack("<I", rva))
        self._handle.flush()

    def close(self) -> None:
        self._handle.close()


def _fix_dumped_oep(pe_file_path: str,
                    oep_ranges: Optional[List[MemoryRange]] = None) -> None:
    try:
        pe_file = _DumpedPeFile(pe_file_path)
    except (OSError, ValueError) as exc:
        LOG.warning("Cannot inspect dumped PE '%s' for OEP correction: %s",
                    pe_file_path, exc)
        return
    try:
        segments = pe_file.read_executable_segments(oep_ranges)
        new_rva, hits, basis = _locate_crt_entry_in_segments(segments)
        old_rva = pe_file.entry_point_rva
        if new_rva is None:
            LOG.warning(
                "Could not uniquely locate MSVC CRT entry stub in '%s' "
                "(%d pattern hit(s): %s); keeping OEP=%s", pe_file_path,
                len(hits), basis, hex(old_rva))
            return
        if new_rva == old_rva:
            LOG.info("Dumped PE OEP already at %s (%s)", hex(new_rva), basis)
            return
        pe_file.write_entry_point(new_rva)
        LOG.info("Updated dumped PE OEP: %s -> %s (%s)", hex(old_rva),
                 hex(new_rva), basis)
    except (OSError, ValueError) as exc:
        LOG.warning("Failed to update dumped PE OEP in '%s': %s", pe_file_path,
                    exc)
    finally:
        pe_file.close()
