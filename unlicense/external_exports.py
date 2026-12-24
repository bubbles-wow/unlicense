import logging
import struct
from typing import Callable, Dict, List, Optional, Set, Tuple, Union

from .oep_polling import _enumerate_modules
from .process_control import ProcessControllerException

LOG = logging.getLogger(__name__)

ReadMemory = Callable[[int, int], bytes]
# Export name -> absolute address, or raw forwarder string ("DLL.Func")
ExportTable = Dict[str, Union[int, str]]
ModuleList = List[Tuple[str, int, int]]

MAX_EXPORT_NAME_SIZE = 512
MAX_EXPORT_COUNT = 0x10000
MAX_NT_HEADERS_SIZE = 24 + 240


def _read_cstring(address: int, read_memory: ReadMemory) -> Optional[str]:
    data = bytearray()
    while len(data) < MAX_EXPORT_NAME_SIZE:
        # Stay within the current page so an unmapped next page can't fail
        # the read of a name that ends right at the page boundary.
        page_remaining = 0x1000 - ((address + len(data)) & 0xFFF)
        chunk_size = min(64, page_remaining)
        try:
            chunk = read_memory(address + len(data), chunk_size)
        except (OSError, ProcessControllerException):
            return None
        end = chunk.find(b"\x00")
        if end != -1:
            data += chunk[:end]
            return data.decode("latin-1")
        data += chunk
    return None


def parse_module_exports(module_base: int,
                         read_memory: ReadMemory) -> ExportTable:
    """Parse the export directory of the PE image loaded at module_base.

    Values are absolute virtual addresses for regular exports and raw
    forwarder strings (e.g. "KERNELBASE.ExitProcess") for forwarded ones.
    """
    dos_header = read_memory(module_base, 0x40)
    if dos_header[:2] != b"MZ":
        raise ValueError("missing MZ signature")
    nt_offset = struct.unpack_from("<I", dos_header, 0x3C)[0]
    if nt_offset < 0x40 or nt_offset > 0x100000:
        raise ValueError(f"invalid e_lfanew: {nt_offset:#x}")
    headers = read_memory(module_base + nt_offset, MAX_NT_HEADERS_SIZE)
    if headers[:4] != b"PE\0\0":
        raise ValueError("missing PE signature")
    optional_header_size = struct.unpack_from("<H", headers, 20)[0]
    magic = struct.unpack_from("<H", headers, 24)[0]
    if magic == 0x10B:
        export_dir_offset = 96
    elif magic == 0x20B:
        export_dir_offset = 112
    else:
        raise ValueError(f"unsupported optional header magic: {magic:#x}")
    if optional_header_size < export_dir_offset + 8:
        raise ValueError("optional header too small for export directory")
    data_dir_count = struct.unpack_from("<I", headers,
                                        24 + export_dir_offset - 4)[0]
    if data_dir_count < 1:
        return {}
    export_rva, export_size = struct.unpack_from("<II", headers,
                                                 24 + export_dir_offset)
    if export_rva == 0:
        return {}
    export_dir = read_memory(module_base + export_rva, 40)
    number_of_functions = struct.unpack_from("<I", export_dir, 20)[0]
    number_of_names = struct.unpack_from("<I", export_dir, 24)[0]
    functions_rva = struct.unpack_from("<I", export_dir, 28)[0]
    names_rva = struct.unpack_from("<I", export_dir, 32)[0]
    ordinals_rva = struct.unpack_from("<I", export_dir, 36)[0]
    if (number_of_functions > MAX_EXPORT_COUNT
            or number_of_names > MAX_EXPORT_COUNT):
        raise ValueError("unreasonable export table size")
    if number_of_functions == 0 or number_of_names == 0:
        return {}
    function_rvas = struct.unpack(
        f"<{number_of_functions}I",
        read_memory(module_base + functions_rva, number_of_functions * 4))
    name_rvas = struct.unpack(
        f"<{number_of_names}I",
        read_memory(module_base + names_rva, number_of_names * 4))
    ordinal_table = struct.unpack(
        f"<{number_of_names}H",
        read_memory(module_base + ordinals_rva, number_of_names * 2))
    exports: ExportTable = {}
    for index in range(number_of_names):
        ordinal = ordinal_table[index]
        if ordinal >= number_of_functions:
            LOG.debug("Skipping export with out-of-range ordinal %d", ordinal)
            continue
        function_rva = function_rvas[ordinal]
        if function_rva == 0:
            continue
        name_rva = name_rvas[index]
        if name_rva == 0:
            continue
        name = _read_cstring(module_base + name_rva, read_memory)
        if not name:
            LOG.debug("Skipping export with unreadable name at RVA %s",
                      hex(name_rva))
            continue
        if export_rva <= function_rva < export_rva + export_size:
            forwarder = _read_cstring(module_base + function_rva, read_memory)
            if forwarder is None:
                LOG.debug("Skipping export '%s' with unreadable forwarder",
                          name)
                continue
            exports[name] = forwarder
        else:
            exports[name] = module_base + function_rva
    return exports


def _find_loaded_module(module_token: str,
                        modules: ModuleList) -> Optional[str]:
    token = module_token.lower()
    for name, _base, _size in modules:
        lowered = name.lower()
        if lowered == token or lowered == token + ".dll":
            return lowered
    return None


def _parse_forwarder(forwarder: str) -> Optional[Tuple[str, str]]:
    module_token, separator, export_name = forwarder.rpartition(".")
    if not separator or not module_token or not export_name:
        return None
    return module_token, export_name


def _resolve_export(module_key: str, export_name: str,
                    tables: Dict[str, ExportTable], modules: ModuleList,
                    seen: Set[Tuple[str, str]]) -> Optional[int]:
    key = (module_key, export_name)
    if key in seen:
        return None
    seen.add(key)
    table = tables.get(module_key)
    if table is None:
        return None
    value = table.get(export_name)
    if value is None:
        return None
    if isinstance(value, int):
        return value
    parsed = _parse_forwarder(value)
    if parsed is None:
        LOG.debug("Invalid forwarder '%s' for %s!%s", value, module_key,
                  export_name)
        return None
    target_token, target_export = parsed
    if target_export.startswith("#"):
        LOG.debug("Skipping ordinal forwarder %s!%s -> '%s'", module_key,
                  export_name, value)
        return None
    target_module = _find_loaded_module(target_token, modules)
    if target_module is None:
        LOG.debug("Forwarder %s!%s targets unloaded module '%s'", module_key,
                  export_name, target_token)
        return None
    return _resolve_export(target_module, target_export, tables, modules, seen)


def enumerate_external_exports(
        pid: int, read_memory: ReadMemory
) -> Tuple[ModuleList, List[Tuple[str, str, int]]]:
    """Enumerate named exports of all modules loaded in pid via Win32 reads.

    Works while the target process is suspended. Forwarded exports are
    resolved recursively through the loaded modules' export tables.
    Unparseable modules and unresolved exports are skipped with a debug log.
    """
    modules = _enumerate_modules(pid)
    tables: Dict[str, ExportTable] = {}
    for name, base, _size in modules:
        try:
            tables[name.lower()] = parse_module_exports(base, read_memory)
        except Exception as exc:  # noqa: BLE001 - skip malformed modules
            LOG.debug("Failed to parse exports of module '%s': %s", name, exc)
    exports: List[Tuple[str, str, int]] = []
    for name, _base, _size in modules:
        module_key = name.lower()
        table = tables.get(module_key)
        if not table:
            continue
        for export_name in table:
            address = _resolve_export(module_key, export_name, tables, modules,
                                      set())
            if address is None:
                LOG.debug("Skipping unresolved export %s!%s", name,
                          export_name)
                continue
            exports.append((name, export_name, address))
    return modules, exports
