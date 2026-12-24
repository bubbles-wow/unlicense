import ctypes
import functools
import logging
import threading
import time
from ctypes import wintypes
from importlib import resources
from pathlib import Path
from typing import (List, Callable, Dict, Any, Optional, Tuple)

import frida
import frida.core

from .external_exports import enumerate_external_exports
from .oep_polling import TextOepWatcher, get_remote_module_base, _enumerate_modules
from .process_control import (ProcessController, Architecture, MemoryRange,
                              ProcessControllerException,
                              QueryProcessMemoryError, ReadProcessMemoryError,
                              WriteProcessMemoryError)

LOG = logging.getLogger(__name__)

OepReachedCallback = Callable[[int, int, bool], None]

PROCESS_VM_READ = 0x0010
PROCESS_VM_WRITE = 0x0020
PROCESS_VM_OPERATION = 0x0008
PROCESS_QUERY_INFORMATION = 0x0400

MEM_COMMIT = 0x1000

PAGE_NOACCESS = 0x01
PAGE_READONLY = 0x02
PAGE_READWRITE = 0x04
PAGE_WRITECOPY = 0x08
PAGE_EXECUTE = 0x10
PAGE_EXECUTE_READ = 0x20
PAGE_EXECUTE_READWRITE = 0x40
PAGE_EXECUTE_WRITECOPY = 0x80


class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_void_p),
        ("AllocationBase", ctypes.c_void_p),
        ("AllocationProtect", wintypes.DWORD),
        ("RegionSize", ctypes.c_size_t),
        ("State", wintypes.DWORD),
        ("Protect", wintypes.DWORD),
        ("Type", wintypes.DWORD),
    ]


kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
kernel32.OpenProcess.restype = wintypes.HANDLE
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
kernel32.CloseHandle.restype = wintypes.BOOL
kernel32.ReadProcessMemory.argtypes = [
    wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_size_t)
]
kernel32.ReadProcessMemory.restype = wintypes.BOOL
kernel32.WriteProcessMemory.argtypes = [
    wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_size_t)
]
kernel32.WriteProcessMemory.restype = wintypes.BOOL
kernel32.VirtualProtectEx.argtypes = [
    wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD,
    ctypes.POINTER(wintypes.DWORD)
]
kernel32.VirtualProtectEx.restype = wintypes.BOOL
kernel32.VirtualQueryEx.argtypes = [
    wintypes.HANDLE, ctypes.c_void_p,
    ctypes.POINTER(MEMORY_BASIC_INFORMATION), ctypes.c_size_t
]
kernel32.VirtualQueryEx.restype = ctypes.c_size_t

_READABLE_PROTECTIONS = frozenset({
    PAGE_READONLY, PAGE_READWRITE, PAGE_WRITECOPY, PAGE_EXECUTE_READ,
    PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY
})
_WRITABLE_PROTECTIONS = frozenset({
    PAGE_READWRITE, PAGE_WRITECOPY, PAGE_EXECUTE_READWRITE,
    PAGE_EXECUTE_WRITECOPY
})
_EXECUTABLE_PROTECTIONS = frozenset({
    PAGE_EXECUTE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE,
    PAGE_EXECUTE_WRITECOPY
})


def _protection_to_string(protect: int) -> str:
    base = protect & 0xFF
    return ("r" if base in _READABLE_PROTECTIONS else "-") + \
           ("w" if base in _WRITABLE_PROTECTIONS else "-") + \
           ("x" if base in _EXECUTABLE_PROTECTIONS else "-")


def _string_to_protection(protection: str) -> int:
    protection = (protection + "---")[:3]
    can_read, can_write, can_execute = (protection[0] == "r",
                                        protection[1] == "w",
                                        protection[2] == "x")
    if can_execute:
        if can_write:
            return PAGE_EXECUTE_READWRITE
        if can_read:
            return PAGE_EXECUTE_READ
        return PAGE_EXECUTE
    if can_write:
        return PAGE_READWRITE
    if can_read:
        return PAGE_READONLY
    return PAGE_NOACCESS


class FridaProcessController(ProcessController):

    def __init__(self,
                 pid: int,
                 main_module_name: str,
                 frida_session: frida.core.Session,
                 frida_script: frida.core.Script,
                 oep_watcher: Optional[TextOepWatcher] = None):
        frida_rpc = frida_script.exports

        # Initialize ProcessController
        super().__init__(pid, main_module_name,
                         _str_to_architecture(frida_rpc.get_architecture()),
                         frida_rpc.get_pointer_size(),
                         frida_rpc.get_page_size())

        # Initialize FridaProcessController specifics
        self._frida_rpc = frida_rpc
        self._frida_session = frida_session
        self._frida_script = frida_script
        self._oep_watcher = oep_watcher
        self._exported_functions_cache: Optional[Dict[int, Dict[str,
                                                                Any]]] = None
        self._export_by_name_cache: Optional[Dict[Tuple[str, str], int]] = None
        self._export_by_short_name_cache: Optional[Dict[str, int]] = None
        # One handle for every external memory operation (read/write/protect/
        # query), so that they keep working while the target is frozen.
        handle = kernel32.OpenProcess(
            PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION
            | PROCESS_QUERY_INFORMATION, False, pid)
        if not handle:
            raise OSError(f"OpenProcess failed for pid {pid} "
                          f"(error {ctypes.get_last_error()})")
        self._process_handle: Optional[int] = int(handle)

    def __del__(self) -> None:
        try:
            self._close_process_handle()
        except Exception:  # noqa: BLE001 - never raise from a destructor
            pass

    def preload_frida_data(self) -> None:
        # Fetch everything the frozen dumping code will need over Frida now,
        # while the target still runs (RPCs deadlock once it is frozen).
        exports = self.enumerate_exported_functions()
        module_ranges = _enumerate_modules(self.pid)
        by_name: Dict[Tuple[str, str], int] = {}
        by_short_name: Dict[str, int] = {}
        self._cache_exports(exports, module_ranges, by_name, by_short_name)
        # The bulk enumeration excludes the main module, and the frozen code
        # also resolves kernel32 exports by name (e.g. ExitProcess in
        # _unwrap_iat). Fetch all modules' exports and explicitly resolve the
        # known kernel32 lookup while the target is still alive.
        all_exports = self._fetch_exported_functions("")
        self._cache_exports(all_exports, module_ranges, by_name, by_short_name)
        exit_process_addr = self._frida_rpc.find_export_by_name(
            "kernel32.dll", "ExitProcess")
        if exit_process_addr is not None:
            address = int(exit_process_addr, 16)
            by_name.setdefault(("kernel32.dll", "exitprocess"), address)
            by_short_name.setdefault("exitprocess", address)
        self._export_by_name_cache = by_name
        self._export_by_short_name_cache = by_short_name

    def preload_external_data(self) -> None:
        # Build the caches the frozen dumping code needs using only Win32
        # reads, since Frida RPCs cannot be served on a suspended process.
        _modules, exports = enumerate_external_exports(
            self.pid, self.read_process_memory)
        main_module = self.main_module_name.lower()
        exports_by_address: Dict[int, Dict[str, Any]] = {}
        by_name: Dict[Tuple[str, str], int] = {}
        by_short_name: Dict[str, int] = {}
        for module_name, export_name, address in exports:
            module_key = module_name.lower()
            export_key = export_name.lower()
            by_name.setdefault((module_key, export_key), address)
            by_short_name.setdefault(export_key, address)
            if module_key != main_module:
                exports_by_address.setdefault(
                    address, {
                        "type": "function",
                        "name": export_name,
                        "address": hex(address),
                    })
        self._exported_functions_cache = exports_by_address
        self._export_by_name_cache = by_name
        self._export_by_short_name_cache = by_short_name

    @staticmethod
    def _cache_exports(exports: Dict[int, Dict[str, Any]],
                       module_ranges: List[Tuple[str, int, int]],
                       by_name: Dict[Tuple[str, str],
                                     int], by_short_name: Dict[str,
                                                               int]) -> None:
        for address, export in exports.items():
            name = export.get("name")
            if not isinstance(name, str):
                continue
            for module_name, module_base, module_size in module_ranges:
                if module_base <= address < module_base + module_size:
                    by_name.setdefault((module_name.lower(), name.lower()),
                                       address)
                    break
            by_short_name.setdefault(name.lower(), address)

    def _require_not_frozen(self, method: str, detail: str = "") -> None:
        if self._frozen:
            suffix = f" {detail}" if detail else ""
            raise RuntimeError("cannot use frida RPC while process is frozen "
                               f"({method}{suffix})")

    def find_module_by_address(self, address: int) -> Optional[Dict[str, Any]]:
        self._require_not_frozen("find_module_by_address", hex(address))
        value: Optional[Dict[str,
                             Any]] = self._frida_rpc.find_module_by_address(
                                 hex(address))
        return value

    def find_range_by_address(
            self,
            address: int,
            include_data: bool = False) -> Optional[MemoryRange]:
        info = self._query_memory(address)
        if info is None or info.State != MEM_COMMIT:
            return None
        base = int(info.BaseAddress or 0)
        size = int(info.RegionSize)
        protection = _protection_to_string(int(info.Protect))
        data = self.read_process_memory(base, size) if include_data else None
        return MemoryRange(base=base,
                           size=size,
                           protection=protection,
                           data=data)

    def find_export_by_name(self, module_name: str,
                            export_name: str) -> Optional[int]:
        if self._export_by_name_cache is not None:
            address = self._export_by_name_cache.get(
                (module_name.lower(), export_name.lower()))
            if address is None and self._export_by_short_name_cache is not None:
                # Forwarded exports resolve into another module's range.
                address = self._export_by_short_name_cache.get(
                    export_name.lower())
            if address is not None:
                return address
        self._require_not_frozen("find_export_by_name",
                                 f"{module_name}!{export_name}")
        export_address: Optional[str] = self._frida_rpc.find_export_by_name(
            module_name, export_name)
        if export_address is None:
            return None
        return int(export_address, 16)

    def enumerate_modules(self) -> List[str]:
        self._require_not_frozen("enumerate_modules")
        value: List[str] = self._frida_rpc.enumerate_modules()
        return value

    def enumerate_module_ranges(
            self,
            module_name: str,
            include_data: bool = False) -> List[MemoryRange]:
        target = module_name.lower()
        ranges: List[MemoryRange] = []
        for name, module_base, module_size in _enumerate_modules(self.pid):
            if name.lower() != target:
                continue
            module_end = module_base + module_size
            address = module_base
            while address < module_end:
                info = self._query_memory(address)
                if info is None:
                    break
                region_base = int(info.BaseAddress or 0)
                region_size = int(info.RegionSize)
                if region_size == 0:
                    break
                next_address = region_base + region_size
                if (info.State == MEM_COMMIT
                        and module_base <= region_base < module_end):
                    protection = _protection_to_string(int(info.Protect))
                    if "r" in protection:
                        data = self.read_process_memory(
                            region_base, region_size) if include_data else None
                        ranges.append(
                            MemoryRange(region_base, region_size, protection,
                                        data))
                address = max(next_address, address + self.page_size)
        return ranges

    def _fetch_exported_functions(
        self,
        excluded_module_name: Optional[str] = None
    ) -> Dict[int, Dict[str, Any]]:
        self._require_not_frozen("enumerate_exported_functions")
        excluded = (self.main_module_name
                    if excluded_module_name is None else excluded_module_name)
        value: List[Dict[
            str, Any]] = self._frida_rpc.enumerate_exported_functions(excluded)
        return {int(e["address"], 16): e for e in value}

    def enumerate_exported_functions(self,
                                     update_cache: bool = False
                                     ) -> Dict[int, Dict[str, Any]]:
        if self._exported_functions_cache is None or update_cache:
            self._exported_functions_cache = self._fetch_exported_functions()
        return self._exported_functions_cache

    def allocate_process_memory(self, size: int, near: int) -> int:
        self._require_not_frozen("allocate_process_memory")
        buffer_addr = self._frida_rpc.allocate_process_memory(size, near)
        return int(buffer_addr, 16)

    def query_memory_protection(self, address: int) -> str:
        info = self._query_memory(address)
        if info is None or info.State != MEM_COMMIT:
            raise QueryProcessMemoryError(
                f"no committed memory at {hex(address)}")
        return _protection_to_string(int(info.Protect))

    def set_memory_protection(self, address: int, size: int,
                              protection: str) -> bool:
        if size <= 0:
            return True
        handle = self._require_handle()
        # VirtualProtectEx works on whole pages: extend the window to the
        # pages that contain [address, address + size).
        page_size = self.page_size
        start = address - (address % page_size)
        end = address + size
        end += (-end) % page_size
        old_protect = wintypes.DWORD(0)
        if not kernel32.VirtualProtectEx(
                handle, ctypes.c_void_p(start), end - start,
                _string_to_protection(protection), ctypes.byref(old_protect)):
            LOG.warning("VirtualProtectEx failed at %s (error %d)", hex(start),
                        ctypes.get_last_error())
            return False
        LOG.debug("Changed protection at %s-%s: %s (%s) -> %s", hex(start),
                  hex(end), _protection_to_string(old_protect.value),
                  hex(old_protect.value), protection)
        return True

    def read_process_memory(self, address: int, size: int) -> bytes:
        if size <= 0:
            return b""
        handle = self._require_handle()
        buffer = (ctypes.c_char * size)()
        bytes_read = ctypes.c_size_t(0)
        if not kernel32.ReadProcessMemory(
                handle, ctypes.c_void_p(address), buffer, size,
                ctypes.byref(bytes_read)):
            raise ReadProcessMemoryError(
                f"ReadProcessMemory failed at {hex(address)} "
                f"(error {ctypes.get_last_error()})")
        if bytes_read.value != size:
            raise ReadProcessMemoryError(
                f"ReadProcessMemory short read at {hex(address)}: "
                f"{bytes_read.value} of {size} bytes")
        return buffer.raw

    def write_process_memory(self, address: int, data: List[int]) -> None:
        raw = bytes(data)
        if not raw:
            return
        handle = self._require_handle()
        buffer = (ctypes.c_char * len(raw)).from_buffer_copy(raw)
        bytes_written = ctypes.c_size_t(0)
        if not kernel32.WriteProcessMemory(handle, ctypes.c_void_p(address),
                                           buffer, len(raw),
                                           ctypes.byref(bytes_written)):
            raise WriteProcessMemoryError(
                f"WriteProcessMemory failed at {hex(address)} "
                f"(error {ctypes.get_last_error()})")
        if bytes_written.value != len(raw):
            raise WriteProcessMemoryError(
                f"WriteProcessMemory short write at {hex(address)}: "
                f"{bytes_written.value} of {len(raw)} bytes")

    def terminate_process(self) -> None:
        if self._oep_watcher is not None:
            self._oep_watcher.stop()
        else:
            self._require_not_frozen("notify_dumping_finished")
            self._frida_rpc.notify_dumping_finished()
        # The target has been resumed by the caller, so the native teardown
        # below runs against a live process.
        self._close_process_handle()
        frida.kill(self.pid)
        self._frida_session.detach()

    def _close_process_handle(self) -> None:
        handle = getattr(self, "_process_handle", None)
        self._process_handle = None
        if handle:
            kernel32.CloseHandle(handle)

    def _require_handle(self) -> int:
        handle = self._process_handle
        if handle is None:
            raise ProcessControllerException("process handle is closed")
        return handle

    def _query_memory(self,
                      address: int) -> Optional[MEMORY_BASIC_INFORMATION]:
        handle = self._require_handle()
        info = MEMORY_BASIC_INFORMATION()
        result = kernel32.VirtualQueryEx(handle, ctypes.c_void_p(address),
                                         ctypes.byref(info),
                                         ctypes.sizeof(info))
        if not result:
            return None
        return info


def _str_to_architecture(frida_arch: str) -> Architecture:
    if frida_arch == "ia32":
        return Architecture.X86_32
    if frida_arch == "x64":
        return Architecture.X86_64
    raise ValueError


HOOK_SILENCE_SECONDS = 0.3
HOOK_POLL_INTERVAL = 0.0005
HOOK_POLL_TIMEOUT = 30.0


class HookOepTrigger:
    """Tracks main-module NtProtectVirtualMemory events reported by frida.js.

    Once .text has been marked executable and the main module has seen no
    protection change for HOOK_SILENCE_SECONDS, arms the watcher to poll only
    the unpacking thread.
    """

    def __init__(self, watcher: TextOepWatcher, text_start: int,
                 timeout: float, notify_failed: Callable[[str], None]) -> None:
        self._watcher = watcher
        self._text_start = text_start
        self._timeout = timeout
        self._notify_failed = notify_failed
        self._condition = threading.Condition()
        self._last_event_time: Optional[float] = None
        self._last_thread_id: Optional[int] = None
        self._saw_text_executable = False
        self._thread = threading.Thread(target=self._run, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def on_protect_event(self, payload: Dict[str, Any]) -> None:
        base = int(payload['BASE'], 16)
        size = int(payload['SIZE'])
        new_protect = int(payload['NEW']) & 0xFF
        thread_id = int(payload['TID'])
        covers_text = base <= self._text_start < base + size
        with self._condition:
            self._last_event_time = time.monotonic()
            self._last_thread_id = thread_id
            if covers_text and new_protect in _EXECUTABLE_PROTECTIONS:
                self._saw_text_executable = True
            self._condition.notify_all()

    def _run(self) -> None:
        trigger_tid: Optional[int] = None
        deadline = time.monotonic() + self._timeout
        with self._condition:
            while trigger_tid is None:
                now = time.monotonic()
                if now >= deadline:
                    break
                if (self._saw_text_executable
                        and self._last_event_time is not None
                        and self._last_thread_id is not None):
                    quiet = now - self._last_event_time
                    if quiet >= HOOK_SILENCE_SECONDS:
                        trigger_tid = self._last_thread_id
                        break
                    self._condition.wait(
                        min(HOOK_SILENCE_SECONDS - quiet, deadline - now))
                else:
                    self._condition.wait(deadline - now)
        if trigger_tid is None:
            self._notify_failed(
                f"The OEP hook trigger was not observed within "
                f"{self._timeout:g}s (the target does not exhibit the "
                "expected Themida 3.x unpacking pattern); try "
                "--oep_strategy poll")
            return
        LOG.info(
            "OEP hook trigger: .text marked executable and main module "
            "quiet for %.0fms; polling thread %d", HOOK_SILENCE_SECONDS * 1000,
            trigger_tid)
        self._watcher.set_target_thread(trigger_tid)
        if not self._watcher.found.wait(HOOK_POLL_TIMEOUT):
            self._notify_failed(
                f"Targeted OEP polling of thread {trigger_tid} did not "
                f"reach .text within {HOOK_POLL_TIMEOUT:g}s; try "
                "--oep_strategy poll")


def spawn_and_instrument(
    pe_path: Path,
    text_section_ranges: List[MemoryRange],
    notify_oep_reached: OepReachedCallback,
    oep_strategy: str = "guard",
    timeout: float = 10.0,
    notify_hook_failed: Optional[Callable[[str], None]] = None
) -> ProcessController:
    pid: int
    if pe_path.suffix == ".dll":
        # Use `rundll32` to load the DLL
        rundll32_path = "C:\\Windows\\System32\\rundll32.exe"
        pid = frida.spawn(
            rundll32_path,
            [rundll32_path, str(pe_path.absolute()), "#0"])
    else:
        pid = frida.spawn(str(pe_path))

    main_module_name = pe_path.name
    session = frida.attach(pid)
    session.on('detached', _on_session_detached)
    oep_watcher: Optional[TextOepWatcher] = None
    hook_trigger: Optional[HookOepTrigger] = None
    if oep_strategy == "hook":
        module_info = next(((base, size)
                            for name, base, size in _enumerate_modules(pid)
                            if name.lower() == pe_path.name.lower()), None)
        if module_info is None:
            raise RuntimeError("Failed to find base address of module '%s'" %
                               pe_path.name)
        hook_image_base, _module_size = module_info
        LOG.info("Resolved image base for '%s': %s", pe_path.name,
                 hex(hook_image_base))
        oep_watcher = TextOepWatcher(pid,
                                     hook_image_base,
                                     text_section_ranges,
                                     notify_oep_reached,
                                     poll_interval=HOOK_POLL_INTERVAL,
                                     target_thread_only=True)
        hook_trigger = HookOepTrigger(
            oep_watcher, hook_image_base + text_section_ranges[0].base,
            timeout, notify_hook_failed
            or (lambda message: LOG.error("%s", message)))
    frida_js = resources.open_text("unlicense.resources", "frida.js").read()
    script = session.create_script(frida_js)
    on_message_callback = functools.partial(_frida_callback,
                                            notify_oep_reached, hook_trigger)
    script.on('message', on_message_callback)
    script.load()

    frida_rpc = script.exports
    if oep_strategy == "poll":
        try:
            image_base = get_remote_module_base(pid, pe_path.name)
        except OSError:
            image_base = None
        if image_base is None:
            raise RuntimeError("Failed to find base address of module '%s'" %
                               pe_path.name)
        LOG.info("Resolved image base for '%s': %s", pe_path.name,
                 hex(image_base))
        oep_watcher = TextOepWatcher(pid, image_base, text_section_ranges,
                                     notify_oep_reached)
        oep_watcher.start()
    elif oep_strategy == "hook":
        assert oep_watcher is not None
        assert hook_trigger is not None
        frida_rpc.setup_oep_tracing(pe_path.name,
                                    [[r.base, r.size]
                                     for r in text_section_ranges], "hook")
        oep_watcher.start()
        hook_trigger.start()
    else:
        frida_rpc.setup_oep_tracing(pe_path.name,
                                    [[r.base, r.size]
                                     for r in text_section_ranges])
    process_controller = FridaProcessController(pid, main_module_name, session,
                                                script, oep_watcher)
    frida.resume(pid)

    return process_controller


def _on_session_detached(reason: str, crash: Any = None) -> None:
    LOG.warning("Frida session detached: %s", reason)
    if crash is not None:
        LOG.warning("Frida detach crash details: %s", crash)


def _frida_callback(notify_oep_reached: OepReachedCallback,
                    hook_trigger: Optional[HookOepTrigger],
                    message: Dict[str, Any], _data: Any) -> None:
    msg_type = message['type']
    if msg_type == 'error':
        LOG.error(message)
        LOG.error(message['stack'])
        return

    if msg_type == 'send':
        payload = message['payload']
        event = payload.get('event', '')
        if event == 'oep_hook_protect':
            if hook_trigger is not None:
                hook_trigger.on_protect_event(payload)
            return
        if event == 'oep_reached':
            # Note: We cannot use RPCs in `on_message` callbacks, so we have to
            # delay the actual dumping.
            notify_oep_reached(int(payload['BASE'],
                                   16), int(payload['OEP'], 16),
                               bool(payload['DOTNET']))
            return

    raise NotImplementedError('Unknown message received')
