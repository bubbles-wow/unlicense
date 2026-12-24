import ctypes
import logging
import struct
import threading
import time
from ctypes import wintypes
from typing import (Callable, Dict, Iterable, List, Optional, Sequence, Set,
                    Tuple)

from .process_control import (MemoryRange, ProcessController,
                              ProcessControllerException,
                              ReadProcessMemoryError, QueryProcessMemoryError)
from .winlicense3 import (MIN_IAT_SLOTS, _count_iat_slots,
                          _extend_iat_candidate, _is_pointer_like,
                          _scan_pointer_run_candidates)

LOG = logging.getLogger(__name__)

TH32CS_SNAPTHREAD = 0x4
TH32CS_SNAPMODULE = 0x8
THREAD_GET_CONTEXT = 0x8
THREAD_QUERY_INFORMATION = 0x40
THREAD_SUSPEND_RESUME = 0x2
PROCESS_SUSPEND_RESUME = 0x0800
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
STILL_ACTIVE = 259
IAT_POLL_INTERVAL = 0.02
IAT_POLL_TIMEOUT = 10.0
IAT_POLL_STABLE_SAMPLES = 3
STATUS_NO_MORE_ENTRIES = 0x8000001A
DENSITY_REPORT_INTERVAL = 5.0
CONTEXT_AMD64 = 0x100000
CONTEXT_FULL = CONTEXT_AMD64 | 0x1 | 0x2 | 0x4
MAX_PATH = 260
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value


class THREADENTRY32(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ThreadID", wintypes.DWORD),
        ("th32OwnerProcessID", wintypes.DWORD),
        ("tpBasePri", wintypes.LONG),
        ("tpDeltaPri", wintypes.LONG),
        ("dwFlags", wintypes.DWORD),
    ]


class MODULEENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("th32ModuleID", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("GlblcntUsage", wintypes.DWORD),
        ("ProccntUsage", wintypes.DWORD),
        ("modBaseAddr", ctypes.c_void_p),
        ("modBaseSize", wintypes.DWORD),
        ("hModule", wintypes.HMODULE),
        ("szModule", wintypes.WCHAR * 256),
        ("szExePath", wintypes.WCHAR * MAX_PATH),
    ]


class CONTEXT(ctypes.Structure):
    _fields_ = [
        ("P1Home", ctypes.c_uint64),
        ("P2Home", ctypes.c_uint64),
        ("P3Home", ctypes.c_uint64),
        ("P4Home", ctypes.c_uint64),
        ("P5Home", ctypes.c_uint64),
        ("P6Home", ctypes.c_uint64),
        ("ContextFlags", wintypes.DWORD),
        ("MxCsr", wintypes.DWORD),
        ("SegCs", wintypes.WORD),
        ("SegDs", wintypes.WORD),
        ("SegEs", wintypes.WORD),
        ("SegFs", wintypes.WORD),
        ("SegGs", wintypes.WORD),
        ("SegSs", wintypes.WORD),
        ("EFlags", wintypes.DWORD),
        ("Dr0", ctypes.c_uint64),
        ("Dr1", ctypes.c_uint64),
        ("Dr2", ctypes.c_uint64),
        ("Dr3", ctypes.c_uint64),
        ("Dr6", ctypes.c_uint64),
        ("Dr7", ctypes.c_uint64),
        ("Rax", ctypes.c_uint64),
        ("Rcx", ctypes.c_uint64),
        ("Rdx", ctypes.c_uint64),
        ("Rbx", ctypes.c_uint64),
        ("Rsp", ctypes.c_uint64),
        ("Rbp", ctypes.c_uint64),
        ("Rsi", ctypes.c_uint64),
        ("Rdi", ctypes.c_uint64),
        ("R8", ctypes.c_uint64),
        ("R9", ctypes.c_uint64),
        ("R10", ctypes.c_uint64),
        ("R11", ctypes.c_uint64),
        ("R12", ctypes.c_uint64),
        ("R13", ctypes.c_uint64),
        ("R14", ctypes.c_uint64),
        ("R15", ctypes.c_uint64),
        ("Rip", ctypes.c_uint64),
        ("_pad", ctypes.c_byte * (0x4d0 - 0x100)),
    ]


kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
kernel32.CloseHandle.restype = wintypes.BOOL
kernel32.Thread32First.argtypes = [
    wintypes.HANDLE, ctypes.POINTER(THREADENTRY32)
]
kernel32.Thread32First.restype = wintypes.BOOL
kernel32.Thread32Next.argtypes = [
    wintypes.HANDLE, ctypes.POINTER(THREADENTRY32)
]
kernel32.Thread32Next.restype = wintypes.BOOL
kernel32.Module32FirstW.argtypes = [
    wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)
]
kernel32.Module32FirstW.restype = wintypes.BOOL
kernel32.Module32NextW.argtypes = [
    wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)
]
kernel32.Module32NextW.restype = wintypes.BOOL
kernel32.OpenThread.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
kernel32.OpenThread.restype = wintypes.HANDLE
kernel32.GetThreadContext.argtypes = [wintypes.HANDLE, ctypes.POINTER(CONTEXT)]
kernel32.GetThreadContext.restype = wintypes.BOOL
kernel32.SuspendThread.argtypes = [wintypes.HANDLE]
kernel32.SuspendThread.restype = wintypes.DWORD
kernel32.ResumeThread.argtypes = [wintypes.HANDLE]
kernel32.ResumeThread.restype = wintypes.DWORD
kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
kernel32.OpenProcess.restype = wintypes.HANDLE
kernel32.GetExitCodeProcess.argtypes = [
    wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)
]
kernel32.GetExitCodeProcess.restype = wintypes.BOOL
kernel32.GetThreadId.argtypes = [wintypes.HANDLE]
kernel32.GetThreadId.restype = wintypes.DWORD

ntdll = ctypes.WinDLL("ntdll", use_last_error=True)
ntdll.NtSuspendProcess.argtypes = [wintypes.HANDLE]
ntdll.NtSuspendProcess.restype = wintypes.LONG
ntdll.NtResumeProcess.argtypes = [wintypes.HANDLE]
ntdll.NtResumeProcess.restype = wintypes.LONG
_native_get_next_thread = getattr(ntdll, "NtGetNextThread", None)
if _native_get_next_thread is not None:
    _native_get_next_thread.argtypes = [
        wintypes.HANDLE, wintypes.HANDLE, wintypes.DWORD, wintypes.ULONG,
        wintypes.ULONG,
        ctypes.POINTER(wintypes.HANDLE)
    ]
    _native_get_next_thread.restype = wintypes.LONG


def _create_snapshot(flags: int, pid: int) -> int:
    snapshot = kernel32.CreateToolhelp32Snapshot(flags, pid)
    if not snapshot or snapshot == INVALID_HANDLE_VALUE:
        raise OSError(
            f"CreateToolhelp32Snapshot failed (error {ctypes.get_last_error()})"
        )
    return int(snapshot)


def _enumerate_modules(pid: int) -> List[Tuple[str, int, int]]:
    snapshot = _create_snapshot(TH32CS_SNAPMODULE, pid)
    modules: List[Tuple[str, int, int]] = []
    try:
        entry = MODULEENTRY32W()
        entry.dwSize = ctypes.sizeof(MODULEENTRY32W)
        found = kernel32.Module32FirstW(snapshot, ctypes.byref(entry))
        while found:
            base = entry.modBaseAddr
            if base:
                modules.append(
                    (str(entry.szModule), int(base), int(entry.modBaseSize)))
            entry = MODULEENTRY32W()
            entry.dwSize = ctypes.sizeof(MODULEENTRY32W)
            found = kernel32.Module32NextW(snapshot, ctypes.byref(entry))
    finally:
        kernel32.CloseHandle(snapshot)
    return modules


def get_remote_module_base(pid: int, module_name: str) -> Optional[int]:
    target = module_name.lower()
    for name, base, _size in _enumerate_modules(pid):
        if name.lower() == target:
            return base
    return None


def suspend_process(pid: int) -> None:
    """Suspend all threads of the target process via NtSuspendProcess."""
    handle = kernel32.OpenProcess(PROCESS_SUSPEND_RESUME, False, pid)
    if not handle:
        raise OSError(
            f"OpenProcess(PROCESS_SUSPEND_RESUME) failed for pid {pid} "
            f"(error {ctypes.get_last_error()})")
    try:
        status = ntdll.NtSuspendProcess(handle)
        if status != 0:
            raise OSError(f"NtSuspendProcess failed for pid {pid} "
                          f"(status 0x{status & 0xffffffff:08x})")
    finally:
        kernel32.CloseHandle(handle)


def resume_process(pid: int) -> None:
    """Resume all threads of the target process via NtResumeProcess."""
    handle = kernel32.OpenProcess(PROCESS_SUSPEND_RESUME, False, pid)
    if not handle:
        raise OSError(
            f"OpenProcess(PROCESS_SUSPEND_RESUME) failed for pid {pid} "
            f"(error {ctypes.get_last_error()})")
    try:
        status = ntdll.NtResumeProcess(handle)
        if status != 0:
            raise OSError(f"NtResumeProcess failed for pid {pid} "
                          f"(status 0x{status & 0xffffffff:08x})")
    finally:
        kernel32.CloseHandle(handle)


class TargetProcessTerminatedError(Exception):
    pass


def is_process_alive(pid: int) -> bool:
    handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False,
                                  pid)
    if not handle:
        return False
    try:
        exit_code = wintypes.DWORD(0)
        if not kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
            return False
        return exit_code.value == STILL_ACTIVE
    finally:
        kernel32.CloseHandle(handle)


def iat_resolution_decision(
        samples: Sequence[Tuple[int, int]],
        elapsed: float,
        timeout: float = IAT_POLL_TIMEOUT,
        stable_samples: int = IAT_POLL_STABLE_SAMPLES) -> str:
    """Decide whether sampled (shell stub count, resolved count) values settled.

    Settled means the resolved count has not changed over the latest
    `stable_samples` samples; shell stubs are only reported for observation.
    Returns 'freeze', 'timeout' or 'wait'.
    """
    if len(samples) >= stable_samples:
        recent = samples[-stable_samples:]
        if len({resolved for _stubs, resolved in recent}) == 1:
            return "freeze"
    if elapsed >= timeout:
        return "timeout"
    return "wait"


def _probe_iat_poll_window(
        process_controller: ProcessController, image_base: int,
        section_ranges: List[MemoryRange],
        original_exec_ranges: List[MemoryRange]) -> Optional[MemoryRange]:
    pointer_size = process_controller.pointer_size
    page_size = process_controller.page_size
    minimum_bytes = MIN_IAT_SLOTS * pointer_size
    best: Optional[MemoryRange] = None
    best_slots = 0
    for section_range in section_ranges:
        section_start = image_base + section_range.base
        section_end = section_start + section_range.size
        if any(r.base < section_range.base +
               section_range.size and section_range.base < r.base + r.size
               for r in original_exec_ranges):
            continue
        size = min(page_size, section_range.size)
        if size < minimum_bytes:
            continue
        try:
            data = process_controller.read_process_memory(section_start, size)
        except (ProcessControllerException, OSError) as exc:
            if not is_process_alive(process_controller.pid):
                raise TargetProcessTerminatedError(
                    f"Target process {process_controller.pid} terminated "
                    f"while locating the IAT window: {exc}") from exc
            continue
        for start_offset, _end_slot in _scan_pointer_run_candidates(
                data, {}, pointer_size):
            grown = _extend_iat_candidate(process_controller, data,
                                          section_start, start_offset,
                                          section_end, {})
            slot_count = _count_iat_slots(grown, start_offset, {},
                                          pointer_size)
            if slot_count < MIN_IAT_SLOTS or slot_count <= best_slots:
                continue
            best_slots = slot_count
            best = MemoryRange(section_start + start_offset,
                               slot_count * pointer_size,
                               section_range.protection)
    return best


def _sample_iat_window(
        process_controller: ProcessController, window: MemoryRange,
        image_base: int, image_size: int,
        original_exec_ranges: List[MemoryRange]) -> Tuple[int, int]:
    pointer_size = process_controller.pointer_size
    data = process_controller.read_process_memory(window.base, window.size)
    pointer_format = "<Q" if pointer_size == 8 else "<I"
    image_end = image_base + image_size
    shell_stubs = 0
    resolved = 0
    for offset in range(0, len(data) - pointer_size + 1, pointer_size):
        value = struct.unpack_from(pointer_format, data, offset)[0]
        if value == 0:
            continue
        if image_base <= value < image_end:
            rva = value - image_base
            in_original = any(r.base <= rva < r.base + r.size
                              for r in original_exec_ranges)
            if not in_original:
                shell_stubs += 1
            continue
        if _is_pointer_like(value, pointer_size, {}):
            resolved += 1
    return shell_stubs, resolved


def wait_for_iat_resolution(process_controller: ProcessController,
                            image_base: int,
                            section_ranges: List[MemoryRange],
                            original_exec_ranges: Optional[
                                List[MemoryRange]] = None,
                            timeout: float = IAT_POLL_TIMEOUT,
                            interval: float = IAT_POLL_INTERVAL) -> str:
    """Poll the IAT candidate window until it settles or `timeout` expires."""
    exec_ranges = original_exec_ranges or []
    started = time.perf_counter()
    window = _probe_iat_poll_window(process_controller, image_base,
                                    section_ranges, exec_ranges)
    if window is None:
        if not is_process_alive(process_controller.pid):
            raise TargetProcessTerminatedError(
                f"Target process {process_controller.pid} terminated "
                "while waiting for its IAT to finish resolving")
        LOG.info("No IAT candidate window found; freezing at OEP directly")
        return "none"
    image_size = max((r.base + r.size for r in section_ranges), default=0)
    samples: List[Tuple[int, int]] = []
    while True:
        try:
            sample = _sample_iat_window(process_controller, window, image_base,
                                        image_size, exec_ranges)
        except (ProcessControllerException, OSError) as exc:
            if not is_process_alive(process_controller.pid):
                raise TargetProcessTerminatedError(
                    f"Target process {process_controller.pid} terminated "
                    f"while waiting for its IAT to finish resolving: "
                    f"{exc}") from exc
            LOG.debug("IAT resolution poll read failed: %s", exc)
        else:
            if not samples or samples[-1] != sample:
                LOG.debug(
                    "IAT resolution sample: shell_stubs=%d resolved=%d "
                    "(window=%s-%s)", sample[0], sample[1], hex(window.base),
                    hex(window.base + window.size))
            samples.append(sample)
        elapsed = time.perf_counter() - started
        decision = iat_resolution_decision(samples, elapsed, timeout)
        if decision in ("freeze", "timeout"):
            if not is_process_alive(process_controller.pid):
                raise TargetProcessTerminatedError(
                    f"Target process {process_controller.pid} terminated "
                    "while waiting for its IAT to finish resolving")
            if decision == "freeze":
                first = samples[0]
                last = samples[-1]
                LOG.info(
                    "IAT resolution settled before freezing after %.3fs: "
                    "shell stubs %d -> %d, resolved %d -> %d", elapsed,
                    first[0], last[0], first[1], last[1])
                return "freeze"
            last = samples[-1] if samples else (-1, -1)
            LOG.warning(
                "IAT resolution did not settle within %.2fs; freezing at OEP "
                "anyway (shell stubs=%d, resolved=%d)", elapsed, last[0],
                last[1])
            return "timeout"
        if not is_process_alive(process_controller.pid):
            raise TargetProcessTerminatedError(
                f"Target process {process_controller.pid} terminated "
                "while waiting for its IAT to finish resolving")
        time.sleep(interval)


def suspend_thread(tid: int) -> int:
    """Suspend a thread, returning an open handle used to resume it later."""
    handle = kernel32.OpenThread(THREAD_SUSPEND_RESUME, False, tid)
    if not handle:
        raise OSError(
            f"OpenThread(THREAD_SUSPEND_RESUME) failed for tid {tid} "
            f"(error {ctypes.get_last_error()})")
    previous_count = kernel32.SuspendThread(handle)
    if previous_count == 0xFFFFFFFF:
        kernel32.CloseHandle(handle)
        raise OSError(f"SuspendThread failed for tid {tid} "
                      f"(error {ctypes.get_last_error()})")
    LOG.info("Suspended thread %d at OEP (previous suspend count %d)", tid,
             previous_count)
    return int(handle)


def resume_thread(handle: int) -> None:
    """Resume a thread suspended by `suspend_thread` and close its handle."""
    try:
        if kernel32.ResumeThread(handle) == 0xFFFFFFFF:
            LOG.warning("ResumeThread failed (error %d)",
                        ctypes.get_last_error())
    finally:
        kernel32.CloseHandle(handle)


def _enumerate_process_thread_ids(pid: int) -> Optional[List[int]]:
    if _native_get_next_thread is None:
        return None
    handle = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION, False, pid)
    if not handle:
        return None
    thread_ids: List[int] = []
    current = wintypes.HANDLE()
    try:
        while True:
            next_thread = wintypes.HANDLE()
            status = _native_get_next_thread(handle, current,
                                             THREAD_QUERY_INFORMATION, 0, 0,
                                             ctypes.byref(next_thread))
            if current.value:
                kernel32.CloseHandle(current)
            current = next_thread
            if status != 0:
                if status & 0xffffffff == STATUS_NO_MORE_ENTRIES:
                    return thread_ids
                return None
            thread_id = kernel32.GetThreadId(current)
            if thread_id:
                thread_ids.append(int(thread_id))
    finally:
        if current.value:
            kernel32.CloseHandle(current)
        kernel32.CloseHandle(handle)


def snapshot_thread_ids(pid: int) -> List[int]:
    fast_ids = _enumerate_process_thread_ids(pid)
    if fast_ids is not None:
        return fast_ids
    snapshot = _create_snapshot(TH32CS_SNAPTHREAD, 0)
    thread_ids: List[int] = []
    try:
        entry = THREADENTRY32()
        entry.dwSize = ctypes.sizeof(THREADENTRY32)
        found = kernel32.Thread32First(snapshot, ctypes.byref(entry))
        while found:
            if entry.th32OwnerProcessID == pid:
                thread_ids.append(entry.th32ThreadID)
            found = kernel32.Thread32Next(snapshot, ctypes.byref(entry))
    finally:
        kernel32.CloseHandle(snapshot)
    return thread_ids


def read_thread_context(tid: int) -> Optional[CONTEXT]:
    handle = kernel32.OpenThread(THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION,
                                 False, tid)
    if not handle:
        return None
    try:
        context = CONTEXT()
        context.ContextFlags = CONTEXT_FULL
        if not kernel32.GetThreadContext(handle, ctypes.byref(context)):
            return None
        return context
    finally:
        kernel32.CloseHandle(handle)


class TextOepWatcher(threading.Thread):
    """Polls target thread RIPs until one lands in an original executable
    section.

    Detection runs on all threads at the base poll interval. Once priority
    threads are added, a dense ring polls only those threads while the
    remaining threads keep a round-robin budget of one non-priority sample per
    base interval tick.
    """

    def __init__(self,
                 pid: int,
                 image_base: int,
                 executable_section_ranges: List[MemoryRange],
                 notify_oep_reached: Callable[[int, int, bool], None],
                 poll_interval: float = 0.005,
                 dense_poll_interval: Optional[float] = None,
                 park_oep_thread: bool = False) -> None:
        super().__init__(daemon=True)
        self.pid = pid
        self.image_base = image_base
        self.notify_oep_reached = notify_oep_reached
        self.poll_interval = poll_interval
        self.dense_poll_interval = (dense_poll_interval if dense_poll_interval
                                    is not None else poll_interval)
        self.park_oep_thread = park_oep_thread
        self._ranges: List[Tuple[int, int]] = [
            (image_base + r.base, image_base + r.base + r.size)
            for r in executable_section_ranges
        ]
        self._stop_event = threading.Event()
        self._lock = threading.Lock()
        self._priority_thread_ids: Set[int] = set()
        self._dense_enabled = False
        self._thread_ids_cache: List[int] = []
        self._non_priority_cursor = 0
        self._priority_last_sample: Dict[int, float] = {}
        self._revisit_intervals: List[float] = []
        self._dense_started = False
        self._next_base_sample = 0.0
        self._next_density_report = 0.0
        self.found = threading.Event()
        # Handle of the OEP thread parked in `_check_thread`, resumed by
        # `release_thread`.
        self._parked_thread: Optional[int] = None

    def stop(self) -> None:
        self._stop_event.set()

    def release_thread(self) -> None:
        """Resume the OEP thread parked at detection (idempotent)."""
        parked_thread, self._parked_thread = self._parked_thread, None
        if parked_thread is not None:
            resume_thread(parked_thread)

    def add_priority_threads(self, thread_ids: Iterable[int]) -> None:
        """Switch to dense polling and prioritize the given threads."""
        with self._lock:
            self._priority_thread_ids.update(thread_ids)
            self._dense_enabled = bool(self._priority_thread_ids)

    def _check_thread(self, tid: int) -> bool:
        context = read_thread_context(tid)
        if context is None:
            return False
        rip = int(context.Rip)
        if any(start <= rip < end for start, end in self._ranges):
            LOG.info(
                "First sampled RIP in original executable section: "
                "thread=%d RIP=%s (RVA=%s)", tid, hex(rip),
                hex(rip - self.image_base))
            # Park the thread at the OEP so the target stops initializing
            # while its remaining threads finish resolving imports.
            if self.park_oep_thread:
                try:
                    self._parked_thread = suspend_thread(tid)
                except OSError as exc:
                    LOG.warning("Failed to suspend OEP thread %d: %s", tid,
                                exc)
            self.found.set()
            self.notify_oep_reached(self.image_base, rip, False)
            return True
        return False

    def _check_threads(self, thread_ids: Iterable[int]) -> bool:
        for tid in thread_ids:
            if self._check_thread(tid):
                return True
        return False

    def _sample_priority_threads(self) -> bool:
        with self._lock:
            priority_thread_ids = list(self._priority_thread_ids)
        for tid in priority_thread_ids:
            now = time.perf_counter()
            previous = self._priority_last_sample.get(tid)
            if previous is not None:
                self._revisit_intervals.append(now - previous)
            self._priority_last_sample[tid] = now
            if self._check_thread(tid):
                return True
        return False

    def _refresh_thread_cache(self) -> None:
        try:
            self._thread_ids_cache = snapshot_thread_ids(self.pid)
        except OSError:
            self._thread_ids_cache = []
        self._non_priority_cursor = 0

    def _sample_next_non_priority_thread(self) -> bool:
        with self._lock:
            priority_thread_ids = set(self._priority_thread_ids)
        if (not self._thread_ids_cache
                or self._non_priority_cursor >= len(self._thread_ids_cache)):
            self._refresh_thread_cache()
        if not self._thread_ids_cache:
            return False
        start = self._non_priority_cursor
        for offset, tid in enumerate(self._thread_ids_cache[start:]):
            if tid in priority_thread_ids:
                continue
            self._non_priority_cursor = start + offset + 1
            return self._check_thread(tid)
        self._non_priority_cursor = len(self._thread_ids_cache)
        return False

    def _report_density(self) -> None:
        intervals = self._revisit_intervals
        self._revisit_intervals = []
        self._priority_last_sample = {}
        with self._lock:
            priority_count = len(self._priority_thread_ids)
        if not intervals:
            LOG.debug(
                "OEP dense polling: priority_threads=%d samples=0 "
                "revisit_ms min=n/a median=n/a max=n/a", priority_count)
            return
        ordered = sorted(intervals)
        count = len(ordered)
        min_ms = ordered[0] * 1000.0
        if count % 2:
            median_ms = ordered[count // 2] * 1000.0
        else:
            median_ms = (ordered[count // 2 - 1] + ordered[count // 2]) * 500.0
        max_ms = ordered[-1] * 1000.0
        LOG.debug(
            "OEP dense polling: priority_threads=%d samples=%d "
            "revisit_ms min=%.3f median=%.3f max=%.3f", priority_count, count,
            min_ms, median_ms, max_ms)

    def run(self) -> None:
        while not self._stop_event.is_set():
            cycle_start = time.perf_counter()
            with self._lock:
                dense = self._dense_enabled
            if dense:
                if not self._dense_started:
                    self._dense_started = True
                    self._next_base_sample = cycle_start
                    self._next_density_report = (cycle_start +
                                                 DENSITY_REPORT_INTERVAL)
                    self._priority_last_sample.clear()
                    self._revisit_intervals.clear()
                    self._non_priority_cursor = 0
                if self._sample_priority_threads():
                    self._report_density()
                    return
                now = time.perf_counter()
                if now >= self._next_base_sample:
                    self._next_base_sample = now + self.poll_interval
                    if self._sample_next_non_priority_thread():
                        self._report_density()
                        return
                if now >= self._next_density_report:
                    self._report_density()
                    self._next_density_report = now + DENSITY_REPORT_INTERVAL
                interval = self.dense_poll_interval
            else:
                try:
                    thread_ids = snapshot_thread_ids(self.pid)
                except OSError:
                    return
                self._thread_ids_cache = thread_ids
                if self._check_threads(thread_ids):
                    return
                interval = self.poll_interval
            delay = interval - (time.perf_counter() - cycle_start)
            if delay > 0:
                if dense:
                    # keep the compact ring under 1ms: Windows sleep granularity
                    # jumps to ~1ms past ~0.45ms, so cap the sleep and skip it
                    # when the remaining budget is tiny.
                    if delay > 0.0001:
                        time.sleep(min(delay, 0.00035))
                else:
                    time.sleep(delay)
