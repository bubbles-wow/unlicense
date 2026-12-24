import ctypes
import logging
import threading
import time
from ctypes import wintypes
from typing import Callable, Dict, Iterable, List, Optional, Set, Tuple

from .process_control import MemoryRange

LOG = logging.getLogger(__name__)

TH32CS_SNAPTHREAD = 0x4
TH32CS_SNAPMODULE = 0x8
THREAD_GET_CONTEXT = 0x8
THREAD_QUERY_INFORMATION = 0x40
PROCESS_SUSPEND_RESUME = 0x0800
PROCESS_QUERY_INFORMATION = 0x0400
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
kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
kernel32.OpenProcess.restype = wintypes.HANDLE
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
                 dense_poll_interval: Optional[float] = None) -> None:
        super().__init__(daemon=True)
        self.pid = pid
        self.image_base = image_base
        self.notify_oep_reached = notify_oep_reached
        self.poll_interval = poll_interval
        self.dense_poll_interval = (dense_poll_interval if dense_poll_interval
                                    is not None else poll_interval)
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

    def stop(self) -> None:
        self._stop_event.set()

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
